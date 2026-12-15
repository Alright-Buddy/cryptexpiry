import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from cryptexpiry.cli import main
from cryptexpiry.lockfiles import (parse_cargo_lock, parse_package_lock, parse_pnpm_lock,
                              parse_poetry_lock, parse_uv_lock, parse_yaml_subset,
                              parse_yarn_lock, analyze, read_lockfile)
from cryptexpiry.scanner import scan_paths

try:
    import cyclonedx.validation.json  # noqa: F401
    HAVE_CYCLONEDX = True
except ImportError:
    HAVE_CYCLONEDX = False

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures", "locks")


def write(root, rel, text):
    full = os.path.join(root, rel)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w") as handle:
        handle.write(text)
    return full


def summary(path):
    """{package: (indirect, 'a → b')} for a lock file, plus the hits themselves."""
    _, hits = read_lockfile(path)
    return {h.node.name: (h.indirect, " → ".join(h.chain)) for h in hits}, hits


NPM_EXPECTED = {
    "elliptic": (True, "@ethersproject/signing-key → elliptic"),
    "jsonwebtoken": (False, "jsonwebtoken"),
}
PY_EXPECTED = {
    "ecdsa": (True, "python-jose → ecdsa"),
    "rsa": (True, "python-jose → rsa"),
    "pynacl": (True, "paramiko → pynacl"),
    "cryptography": (True, "paramiko → cryptography"),
    "python-jose": (False, "python-jose"),
    "paramiko": (False, "paramiko"),
}


class RealLockFileTests(unittest.TestCase):
    """Lock files produced by the real tools (see fixtures/locks/README.txt)."""

    def check(self, rel, expected, line_of=None):
        found, hits = summary(os.path.join(FIXTURES, rel))
        self.assertEqual(found, expected, rel)
        if line_of:  # the reported line really is that package's entry
            name, needle = line_of
            hit = next(h for h in hits if h.node.name == name)
            with open(os.path.join(FIXTURES, rel), encoding="utf-8") as handle:
                line = handle.read().splitlines()[hit.node.line - 1]
            self.assertIn(needle, line, rel)

    def test_npm_v3(self):
        self.check("npm/package-lock.json", NPM_EXPECTED,
                   ("elliptic", '"node_modules/elliptic": {'))

    def test_npm_v1(self):
        self.check("npm6/package-lock.json", NPM_EXPECTED, ("elliptic", '"elliptic": {'))

    def test_yarn_v1(self):
        self.check("yarn1/yarn.lock", NPM_EXPECTED, ("elliptic", "elliptic@"))

    def test_yarn_berry(self):
        self.check("berry/yarn.lock", NPM_EXPECTED, ("elliptic", '"elliptic@npm:'))

    def test_pnpm_v9(self):
        self.check("pnpm9/pnpm-lock.yaml", NPM_EXPECTED, ("elliptic", "elliptic@6.5.4"))

    def test_pnpm_v6(self):
        self.check("pnpm6/pnpm-lock.yaml", NPM_EXPECTED, ("elliptic", "/elliptic@6.5.4"))

    def test_pnpm_v5(self):
        self.check("pnpm5/pnpm-lock.yaml", NPM_EXPECTED, ("elliptic", "/elliptic/6.5.4"))

    def test_uv(self):
        self.check("uv/uv.lock", PY_EXPECTED, ("ecdsa", 'name = "ecdsa"'))

    def test_poetry(self):
        self.check("poetry/poetry.lock", PY_EXPECTED, ("rsa", 'name = "rsa"'))

    def test_pipfile_lock_has_no_chains(self):
        self.check("pipenv/Pipfile.lock", {"ecdsa": (True, ""), "rsa": (True, ""),
                                           "python-jose": (False, "python-jose")},
                   ("ecdsa", '"ecdsa": {'))

    def test_cargo(self):
        self.check("cargo/Cargo.lock", {
            "ecdsa": (True, "p256 → ecdsa"),
            "ring": (True, "jsonwebtoken → ring"),
            "p256": (False, "p256"),
            "jsonwebtoken": (False, "jsonwebtoken"),
        }, ("ring", 'name = "ring"'))

    def test_go_sum(self):
        found, hits = summary(os.path.join(FIXTURES, "go/go.sum"))
        self.assertEqual(found, {
            "github.com/btcsuite/btcd/btcec/v2": (False, "github.com/btcsuite/btcd/btcec/v2"),
            "github.com/golang-jwt/jwt/v5": (False, "github.com/golang-jwt/jwt/v5"),
            "github.com/decred/dcrd/dcrec/secp256k1/v4": (True, ""),
            "golang.org/x/crypto": (True, ""),
        })
        # circl only appears with a /go.mod line: needed for resolution, not built
        self.assertNotIn("github.com/cloudflare/circl", found)
        secp = next(h for h in hits if "secp256k1" in h.node.name)
        self.assertEqual(secp.node.version, "v4.0.1")  # newest of the listed versions


class EdgeCaseTests(unittest.TestCase):
    def test_package_lock_nested_versions_resolve_like_node(self):
        lock = {"lockfileVersion": 3, "packages": {
            "": {"dependencies": {"a": "1", "elliptic": "6"}},
            "node_modules/a": {"version": "1.0.0", "dependencies": {"elliptic": "5"}},
            "node_modules/a/node_modules/elliptic": {"version": "5.0.0"},
            "node_modules/elliptic": {"version": "6.5.7"},
            "node_modules/b": {"version": "1.0.0", "dependencies": {"elliptic": "6"}},
        }}
        graph = parse_package_lock(json.dumps(lock, indent=2), set())
        self.assertEqual(graph.nodes["node_modules/a"].deps,
                         ["node_modules/a/node_modules/elliptic"])
        self.assertEqual(graph.nodes["node_modules/b"].deps, ["node_modules/elliptic"])
        hits = analyze(graph, set())
        self.assertEqual([(h.node.version, h.indirect) for h in hits], [("6.5.7", False)])

    def test_package_lock_workspace_links(self):
        lock = {"lockfileVersion": 3, "packages": {
            "": {"workspaces": ["packages/*"]},
            "node_modules/web": {"resolved": "packages/web", "link": True},
            "packages/web": {"name": "web", "dependencies": {"ethers": "5"}},
            "node_modules/ethers": {"version": "5.7.2", "dependencies": {"elliptic": "6"}},
            "node_modules/elliptic": {"version": "6.5.4"},
        }}
        hits = analyze(parse_package_lock(json.dumps(lock), set()), set())
        self.assertEqual([(h.node.name, h.chain) for h in hits],
                         [("elliptic", ["ethers", "elliptic"])])

    def test_cargo_duplicate_names_use_versions(self):
        text = ('[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = [\n'
                ' "rsa 0.9.6",\n "old",\n]\n\n'
                '[[package]]\nname = "old"\nversion = "1.0.0"\nsource = "registry+x"\n'
                'dependencies = [\n "rsa 0.8.0",\n]\n\n'
                '[[package]]\nname = "rsa"\nversion = "0.8.0"\nsource = "registry+x"\n\n'
                '[[package]]\nname = "rsa"\nversion = "0.9.6"\nsource = "registry+x"\n')
        graph = parse_cargo_lock(text, set())
        self.assertEqual(graph.nodes["old 1.0.0"].deps, ["rsa 0.8.0"])
        hits = analyze(graph, set())
        self.assertEqual([(h.node.version, h.indirect) for h in hits], [("0.9.6", False)])

    def test_uv_extras_only_count_for_the_project(self):
        text = ('[[package]]\nname = "app"\nversion = "0"\nsource = { virtual = "." }\n'
                'dependencies = [{ name = "lib" }]\n\n'
                '[[package]]\nname = "lib"\nversion = "1"\nsource = { registry = "x" }\n\n'
                '[package.optional-dependencies]\nfast = [{ name = "ecdsa" }]\n\n'
                '[[package]]\nname = "ecdsa"\nversion = "0.19"\nsource = { registry = "x" }\n')
        hits = analyze(parse_uv_lock(text, set()), set())
        self.assertEqual([(h.node.name, h.chain) for h in hits], [("ecdsa", [])])

    def test_poetry_without_manifest_falls_back_to_roots(self):
        text = ('[[package]]\nname = "python-jose"\nversion = "3.3.0"\n\n'
                '[package.dependencies]\necdsa = "!=0.15"\nmarkers = {version = "*", '
                'markers = "platform != \\"PyPy\\" # not a comment"}\n\n'
                '[[package]]\nname = "ecdsa"\nversion = "0.19"\n\n[metadata]\n'
                'lock-version = "2.1"\n')
        hits = analyze(parse_poetry_lock(text, set()), set())
        self.assertEqual([(h.node.name, h.chain) for h in hits],
                         [("python-jose", ["python-jose"]),
                          ("ecdsa", ["python-jose", "ecdsa"])])

    def test_yarn_v1_multiple_specs_per_entry(self):
        text = ('# yarn lockfile v1\n\n\n'
                '"@x/a@^1.0.0", "@x/a@^1.1.0":\n  version "1.2.0"\n  dependencies:\n'
                '    elliptic "^6.5.0"\n\n'
                'elliptic@^6.5.0, elliptic@^6.5.4:\n  version "6.5.7"\n')
        hits = analyze(parse_yarn_lock(text, {"@x/a"}), {"@x/a"})
        self.assertEqual([(h.node.version, h.chain) for h in hits],
                         [("6.5.7", ["@x/a", "elliptic"])])

    def test_yaml_subset(self):
        doc = parse_yaml_subset(
            "a:\n  'it''s':\n    b: \"x: y\"\n  c: {}\n  list:\n    - one\n    - two\n"
            "d: '9.0'\n")
        self.assertEqual(doc["a"]["it's"]["b"], "x: y")
        self.assertEqual(doc["a"]["c"], "{}")
        self.assertEqual(doc["d"], "9.0")
        self.assertEqual(doc["a"].lines["c"], 4)

    def test_pnpm_peer_suffixes_and_links(self):
        text = ("lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n"
                "      ui:\n        specifier: ^1\n        version: 1.0.0(react@18.2.0)\n"
                "      local:\n        specifier: link:../local\n        version: link:../local\n"
                "packages:\n  ui@1.0.0:\n    resolution: {integrity: x}\n"
                "snapshots:\n  ui@1.0.0(react@18.2.0):\n    dependencies:\n"
                "      '@noble/curves': 1.4.0\n  '@noble/curves@1.4.0': {}\n")
        hits = analyze(parse_pnpm_lock(text, set()), set())
        self.assertEqual([(h.node.name, h.chain) for h in hits],
                         [("@noble/curves", ["ui", "@noble/curves"])])

    def test_broken_lock_files_do_not_crash(self):
        for name, text in (("package-lock.json", "{not json"), ("Pipfile.lock", "[]"),
                           ("pnpm-lock.yaml", ":::\n  - x\n"), ("yarn.lock", "\n\n  x\n"),
                           ("Cargo.lock", "[[package]]\nname = \n"), ("go.sum", "x\n"),
                           ("uv.lock", "[[package]]\ndependencies = [\n"),
                           ("poetry.lock", "")):
            with tempfile.TemporaryDirectory() as root:
                self.assertEqual(read_lockfile(write(root, name, text))[1], [], name)


class PastBugTests(unittest.TestCase):
    """Lock files that once broke the parsers."""

    def test_utf8_bom_in_json_files(self):
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, "package.json"), "w", encoding="utf-8-sig") as h:
                h.write('{"dependencies": {"elliptic": "6"}}')
            with open(os.path.join(root, "package-lock.json"), "w", encoding="utf-8-sig") as h:
                h.write('{"lockfileVersion": 3, "packages": {"node_modules/x": '
                        '{"version": "1", "dependencies": {"ecdsa": "1"}}, '
                        '"node_modules/ecdsa": {"version": "1"}, '
                        '"": {"dependencies": {"x": "1"}}}}')
            findings = scan_paths([root]).findings
        self.assertEqual(sorted(f.package for f in findings), ["elliptic"])

    def test_yaml_keys_with_urls_keep_their_own_children(self):
        doc = parse_yaml_subset(
            "packages:\n  /a/1.0.0:\n    dev: false\n"
            "  https://example.com/x.tgz:\n    dependencies:\n      ecdsa: 1.0.0\n"
            "  ? weird\n    dependencies:\n      elliptic: 1.0.0\n")
        self.assertEqual(dict(doc["packages"]["/a/1.0.0"]), {"dev": "false"})
        self.assertIn("https://example.com/x.tgz", doc["packages"])

    @staticmethod
    def nested_v1(depth):
        """npm v1 lock nested `depth` levels deep, built as text (json.dumps itself
        recurses and gives up early on Python 3.9)."""
        inner = '{"elliptic": {"version": "6"}}'
        for i in range(depth):
            inner = '{"p%d": {"version": "1", "requires": {}, "dependencies": %s}}' % (i, inner)
        return '{"lockfileVersion": 1, "dependencies": %s}' % inner

    def test_deeply_nested_npm_v1_tree(self):
        graph = parse_package_lock(self.nested_v1(300), set())
        self.assertEqual(len(graph.nodes), 301)

    def test_pathologically_deep_file_is_skipped_not_fatal(self):
        # Deep enough that every supported Python's json parser gives up: 3.14 checks
        # the real stack instead of a fixed limit and reads 5000 levels just fine.
        with tempfile.TemporaryDirectory() as root:
            write(root, "package-lock.json", self.nested_v1(100_000))
            write(root, "app.py", "k = RSA\n")
            findings = scan_paths([root]).findings
        self.assertEqual([f.rule_id for f in findings], ["PQ001"])

    def test_two_lock_files_in_one_folder_report_once(self):
        with tempfile.TemporaryDirectory() as root:
            for name in ("package.json", "package-lock.json"):
                with open(os.path.join(FIXTURES, "npm", name), encoding="utf-8") as h:
                    write(root, name, h.read())
            with open(os.path.join(FIXTURES, "pnpm9", "pnpm-lock.yaml"), encoding="utf-8") as h:
                write(root, "pnpm-lock.yaml", h.read())
            elliptic = [f for f in scan_paths([root]).findings if f.package == "elliptic"]
        self.assertEqual(len(elliptic), 1)

    def test_npm_alias_in_manifest(self):
        from cryptexpiry.deps import parse_package_json
        deps = parse_package_json('{"dependencies": {"my-ec": "npm:elliptic@^6", '
                                  '"s": "npm:@noble/curves@1"}}')
        self.assertEqual([d.name for d in deps], ["elliptic", "@noble/curves"])

    def test_direct_only_flag_on_command_line(self):
        with tempfile.TemporaryDirectory() as root:
            for name in ("package.json", "package-lock.json"):
                with open(os.path.join(FIXTURES, "npm", name), encoding="utf-8") as h:
                    write(root, name, h.read())
            out = os.path.join(root, "r.json")
            main([root, "--direct-only", "-f", "json", "-o", out])
            with open(out, encoding="utf-8") as h:
                packages = [f["package"] for f in json.load(h)["findings"]]
        self.assertEqual(packages, ["jsonwebtoken"])

    def test_mask_toml_escapes_and_comments(self):
        from cryptexpiry.deps import mask_toml, strip_toml_comment
        self.assertEqual(mask_toml('m = "p != \\"PyPy\\"" # z'), 'm = "             " ')
        self.assertEqual(strip_toml_comment("a = '#' # c"), "a = '#' ")
        self.assertEqual(mask_toml('k = ["a]", \'b[\'] # x').count("]"), 1)
        unclosed = 'u = "open # still a string'
        self.assertEqual(mask_toml(unclosed), 'u = "' + " " * (len(unclosed) - 5))


class LockIntegrationTests(unittest.TestCase):
    def run_cli(self, root, *args):
        out = os.path.join(root, "report.out")
        code = main([root, "-o", out, *args])
        with open(out, encoding="utf-8") as handle:
            return code, handle.read()

    def project(self, root, fixture):
        src = os.path.join(FIXTURES, fixture)
        for name in os.listdir(src):
            with open(os.path.join(src, name), encoding="utf-8") as handle:
                write(root, name, handle.read())

    def test_lock_entries_already_in_manifest_are_not_repeated(self):
        with tempfile.TemporaryDirectory() as root:
            self.project(root, "uv")
            findings = scan_paths([root]).findings
            sources = sorted((f.package, f.source) for f in findings)
            self.assertIn(("python-jose", "manifest"), sources)
            self.assertNotIn(("python-jose", "lockfile"), sources)
            self.assertIn(("ecdsa", "lockfile"), sources)

    def test_direct_only_skips_lock_files(self):
        with tempfile.TemporaryDirectory() as root:
            self.project(root, "npm")
            result = scan_paths([root], direct_only=True)
            self.assertEqual([f.source for f in result.findings], ["manifest"])
            self.assertEqual(result.files_skipped, 1)

    def test_lock_files_ignore_general_size_limit(self):
        with tempfile.TemporaryDirectory() as root:
            self.project(root, "cargo")
            result = scan_paths([root], max_size=100)
            self.assertTrue(any(f.source == "lockfile" for f in result.findings))

    def test_go_mod_indirect_marks_finding(self):
        with tempfile.TemporaryDirectory() as root:
            self.project(root, "go")
            findings = {f.package: f for f in scan_paths([root]).findings}
            secp = findings["github.com/decred/dcrd/dcrec/secp256k1/v4"]
            self.assertEqual((secp.source, secp.indirect), ("manifest", True))
            self.assertEqual(findings["golang.org/x/crypto"].source, "lockfile")

    def test_text_report_sections(self):
        with tempfile.TemporaryDirectory() as root:
            self.project(root, "uv")
            _, text = self.run_cli(root)
        self.assertIn("Pulled in by your dependencies", text)
        self.assertIn("python-jose brings in:", text)
        self.assertIn("python-jose → ecdsa", text)
        self.assertIn("Your dependencies pull in 4 more crypto libraries", text.replace("\n", " "))
        self.assertIn("What your dependencies pull in", text)
        self.assertIn("Start with paramiko (2), python-jose (2).", text.replace("\n     ", " "))

    def test_verdict_when_only_dependencies_have_crypto(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "package.json", '{"dependencies": {"ethers": "5"}}')
            write(root, "package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {
                "": {"dependencies": {"ethers": "5"}},
                "node_modules/ethers": {"version": "5.7.2", "dependencies": {"elliptic": "6"}},
                "node_modules/elliptic": {"version": "6.5.4"}}}))
            _, text = self.run_cli(root)
        self.assertIn("Nothing quantum-vulnerable in your own code or manifests. Your "
                      "dependencies pull in 1 crypto library", text.replace("\n", " "))

    def test_unknown_chain_explained(self):
        with tempfile.TemporaryDirectory() as root:
            self.project(root, "pipenv")
            _, text = self.run_cli(root)
        self.assertIn("Chain unknown:", text)
        self.assertIn("pnpm why", text.replace("\n     ", " "))

    def test_compact_markdown_sarif_html(self):
        with tempfile.TemporaryDirectory() as root:
            self.project(root, "cargo")
            _, compact = self.run_cli(root, "-f", "compact")
            _, md = self.run_cli(root, "-f", "markdown")
            _, sarif = self.run_cli(root, "-f", "sarif")
            _, page = self.run_cli(root, "-f", "html")
        self.assertIn("PQ101 ecdsa 0.16.9 (ECDSA) [via p256]", compact)
        self.assertIn("## Pulled in by your dependencies", md)
        self.assertIn("| p256 → ecdsa |", md)
        messages = [r["message"]["text"] for r in json.loads(sarif)["runs"][0]["results"]]
        self.assertTrue(any("Pulled in via p256 → ecdsa." in m for m in messages))
        self.assertIn('id="pulled-in"', page)
        self.assertIn("Via dependencies", page)

    def test_cbom_dependency_graph(self):
        with tempfile.TemporaryDirectory() as root:
            self.project(root, "npm")
            _, text = self.run_cli(root, "-f", "cbom")
        doc = json.loads(text)
        refs = {c["bom-ref"] for c in doc["components"]}
        self.assertIn("pkg:npm/elliptic@6.5.4", refs)
        self.assertIn("pkg:npm/%40ethersproject/signing-key@5.7.0", refs)
        self.assertEqual(doc["dependencies"], [{
            "ref": "pkg:npm/%40ethersproject/signing-key@5.7.0",
            "dependsOn": ["pkg:npm/elliptic@6.5.4"]}])
        for dep in doc["dependencies"]:
            for ref in [dep["ref"]] + dep["dependsOn"]:
                self.assertIn(ref, refs)

    @unittest.skipUnless(HAVE_CYCLONEDX, "pip install '.[dev]' to validate the CBOM schema")
    def test_cbom_schema_with_every_lock_format(self):
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator
        with tempfile.TemporaryDirectory() as root:
            out = os.path.join(root, "..", os.path.basename(root) + ".cbom.json")
            main([FIXTURES, "-f", "cbom", "-o", out])
            with open(out, encoding="utf-8") as handle:
                text = handle.read()
            os.remove(out)
        self.assertIsNone(JsonStrictValidator(SchemaVersion.V1_6).validate_str(text))
        self.assertGreaterEqual(len(json.loads(text)["dependencies"]), 5)

    def test_explain_mentions_lock_files(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            main(["--explain", "PQ101"])
        self.assertIn("their lock files", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
