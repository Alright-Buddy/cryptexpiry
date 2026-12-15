import json
import os
import tempfile
import unittest

from cryptexpiry.cli import main

try:  # optional dev dependency, used only for the CBOM schema test
    import cyclonedx.validation.json  # noqa: F401
    HAVE_CYCLONEDX = True
except ImportError:
    HAVE_CYCLONEDX = False
from cryptexpiry.scanner import scan_paths


def write(root, rel, text, binary=False):
    full = os.path.join(root, rel)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "wb" if binary else "w") as handle:
        handle.write(text)
    return full


class ScanTests(unittest.TestCase):
    def ids(self, text, name="a.py"):
        with tempfile.TemporaryDirectory() as root:
            write(root, name, text)
            return {f.rule_id for f in scan_paths([root]).findings}

    def test_rsa_detected(self):
        self.assertIn("PQ001", self.ids("from cryptography.hazmat.primitives.asymmetric import rsa\n"))
        self.assertIn("PQ001", self.ids('alg = "RS256"\n'))

    def test_elliptic_curves(self):
        self.assertIn("PQ002", self.ids("key = ec.generate_private_key(ec.SECP256R1())\n".replace("SECP256R1", "secp256r1")))
        self.assertIn("PQ002", self.ids("sig = ECDSA(hashes.SHA256())\n"))

    def test_x25519_alone_flagged_hybrid_not(self):
        self.assertIn("PQ004", self.ids("k = X25519PrivateKey.generate()\n".replace("X25519PrivateKey", "X25519 PrivateKey")))
        self.assertNotIn("PQ004", self.ids("groups = X25519MLKEM768\n"))

    def test_ml_dsa_is_not_flagged_as_dsa(self):
        found = self.ids("alg = 'ML-DSA-65'\n")
        self.assertNotIn("PQ005", found)
        self.assertEqual(found, {"PQ905"})  # ML-DSA is post-quantum, not DSA
        self.assertNotIn("PQ005", self.ids("alg = 'SLH-DSA-SHA2-128s'\n"))
        self.assertIn("PQ005", self.ids("sig = DSA.generate(2048)\n"))

    def test_ecdsa_not_double_flagged_as_dsa(self):
        self.assertNotIn("PQ005", self.ids("x = ECDSA\n"))

    def test_tls_versions(self):
        self.assertNotIn("PQ009", self.ids("v = ssl.TLSVersion.TLSv1_2\n"))
        self.assertNotIn("PQ009", self.ids("min = 'TLSv1.3'\n"))
        self.assertNotIn("PQ009", self.ids("p = ssl.PROTOCOL_TLSv1_2\n"))
        self.assertIn("PQ009", self.ids("min = 'TLSv1.0'\n"))
        self.assertIn("PQ009", self.ids("p = ssl.PROTOCOL_TLSv1\n"))

    def test_godot_hash_constants(self):
        found = self.ids("h.start(HashingContext.HASH_MD5)\n", name="x.gd")
        self.assertIn("PQ007", found)

    def test_godot_rule_only_in_gd_files(self):
        self.assertIn("PQ011", self.ids("var p = StreamPeerTLS.new()\n", name="net.gd"))
        self.assertNotIn("PQ011", self.ids("var p = StreamPeerTLS.new()\n", name="net.txt"))

    def test_aes_256_is_clean(self):
        self.assertEqual(self.ids("cipher = 'AES-256-GCM'\n"), set())
        self.assertIn("PQ006", self.ids("cipher = 'AES-128-GCM'\n"))

    def test_inline_ignore(self):
        self.assertEqual(self.ids("x = RSA  # cryptexpiry:ignore\n"), set())
        found = self.ids("x = RSA, MD5  # cryptexpiry:ignore=PQ001\n")
        self.assertNotIn("PQ001", found)
        self.assertIn("PQ007", found)

    def test_inline_ignore_with_reason_text(self):
        self.assertNotIn("PQ001", self.ids("k = RSA  # cryptexpiry:ignore=PQ001 legacy, gone in v2\n"))
        found = self.ids("k = RSA, MD5  # cryptexpiry:ignore=PQ001, PQ007 both legacy\n")
        self.assertEqual(found, set())

    def test_own_reports_are_not_rescanned(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.py", "k = RSA\n")
            for fmt, name in (("html", "r.html"), ("json", "r.json"), ("markdown", "r.md"),
                              ("sarif", "r.sarif"), ("cbom", "r.cbom.json"), ("text", "r.txt")):
                main([root, "-f", fmt, "-o", os.path.join(root, name)])
            result = scan_paths([root])
            self.assertEqual({os.path.basename(f.path) for f in result.findings}, {"a.py"})

    def test_normal_json_named_cryptexpiry_is_still_scanned(self):
        self.assertIn("PQ001", self.ids('{"name": "cryptexpiry", "alg": "RSA"}\n', name="config.json"))

    def test_exclude_accepts_dot_slash(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "sub/x.py", "RSA\n")
            write(root, "y.py", "RSA\n")
            result = scan_paths([root], excludes=["./sub/"])
            self.assertEqual({os.path.basename(f.path) for f in result.findings}, {"y.py"})

    def test_file_given_twice_is_scanned_once(self):
        with tempfile.TemporaryDirectory() as root:
            path = write(root, "a.py", "RSA\n")
            self.assertEqual(len(scan_paths([path, root]).findings), 1)

    def test_skips_noise(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "node_modules/lib.js", "RSA\n")
            write(root, "blob.dat", b"RSA\0\0\0", binary=True)
            write(root, "pic.png", "RSA\n")
            write(root, "real.py", "RSA\n")
            result = scan_paths([root])
            self.assertEqual({os.path.basename(f.path) for f in result.findings}, {"real.py"})

    def test_cryptexpiryignore_file(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, ".cryptexpiryignore", "vendor/\n")
            write(root, "vendor/x.py", "RSA\n")
            write(root, "y.py", "RSA\n")
            result = scan_paths([root])
            self.assertEqual({os.path.basename(f.path) for f in result.findings}, {"y.py"})

    def test_line_and_column(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.py", "\n\n    key = RSA\n")
            finding = scan_paths([root]).findings[0]
            self.assertEqual((finding.line, finding.column), (3, 11))


class CliTests(unittest.TestCase):
    def run_cli(self, files, *args):
        with tempfile.TemporaryDirectory() as root:
            for rel, text in files.items():
                write(root, rel, text)
            out = os.path.join(root, "report.out")
            code = main([root, "--output", out, *args])
            with open(out, encoding="utf-8") as handle:
                return code, handle.read()

    def test_fail_on_exit_codes(self):
        code, _ = self.run_cli({"a.py": "RSA\n"}, "--fail-on", "high")
        self.assertEqual(code, 1)
        code, _ = self.run_cli({"a.py": "x = 1\n"}, "--fail-on", "high")
        self.assertEqual(code, 0)
        code, _ = self.run_cli({"a.py": "AES-128\n"}, "--fail-on", "high")
        self.assertEqual(code, 0)

    def test_json_and_sarif_are_valid(self):
        _, text = self.run_cli({"a.py": "RSA\n"}, "--format", "json")
        self.assertEqual(json.loads(text)["findings"][0]["rule_id"], "PQ001")
        _, text = self.run_cli({"a.py": "RSA\n"}, "--format", "sarif")
        doc = json.loads(text)
        self.assertEqual(doc["version"], "2.1.0")
        self.assertEqual(doc["runs"][0]["results"][0]["ruleId"], "PQ001")

    def test_markdown_and_text_render(self):
        _, md = self.run_cli({"a.py": "RSA\n"}, "--format", "markdown")
        self.assertIn("| high | PQ001 RSA |", md)
        _, txt = self.run_cli({"a.py": "RSA\n"})
        self.assertIn("What to do first", txt)

    def test_min_severity_hides_info(self):
        _, text = self.run_cli({"a.py": "ML-KEM-768\n"}, "--format", "json")
        data = json.loads(text)
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["summary"]["pq_ready_mentions"], 1)

    def test_missing_path(self):
        self.assertEqual(main(["/definitely/not/here"]), 2)

    def test_unwritable_output_is_a_clean_error(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.py", "RSA\n")
            self.assertEqual(main([root, "-o", os.path.join(root, "nope", "out.txt")]), 2)

    def test_verdict_sentence(self):
        _, txt = self.run_cli({"a.py": "RSA\nRSA\nMD5\nML-KEM\n"})
        self.assertIn("2 places use crypto a quantum computer could break and "
                      "1 place uses crypto that is already weak today. "
                      "1 place already uses quantum-safe crypto.", txt.replace("\n", " "))
        _, txt = self.run_cli({"a.py": "x = 1\n"})
        self.assertIn("No quantum-vulnerable or weak cryptography found.", txt)

    def test_text_groups_by_file_worst_first(self):
        _, txt = self.run_cli({"a.py": "AES-128\n", "b.py": "RSA\n"})
        self.assertLess(txt.index("b.py"), txt.index("a.py"))
        self.assertIn("A large enough quantum computer could break this.", txt)
        self.assertIn("1. RSA", txt)

    def test_compact_is_one_line_per_finding(self):
        _, out = self.run_cli({"a.py": "\nkey = RSA\nMD5\n"}, "--format", "compact")
        lines = out.strip().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertRegex(lines[0], r"a\.py:2:7: high PQ001 RSA$")

    def test_html_is_escaped_and_self_contained(self):
        _, page = self.run_cli({"a.py": "x = '<script>' + RSA\n"}, "--format", "html")
        self.assertTrue(page.startswith("<!DOCTYPE html>"))
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn('id="PQ001"', page)
        self.assertNotIn("http://", page)
        self.assertNotIn("https://", page)

    def test_explain(self):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(main(["--explain", "pq001"]), 0)
        text = buf.getvalue()
        for part in ("PQ001  RSA", "What to use instead", "cryptexpiry:ignore=PQ001", "JWT's RS256"):
            self.assertIn(part, text)
        self.assertEqual(main(["--explain", "PQ999"]), 2)

    def test_cbom_groups_occurrences_and_keeps_pq(self):
        _, text = self.run_cli({"a.py": "RSA\nRSA again\nML-KEM-768\n"}, "--format", "cbom")
        doc = json.loads(text)
        self.assertEqual((doc["bomFormat"], doc["specVersion"]), ("CycloneDX", "1.6"))
        comps = {c["bom-ref"]: c for c in doc["components"]}
        rsa = comps["crypto/PQ001"]
        self.assertEqual(rsa["type"], "cryptographic-asset")
        self.assertEqual(len(rsa["evidence"]["occurrences"]), 2)
        self.assertEqual(rsa["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"], 0)
        self.assertIn("crypto/PQ902", comps)  # info-level PQ use stays in the inventory

    @unittest.skipUnless(HAVE_CYCLONEDX, "pip install '.[dev]' to validate the CBOM schema")
    def test_cbom_matches_official_schema(self):
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator
        source = {"a.py": "RSA\nsecp256r1\nEd25519\nX25519\nDSA\nAES-128\nMD5\n3DES\n"
                          "TLSv1.0\nsecp256k1\nML-KEM-768\n",
                  "net.gd": "var t = StreamPeerTLS.new()\n"}
        _, text = self.run_cli(source, "--format", "cbom")
        self.assertEqual(len(json.loads(text)["components"]), 12)  # every rule present
        error = JsonStrictValidator(SchemaVersion.V1_6).validate_str(text)
        self.assertIsNone(error, error)

    def test_cbom_protocol_asset(self):
        _, text = self.run_cli({"a.py": "min = 'TLSv1.0'\n"}, "--format", "cbom")
        comp = json.loads(text)["components"][0]
        self.assertEqual(comp["cryptoProperties"]["assetType"], "protocol")


if __name__ == "__main__":
    unittest.main()


class DependencyTests(unittest.TestCase):
    def deps_of(self, parser, text):
        return [(d.name, d.line) for d in parser(text)]

    def test_requirements_parser(self):
        from cryptexpiry.deps import parse_requirements
        text = ("# comment\nDjango>=5\ncryptography[ssh]>=42 ; python_version>'3.9'\n"
                "-r other.txt\n-e git+https://x/y.git#egg=z\nPyNaCl==1.5  # note\n"
                "pkg @ https://example.com/pkg.whl\nhttps://example.com/a.whl\n")
        self.assertEqual(self.deps_of(parse_requirements, text),
                         [("Django", 2), ("cryptography", 3), ("PyNaCl", 6), ("pkg", 7)])

    def test_pyproject_parser(self):
        from cryptexpiry.deps import parse_pyproject
        text = ('[project]\nkeywords = ["rsa"]\ndependencies = [\n  "ecdsa>=0.19",  # x\n'
                '  "requests",\n]\n[project.optional-dependencies]\njwt = ["PyJWT>=2", "jose"]\n'
                '[dependency-groups]\ntest = ["pytest", {include-group = "lint"}]\n'
                '[tool.poetry.dependencies]\npython = "^3.11"\ncoincurve = "^20"\n'
                '[tool.poetry.group.dev.dependencies]\nrsa = "*"\n')
        self.assertEqual(self.deps_of(parse_pyproject, text),
                         [("ecdsa", 4), ("requests", 5), ("PyJWT", 8), ("jose", 8),
                          ("pytest", 10), ("coincurve", 13), ("rsa", 15)])

    def test_pyproject_single_line_array(self):
        from cryptexpiry.deps import parse_pyproject
        self.assertEqual(self.deps_of(parse_pyproject,
                                      '[project]\ndependencies = ["rsa", "ecdsa"]\nname = "x"\n'),
                         [("rsa", 2), ("ecdsa", 2)])

    def test_cargo_parser(self):
        from cryptexpiry.deps import parse_cargo
        text = ('[package]\nname = "x"\n[dependencies]\nserde = "1"\n'
                'mlkem = { package = "ml-kem", version = "0.2" }\n'
                '[dependencies.ed25519-dalek]\nversion = "2"\n'
                "[target.'cfg(unix)'.dev-dependencies]\nk256 = \"0.13\"\n"
                '[workspace.dependencies]\nring = "0.17"\n[features]\nrsa = []\n'
                '[build-dependencies]\np256.workspace = true\n"x25519-dalek" = "2"\n')
        self.assertEqual(self.deps_of(parse_cargo, text),
                         [("serde", 4), ("ml-kem", 5), ("ed25519-dalek", 6),
                          ("k256", 9), ("ring", 11), ("p256", 15), ("x25519-dalek", 16)])

    def test_package_json_parser(self):
        from cryptexpiry.deps import parse_package_json
        text = ('{\n  "name": "elliptic-demo",\n  "dependencies": {\n    "elliptic": "^6"\n  },\n'
                '  "devDependencies": {"@noble/curves": "1"}\n}\n')
        self.assertEqual(self.deps_of(parse_package_json, text),
                         [("elliptic", 4), ("@noble/curves", 6)])
        self.assertEqual(parse_package_json("not json"), [])
        self.assertEqual(parse_package_json("[1, 2]"), [])

    def test_go_mod_parser(self):
        from cryptexpiry.deps import parse_go_mod
        text = ("module x\n\ngo 1.23\n\nrequire github.com/golang-jwt/jwt/v5 v5.2.1\n"
                "require (\n\tgithub.com/cloudflare/circl v1.5.0 // indirect\n\n"
                "\tgolang.org/x/net v0.30.0\n)\n")
        self.assertEqual(self.deps_of(parse_go_mod, text),
                         [("github.com/golang-jwt/jwt/v5", 5),
                          ("github.com/cloudflare/circl", 7), ("golang.org/x/net", 9)])

    def test_classify_normalizes_names(self):
        from cryptexpiry.packages import classify
        self.assertIsNone(classify("pypi", "Py_NaCl"))  # pip reads this as "py-nacl", a different name
        self.assertEqual(classify("pypi", "PyNaCl")[0], "PQ101")
        self.assertEqual(classify("pypi", "python_jose")[0], "PQ103")
        self.assertEqual(classify("cargo", "ed25519_dalek")[0], "PQ101")
        self.assertEqual(classify("cargo", "pqcrypto-mlkem")[0], "PQ190")
        self.assertEqual(classify("npm", "@Noble/Curves")[0], "PQ101")
        self.assertEqual(classify("go", "github.com/btcsuite/btcd/btcec/v2")[0], "PQ101")
        self.assertIsNone(classify("go", "github.com/btcsuite/btcd/btcecdsa"))
        self.assertIsNone(classify("pypi", "requests"))
        self.assertIsNone(classify("npm", "rsa"))  # 'rsa' is only known on PyPI/crates.io

    def test_purls(self):
        from cryptexpiry.deps import purl
        self.assertEqual(purl("pypi", "PyNaCl"), "pkg:pypi/pynacl")
        self.assertEqual(purl("npm", "@noble/curves"), "pkg:npm/%40noble/curves")
        self.assertEqual(purl("go", "github.com/cloudflare/circl"),
                         "pkg:golang/github.com/cloudflare/circl")

    def scan(self, files, *args):
        with tempfile.TemporaryDirectory() as root:
            for rel, text in files.items():
                write(root, rel, text)
            return scan_paths([root])

    def test_manifest_gets_dependency_rule_only(self):
        result = self.scan({"requirements.txt": "rsa==4.9\n"})
        self.assertEqual([f.rule_id for f in result.findings], ["PQ101"])
        self.assertEqual((result.findings[0].ecosystem, result.findings[0].package),
                         ("pypi", "rsa"))

    def test_lock_files_are_not_scanned_as_code(self):
        # A lock file that isn't valid for its format yields nothing, not code hits.
        result = self.scan({"package-lock.json": '{"node-rsa": 1, "RSA": 2}\n'})
        self.assertEqual(result.findings, [])

    def test_dependency_suppression(self):
        result = self.scan({"requirements.txt": "rsa  # cryptexpiry:ignore=PQ101 legacy\necdsa\n"})
        self.assertEqual([f.package for f in result.findings], ["ecdsa"])

    def test_requirements_variants_are_manifests(self):
        result = self.scan({"requirements-dev.txt": "ecdsa\n", "requirements.in": "pycrypto\n"})
        self.assertEqual(sorted(f.rule_id for f in result.findings), ["PQ101", "PQ102"])


class DependencyReportTests(unittest.TestCase):
    FILES = {"requirements.txt": "ecdsa\nPyNaCl\nliboqs-python\n",
             "web/package.json": '{"dependencies": {"elliptic": "6"}}\n',
             "app.py": "k = RSA\n"}

    def run_cli(self, *args, files=None):
        with tempfile.TemporaryDirectory() as root:
            for rel, text in (files or self.FILES).items():
                write(root, rel, text)
            out = os.path.join(root, "report.out")
            main([root, "-o", out, *args])
            with open(out, encoding="utf-8") as handle:
                return handle.read()

    def test_todo_uses_rule_title_with_total_count(self):
        txt = self.run_cli()
        self.assertIn("Dependency built on quantum-breakable crypto  ·  medium  ·  3 places", txt)
        self.assertIn("PQ101 ecdsa (ECDSA)", txt)

    def test_cbom_library_components(self):
        doc = json.loads(self.run_cli("-f", "cbom"))
        libs = {c["purl"]: c for c in doc["components"] if c["type"] == "library"}
        self.assertEqual(set(libs), {"pkg:pypi/ecdsa", "pkg:pypi/pynacl",
                                     "pkg:pypi/liboqs-python", "pkg:npm/elliptic"})
        props = {p["name"]: p["value"] for p in libs["pkg:pypi/pynacl"]["properties"]}
        self.assertEqual(props["cryptexpiry:provides"], "X25519 and Ed25519")
        self.assertEqual(props["cryptexpiry:detection"], "dependency-manifest")
        self.assertIn("crypto/PQ001", {c["bom-ref"] for c in doc["components"]})

    @unittest.skipUnless(HAVE_CYCLONEDX, "pip install '.[dev]' to validate the CBOM schema")
    def test_cbom_with_libraries_matches_schema(self):
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator
        files = dict(self.FILES)
        files["rs/Cargo.toml"] = '[dependencies]\nk256 = "0.13"\npqcrypto-mlkem = "0.1"\n'
        files["go/go.mod"] = "module x\nrequire github.com/cloudflare/circl v1.5.0\n"
        text = self.run_cli("-f", "cbom", files=files)
        self.assertIsNone(JsonStrictValidator(SchemaVersion.V1_6).validate_str(text))

    def test_sarif_defines_dependency_rules(self):
        doc = json.loads(self.run_cli("-f", "sarif"))
        defined = {r["id"] for r in doc["runs"][0]["tool"]["driver"]["rules"]}
        used = {r["ruleId"] for r in doc["runs"][0]["results"]}
        self.assertTrue(used <= defined)
        self.assertIn("PQ101", used)

    def test_explain_and_list_dependency_rules(self):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            main(["--explain", "PQ101"])
            main(["--list-rules"])
        text = buf.getvalue()
        self.assertIn("Packages cryptexpiry knows for this rule", text)
        self.assertIn("PyPI: coincurve, ecdsa", text)
        self.assertIn("Dependency rules (packages in manifests)", text)
        self.assertIn("PQ190", text)
