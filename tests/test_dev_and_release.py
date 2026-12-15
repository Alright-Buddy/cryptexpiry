"""Batch 1 (v0.6): dev-only dependencies, installed versions, release files."""

import json
import os
import re
import tempfile
import unittest

from cryptexpiry import deps
from cryptexpiry.cli import main
from cryptexpiry.lockfiles import analyze, parse_package_lock, read_lockfile
from cryptexpiry.scanner import make_snippet, scan_paths

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures", "locks")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def write(root, rel, text):
    full = os.path.join(root, rel)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w") as handle:
        handle.write(text)
    return full


def copy_fixture(root, fixture, into=""):
    src = os.path.join(FIXTURES, fixture)
    for name in os.listdir(src):
        with open(os.path.join(src, name), encoding="utf-8") as handle:
            write(root, os.path.join(into, name), handle.read())


def dev_map(deps_list):
    return {d.name: d.dev for d in deps_list}


class ManifestDevTests(unittest.TestCase):
    def test_package_json(self):
        found = deps.parse_package_json('{"dependencies": {"a": "1"}, "devDependencies": '
                                        '{"b": "1"}, "optionalDependencies": {"c": "1"}}')
        self.assertEqual(dev_map(found), {"a": False, "b": True, "c": False})

    def test_cargo(self):
        found = deps.parse_cargo('[dependencies]\na = "1"\n[dev-dependencies]\nb = "1"\n'
                                 '[build-dependencies]\nc = "1"\n'
                                 "[target.'cfg(unix)'.dev-dependencies]\nd = \"1\"\n"
                                 '[dev-dependencies.e]\nversion = "1"\n'
                                 '[target.x.dependencies]\nf = "1"\n')
        self.assertEqual(dev_map(found), {"a": False, "b": True, "c": True, "d": True,
                                          "e": True, "f": False})

    def test_pyproject(self):
        found = deps.parse_pyproject(
            '[project]\ndependencies = ["a"]\n[project.optional-dependencies]\n'
            'extra = ["b"]\n[dependency-groups]\ntest = ["c"]\n'
            '[tool.poetry.dependencies]\npython = "^3.11"\nd = "*"\n'
            '[tool.poetry.dev-dependencies]\ne = "*"\n'
            '[tool.poetry.group.main.dependencies]\nf = "*"\n'
            '[tool.poetry.group.lint.dependencies]\ng = "*"\n')
        self.assertEqual(dev_map(found), {"a": False, "b": False, "c": True, "d": False,
                                          "e": True, "f": False, "g": True})

    def test_pipfile(self):
        found = deps.parse_pipfile('[packages]\na = "*"\n[dev-packages]\nb = "*"\n')
        self.assertEqual(dev_map(found), {"a": False, "b": True})

    def test_requirements_file_names(self):
        with tempfile.TemporaryDirectory() as root:
            for name, dev in (("requirements.txt", False), ("requirements-dev.txt", True),
                              ("requirements_test.in", True), ("requirements-prod.txt", False),
                              ("requirements-devops.txt", False), ("requirements.docs.txt", True)):
                found = deps.read_manifest(write(root, name, "ecdsa\n"))
                self.assertEqual([d.dev for d in found], [dev], name)


class LockDevTests(unittest.TestCase):
    def check(self, rel, expected):
        _, hits = read_lockfile(os.path.join(FIXTURES, rel))
        self.assertEqual({h.node.name: h.dev for h in hits}, expected, rel)

    def test_real_fixtures(self):
        expected = {"elliptic": False, "jsonwebtoken": True}
        for rel in ("npm/package-lock.json", "npm6/package-lock.json", "yarn1/yarn.lock",
                    "berry/yarn.lock", "pnpm9/pnpm-lock.yaml", "pnpm6/pnpm-lock.yaml",
                    "pnpm5/pnpm-lock.yaml"):
            self.check(rel, expected)
        # pytest is a dev package in the Pipfile; it isn't crypto, so nothing changes
        self.check("pipenv/Pipfile.lock", {"ecdsa": False, "rsa": False, "python-jose": False})

    def graph(self):
        return {"lockfileVersion": 3, "packages": {
            "": {"dependencies": {"app-lib": "1"}, "devDependencies": {"test-lib": "1"}},
            "node_modules/app-lib": {"version": "1", "dependencies": {"shared": "1"}},
            "node_modules/test-lib": {"version": "1", "dev": True,
                                      "dependencies": {"shared": "1", "elliptic": "6"}},
            "node_modules/shared": {"version": "1", "dependencies": {"@noble/curves": "1"}},
            "node_modules/@noble/curves": {"version": "1.4.0"},
            "node_modules/elliptic": {"version": "6.5.4", "dev": True},
        }}

    def test_shipping_beats_dev(self):
        hits = {h.node.name: h for h in analyze(parse_package_lock(json.dumps(self.graph()),
                                                                   set()), set())}
        curves = hits["@noble/curves"]
        self.assertFalse(curves.dev)  # reachable from app-lib too, so it ships
        self.assertEqual(curves.chain, ["app-lib", "shared", "@noble/curves"])
        self.assertTrue(hits["elliptic"].dev)
        self.assertEqual(hits["elliptic"].chain, ["test-lib", "elliptic"])

    def test_dev_from_manifest_names(self):
        # A lock that doesn't record dev itself (yarn v1, poetry...): names decide.
        graph = parse_package_lock(json.dumps({"lockfileVersion": 1, "dependencies": {
            "jest": {"version": "1", "requires": {"elliptic": "6"}},
            "elliptic": {"version": "6.5.4"}}}), {"jest"})
        hits = analyze(graph, set(), {"jest"})
        self.assertEqual([(h.node.name, h.dev, h.chain) for h in hits],
                         [("elliptic", True, ["jest", "elliptic"])])

    def test_name_in_both_sections_ships(self):
        graph = parse_package_lock(json.dumps({"lockfileVersion": 1, "dependencies": {
            "elliptic": {"version": "6.5.4"}}}), {"elliptic"})
        hits = analyze(graph, {"elliptic"}, {"elliptic"})
        self.assertFalse(hits[0].dev)

    def test_uv_dev_groups(self):
        with tempfile.TemporaryDirectory() as root:
            path = write(root, "uv.lock",
                         '[[package]]\nname = "app"\nversion = "0"\nsource = { virtual = "." }\n'
                         'dependencies = [{ name = "rsa" }]\n\n[package.dev-dependencies]\n'
                         'test = [{ name = "ecdsa" }]\n\n'
                         '[[package]]\nname = "rsa"\nversion = "4"\nsource = { registry = "x" }\n\n'
                         '[[package]]\nname = "ecdsa"\nversion = "0.19"\nsource = { registry = "x" }\n')
            hits = {h.node.name: h.dev for h in read_lockfile(path)[1]}
        self.assertEqual(hits, {"rsa": False, "ecdsa": True})

    def test_workspace_member_dev_names(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "Cargo.toml", '[workspace]\nmembers = ["app"]\n')
            write(root, "app/Cargo.toml", '[dependencies]\nring = "0.17"\n'
                                          '[dev-dependencies]\np256 = "0.13"\n')
            write(root, "other/Cargo.toml", '[dependencies]\np256 = "0.13"\n')
            write(root, "other/Cargo.lock", "")  # separate project: not ours
            path = write(root, "Cargo.lock",
                         '[[package]]\nname = "app"\nversion = "0.1.0"\n'
                         'dependencies = [\n "p256",\n "ring",\n]\n\n'
                         '[[package]]\nname = "p256"\nversion = "0.13.2"\nsource = "registry+x"\n\n'
                         '[[package]]\nname = "ring"\nversion = "0.17.8"\nsource = "registry+x"\n')
            hits = {h.node.name: h.dev for h in read_lockfile(path)[1]}
        self.assertEqual(hits, {"p256": True, "ring": False})


class ReportTests(unittest.TestCase):
    def run_cli(self, root, *args):
        out = os.path.join(root, "report.out")
        code = main([root, "-o", out, *args])
        with open(out, encoding="utf-8") as handle:
            return code, handle.read()

    def test_versions_on_manifest_findings(self):
        with tempfile.TemporaryDirectory() as root:
            copy_fixture(root, "uv")
            findings = {f.package: f for f in scan_paths([root]).findings
                        if f.source == "manifest"}
        self.assertEqual(findings["python-jose"].version, "3.3.0")
        self.assertEqual(findings["python-jose"].title, "python-jose 3.3.0 (JWT / JOSE)")

    def test_version_from_workspace_lock_above(self):
        with tempfile.TemporaryDirectory() as root:
            copy_fixture(root, "cargo")
            os.rename(os.path.join(root, "Cargo.toml"), os.path.join(root, "member.toml"))
            write(root, "Cargo.toml", '[workspace]\nmembers = ["app"]\n')
            with open(os.path.join(root, "member.toml")) as h:
                write(root, "app/Cargo.toml", h.read())
            os.remove(os.path.join(root, "member.toml"))
            found = {f.package: f.version for f in scan_paths([root]).findings
                     if f.source == "manifest"}
        self.assertEqual(found, {"p256": "0.13.2", "jsonwebtoken": "9.3.1"})

    def test_dev_listed_package_that_also_ships(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "package.json", '{"dependencies": {"ethers": "5"}, '
                                        '"devDependencies": {"elliptic": "6"}}')
            write(root, "package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {
                "": {"dependencies": {"ethers": "5"}, "devDependencies": {"elliptic": "6"}},
                "node_modules/ethers": {"version": "5.7.2", "dependencies": {"elliptic": "6"}},
                "node_modules/elliptic": {"version": "6.5.4"}}}))
            elliptic = next(f for f in scan_paths([root]).findings if f.package == "elliptic")
        self.assertEqual((elliptic.source, elliptic.dev, elliptic.version),
                         ("manifest", False, "6.5.4"))

    def test_text_tag_verdict_and_skip_dev(self):
        with tempfile.TemporaryDirectory() as root:
            copy_fixture(root, "npm")
            _, text = self.run_cli(root)
            _, skipped = self.run_cli(root, "--skip-dev")
        self.assertIn("jsonwebtoken 9.0.2 (JWT signing) · dev only", text)
        self.assertIn("1 finding is only in dev, test or build dependencies", text.replace("\n", " "))
        self.assertNotIn("jsonwebtoken", skipped)
        self.assertIn("elliptic", skipped)

    def test_skip_dev_affects_fail_on(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "package.json", '{"devDependencies": {"elliptic": "6"}}')
            code, _ = self.run_cli(root, "--fail-on", "medium")
            code_skipped, _ = self.run_cli(root, "--fail-on", "medium", "--skip-dev")
        self.assertEqual((code, code_skipped), (1, 0))

    def test_other_formats(self):
        with tempfile.TemporaryDirectory() as root:
            copy_fixture(root, "npm")
            _, compact = self.run_cli(root, "-f", "compact")
            _, md = self.run_cli(root, "-f", "markdown")
            _, page = self.run_cli(root, "-f", "html")
            _, sarif = self.run_cli(root, "-f", "sarif")
            _, cbom = self.run_cli(root, "-f", "cbom")
            _, js = self.run_cli(root, "-f", "json")
        self.assertIn("PQ103 jsonwebtoken 9.0.2 (JWT signing) [dev]", compact)
        self.assertIn("(JWT signing) · dev only |", md)
        self.assertIn('<span class="badge dev">dev only</span>', page)
        self.assertTrue(any("Dev dependency only" in r["message"]["text"]
                            for r in json.loads(sarif)["runs"][0]["results"]))
        scopes = {c["name"]: c.get("scope") for c in json.loads(cbom)["components"]}
        self.assertEqual(scopes["jsonwebtoken"], "excluded")
        self.assertIsNone(scopes["elliptic"])
        data = json.loads(js)
        self.assertEqual(data["summary"]["dev_only"], 1)
        self.assertTrue(next(f for f in data["findings"] if f["package"] == "jsonwebtoken")["dev"])

    def test_snippet_window(self):
        self.assertEqual(make_snippet("    key = RSA\n", 11), "key = RSA")
        long = "x" * 300 + " RSA " + "y" * 300
        snippet = make_snippet(long, 302)
        self.assertIn(" RSA ", snippet)
        self.assertTrue(snippet.startswith("…") and snippet.endswith("…"))
        self.assertLessEqual(len(snippet), 122)


class ReleaseFileTests(unittest.TestCase):
    def read(self, rel):
        with open(os.path.join(ROOT, rel), encoding="utf-8") as handle:
            return handle.read()

    def test_action_never_pastes_inputs_into_scripts(self):
        """`${{ inputs.x }}` inside a run: script is a shell-injection hole. Inputs
        must go through env: instead."""
        text = self.read("action.yml")
        scripts = re.findall(r"run: \|\n((?:        .*\n?)+)|run: (.*)", text)
        for block, line in scripts:
            self.assertNotIn("${{", block + line)
        self.assertIn("SCAN_ARGS: ${{ inputs.args }}", text)

    def test_versions_agree(self):
        from cryptexpiry import __version__
        self.assertIn(f'version = "{__version__}"', self.read("pyproject.toml"))
        for rel in ("action.yml", ".pre-commit-hooks.yaml", "examples/github-action.yml"):
            text = self.read(rel)
            for tag in re.findall(r"@v(\d+\.\d+\.\d+)|rev: v(\d+\.\d+\.\d+)", text):
                self.assertIn(__version__, tag, rel)

    def test_release_publishes_with_trusted_publishing_only(self):
        text = self.read(".github/workflows/release.yml")
        self.assertIn("id-token: write", text)
        self.assertIn("environment: pypi", text)
        self.assertNotIn("password", text)
        self.assertNotIn("PYPI_API_TOKEN", text)


if __name__ == "__main__":
    unittest.main()
