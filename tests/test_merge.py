"""cryptexpiry merge: one inventory from many projects' CBOMs."""

import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from cryptexpiry.cli import main

try:
    import cyclonedx.validation.json  # noqa: F401
    HAVE_CYCLONEDX = True
except ImportError:
    HAVE_CYCLONEDX = False

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


class MergeTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        for project, text in (("api", "k = RSA.generate(3072)\n"),
                              ("web", "const e = crypto.createECDH('prime256v1');\n"
                                      "const r = generateKeyPairSync('rsa');\n")):
            write(os.path.join(self.root, project, "main.py"), text)
            shutil.copy(os.path.join(FIXTURES, "keys", "chain.pem"),
                        os.path.join(self.root, project))
            run(os.path.join(self.root, project), "--no-config", "-f", "cbom",
                "-o", os.path.join(self.root, f"{project}.cbom.json"))
        self.inputs = [os.path.join(self.root, f"{p}.cbom.json") for p in ("api", "web")]

    def merged(self, *extra):
        out = os.path.join(self.root, "all.json")
        code, _, err = run("merge", *self.inputs, *extra, "-o", out)
        self.assertEqual(code, 0, err)
        with open(out, encoding="utf-8") as handle:
            return json.load(handle)

    @staticmethod
    def sources(component):
        return sorted(p["value"] for p in component.get("properties", [])
                      if p["name"] == "cryptexpiry:source")

    def test_same_things_become_one_component(self):
        data = self.merged()
        by_name = {c["name"]: c for c in data["components"]}
        self.assertEqual(self.sources(by_name["RSA"]), ["api", "web"])
        self.assertEqual(self.sources(by_name["ECC (ECDSA / ECDH)"]), ["web"])  # api: only in certificates
        locations = sorted(o["location"].split(":")[0]
                           for o in by_name["RSA"]["evidence"]["occurrences"])
        self.assertIn("api", locations)
        self.assertIn("web", locations)
        certificates = [c for c in data["components"] if c["name"].startswith("Certificate")]
        self.assertEqual(len(certificates), 2)  # the same two certificates in both projects
        self.assertEqual([p["value"] for p in data["metadata"]["properties"]], ["api", "web"])
        refs = [c["bom-ref"] for c in data["components"]]
        self.assertEqual(len(refs), len(set(refs)))

    @unittest.skipUnless(HAVE_CYCLONEDX, "cyclonedx-python-lib not installed")
    def test_output_is_valid_cyclonedx(self):
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator
        lock_cbom = os.path.join(self.root, "locks.cbom.json")
        run(os.path.join(FIXTURES, "ecosystems"), "--no-config", "-f", "cbom", "-o", lock_cbom)
        self.inputs.append(lock_cbom)
        data = self.merged("--name", "Company")
        self.assertEqual(data["metadata"]["component"]["name"], "Company")
        self.assertTrue(data.get("dependencies"))
        refs = {c["bom-ref"] for c in data["components"]}
        for edge in data["dependencies"]:
            self.assertIn(edge["ref"], refs)
            self.assertTrue(set(edge["dependsOn"]) <= refs)
        self.assertIsNone(JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(data)))

    def test_foreign_cbom_with_clashing_reference(self):
        foreign = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                   "metadata": {"component": {"type": "application", "name": "legacy"}},
                   "components": [{"type": "cryptographic-asset", "bom-ref": "crypto/PQ001",
                                   "name": "Something else entirely",
                                   "cryptoProperties": {"assetType": "algorithm"}}]}
        path = os.path.join(self.root, "foreign.json")
        write(path, json.dumps(foreign))
        self.inputs.append(path)
        data = self.merged()
        refs = {c["name"]: c["bom-ref"] for c in data["components"]}
        self.assertEqual(refs["RSA"], "crypto/PQ001")
        self.assertEqual(refs["Something else entirely"], "legacy/crypto/PQ001")

    def test_same_project_name_twice(self):
        copy = os.path.join(self.root, "again", "api.cbom.json")
        os.makedirs(os.path.dirname(copy))
        shutil.copy(self.inputs[0], copy)
        self.inputs.append(copy)
        names = [p["value"] for p in self.merged()["metadata"]["properties"]]
        self.assertEqual(names, ["api#1", "web", "api#3"])

    def test_text_summary(self):
        code, out, _ = run("merge", *self.inputs, "-f", "text")
        self.assertIn("Merged 2 CBOMs: api, web", out)
        self.assertRegex(out, r"RSA\s+\d+\s+api, web")

    def test_bad_inputs(self):
        cases = {"missing.json": None, "notjson.json": "{nope", "other.json": '{"a": 1}',
                 "deep.json": "[" * 100000 + "]" * 100000,
                 "components.json": '{"bomFormat": "CycloneDX", "components": 5}'}
        for name, text in cases.items():
            path = os.path.join(self.root, name)
            if text is not None:
                write(path, text)
            with self.subTest(case=name):
                code, _, err = run("merge", self.inputs[0], path)
                self.assertEqual(code, 2)
                self.assertIn(name, err)

    def test_a_folder_called_merge_can_still_be_scanned(self):
        folder = os.path.join(self.root, "merge")
        write(os.path.join(folder, "a.py"), "k = RSA\n")
        cwd = os.getcwd()
        try:
            os.chdir(self.root)
            code, out, _ = run("./merge", "--no-config", "-f", "compact")
        finally:
            os.chdir(cwd)
        self.assertIn("PQ001", out)


if __name__ == "__main__":
    unittest.main()
