"""The JSON report is a stable format (version 1): schema/report-v1.json.

Every field must be in the schema, and the schema forbids unknown fields, so a
change to the report can't slip through: it has to be made in the schema too,
where "only add, never rename or remove" is easy to review.
"""

import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from cryptexpiry.cli import main
from cryptexpiry.report import JSON_FINDING_FIELDS

try:
    import jsonschema
except ImportError:
    jsonschema = None

HERE = os.path.dirname(__file__)
SCHEMA = os.path.join(HERE, "..", "schema", "report-v1.json")


def report(*argv):
    out_file = os.path.join(tempfile.mkdtemp(), "out.json")
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        main(list(argv) + ["-f", "json", "-o", out_file])
    with open(out_file, encoding="utf-8") as handle:
        return json.load(handle)


class JsonFormatTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(SCHEMA, encoding="utf-8") as handle:
            cls.schema = json.load(handle)

    def test_fields_match_the_schema(self):
        finding = self.schema["$defs"]["finding"]
        self.assertEqual(set(finding["required"]), set(JSON_FINDING_FIELDS))
        self.assertEqual(set(finding["properties"]), set(JSON_FINDING_FIELDS))

    def test_format_markers(self):
        data = report(os.path.join(HERE, "fixtures", "api"), "--no-config")
        self.assertEqual(data["format"], "cryptexpiry-report")
        self.assertEqual(data["format_version"], 1)
        self.assertEqual(data["$schema"], self.schema["$id"])
        self.assertEqual(list(data["findings"][0])[:4],
                         ["rule_id", "title", "severity", "category"])

    @unittest.skipIf(jsonschema is None, "jsonschema not installed")
    def test_reports_validate(self):
        fixtures = os.path.join(HERE, "fixtures")
        validator = jsonschema.Draft202012Validator(self.schema)
        baseline_dir = tempfile.mkdtemp()
        shutil.copy(os.path.join(fixtures, "api", "keys.py"), baseline_dir)
        base = os.path.join(baseline_dir, "base.json")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            main([baseline_dir, "--no-config", "--write-baseline", base])
        cases = [
            [os.path.join(fixtures, "api"), "--no-config", "--min-severity", "info"],
            [os.path.join(fixtures, "keys"), "--no-config", "--min-severity", "info"],
            [os.path.join(fixtures, "ecosystems"), "--no-config", "--policy", "cnsa2"],
            [os.path.join(fixtures, "locks"), "--no-config", "--policy", "eu"],
            [baseline_dir, "--no-config", "--baseline", base],
            [tempfile.mkdtemp(), "--no-config"],  # nothing found
        ]
        for argv in cases:
            with self.subTest(argv=argv[1:]):
                errors = sorted(validator.iter_errors(report(*argv)), key=str)
                self.assertEqual([e.message for e in errors][:3], [])


if __name__ == "__main__":
    unittest.main()
