"""Batch 2 (v0.7): config file and baseline / diff mode."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from cryptexpiry import packages, rules
from cryptexpiry.cli import main
from cryptexpiry.config import ConfigError, find_config, load_config

CUSTOM_RULE = '''
[[rules.custom]]
id = "ACME001"
title = "In-house AcmeCipher"
severity = "high"
category = "classical-weak"
pattern = "AcmeCipher"
'''


def write(root, rel, text):
    full = os.path.join(root, rel)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8") as handle:
        handle.write(text)
    return full


def run(*argv):
    """main() with captured output: (exit code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def compact(*argv):
    code, out, err = run(*argv, "-f", "compact")
    return code, out.strip().splitlines(), err


class DiscoveryTests(unittest.TestCase):
    def test_found_in_parent_folder(self):
        with tempfile.TemporaryDirectory() as root:
            path = write(root, "cryptexpiry.toml", "fail-on = 'high'\n")
            os.makedirs(os.path.join(root, "a", "b"))
            self.assertEqual(find_config(os.path.join(root, "a", "b")), path)

    def test_search_stops_at_repository_root(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "cryptexpiry.toml", "fail-on = 'high'\n")
            os.makedirs(os.path.join(root, "repo", ".git"))
            self.assertIsNone(find_config(os.path.join(root, "repo")))

    def test_pyproject_only_with_tool_section(self):
        with tempfile.TemporaryDirectory() as root:
            path = write(root, "pyproject.toml", "[project]\nname = 'x'\n")
            os.makedirs(os.path.join(root, ".git"))
            self.assertIsNone(find_config(root))
            write(root, "pyproject.toml", "[tool.cryptexpiry]\nskip-dev = true\n")
            self.assertEqual(find_config(root), path)
            self.assertTrue(load_config(path).skip_dev)

    def test_cryptexpiry_toml_wins_over_pyproject(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "pyproject.toml", "[tool.cryptexpiry]\nskip-dev = true\n")
            path = write(root, "cryptexpiry.toml", "skip-dev = false\n")
            self.assertEqual(find_config(root), path)


class ValidationTests(unittest.TestCase):
    def error_for(self, text):
        with tempfile.TemporaryDirectory() as root:
            path = write(root, "cryptexpiry.toml", text)
            with self.assertRaises(ConfigError) as caught:
                load_config(path)
            return str(caught.exception)

    def test_typo_suggests_the_right_key(self):
        self.assertIn("Did you mean 'fail-on'?", self.error_for("fail_on = 'high'\n"))
        self.assertIn("Did you mean 'severity'?",
                      self.error_for("[rules]\nseverty = { PQ001 = 'low' }\n"))

    def test_bad_values(self):
        cases = {
            "fail-on = 'extreme'\n": "must be one of",
            "fail-on = 'info'\n": "must be one of low",
            "skip-dev = 'yes'\n": "must be true or false",
            "max-size = true\n": "must be a whole number",
            "max-size = 0\n": "greater than 0",
            "exclude = 'vendor/'\n": "must be a list",
            "[rules]\ndisable = ['PQ999']\n": "unknown rule 'PQ999'",
            "[rules]\nseverity = { PQ001 = 'huge' }\n": "must be one of",
            "this is not toml": "not valid TOML",
        }
        for text, expected in cases.items():
            self.assertIn(expected, self.error_for(text), text)

    def test_custom_rule_checks(self):
        base = CUSTOM_RULE.replace('id = "ACME001"', 'id = "{id}"')
        self.assertIn("reserved", self.error_for(base.replace("{id}", "PQ500")))
        self.assertIn("must start with a letter", self.error_for(base.replace("{id}", "1x")))
        self.assertIn("used twice", self.error_for(CUSTOM_RULE + CUSTOM_RULE))
        self.assertIn("not a valid regular expression",
                      self.error_for(CUSTOM_RULE.replace("AcmeCipher", "Acme(")))
        self.assertIn("'category' must be one of",
                      self.error_for(CUSTOM_RULE.replace("classical-weak", "spooky")))
        self.assertIn("needs 'pattern'",
                      self.error_for(CUSTOM_RULE.replace('pattern = "AcmeCipher"\n', "")))

    def test_package_checks(self):
        self.assertIn("'ecosystem' must be one of", self.error_for(
            "[[packages]]\necosystem = 'cpan'\nname = 'x'\nrule = 'PQ101'\n"))
        self.assertIn("'rule' must be one of", self.error_for(
            "[[packages]]\necosystem = 'npm'\nname = 'x'\nrule = 'PQ001'\n"))

    def test_relative_paths_resolve_from_config_folder(self):
        with tempfile.TemporaryDirectory() as root:
            config = load_config(write(root, "conf/cryptexpiry.toml", "baseline = 'b.json'\n"))
            self.assertEqual(config.baseline, os.path.join(root, "conf", "b.json"))


class ConfigBehaviourTests(unittest.TestCase):
    def project(self, root, config=""):
        write(root, "cryptexpiry.toml", config)
        write(root, "src/app.py", "k = RSA\nh = md5(x)\nc = AcmeCipher()\n")
        write(root, "vendor/lib.py", "k = RSA\n")
        write(root, "requirements.txt", "ecdsa\nacme-crypto\n")

    def test_custom_rule_exclude_override_disable_and_package(self):
        with tempfile.TemporaryDirectory() as root:
            self.project(root, 'exclude = ["vendor/"]\n[rules]\ndisable = ["PQ101"]\n'
                               'severity = { PQ007 = "low" }\n' + CUSTOM_RULE +
                               '[[packages]]\necosystem = "pypi"\nname = "acme_crypto"\n'
                               'rule = "PQ102"\nnote = "in-house"\n')
            _, lines, _ = compact(root)
        text = "\n".join(lines)
        self.assertIn("ACME001 In-house AcmeCipher", text)
        self.assertIn("low PQ007", text)
        self.assertNotIn("vendor", text)
        self.assertNotIn("ecdsa", text)  # PQ101 disabled
        # Listed as acme_crypto in the config, found as acme-crypto: same PyPI name.
        self.assertIn("PQ102 acme-crypto (in-house)", text)
        self.assertNotIn("cryptexpiry.toml", text)  # its own config is never scanned

    def test_flags_override_config(self):
        with tempfile.TemporaryDirectory() as root:
            self.project(root, 'fail-on = "high"\nmin-severity = "high"\n')
            code, lines, _ = compact(root)
            self.assertEqual(code, 1)
            self.assertTrue(all(" high " in line for line in lines))
            code, lines, _ = compact(root, "--min-severity", "low", "--fail-on", "critical")
            self.assertEqual(code, 0)
            self.assertTrue(any(" medium " in line for line in lines))

    def test_no_config_and_explicit_config(self):
        with tempfile.TemporaryDirectory() as root:
            self.project(root, 'min-severity = "critical"\n')
            _, ignored, _ = compact(root, "--no-config")
            self.assertTrue(ignored)
            other = write(root, "other.toml", CUSTOM_RULE)
            _, lines, _ = compact(root, "--config", other)
            self.assertTrue(any("ACME001" in line for line in lines))
            code, _, err = run(root, "--config", os.path.join(root, "missing.toml"))
            self.assertEqual(code, 2)
            self.assertIn("config file not found", err)

    def test_excludes_are_relative_to_the_config_folder(self):
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, ".git"))
            write(root, "cryptexpiry.toml", 'exclude = ["app/vendor/"]\n')
            write(root, "app/vendor/lib.py", "k = RSA\n")
            write(root, "app/main.py", "k = RSA\n")
            _, lines, _ = compact(os.path.join(root, "app"))  # scan the subfolder
        self.assertEqual(len(lines), 1)
        self.assertIn("main.py", lines[0])

    def test_explain_and_list_include_custom_rules(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "cryptexpiry.toml", CUSTOM_RULE)
            _, out, _ = run(root, "--explain", "acme001")
            self.assertIn("ACME001  In-house AcmeCipher", out)
            _, out, _ = run(root, "--list-rules")
            self.assertIn("ACME001", out)

    def test_config_does_not_leak_into_the_next_run(self):
        with tempfile.TemporaryDirectory() as root:
            self.project(root, CUSTOM_RULE + '[[packages]]\necosystem = "pypi"\n'
                         'name = "acme-crypto"\nrule = "PQ101"\n'
                         '\n[rules.severity]\nPQ001 = "info"\n')
            compact(root)
        self.assertNotIn("ACME001", rules.RULES_BY_ID)
        self.assertEqual(rules.RULES_BY_ID["PQ001"].severity, "high")
        self.assertIsNone(packages.classify("pypi", "acme-crypto"))
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.py", "c = AcmeCipher()\nk = RSA\n")
            _, lines, _ = compact(root)
        self.assertEqual([line.split(": ")[1].split()[:2] for line in lines],
                         [["high", "PQ001"]])


class BaselineTests(unittest.TestCase):
    def test_round_trip_and_line_shifts(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "app.py", "k1 = RSA.generate()\nh = md5(x)\n")
            baseline_file = os.path.join(root, "cryptexpiry-baseline.json")
            code, _, err = run(root, "--write-baseline", baseline_file)
            self.assertEqual(code, 0)
            self.assertIn("wrote baseline with 2 findings", err)
            code, lines, _ = compact(root, "--baseline", baseline_file, "--fail-on", "low")
            self.assertEqual((code, lines), (0, []))
            write(root, "app.py", "# new header\n\n\nk1 = RSA.generate()\nh = md5(x)\n")
            self.assertEqual(compact(root, "--baseline", baseline_file)[1], [])

    def test_default_baseline_file_goes_to_the_current_folder(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.py", "k = RSA\n")
            old = os.getcwd()
            try:
                os.chdir(root)
                run(".", "--write-baseline")
                self.assertTrue(os.path.isfile("cryptexpiry-baseline.json"))
            finally:
                os.chdir(old)

    def test_counts_new_and_fixed(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.py", "k = RSA\nk = RSA\nh = md5(x)\n")
            baseline_file = os.path.join(root, "base.json")
            run(root, "--write-baseline", baseline_file)
            write(root, "a.py", "k = RSA\nk = RSA\nk = RSA\n")
            code, lines, _ = compact(root, "--baseline", baseline_file, "--fail-on", "high")
            self.assertEqual(code, 1)
            self.assertEqual(len(lines), 1)
            self.assertIn("a.py:3:5: high PQ001", lines[0])
            _, out, _ = run(root, "--baseline", baseline_file, "-f", "json")
            self.assertEqual(json.loads(out)["summary"]["baseline"]["known"], 2)
            self.assertEqual(json.loads(out)["summary"]["baseline"]["fixed"], 1)
            _, text, _ = run(root, "--baseline", baseline_file, "--no-color")
            self.assertIn("Baseline: 2 known findings hidden, 1 fixed since the baseline.", text)
            self.assertIn("New since the baseline: 1 place uses", text)

    def test_nothing_new_verdict(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.py", "k = RSA\n")
            baseline_file = os.path.join(root, "b.json")
            run(root, "--write-baseline", baseline_file)
            _, text, _ = run(root, "--baseline", baseline_file, "--no-color")
            self.assertIn("Verdict: Nothing new since the baseline.", text)

    def test_baseline_ignores_skip_dev_and_min_severity(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "package.json", '{"devDependencies": {"elliptic": "6"}}')
            write(root, "a.py", 'alg = "ML-KEM-768"\n')
            baseline_file = os.path.join(root, "b.json")
            run(root, "--write-baseline", baseline_file, "--skip-dev", "--min-severity", "high")
            with open(baseline_file) as h:
                self.assertEqual(len(json.load(h)["findings"]), 2)
            self.assertEqual(compact(root, "--baseline", baseline_file,
                                     "--min-severity", "info")[1], [])

    def test_baseline_file_is_not_scanned(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.py", "k = RSA\n")
            run(root, "--write-baseline", os.path.join(root, "cryptexpiry-baseline.json"))
            _, lines, _ = compact(root)  # the baseline sits inside the scanned folder
        self.assertEqual(len(lines), 1)

    def test_portable_between_relative_and_absolute_paths(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "src/a.py", "k = RSA\n")
            baseline_file = os.path.join(root, "b.json")
            run(os.path.join(root, "src"), "--write-baseline", baseline_file)
            old = os.getcwd()
            try:
                os.chdir(root)
                self.assertEqual(compact("src", "--baseline", baseline_file)[1], [])
            finally:
                os.chdir(old)

    def test_dependency_version_bump_is_not_new(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "requirements.txt", "ecdsa==0.18\n")
            baseline_file = os.path.join(root, "b.json")
            run(root, "--write-baseline", baseline_file)
            write(root, "requirements.txt", "# pinned\necdsa==0.19.1\n")
            self.assertEqual(compact(root, "--baseline", baseline_file)[1], [])

    def test_deterministic_file(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.py", "k = RSA\nh = md5(x)\n")
            first = os.path.join(root, "one.json")
            second = os.path.join(root, "two.json")
            run(root, "--write-baseline", first)
            run(root, "--write-baseline", second)
            with open(first) as a, open(second) as b:
                self.assertEqual(a.read(), b.read())

    def test_bad_baseline_files(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.py", "k = RSA\n")
            cases = {"missing.json": "create it with --write-baseline",
                     "report.json": "is not a cryptexpiry baseline",
                     "old.json": "uses baseline format 99",
                     "broken.json": "could not read baseline"}
            write(root, "report.json", '{"tool": "cryptexpiry", "findings": []}')
            write(root, "old.json", '{"kind": "baseline", "format": 99}')
            write(root, "broken.json", "{nope")
            for name, expected in cases.items():
                code, _, err = run(root, "--baseline", os.path.join(root, name))
                self.assertEqual(code, 2, name)
                self.assertIn(expected, err, name)

    def test_baseline_from_config(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "cryptexpiry.toml", 'baseline = "ci/baseline.json"\nfail-on = "low"\n')
            write(root, "a.py", "k = RSA\n")
            os.makedirs(os.path.join(root, "ci"))
            code, _, _ = run(root, "--write-baseline", os.path.join(root, "ci", "baseline.json"))
            self.assertEqual(code, 0)
            self.assertEqual(compact(root)[0], 0)  # config's baseline is used
            write(root, "b.py", "k = RSA\n")
            self.assertEqual(compact(root)[0], 1)

    def test_fingerprints_in_json_and_sarif(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.py", "k = RSA\n")
            _, out, _ = run(root, "-f", "json")
            finding = json.loads(out)["findings"][0]
            self.assertEqual(len(finding["fingerprint"]), 20)
            self.assertNotIn("match_key", finding)
            _, out, _ = run(root, "-f", "sarif")
            result = json.loads(out)["runs"][0]["results"][0]
            self.assertEqual(result["partialFingerprints"]["cryptexpiryFingerprint/v1"],
                             finding["fingerprint"])


if __name__ == "__main__":
    unittest.main()


class BugCheckRegressionTests(unittest.TestCase):
    """Bugs found in the batch 2 bug check."""

    def test_write_baseline_does_not_swallow_a_folder(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "src/a.py", "k = RSA\n")
            old = os.getcwd()
            try:
                os.chdir(root)
                code, _, err = run("--write-baseline", "src")
                self.assertEqual(code, 2)
                self.assertIn("cryptexpiry src --write-baseline", err)
                code, _, err = run("--write-baseline", "myproject")  # doesn't exist
                self.assertEqual(code, 2)
                self.assertFalse(os.path.exists("myproject"))
            finally:
                os.chdir(old)

    def test_custom_pattern_matching_empty_text_is_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            for pattern in ("a*", "(x)?", "\\\\s*"):
                path = write(root, "cryptexpiry.toml",
                             CUSTOM_RULE.replace('"AcmeCipher"', f'"{pattern}"'))
                with self.assertRaises(ConfigError, msg=pattern) as caught:
                    load_config(path)
                self.assertIn("matches empty text", str(caught.exception))

    def test_fail_on_never_overrides_config(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "cryptexpiry.toml", 'fail-on = "low"\n')
            write(root, "a.py", "k = RSA\n")
            self.assertEqual(compact(root)[0], 1)
            self.assertEqual(compact(root, "--fail-on", "never")[0], 0)

    def test_paths_on_another_drive_do_not_crash(self):
        """Windows: os.path.relpath raises ValueError between drives (C: vs D:)."""
        from unittest import mock
        real = os.path.relpath

        def cross_drive(path, start=os.curdir):
            # Exactly one side on the "other drive" = crossing drives.
            if ("other-drive" in str(path)) != ("other-drive" in str(os.path.abspath(start))):
                raise ValueError("path is on mount 'D:', start on mount 'C:'")
            return real(path, start)

        # The "other drive" is a separate folder, never inside the scan root.
        with tempfile.TemporaryDirectory() as root, \
                tempfile.TemporaryDirectory(prefix="other-drive-") as other:
            write(root, "cryptexpiry.toml", 'exclude = ["vendor/"]\n')
            write(root, "a.py", "k = RSA\n")
            write(other, "b.py", "k = RSA\n")
            with mock.patch("os.path.relpath", side_effect=cross_drive):
                code, _, _ = run(root, other, "--write-baseline", os.path.join(root, "b.json"))
                self.assertEqual(code, 0)
                code, out, _ = run(root, other, "--no-color")
                self.assertEqual(code, 0)
                self.assertIn("b.py", out)
                code, out, _ = run(root, other, "--baseline", os.path.join(root, "b.json"),
                                   "--no-color")
                self.assertIn("Nothing new since the baseline.", out)
