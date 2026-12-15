"""Batch 5 (v0.10): comment-aware scanning and API-aware rules.

tests/fixtures/api holds one realistic file per ecosystem. Every line that should
produce code findings ends with a comment "@expect PQ001 PQ301" naming exactly
the rules it must trigger; "@expect" alone means none. Lines without a marker
must not produce code findings at all.
"""

import io
import json
import os
import re
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from cryptexpiry import context
from cryptexpiry.cli import main
from cryptexpiry.rules import RULES, RULES_BY_ID
from cryptexpiry.scanner import scan_file

try:
    import cyclonedx.validation.json  # noqa: F401
    HAVE_CYCLONEDX = True
except ImportError:
    HAVE_CYCLONEDX = False

CORPUS = os.path.join(os.path.dirname(__file__), "fixtures", "api")


def write(root, rel, text):
    full = os.path.join(root, rel)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8", newline="") as handle:
        handle.write(text)
    return full


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def compact(root, *args):
    code, out, _ = run(root, "--no-config", "-f", "compact", "--no-color", *args)
    return [line.replace(root + os.sep, "") for line in out.splitlines()]


class CorpusTests(unittest.TestCase):
    def test_every_line_matches_its_expectation(self):
        names = sorted(os.listdir(CORPUS))
        self.assertGreaterEqual(len(names), 10)
        for name in names:
            path = os.path.join(CORPUS, name)
            with open(path, encoding="utf-8") as handle:
                lines = handle.read().split("\n")
            found = {}
            for finding in scan_file(path, name, RULES):
                if finding.context == "code":
                    found.setdefault(finding.line, set()).add(finding.rule_id)
            for number, line in enumerate(lines, start=1):
                marker = re.search(r"@expect((?: PQ\d+)*)", line)
                want = set(marker.group(1).split()) if marker else set()
                with self.subTest(file=name, line=number, text=line.strip()[:60]):
                    self.assertEqual(found.get(number, set()), want)


class ContextTests(unittest.TestCase):
    """The tokenizer: (file, text, [(line, column, expected context)])."""

    CASES = [
        ("a.js", 'const u = "https://x.io/RSA"; // uses RSA\nlet k = RSA;',
         [(1, 25, "code"), (1, 40, "comment"), (2, 9, "code")]),
        ("a.py", 'def f():\n    """Signs with RSA.\n    More RSA."""\n'
                 '    s = "# RSA"  # RSA here\n    return RSA',
         [(2, 19, "comment"), (3, 10, "comment"), (4, 12, "code"), (4, 20, "comment"),
          (5, 12, "code")]),
        ("a.py", 'x = f("""RSA\n""")', [(1, 10, "code")]),
        ("a.sh", "echo ${#RSA} # RSA key\nn=$#", [(1, 9, "code"), (1, 16, "comment")]),
        ("a.c", "/* old\n RSA */ int rsa = 1; /* x", [(2, 2, "comment"), (2, 13, "code")]),
        ("a.lua", '--[[ RSA\nRSA ]] x = "RSA"\n-- RSA',
         [(2, 1, "comment"), (2, 13, "code"), (3, 4, "comment")]),
        ("a.yaml", "url: https://x.com/a#RSA\nalg: RSA # RSA",
         [(1, 22, "code"), (2, 6, "code"), (2, 12, "comment")]),
        ("README.md", "Use RSA", [(1, 5, "docs")]),
        ("a.gd", "## Uses RSA\nvar k = Crypto.new() # RSA",
         [(1, 9, "comment"), (2, 9, "code"), (2, 24, "comment")]),
        ("a.go", "k := `RSA // not a comment`\n// RSA", [(1, 7, "code"), (2, 4, "comment")]),
        ("x.unknown", "# RSA", [(1, 3, "code")]),
        ("Dockerfile", "RUN openssl genrsa 2048 # RSA", [(1, 13, "code"), (1, 27, "comment")]),
        ("CMakeLists.txt", "find_package(OpenSSL) # RSA", [(1, 1, "code"), (1, 26, "comment")]),
        ("a.html", "<!-- RSA --><p>RSA</p>", [(1, 6, "comment"), (1, 16, "code")]),
        ("project.godot", "; RSA\nkey=RSA", [(1, 3, "comment"), (2, 5, "code")]),
        # A JavaScript regex with an escaped slash isn't the start of a comment.
        ("a.js", "p.replace(/\\/*$/, '');\nk = gen('rsa');\n", [(2, 10, "code")]),
        ("a.js", "u = /https?:\\/\\//; RSA", [(1, 20, "code")]),
    ]

    def test_cases(self):
        for path, text, probes in self.CASES:
            where = context.Context(text, path)
            for line, column, want in probes:
                with self.subTest(path=path, line=line, column=column):
                    self.assertEqual(where.at(line, column), want)


class CommentModeTests(unittest.TestCase):
    SOURCE = ("import rsa\n# TODO: replace RSA with ML-KEM-768\n"
              "key = rsa.newkeys(3072)  # RSA-3072 for now\n")

    def make(self, root):
        write(root, "app.py", self.SOURCE)
        write(root, "README.md", "We sign with ECDSA.\n")

    def test_lower_is_the_default(self):
        with tempfile.TemporaryDirectory() as root:
            self.make(root)
            lines = compact(root, "--min-severity", "info")
            self.assertIn("app.py:2:17: info PQ001 RSA (in a comment)", lines)
            self.assertTrue(any("README.md" in l and "(in documentation)" in l for l in lines))
            self.assertIn("app.py:1:8: high PQ001 RSA", lines)
            # hidden at the default --min-severity, but counted
            _, out, _ = run(root, "--no-config", "--no-color")
            self.assertIn("Not listed: 3 mentions in comments or docs", out)

    def test_skip_and_keep(self):
        with tempfile.TemporaryDirectory() as root:
            self.make(root)
            skipped = compact(root, "--comments", "skip", "--min-severity", "info")
            self.assertFalse(any("comment" in l or "README" in l for l in skipped))
            kept = compact(root, "--comments", "keep")
            self.assertIn("app.py:2:17: high PQ001 RSA", kept)

    def test_config_setting(self):
        with tempfile.TemporaryDirectory() as root:
            self.make(root)
            write(root, "cryptexpiry.toml", 'comments = "skip"\n')
            code, out, _ = run(root, "-f", "compact", "--min-severity", "info")
            self.assertNotIn("comment", out)
            write(root, "cryptexpiry.toml", 'comments = "drop"\n')
            code, _, err = run(root)
            self.assertEqual(code, 2)
            self.assertIn("'comments' must be one of lower, skip, keep", err)

    def test_code_after_a_block_comment_on_the_same_line(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.c", "/* RSA */ RSA_generate_key_ex(r, 2048, e, 0);\n")
            self.assertEqual(compact(root), ["a.c:1:11: high PQ001 RSA"])

    def test_custom_rules_follow_the_setting(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.py", "x = AcmeCipher()  # AcmeCipher again\n# AcmeCipher only\n")
            write(root, "cryptexpiry.toml",
                  '[[rules.custom]]\nid = "ACME001"\ntitle = "AcmeCipher"\nseverity = "high"\n'
                  'category = "classical-weak"\npattern = "AcmeCipher"\n')
            code, out, _ = run(root, "-f", "compact", "--min-severity", "info", "--no-color")
            self.assertIn("a.py:1:5: high ACME001 AcmeCipher", out)
            self.assertIn("a.py:2:3: info ACME001 AcmeCipher (in a comment)", out)

    def test_form_feed_does_not_shift_line_numbers(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.py", "x = 1\n\x0c\nkey = RSA.generate(3072)\n")
            self.assertEqual(compact(root), ["a.py:3:7: high PQ001 RSA"])


class NewRuleTests(unittest.TestCase):
    def test_no_false_alarms(self):
        quiet = [
            "rates = ecb_rates.fetch()", "ECBackend backend;", "pool.initialize(1024)",
            "buffer = alloc(1024)", "timeout := time.Second * 1024",
            "openssl genrsa -out key1024.pem 4096", "decrypt(parse(data))",
            'link = "https://example.com/docs#ecb"',
        ]
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.js", "\n".join(quiet) + "\n")
            self.assertEqual(compact(root, "--min-severity", "info"), [])

    def test_godot_rule_only_in_scripts(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "notes/godot.json", '{"class": "CryptoKey"}\n')
            write(root, "game/save.gd", "var key: CryptoKey\n")
            self.assertEqual([l.split(":")[0] for l in compact(root)], [os.path.join("game", "save.gd")])

    def test_explain_shows_a_readable_summary(self):
        _, out, _ = run("--explain", "PQ301", "--no-color")
        self.assertIn("A size of 384 to 1536 bits passed to a key generator", out)
        self.assertIn("The full pattern (a regular expression) is in rules.py", out)
        self.assertNotIn("(?:384|512", out)
        _, out, _ = run("--explain", "PQ007", "--no-color")
        self.assertIn("Pattern (regex", out)

    def test_every_rule_with_a_long_pattern_has_a_summary(self):
        for rule in RULES:
            with self.subTest(rule=rule.id):
                self.assertTrue(len(rule.match) <= 240 or rule.about)

    def test_new_rules_are_graded_by_policies(self):
        from cryptexpiry.policies import POLICIES
        self.assertIn("PQ302", POLICIES["nist"].rules)
        self.assertEqual(RULES_BY_ID["PQ303"].category, "classical-weak")


class CbomTests(unittest.TestCase):
    def test_mentions_are_not_in_the_inventory(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.py", "# we used RSA once\nx = AES.new(k, AES.MODE_ECB)\n")
            write(root, "README.md", "ECDSA everywhere\n")
            out = os.path.join(root, "cbom.json")
            run(root, "--no-config", "-f", "cbom", "-o", out)
            with open(out, encoding="utf-8") as handle:
                raw = handle.read()
            names = [c["name"] for c in json.loads(raw)["components"]]
            self.assertEqual(names, ["Block cipher in ECB mode"])
            ecb = json.loads(raw)["components"][0]["cryptoProperties"]["algorithmProperties"]
            self.assertEqual(ecb["mode"], "ecb")
            if HAVE_CYCLONEDX:
                from cyclonedx.schema import SchemaVersion
                from cyclonedx.validation.json import JsonStrictValidator
                self.assertIsNone(JsonStrictValidator(SchemaVersion.V1_6).validate_str(raw))


if __name__ == "__main__":
    unittest.main()


class PrefilterTests(unittest.TestCase):
    """The prefilter may only skip work, never findings."""

    def corpus_text(self):
        root = os.path.dirname(__file__)
        parts = []
        for folder in (CORPUS, os.path.join(root, "fixtures", "keys")):
            for name in sorted(os.listdir(folder)):
                with open(os.path.join(folder, name), encoding="utf-8",
                          errors="replace") as handle:
                    parts.append(handle.read())
        with open(os.path.join(root, "..", "README.md"), encoding="utf-8") as handle:
            parts.append(handle.read())
        return "\n".join(parts)

    def test_every_match_contains_a_hint(self):
        from cryptexpiry import prefilter
        text = self.corpus_text()
        checked = 0
        for rule in RULES:
            hints = prefilter.hints(rule.pattern.pattern)
            if hints is None:
                continue
            for match in rule.pattern.finditer(text):
                checked += 1
                folded = prefilter.fold(match.group(0))
                self.assertTrue(any(h in folded for h in hints), (rule.id, match.group(0)))
        self.assertGreater(checked, 100)

    def test_same_findings_with_and_without_prefilter(self):
        from unittest import mock
        from cryptexpiry import prefilter, scanner
        names = sorted(os.listdir(CORPUS))

        def scan_all():
            scanner._HINTS.clear()
            out = []
            for name in names:
                out += [(name, f.line, f.column, f.rule_id, f.context)
                        for f in scan_file(os.path.join(CORPUS, name), name, RULES)]
            return sorted(out)

        fast = scan_all()
        with mock.patch.object(prefilter, "hints", lambda pattern: None):
            slow = scan_all()
        scanner._HINTS.clear()
        self.assertEqual(fast, slow)
        self.assertGreater(len(fast), 50)

    def test_unicode_case_folding(self):
        # Python's regex engine matches these to ASCII letters when ignoring case.
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.py", "h = ſha256(x)\nk = RSA.generate(3072)  # İ\n")
            rules = {l.split(" ")[2] for l in compact(root, "--min-severity", "info")}
            self.assertEqual(rules, {"PQ012", "PQ001"})

    def test_patterns_it_cannot_reason_about(self):
        from cryptexpiry import prefilter
        for pattern in (r".*", r"\w+", r"a?b?", r"(?:x|.*)", r"[a-z]{3}"):
            self.assertIsNone(prefilter.hints(pattern), pattern)
        self.assertEqual(prefilter.hints(r"AcmeCipher|acme_encrypt"),
                         {"acmecipher", "acme_encrypt"})

    @unittest.skipUnless(__import__("importlib").util.find_spec("hypothesis"),
                         "hypothesis not installed")
    def test_generated_matches(self):
        from hypothesis import HealthCheck, given, settings, strategies as st
        from cryptexpiry import prefilter
        def checker(rule, hints):
            @settings(max_examples=300, deadline=None,
                      suppress_health_check=list(HealthCheck))
            @given(st.from_regex(rule.pattern))
            def check(text):
                for match in rule.pattern.finditer(text):
                    folded = prefilter.fold(match.group(0))
                    assert any(h in folded for h in hints), (rule.id, match.group(0))
            return check

        for rule in RULES:
            hints = prefilter.hints(rule.pattern.pattern)
            if hints is not None:
                with self.subTest(rule=rule.id):
                    checker(rule, hints)()
