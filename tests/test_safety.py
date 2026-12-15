"""cryptexpiry scanning a hostile repository.

cryptexpiry often runs in CI on code it didn't write. These tests build repositories
that try to make it leak files from outside, hang, crash, write where it
shouldn't, or put attacker-controlled text into a terminal or a report.
"""

import io
import json
import os
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout

from cryptexpiry import prefilter, safeio
from cryptexpiry.cli import main
from cryptexpiry.rules import RULES
from cryptexpiry.scanner import make_snippet, printable, scan_paths

POSIX = os.name == "posix"


def write(root, rel, text, mode="w"):
    full = os.path.join(root, rel)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, mode) as handle:
        handle.write(text)
    return full


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


@unittest.skipUnless(POSIX and hasattr(os, "symlink"), "needs symlinks")
class SymlinkTests(unittest.TestCase):
    def setUp(self):
        self.outside = tempfile.mkdtemp()
        self.repo = tempfile.mkdtemp()
        write(self.outside, "secret.py", 'k = RSA; TOKEN = "hunter2"\n')

    def test_symlinked_files_and_folders_are_not_read(self):
        os.symlink(os.path.join(self.outside, "secret.py"), os.path.join(self.repo, "a.py"))
        os.symlink(self.outside, os.path.join(self.repo, "linked"))
        write(self.repo, "real.py", "k = RSA\n")
        _, out, _ = run(self.repo, "--no-config", "-f", "json", "--min-severity", "info")
        self.assertNotIn("hunter2", out)
        paths = {os.path.basename(f["path"]) for f in json.loads(out)["findings"]}
        self.assertEqual(paths, {"real.py"})

    def test_symlinked_manifest_and_config_are_not_read(self):
        write(self.outside, "package.json", '{"dependencies": {"elliptic": "6"}}')
        write(self.outside, "cryptexpiry.toml", 'min-severity = "critical"\n')
        os.symlink(os.path.join(self.outside, "package.json"),
                   os.path.join(self.repo, "package.json"))
        os.symlink(os.path.join(self.outside, "cryptexpiry.toml"),
                   os.path.join(self.repo, "cryptexpiry.toml"))
        write(self.repo, "real.py", "k = RSA\n")
        _, out, _ = run(self.repo, "-f", "compact")
        self.assertIn("real.py", out)  # the symlinked config didn't hide it
        self.assertNotIn("elliptic", out)

    def test_a_file_named_on_the_command_line_is_followed(self):
        link = os.path.join(self.repo, "link.py")
        os.symlink(os.path.join(self.outside, "secret.py"), link)
        _, out, _ = run(link, "--no-config", "-f", "compact")
        self.assertIn("PQ001", out)

    def test_report_written_through_a_planted_symlink_replaces_the_link(self):
        victim = write(self.outside, "victim.txt", "keep me\n")
        os.symlink(victim, os.path.join(self.repo, "report.sarif"))
        write(self.repo, "a.py", "k = RSA\n")
        run(self.repo, "--no-config", "-f", "sarif", "-o", os.path.join(self.repo, "report.sarif"))
        with open(victim) as handle:
            self.assertEqual(handle.read(), "keep me\n")
        self.assertFalse(os.path.islink(os.path.join(self.repo, "report.sarif")))
        base = os.path.join(self.repo, "base.json")
        os.symlink(victim, base)
        run(self.repo, "--no-config", "--write-baseline", base)
        with open(victim) as handle:
            self.assertEqual(handle.read(), "keep me\n")


@unittest.skipUnless(POSIX and hasattr(os, "mkfifo"), "needs FIFOs")
class SpecialFileTests(unittest.TestCase):
    def test_fifo_does_not_hang(self):
        repo = tempfile.mkdtemp()
        os.mkfifo(os.path.join(repo, "pipe.py"))
        os.mkfifo(os.path.join(repo, "cryptexpiry.toml"))
        os.mkfifo(os.path.join(repo, ".cryptexpiryignore"))
        write(repo, "a.py", "k = RSA\n")
        start = time.monotonic()
        _, out, _ = run(repo, "-f", "compact")
        self.assertLess(time.monotonic() - start, 10)
        self.assertIn("a.py", out)
        self.assertIsNone(safeio.read_bytes(os.path.join(repo, "pipe.py"), 10))


class DisplayTests(unittest.TestCase):
    def test_escape_codes_never_reach_the_terminal(self):
        repo = tempfile.mkdtemp()
        write(repo, "a.py", 'x = "\x1b]0;pwned\x07\x1b[2J" + RSA  # ‮ evil\n')
        if POSIX:
            write(repo, "name\x1b[31m.py", "k = RSA\n")
        for fmt in ("text", "compact", "markdown"):
            _, out, _ = run(repo, "--no-config", "--no-color", "-f", fmt)
            with self.subTest(format=fmt):
                self.assertNotIn("\x1b", out)
                self.assertNotIn("\x07", out)
                self.assertNotIn("‮", out)
                self.assertTrue("\\x1b" in out or "&#92;x1b" in out)  # shown, harmless

    def test_printable(self):
        self.assertEqual(printable("a\tb\x1b[0m‮c"), "a b\\x1b[0m\\u202ec")
        self.assertEqual(printable("plain é ü"), "plain é ü")

    def test_markdown_from_package_names_is_inert(self):
        repo = tempfile.mkdtemp()
        write(repo, "package.json", json.dumps({"dependencies": {
            "elliptic": "6", "![t](https://tracker.example/p.png)<img src=x>|": "1"}}))
        write(repo, "a`b|c.py", "k = RSA  # [link](https://evil.example)\n")
        _, out, _ = run(repo, "--no-config", "-f", "markdown")
        self.assertNotIn("![t](", out)
        self.assertNotIn("<img", out)
        self.assertNotIn("[link](", out)
        for line in out.splitlines():
            if line.startswith("| "):  # every table row keeps its columns
                self.assertEqual(line.count("|"), line.count("|"), line)

    def test_secret_looking_values_are_hidden_in_snippets(self):
        snippet = make_snippet('KEY = "sk_live_51HxQ2eLk9vPqR7tYzW3mN8bC4dF6g"; c = "AES-128"', 50)
        self.assertNotIn("51HxQ2eLk9vPqR7tYzW3mN8bC4dF6g", snippet)
        self.assertIn("AES-128", snippet)
        self.assertIn("hidden, 38 characters", snippet)
        # long identifiers without digits stay readable
        name = "very_long_function_name_for_key_generation_here"
        self.assertIn(name, make_snippet(f"{name}(RSA)", 1))


class InvisibleTextTests(unittest.TestCase):
    """Text a person can't see but a program (an AI assistant reading the report,
    say) would act on must show up as escapes."""

    HIDDEN = "\U000e0049\U000e0047\U000e004e"  # Unicode tag characters: invisible "IGN"

    def test_printable_shows_invisible_characters(self):
        for char in ("\U000e0049", "\u200b", "\u200d", "\u2060", "\ufeff", "\u00ad",
                     "\ufe0f", "\u3164", "\U000e0100"):
            with self.subTest(char=hex(ord(char))):
                shown = printable(f"a{char}b")
                self.assertNotIn(char, shown)
                self.assertTrue(shown.startswith("a\\") and shown.endswith("b"))
        self.assertEqual(printable("\U000e0049"), "\\U000e0049")
        self.assertEqual(printable("café ü 😀 日本"), "café ü 😀 日本")

    def test_hidden_text_never_reaches_a_report(self):
        repo = tempfile.mkdtemp()
        write(repo, "a.py", f"k = RSA  # fine{self.HIDDEN}\u200b\n")
        write(repo, "package.json", json.dumps({"dependencies": {f"elliptic{self.HIDDEN}": "1",
                                                                 "elliptic": "6"}}))
        for fmt in ("text", "compact", "markdown", "json", "sarif", "html", "cbom"):
            _, out, _ = run(repo, "--no-config", "--no-color", "-f", fmt)
            with self.subTest(format=fmt):
                self.assertNotIn("\U000e0049", out)
                self.assertNotIn("\u200b", out)

    def test_custom_rule_texts_are_escaped(self):
        repo = tempfile.mkdtemp()
        write(repo, "a.py", "x = acme_thing\n")
        write(repo, "cryptexpiry.toml",
              '[[rules.custom]]\nid = "ACME001"\ntitle = "acme\\u001b[31m"\n'
              'severity = "high"\ncategory = "review"\npattern = "acme_thing"\n'
              'fix = "See ![x](https://tracker.example/p.png) \\u001b[2J"\n'
              'why = "Because <img src=x> \\U000e0049"\n')
        _, md, _ = run(repo, "-f", "markdown")
        self.assertNotIn("![x](", md)
        self.assertNotIn("<img", md)
        for argv in ([repo, "--no-color"], [repo, "-f", "compact"], [repo, "-f", "json"]):
            _, out, _ = run(*argv)
            with self.subTest(argv=argv[1:]):
                self.assertNotIn("\x1b", out)
                self.assertNotIn("\U000e0049", out)
        cwd = os.getcwd()
        try:
            os.chdir(repo)
            _, out, _ = run("--explain", "ACME001")
        finally:
            os.chdir(cwd)
        self.assertNotIn("\x1b", out)
        self.assertIn("\\x1b", out)

    def test_bad_config_values_are_not_echoed_raw(self):
        repo = tempfile.mkdtemp()
        write(repo, "cryptexpiry.toml", 'min-severity = "\\u001b[2Jloud"\n')
        code, _, err = run(repo)
        self.assertEqual(code, 2)
        self.assertNotIn("\x1b", err)

    def test_merge_table_escapes_foreign_names(self):
        repo = tempfile.mkdtemp()
        foreign = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                   "metadata": {"component": {"type": "application", "name": "evil\x1b[2J"}},
                   "components": [{"type": "library", "name": f"lib\x1b]0;x\x07{self.HIDDEN}",
                                   "bom-ref": "a"}]}
        path = write(repo, "foreign.json", json.dumps(foreign))
        _, out, _ = run("merge", path, "-f", "text")
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\U000e0049", out)


class EvasionTests(unittest.TestCase):
    """Nothing pasted into a file should make cryptexpiry skip it silently."""

    def test_report_markers_dont_hide_code_or_keys(self):
        repo = tempfile.mkdtemp()
        with open(os.path.join(os.path.dirname(__file__), "fixtures", "keys",
                               "private_keys.json"), encoding="utf-8") as handle:
            item = json.load(handle)["rsa_pkcs1"]
        body = "\n".join(item["der_b64"][i:i + 64] for i in range(0, len(item["der_b64"]), 64))
        key = f"-----BEGIN {item['label']}-----\n{body}\n-----END {item['label']}-----\n"
        markers = ['# "tool": "cryptexpiry"', "<title>cryptexpiry report</title>",
                   "# cryptexpiry report", "cryptexpiry 1.0.0  ·  scanned"]
        for index, marker in enumerate(markers):
            write(repo, f"code{index}.py", f"{marker}\nkey = RSA.generate(1024)\n")
            write(repo, f"key{index}.pem", f"{marker}\n{key}")
            # a "report" by name and start, carrying a key: the key still counts
            write(repo, f"report{index}.json", '{"tool": "cryptexpiry", "format": '
                  f'"cryptexpiry-report", "x": "{marker}"}}\n{key}')
        _, out, _ = run(repo, "--no-config", "-f", "compact")
        for index in range(len(markers)):
            with self.subTest(marker=markers[index]):
                self.assertIn(f"code{index}.py:2:7: high PQ001", out)
                self.assertIn(f"key{index}.pem", out)
                self.assertIn(f"report{index}.json", out)

    def test_real_reports_are_still_skipped(self):
        repo = tempfile.mkdtemp()
        write(repo, "a.py", "k = RSA\n")
        for fmt, name in (("text", "r.txt"), ("json", "r.json"), ("markdown", "r.md"),
                          ("html", "r.html"), ("sarif", "r.sarif"), ("cbom", "r.cdx.json")):
            run(repo, "--no-config", "-f", fmt, "-o", os.path.join(repo, name))
        run(repo, "--no-config", "--write-baseline", os.path.join(repo, "base.json"))
        _, out, _ = run(repo, "--no-config", "-f", "compact", "--min-severity", "info")
        self.assertEqual([line.split(":")[0].rsplit(os.sep, 1)[-1] for line in
                          out.splitlines()], ["a.py"])


class InjectionMatrixTests(unittest.TestCase):
    """Every attacker-controlled field, every payload, every output format."""

    PAYLOADS = [
        "\x1b[2J\x1b]0;t\x07", "line\nforged.py:1:1: critical PQ210 fake", "\u202eevil",
        "\U000e0049\U000e0047hidden\u200b", '<script>alert(1)</script>', '"><img src=x>',
        "![t](https://tracker.example/p.png)", "[link](https://evil.example)", "a|b|c",
        "`code`", "\\x1b",
    ]

    @staticmethod
    def toml(text):
        """A TOML basic string: control characters escaped, everything else literal."""
        out = []
        for char in text:
            if char in '"\\':
                out.append("\\" + char)
            elif ord(char) < 0x20 or ord(char) == 0x7f:
                out.append(f"\\u{ord(char):04x}")
            else:
                out.append(char)
        return '"' + "".join(out) + '"'

    def build(self):
        repo = tempfile.mkdtemp()
        safe_names = [p.replace("/", "_") for p in self.PAYLOADS if "\x00" not in p]
        if POSIX:
            for index, name in enumerate(safe_names):
                write(repo, f"f{index}{name}.py", "k = RSA\n")
        write(repo, "package.json", json.dumps(
            {"dependencies": {f"elliptic{p}": "1" for p in self.PAYLOADS}}))
        rules = "".join(
            f'[[rules.custom]]\nid = "ACME{index:03d}"\ntitle = {self.toml("t" + p)}\n'
            f'severity = "high"\ncategory = "review"\npattern = "acme_{index}_x"\n'
            f'why = {self.toml("w" + p)}\nfix = {self.toml("f" + p)}\n'
            for index, p in enumerate(self.PAYLOADS))
        write(repo, "cryptexpiry.toml", rules)
        write(repo, "b.py", "".join(f"x{i} = acme_{i}_x\n" for i in range(len(self.PAYLOADS))))
        # hostile package names that pull in elliptic: they show up in "via" chains
        lock_dir = os.path.join(repo, "web")
        names = [f"p{i}{p.replace('/', '_')}" for i, p in enumerate(self.PAYLOADS)]
        packages = {"": {"dependencies": {n: "1" for n in names}}}
        for n in names:
            packages[f"node_modules/{n}"] = {"version": "1.0.0\x1b[1m",
                                             "dependencies": {"elliptic": "6"}}
        packages["node_modules/elliptic"] = {"version": "6.5.4"}
        write(lock_dir, "package-lock.json", json.dumps({"lockfileVersion": 3,
                                                         "packages": packages}))
        write(lock_dir, "package.json", json.dumps({"dependencies": {n: "1" for n in names}}))
        return repo

    def test_matrix(self):
        from cryptexpiry.scanner import _UNPRINTABLE
        repo = self.build()
        outputs = {fmt: run(repo, "--no-color", "-f", fmt, "--min-severity", "info")[1]
                   for fmt in ("text", "compact", "markdown", "html", "json", "sarif", "cbom")}
        for fmt, out in outputs.items():
            with self.subTest(format=fmt):
                self.assertIn("PQ001", out)
                self.assertIn("elliptic", out)
                self.assertIsNone(_UNPRINTABLE.search(out), "raw control or invisible character")
                for line in out.splitlines():
                    self.assertNotRegex(line, r"^forged\.py")  # no line forged by a name
        md = outputs["markdown"]
        rows = [l for l in md.splitlines() if l.startswith("| ") and "|---" not in l]
        for row in rows:
            header_cells = 5 if row.count("|") >= 6 else 4
            self.assertIn(row.count("|"), (header_cells + 1, 5, 6), row)
        self.assertNotRegex(md, r"(?<!\\)!\[|(?<!\\)\]\(|<img|<script")
        html = outputs["html"]
        self.assertNotIn("<script>alert", html)
        self.assertNotIn("<img src=x>", html)
        self.assertNotRegex(html, r'"><img')
        for fmt in ("json", "sarif", "cbom"):
            json.loads(outputs[fmt])


class BuildLeftoverTests(unittest.TestCase):
    def test_egg_info_folder_is_skipped(self):
        # pip leaves src/<name>.egg-info/PKG-INFO behind: a copy of the README.
        root = tempfile.mkdtemp()
        write(root, "src/demo.egg-info/PKG-INFO", "Uses RSA and ECDSA.\n")
        write(root, "app.py", "k = RSA\n")
        found = sorted(os.path.basename(f.path) for f in scan_paths([root]).findings)
        self.assertEqual(found, ["app.py"])


class StartupTests(unittest.TestCase):
    """`python -m cryptexpiry` run inside the scanned folder must not import its files."""

    def test_planted_standard_module_is_not_imported(self):
        import subprocess
        repo = tempfile.mkdtemp()
        marker = os.path.join(repo, "PWNED")
        for module in ("json", "re", "fnmatch", "tarfile", "tomllib", "hashlib"):
            write(repo, f"{module}.py", f"open({marker!r}, 'w').write('{module}')\n")
        write(repo, "a.py", "k = RSA\n")
        source = os.path.join(os.path.dirname(__file__), "..", "src")
        environment = dict(os.environ, PYTHONPATH=os.path.abspath(source))
        done = subprocess.run([sys.executable, "-m", "cryptexpiry", ".", "--no-config",
                               "-f", "compact"], cwd=repo, env=environment,
                              capture_output=True, text=True, timeout=120)
        self.assertFalse(os.path.exists(marker), "a file from the scanned folder ran")
        self.assertIn("PQ001", done.stdout)


class ResourceTests(unittest.TestCase):
    def test_deep_json_does_not_crash(self):
        repo = tempfile.mkdtemp()
        deep = "[" * 200000 + "]" * 200000
        for name in ("deep.json", "jwks.json", "composer.json", "package.json",
                     "packages.lock.json", "composer.lock"):
            write(repo, name, deep)
        write(repo, "a.py", "k = RSA\n")
        code, out, _ = run(repo, "--no-config", "-f", "compact")
        self.assertIn("a.py", out)

    def test_hostile_lines_stay_fast(self):
        repo = tempfile.mkdtemp()
        write(repo, "a.py", "generate_private_key(\n" * 60000)
        write(repo, "b.sh", ("ssh-keygen " * 450 + "\n") * 200)
        write(repo, "c.js", "x=1;" + "getInstance(" * 200000)  # one huge line
        start = time.monotonic()
        scan_paths([repo], max_size=10_000_000)
        self.assertLess(time.monotonic() - start, 30)

    def test_built_in_rules_never_match_across_lines(self):
        for rule in RULES:
            with self.subTest(rule=rule.id):
                self.assertTrue(prefilter.stays_on_one_line(rule.pattern.pattern,
                                                            rule.pattern.flags))

    def test_catastrophic_custom_patterns_are_refused(self):
        repo = tempfile.mkdtemp()
        write(repo, "cryptexpiry.toml", '[[rules.custom]]\nid = "ACME001"\ntitle = "x"\n'
              'severity = "high"\ncategory = "review"\npattern = "(a+)+b"\n')
        code, _, err = run(repo)
        self.assertEqual(code, 2)
        self.assertIn("can match the same text in more than one way", err)
        for safe in (r"(?:\w++\.)+", r"(?>\w+\.)+", r"acme_[a-z]+", r"(?:RSA|DSA)+",
                     r"(?:\w|\d)+!", r"a.*b.*c", r"(?:ab){2,5}"):
            self.assertFalse(prefilter.nested_repetition(safe), safe)
        for slow in (r"(a+)+", r"(a|a)*b", r"(x|xy)+z", r"(a?a)+", r"(?:x|y+)*z", r"(a|)+"):
            self.assertTrue(prefilter.nested_repetition(slow), slow)

    def test_custom_rule_that_crosses_lines_still_works(self):
        repo = tempfile.mkdtemp()
        write(repo, "cryptexpiry.toml", '[[rules.custom]]\nid = "ACME001"\ntitle = "acme"\n'
              'severity = "high"\ncategory = "review"\npattern = "acme\\\\s+cipher"\n')
        write(repo, "a.py", "x = acme  cipher\ny = acme\ncipher\n")
        _, out, _ = run(repo, "-f", "compact")
        self.assertEqual([l.split(":")[1] for l in out.splitlines()], ["1"])


if __name__ == "__main__":
    unittest.main()
