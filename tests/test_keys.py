"""Batch 4 (v0.9): keys and certificates stored in repositories.

Fixtures live in tests/fixtures/keys (see its README.txt). Private keys are kept
there without PEM headers, so secret scanners and push protection don't flag the
repository; the tests put the headers back in temporary folders.
"""

import base64
import io
import json
import os
import re
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from unittest import mock

from cryptexpiry import keys
from cryptexpiry.cli import main
from cryptexpiry.rules import RULES_BY_ID
from cryptexpiry.scanner import scan_paths

try:
    import cyclonedx.validation.json  # noqa: F401
    HAVE_CYCLONEDX = True
except ImportError:
    HAVE_CYCLONEDX = False

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures", "keys")
TODAY = datetime(2026, 12, 8, tzinfo=timezone.utc)
# Spelled in two parts so secret scanners don't mistake the test strings for real keys.
PK = "PRIVATE" + " KEY"


def pinned(day=TODAY):
    """Pin "today", so certificate expiry doesn't change with the calendar."""
    return mock.patch.object(keys, "today", lambda: day)


def private_keys():
    with open(os.path.join(FIXTURES, "private_keys.json"), encoding="utf-8") as handle:
        return json.load(handle)


def pem(label, b64):
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


def as_text(item):
    """A private-key fixture as the file it would be in a repository."""
    if "jwk" in item:
        return json.dumps({"keys": [item["jwk"]]}, indent=2), "key.jwk"
    return pem(item["label"], item["der_b64"]), "key.pem"


def read(name):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as handle:
        return handle.read()


def write(root, rel, text):
    full = os.path.join(root, rel)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    mode = "wb" if isinstance(text, bytes) else "w"
    with open(full, mode) as handle:
        handle.write(text)
    return full


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def scan(root, **kwargs):
    with pinned():
        return scan_paths([root], **kwargs).findings


class FixtureTests(unittest.TestCase):
    """Every fixture produces exactly the findings listed in expected.json."""

    def test_expected_findings(self):
        with open(os.path.join(FIXTURES, "expected.json"), encoding="utf-8") as handle:
            expected = json.load(handle)
        with pinned():
            for name, want in expected.items():
                with self.subTest(file=name):
                    path = os.path.join(FIXTURES, name)
                    with open(path, "rb") as handle:
                        raw = handle.read()
                    if raw.startswith(b"-----") or not name.endswith(".crt"):
                        got, _ = keys.scan_text(raw.decode("utf-8"), name)
                    else:
                        got = keys.scan_binary(raw, name)
                    self.assertEqual([g.rule_id for g in got], [w[0] for w in want])
                    for finding, (_, *parts) in zip(got, want):
                        for part in parts:
                            self.assertIn(part, finding.title)

    def test_private_keys(self):
        with pinned():
            for name, item in private_keys().items():
                with self.subTest(key=name):
                    text, filename = as_text(item)
                    got, consumed = keys.scan_text(text, "deploy/" + filename)
                    self.assertTrue(got, "no finding")
                    self.assertIn(item["expect"].lower(), got[0].title.lower())
                    self.assertIn(got[0].rule_id, ("PQ210", "PQ213"))
                    self.assertTrue(consumed)

    def test_private_key_in_test_folder_is_low(self):
        text, _ = as_text(private_keys()["ec_sec1"])
        for path, rule in (("deploy/key.pem", "PQ210"), ("tests/data/key.pem", "PQ211"),
                           ("examples/key.pem", "PQ211"), ("src/key_test.pem", "PQ211"),
                           ("contest/key.pem", "PQ210"), ("latest/key.pem", "PQ210")):
            with self.subTest(path=path):
                got, _ = keys.scan_text(text, path)
                self.assertEqual(got[0].rule_id, rule)

    def test_weak_private_keys_get_a_second_finding(self):
        text, _ = as_text(private_keys()["rsa1024_pkcs8"])
        got, _ = keys.scan_text(text, "key.pem")
        self.assertEqual([g.rule_id for g in got], ["PQ210", "PQ204"])


class ExpiryTests(unittest.TestCase):
    def cert(self):
        return read("secp256k1_until2031.pem")

    def test_expiry_depends_on_today(self):
        text = self.cert()  # valid until 2031-01-01
        with pinned():
            self.assertEqual(keys.scan_text(text, "c.pem")[0][0].rule_id, "PQ201")
        with pinned(datetime(2031, 6, 1, tzinfo=timezone.utc)):
            self.assertEqual(keys.scan_text(text, "c.pem")[0][0].rule_id, "PQ203")

    def test_deprecation_boundary(self):
        with open(os.path.join(FIXTURES, "ed25519_until2029.crt"), "rb") as h:
            raw = h.read()  # valid until 2029-12-31
        with pinned():
            self.assertEqual(keys.scan_binary(raw, "c.crt")[0].rule_id, "PQ202")
        with pinned(), mock.patch.object(keys, "DEPRECATION",
                                         datetime(2029, 1, 1, tzinfo=timezone.utc)):
            self.assertEqual(keys.scan_binary(raw, "c.crt")[0].rule_id, "PQ201")


class FalsePositiveTests(unittest.TestCase):
    """Code that handles PEM text isn't a key."""

    def test_code_that_builds_pem(self):
        samples = [
            f'HEADER = "-----BEGIN {PK}-----"\nbody = load()\n'
            f'FOOTER = "-----END {PK}-----"\n',
            f'pem = "-----BEGIN RSA {PK}-----\\n" + body + '
            f'"\\n-----END RSA {PK}-----"\n',
            'if line.startswith("-----BEGIN CERTIFICATE-----"):\n    start = i\n'
            'elif line.startswith("-----END CERTIFICATE-----"):\n    stop = i\n',
            "-----BEGIN CERTIFICATE-----\nMIIB\n",  # never ends
        ]
        for text in samples:
            with self.subTest(text=text[:40]):
                self.assertEqual(keys.scan_text(text, "src/pem.py")[0], [])

    def test_ssh_type_names_in_code(self):
        text = 'ALGOS = ["ssh-rsa", "ssh-ed25519"]\nif kind == "ssh-rsa": pass\n'
        self.assertEqual(keys.scan_text(text, "src/ssh.py")[0], [])

    def test_jwk_only_in_json_files(self):
        text = '{"kty": "RSA", "n": "' + "A" * 342 + '", "e": "AQAB"}'
        self.assertEqual(keys.scan_text(text, "notes.txt")[0], [])
        self.assertEqual(keys.scan_text(text, "key.json")[0][0].rule_id, "PQ212")

    def test_key_lines_are_not_also_code_findings(self):
        with tempfile.TemporaryDirectory() as root:
            text, _ = as_text(private_keys()["rsa_pkcs1"])
            write(root, "deploy/server.pem", text)
            write(root, "deploy/authorized_keys",
                  read("authorized_keys"))
            got = scan(root)
            self.assertEqual(sorted(f.rule_id for f in got), ["PQ204", "PQ210", "PQ212"])


class EmbeddedTests(unittest.TestCase):
    """Keys inside other files: JSON one-liners, YAML blocks, source strings."""

    def test_service_account_json(self):
        item = private_keys()["rsa_pkcs1"]
        text = json.dumps({"type": "service_account", "client_email": "x@example.iam",
                           "private_key": pem(item["label"], item["der_b64"])})
        got, consumed = keys.scan_text(text, "deploy/sa.json")
        self.assertEqual([g.rule_id for g in got], ["PQ210"])
        self.assertIn("escaped newlines", got[0].snippet)
        self.assertEqual(consumed, {1})

    def test_yaml_block(self):
        item = private_keys()["ec_sec1"]
        text = "tls:\n  key: |\n    " + pem(item["label"], item["der_b64"]).replace(
            "\n", "\n    ")
        got, _ = keys.scan_text(text, "helm/values.yaml")
        self.assertEqual([g.rule_id for g in got], ["PQ210"])
        self.assertEqual(got[0].line, 3)

    def test_go_raw_string(self):
        item = private_keys()["rsa_pkcs1"]
        text = "const key = `" + pem(item["label"], item["der_b64"]).rstrip() + "`\n"
        self.assertEqual([g.rule_id for g in keys.scan_text(text, "k.go")[0]], ["PQ210"])

    def test_legacy_encrypted_pem(self):
        text = (f"-----BEGIN RSA {PK}-----\nProc-Type: 4,ENCRYPTED\n"
                "DEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n"
                + "QUJD" * 16 + f"\n-----END RSA {PK}-----\n")
        self.assertEqual([g.rule_id for g in keys.scan_text(text, "k.pem")[0]], ["PQ213"])

    def test_unreadable_private_key_is_still_reported(self):
        text = f"-----BEGIN {PK}-----\nTm90IGEga2V5IGF0IGFsbA==\n-----END {PK}-----\n"
        got, _ = keys.scan_text(text, "k.pem")
        self.assertEqual(got[0].rule_id, "PQ210")
        self.assertIn("unreadable", got[0].title)

    def test_known_hosts_and_options(self):
        line = read("id_ed25519.pub").split()
        text = (f"github.com,192.0.2.1 {line[0]} {line[1]}\n"
                f'command="/bin/true",no-pty {line[0]} {line[1]} me@host\n')
        got, _ = keys.scan_text(text, "known_hosts")
        self.assertEqual([(g.rule_id, g.line) for g in got], [("PQ212", 1), ("PQ212", 2)])


class ScannerTests(unittest.TestCase):
    def test_binary_and_keystore_files(self):
        with tempfile.TemporaryDirectory() as root:
            shutil.copy(os.path.join(FIXTURES, "ed25519_until2029.crt"),
                        os.path.join(root, "device.cer"))
            write(root, "android/release.jks", os.urandom(500))
            write(root, "random.der", os.urandom(300))
            got = scan(root)
            self.assertEqual(sorted(f.rule_id for f in got), ["PQ202", "PQ213"])
            store = next(f for f in got if f.rule_id == "PQ213")
            self.assertIn(".jks", store.title)

    def test_ignore_comment_above_key(self):
        with tempfile.TemporaryDirectory() as root:
            text, _ = as_text(private_keys()["rsa_pkcs1"])
            write(root, "a/key.pem", "# cryptexpiry:ignore=PQ210 throwaway CI key\n" + text)
            write(root, "b/key.pem", "# cryptexpiry:ignore=PQ212\n" + text)  # wrong rule
            write(root, "c/key.pem", "\n\n" + text)
            got = scan(root)
            self.assertEqual(sorted(f.path.split(os.sep)[-2] for f in got), ["b", "c"])

    def test_config_disable_and_severity(self):
        with tempfile.TemporaryDirectory() as root:
            text, _ = as_text(private_keys()["rsa_pkcs1"])
            write(root, "key.pem", text)
            write(root, "id.pub", read("id_ed25519.pub"))
            write(root, "cryptexpiry.toml",
                  '[rules]\ndisable = ["PQ212"]\nseverity = { PQ210 = "high" }\n')
            out = os.path.join(root, "out.json")
            with pinned():
                run(root, "-f", "json", "-o", out)
            with open(out, encoding="utf-8") as handle:
                found = json.load(handle)["findings"]
            self.assertEqual([(f["rule_id"], f["severity"]) for f in found], [("PQ210", "high")])
            self.assertEqual(RULES_BY_ID["PQ210"].severity, "critical")  # restored

    def test_baseline_survives_moving_the_key(self):
        with tempfile.TemporaryDirectory() as root:
            text, _ = as_text(private_keys()["ec_sec1"])
            write(root, "key.pem", text)
            base = os.path.join(root, "baseline.json")
            with pinned():
                run(root, "--write-baseline", base)
                write(root, "key.pem", "# moved down\n\n" + text)
                code, out, _ = run(root, "--baseline", base, "--fail-on", "low")
            self.assertEqual(code, 0, out)

    def test_policies_grade_post_quantum_certificates(self):
        with tempfile.TemporaryDirectory() as root:
            shutil.copy(os.path.join(FIXTURES, "mldsa65_until2035.pem"), root)
            shutil.copy(os.path.join(FIXTURES, "mldsa87_until2034.pem"), root)
            grades = {}
            for policy in ("nist", "cnsa2"):
                out = os.path.join(root, f"{policy}.json")
                with pinned():
                    run(root, "--policy", policy, "--min-severity", "info",
                        "-f", "json", "-o", out)
                with open(out, encoding="utf-8") as handle:
                    grades[policy] = sorted((f["rule_id"], f["category"])
                                            for f in json.load(handle)["findings"])
            self.assertEqual(grades["nist"], [("PQ905", "pq-ready"),
                                              ("PQ906", "pq-ready")])
            self.assertEqual(grades["cnsa2"], [("PQ905", "policy"), ("PQ906", "pq-ready")])


class NoKeyMaterialTests(unittest.TestCase):
    """Reports describe keys; they never contain them."""

    def test_no_output_format_contains_key_material(self):
        secrets = set()
        with tempfile.TemporaryDirectory() as root:
            repo = os.path.join(root, "repo")
            os.makedirs(repo)
            for name in os.listdir(FIXTURES):
                if name.endswith((".pem", ".pub", ".crt")) or name in ("authorized_keys",
                                                                       "jwks.json"):
                    shutil.copy(os.path.join(FIXTURES, name), repo)
            for name, item in private_keys().items():
                text, filename = as_text(item)
                write(repo, f"{name}/{filename}", text)
                if "der_b64" in item:
                    secrets.add(item["der_b64"])
                else:
                    secrets.update(str(v) for k, v in item["jwk"].items()
                                   if k in ("n", "d", "p", "q", "x", "y"))
            for name in os.listdir(repo):
                path = os.path.join(repo, name)
                if os.path.isfile(path):
                    with open(path, "rb") as handle:
                        raw = handle.read()
                    for chunk in re.findall(rb"[A-Za-z0-9+/_-]{40,}", raw):
                        secrets.add(chunk.decode())
            self.assertGreater(len(secrets), 20)
            for fmt in ("text", "compact", "json", "markdown", "sarif", "html", "cbom"):
                out = os.path.join(root, f"report.{fmt}")
                with pinned():
                    run(repo, "-f", fmt, "-o", out, "--no-config")
                with open(out, encoding="utf-8") as handle:
                    report = handle.read()
                with self.subTest(format=fmt):
                    self.assertIn("PQ210", report)
                    for secret in secrets:
                        for start in range(0, max(len(secret) - 32, 1), 16):
                            self.assertNotIn(secret[start:start + 32], report)


@unittest.skipUnless(HAVE_CYCLONEDX, "cyclonedx-python-lib not installed")
class CbomTests(unittest.TestCase):
    def test_certificates_and_keys_in_cbom(self):
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator
        with tempfile.TemporaryDirectory() as root:
            repo = os.path.join(root, "repo")
            os.makedirs(repo)
            for name in ("chain.pem", "rsa_spki.pub.pem", "mlkem768.pub.pem"):
                shutil.copy(os.path.join(FIXTURES, name), repo)
            shutil.copy(os.path.join(FIXTURES, "chain.pem"), os.path.join(repo, "copy.pem"))
            text, _ = as_text(private_keys()["ed25519_pkcs8"])
            write(repo, "deploy/key.pem", text)
            out = os.path.join(root, "cbom.json")
            with pinned():
                run(repo, "-f", "cbom", "-o", out)
            with open(out, encoding="utf-8") as handle:
                raw = handle.read()
            self.assertIsNone(JsonStrictValidator(SchemaVersion.V1_6).validate_str(raw))
            components = json.loads(raw)["components"]
            certs = [c for c in components
                     if c["cryptoProperties"]["assetType"] == "certificate"]
            self.assertEqual(len(certs), 2)  # same two certificates in two files
            self.assertTrue(all(len(c["evidence"]["occurrences"]) == 2 for c in certs))
            root_ca = next(c for c in certs if "Root" in c["name"])
            props = root_ca["cryptoProperties"]["certificateProperties"]
            self.assertEqual(props["notValidAfter"], "2045-01-01T00:00:00Z")
            material = {c["name"]: c["cryptoProperties"]["relatedCryptoMaterialProperties"]
                        for c in components
                        if c["cryptoProperties"]["assetType"] == "related-crypto-material"}
            self.assertEqual(material["Ed25519 private key"]["type"], "private-key")
            self.assertEqual(material["RSA-2048 public key"]["size"], 2048)


class RobustnessTests(unittest.TestCase):
    def test_truncated_and_corrupted_input(self):
        with open(os.path.join(FIXTURES, "rsa2048_until2040.pem"), encoding="utf-8") as h:
            der = base64.b64decode("".join(h.read().splitlines()[1:-1]))
        for cut in range(0, len(der), 7):
            keys.scan_binary(der[:cut], "x.der")
            body = base64.b64encode(der[:cut]).decode()
            keys.scan_text(f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n",
                           "x.pem")
        for value in (b"", b"\x30", b"\x30\x84\xff\xff\xff\xff", b"\x30\x80", b"\x1f\x01\x00"):
            self.assertEqual(keys.scan_binary(value, "x.der"), [])

    def test_strange_jwks(self):
        document = {"keys": [{"kty": 1}, {"kty": "RSA", "n": 5}, {"kty": "EC"},
                             {"kty": "oct", "k": "c2VjcmV0"}, [[[[[[[[{"kty": "RSA"}]]]]]]]]]}
        got, _ = keys.scan_text(json.dumps(document), "keys.json")
        self.assertEqual([g.rule_id for g in got], ["PQ212", "PQ212"])

    def test_names_cannot_break_the_terminal(self):
        self.assertNotIn("\x1b", keys.common_name(
            b"\x31\x0f\x30\x0d\x06\x03\x55\x04\x03\x0c\x06evil\x1b[", 0, 17))


class DebugPassTests(unittest.TestCase):
    """Regressions found in the v0.9 debug pass."""

    def test_ignore_comment_with_custom_rule_id(self):
        from cryptexpiry.scanner import _suppressed_ids
        # Used to fall back to "silence everything" because only PQ ids were understood.
        self.assertEqual(_suppressed_ids("x  # cryptexpiry:ignore=ACME-001 legacy"), {"ACME-001"})
        self.assertEqual(_suppressed_ids("# cryptexpiry:ignore=pq001, PQ007 why"),
                         {"PQ001", "PQ007"})
        self.assertEqual(_suppressed_ids("# cryptexpiry:ignore"), set())

    def test_binary_keys_with_key_extension(self):
        with tempfile.TemporaryDirectory() as root:
            items = private_keys()
            for name in ("rsa_pkcs1", "ec_pkcs8", "encrypted_pkcs8"):
                write(root, f"keys/{name}.key", base64.b64decode(items[name]["der_b64"]))
            write(root, "keys/signature.der", bytes.fromhex("3006020101020102"))
            write(root, "keys/license.key", "0123-4567-89AB-CDEF\n")
            got = sorted((os.path.basename(f.path), f.rule_id) for f in scan(root))
            self.assertEqual(got, [("ec_pkcs8.key", "PQ210"), ("encrypted_pkcs8.key", "PQ213"),
                                   ("rsa_pkcs1.key", "PQ210")])

    def test_pgp_private_key_block(self):
        text = (f"-----BEGIN PGP {PK} BLOCK-----\nVersion: Test\n\n" + "A" * 64
                + "\n" + "B" * 40 + f"\n=Ab3D\n-----END PGP {PK} BLOCK-----\n")
        got, consumed = keys.scan_text(text, "release/sign.asc")
        self.assertEqual([g.rule_id for g in got], ["PQ210"])
        self.assertEqual(consumed, set(range(1, 8)))

    def test_keystore_baseline_ignores_size(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "app.p12", os.urandom(100))
            first = scan(root)[0].match_key
            write(root, "app.p12", os.urandom(300))
            self.assertEqual(scan(root)[0].match_key, first)


if __name__ == "__main__":
    unittest.main()
