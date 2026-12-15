"""Batch 3 (v0.8): parameter-aware post-quantum rules and policy profiles."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from cryptexpiry import rules
from cryptexpiry.cli import main
from cryptexpiry.policies import POLICIES
from cryptexpiry.rules import CATEGORY_PLAIN, RULES, RULES_BY_ID, SEVERITIES

try:
    import cyclonedx.validation.json  # noqa: F401
    HAVE_CYCLONEDX = True
except ImportError:
    HAVE_CYCLONEDX = False

SAMPLE = ('kem = "ML-KEM-768"\nsig = "ML-DSA-87"\ngroups = "X25519MLKEM768"\n'
          'key = RSA.generate(3072)\nd = hashlib.sha256(x)\nsmall = "ML-KEM-512"\n')


def write(root, rel, text):
    full = os.path.join(root, rel)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8") as handle:
        handle.write(text)
    return full


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def findings(root, *args):
    _, out, _ = run(root, "-f", "json", "--min-severity", "info", *args)
    return {f["rule_id"]: f for f in json.loads(out)["findings"]}


class ParameterRuleTests(unittest.TestCase):
    CASES = {
        "ML-KEM-512": "PQ901", "MLKEM512": "PQ901", "Kyber512": "PQ901",
        "ML-KEM-768": "PQ902", "ml_kem_768": "PQ902", "Kyber768": "PQ902",
        "ML-KEM-1024": "PQ903", "Kyber-1024": "PQ903",
        "ML-DSA-44": "PQ904", "Dilithium2": "PQ904", "ML-DSA-65": "PQ905",
        "MLDSA87": "PQ906", "Dilithium5": "PQ906",
        "SLH-DSA-SHA2-128s": "PQ907", "SPHINCS+": "PQ907",
        "FN-DSA-512": "PQ908", "Falcon-1024": "PQ908",
        "XMSS-SHA2_10_256": "PQ909", "LMS_SHA256_M32_H10": "PQ909", "HSS_LMS": "PQ909",
        "X25519MLKEM768": "PQ910", "SecP256r1MLKEM768": "PQ910",
        "SecP384r1MLKEM1024": "PQ911", "X25519Kyber768Draft00": "PQ912",
        "hashlib.sha256": "PQ012", "ML-KEM": "PQ900", "liboqs": "PQ900", "kyber": "PQ900",
    }

    def ids(self, text):
        return {r.id for r in RULES if r.pattern.search(f"x = '{text}'")}

    def test_each_name_hits_exactly_one_rule(self):
        for text, expected in self.CASES.items():
            self.assertEqual(self.ids(text), {expected}, text)

    def test_ordinary_words_do_not_match(self):
        # ("dilithium" alone does match: CRYSTALS-Dilithium is the algorithm's name.)
        for text in ("Falcon web framework", "LMS course", "AES-256", "ML-KEMX", "XMSSX"):
            hits = {r for r in self.ids(text) if r.startswith("PQ9")}
            self.assertEqual(hits, set(), text)

    def test_cbom_levels_and_parameter_sets(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.py", SAMPLE)
            _, out, _ = run(root, "-f", "cbom", "--policy", "cnsa2")
        doc = json.loads(out)
        algo = {c["bom-ref"]: c["cryptoProperties"]["algorithmProperties"]
                for c in doc["components"]}
        self.assertEqual(algo["crypto/PQ902"], {"primitive": "kem",
                                                "parameterSetIdentifier": "768",
                                                "nistQuantumSecurityLevel": 3})
        self.assertEqual(algo["crypto/PQ906"]["nistQuantumSecurityLevel"], 5)
        self.assertEqual(doc["metadata"]["properties"],
                         [{"name": "cryptexpiry:policy", "value": "cnsa2"}])
        if HAVE_CYCLONEDX:
            from cyclonedx.schema import SchemaVersion
            from cyclonedx.validation.json import JsonStrictValidator
            self.assertIsNone(JsonStrictValidator(SchemaVersion.V1_6).validate_str(out))


class PolicyDataTests(unittest.TestCase):
    def test_every_entry_is_valid(self):
        for policy in POLICIES.values():
            self.assertTrue(policy.milestones and policy.sources and policy.as_of, policy.id)
            for rule_id, verdict in policy.rules.items():
                self.assertIn(rule_id, RULES_BY_ID, (policy.id, rule_id))
                self.assertIn(verdict.severity, (None,) + SEVERITIES, (policy.id, rule_id))
                self.assertTrue(verdict.category in (None, "policy"), (policy.id, rule_id))
                if verdict.category == "policy":
                    self.assertTrue(verdict.note and verdict.fix, (policy.id, rule_id))
        self.assertIn("policy", CATEGORY_PLAIN)


class PolicyBehaviourTests(unittest.TestCase):
    def test_nist_default(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.py", SAMPLE + 'f = "FN-DSA-512"\n')
            found = findings(root)
        self.assertEqual(found["PQ902"]["severity"], "info")
        self.assertEqual(found["PQ902"]["category"], "pq-ready")
        self.assertIn("NIST IR 8547", found["PQ001"]["policy_note"])
        self.assertEqual(found["PQ908"]["severity"], "low")
        self.assertIn("FIPS 206", found["PQ908"]["policy_note"])

    def test_cnsa2(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.py", SAMPLE)
            found = findings(root, "--policy", "cnsa2")
            code, text, _ = run(root, "--policy", "cnsa2", "--fail-on", "high", "--no-color")
        for rule_id in ("PQ901", "PQ902", "PQ910"):
            self.assertEqual((found[rule_id]["severity"], found[rule_id]["category"]),
                             ("high", "policy"), rule_id)
        self.assertIn("ML-KEM-1024", found["PQ902"]["fix"])
        self.assertEqual(found["PQ906"]["category"], "pq-ready")
        self.assertEqual(found["PQ012"]["severity"], "low")
        self.assertEqual(code, 1)
        flat = text.replace("\n", " ")
        self.assertIn("quantum-safe crypto that the selected policy doesn't accept", flat)
        self.assertIn("Policy: CNSA 2.0 (--policy cnsa2)", text)
        self.assertIn("Deadlines (CNSA 2.0)", text)
        self.assertNotIn("X25519 + ML-KEM-768", text)  # no advice the policy forbids

    def test_eu(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.py", SAMPLE)
            found = findings(root, "--policy", "eu")
        self.assertEqual((found["PQ901"]["severity"], found["PQ901"]["category"]),
                         ("medium", "policy"))
        self.assertEqual(found["PQ902"]["severity"], "info")
        self.assertIn("hybrid", found["PQ902"]["policy_note"])
        self.assertIn("BSI", found["PQ001"]["policy_note"])

    def test_config_policy_flag_and_override(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.py", SAMPLE)
            write(root, "cryptexpiry.toml", 'policy = "cnsa2"\n[rules]\nseverity = { PQ910 = "low" }\n')
            found = findings(root)
            self.assertEqual(found["PQ902"]["severity"], "high")       # from the policy
            self.assertEqual(found["PQ910"]["severity"], "low")        # config wins
            self.assertEqual(findings(root, "--policy", "nist")["PQ902"]["severity"], "info")
            write(root, "cryptexpiry.toml", 'policy = "fips"\n')
            code, _, err = run(root)
            self.assertEqual(code, 2)
            self.assertIn("'policy' must be one of", err)

    def test_policy_does_not_leak_into_the_next_run(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.py", SAMPLE)
            findings(root, "--policy", "cnsa2")
        original = next(r for r in rules.RULES if r.id == "PQ902")
        self.assertEqual(RULES_BY_ID["PQ902"], original)
        self.assertEqual(RULES_BY_ID["PQ001"].fix, next(r for r in rules.RULES
                                                       if r.id == "PQ001").fix)

    def test_list_policies_and_explain(self):
        _, out, _ = run("--list-policies", "--policy", "eu")
        for policy_id in POLICIES:
            self.assertIn(policy_id, out)
        self.assertIn("EU, BSI and ANSSI  (selected)", out)
        self.assertIn("NIST IR 8547", out)
        _, out, _ = run("--explain", "PQ902", "--policy", "cnsa2")
        self.assertIn("cnsa2  high · not allowed  (selected)", out)
        self.assertIn("nist   info", out)

    def test_markdown_html_sarif(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.py", SAMPLE)
            _, md, _ = run(root, "-f", "markdown", "--policy", "cnsa2")
            _, page, _ = run(root, "-f", "html", "--policy", "cnsa2")
            _, sarif, _ = run(root, "-f", "sarif", "--policy", "cnsa2")
            _, js, _ = run(root, "-f", "json", "--policy", "cnsa2")
        self.assertIn("## Deadlines (CNSA 2.0)", md)
        self.assertIn("CNSA 2.0 requires ML-KEM-1024.", md)
        self.assertIn("Not allowed by policy", page)
        self.assertIn("<h2>Deadlines (CNSA 2.0)</h2>", page)
        run_doc = json.loads(sarif)["runs"][0]
        self.assertEqual(run_doc["properties"], {"cryptexpiry-policy": "cnsa2"})
        self.assertTrue(any("CNSA 2.0 requires" in r["message"]["text"]
                            for r in run_doc["results"]))
        self.assertEqual(json.loads(js)["summary"]["policy"]["id"], "cnsa2")


if __name__ == "__main__":
    unittest.main()


class BugCheckRegressionTests(unittest.TestCase):
    """Bugs found in the batch 3 bug check."""

    def test_hybrid_spellings_count_once_as_hybrid(self):
        cases = {"X25519MLKEM768": "PQ910", "X25519-MLKEM768": "PQ910",
                 "x25519_mlkem768": "PQ910", "X25519_ML_KEM_768": "PQ910",
                 "SecP256r1-MLKEM768": "PQ910", "p256_mlkem768": "PQ910",
                 "SecP384r1_MLKEM1024": "PQ911", "X448-MLKEM1024": "PQ911",
                 "p384_mlkem1024": "PQ911"}
        for text, expected in cases.items():
            hits = {r.id for r in RULES if r.pattern.search(f"g = '{text}'")}
            self.assertEqual(hits, {expected}, text)
        separate = {r.id for r in RULES if r.pattern.search("x25519 + ML-KEM-768")}
        self.assertEqual(separate, {"PQ004", "PQ902"})

    def test_stricter_policy_is_not_hidden_by_an_older_baseline(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.py", 'kem = "ML-KEM-768"\nkey = RSA.generate(3072)\n')
            baseline_file = os.path.join(root, "b.json")
            run(root, "--write-baseline", baseline_file)  # written under nist
            code, out, _ = run(root, "--baseline", baseline_file, "--policy", "cnsa2",
                               "--fail-on", "high", "-f", "json")
            self.assertEqual(code, 1)
            data = json.loads(out)
            self.assertEqual([f["rule_id"] for f in data["findings"]], ["PQ902"])
            self.assertEqual(data["summary"]["baseline"]["escalated"], 1)
            self.assertEqual(data["summary"]["baseline"]["known"], 1)
            code, _, _ = run(root, "--baseline", baseline_file, "--fail-on", "high")
            self.assertEqual(code, 0)  # same policy as the baseline: nothing new

    def test_baselines_without_severities_still_work(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.py", 'kem = "ML-KEM-768"\n')
            baseline_file = os.path.join(root, "b.json")
            run(root, "--write-baseline", baseline_file)
            with open(baseline_file) as handle:
                doc = json.load(handle)
            for entry in doc["findings"].values():
                del entry["severity"]  # as written by cryptexpiry 0.7
            with open(baseline_file, "w") as handle:
                json.dump(doc, handle)
            code, out, _ = run(root, "--baseline", baseline_file, "--policy", "cnsa2",
                               "-f", "json")
            self.assertEqual((code, json.loads(out)["findings"]), (0, []))
