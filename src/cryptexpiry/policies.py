"""Policy profiles: the same scan, graded against different rulebooks.

    nist    NIST FIPS 203/204/205 and NIST IR 8547 (final, October 2026). Default.
    cnsa2   NSA CNSA 2.0, for US national security systems. Strictest sizes.
    eu      EU coordinated roadmap with BSI (Germany) and ANSSI (France) guidance:
            hybrid deployment, security category 3 or higher.

A policy is plain data. For each rule it may set:
    severity   how serious a hit is under this rulebook
    category   "policy" marks quantum-safe crypto this rulebook doesn't accept
    note       one sentence shown under the finding, naming the rule it comes from
    fix        what to do instead, when the rulebook's answer differs from the default
Rules a policy doesn't mention keep their normal severity and get no note.

Rulebooks change. When one does, update its entry here and the date in `as_of`;
the tests check that every policy only mentions rules that exist.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

QUANTUM_BROKEN = ("PQ001", "PQ002", "PQ003", "PQ004", "PQ005", "PQ010", "PQ101",
                  "PQ201", "PQ202", "PQ212", "PQ302")


@dataclass(frozen=True)
class Verdict:
    severity: Optional[str] = None
    category: Optional[str] = None
    note: str = ""
    fix: str = ""


@dataclass(frozen=True)
class Policy:
    id: str
    name: str
    summary: str
    as_of: str
    milestones: Tuple[str, ...]
    sources: Tuple[str, ...]
    rules: Dict[str, Verdict] = field(default_factory=dict)

    def severities(self) -> Dict[str, str]:
        return {rid: v.severity for rid, v in self.rules.items() if v.severity}

    def fixes(self) -> Dict[str, str]:
        return {rid: v.fix for rid, v in self.rules.items() if v.fix}

    def categories(self) -> Dict[str, str]:
        return {rid: v.category for rid, v in self.rules.items() if v.category}

    def note(self, rule_id: str) -> str:
        verdict = self.rules.get(rule_id)
        return verdict.note if verdict else ""


def _for_all(rule_ids, verdict: Verdict) -> Dict[str, Verdict]:
    return {rid: verdict for rid in rule_ids}


NOT_ALLOWED = "policy"

_CNSA_KEM_FIX = ("Move to ML-KEM-1024 (FIPS 203), on its own or in the hybrid "
                 "SecP384r1MLKEM1024.")
_CNSA_SIG_FIX = ("Move to ML-DSA-87 (FIPS 204); for firmware and software signing, LMS or "
                 "XMSS are allowed too.")
_CNSA_FIX = ("Key exchange / encryption: ML-KEM-1024 (FIPS 203). Signatures: ML-DSA-87 "
             "(FIPS 204), or LMS / XMSS for firmware and software signing.")
_EU_FIX = ("Key exchange: ML-KEM-768 or ML-KEM-1024 combined with a classical one (for "
           "example X25519MLKEM768). Signatures: ML-DSA-65 or ML-DSA-87 alongside a "
           "classical signature.")

NIST = Policy(
    id="nist",
    name="NIST",
    summary="NIST post-quantum standards (FIPS 203, 204, 205) and the NIST IR 8547 "
            "transition schedule.",
    as_of="2026-12",
    milestones=(
        "After 2030: RSA, ECDSA, ECDH, EdDSA and Diffie-Hellman are deprecated at "
        "every key size (NIST IR 8547, final since October 2026).",
        "After 2035: they are disallowed. Decrypting or verifying old data stays "
        "allowed as \"legacy use\".",
    ),
    sources=("NIST IR 8547, Transition to Post-Quantum Cryptography Standards (final, "
             "27 October 2026)", "FIPS 203, FIPS 204, FIPS 205 (August 2024)"),
    rules={
        **_for_all(QUANTUM_BROKEN, Verdict(
            note="NIST IR 8547: deprecated after 2030, disallowed after 2035.")),
        "PQ908": Verdict(severity="low",
                         note="NIST: FIPS 206 (FN-DSA) isn't final yet; keep it in testing."),
        "PQ912": Verdict(note="Pre-standard draft: switch to X25519MLKEM768."),
    },
)

CNSA2 = Policy(
    id="cnsa2",
    name="CNSA 2.0",
    summary="NSA's Commercial National Security Algorithm Suite 2.0 for US national "
            "security systems: ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512, and "
            "LMS/XMSS for firmware and software signing.",
    as_of="2026-12",
    milestones=(
        "Use only ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384 or SHA-512; LMS or XMSS "
        "only for signing firmware and software.",
        "Exclusive use is required from 2030 to 2033 depending on the product type; all "
        "national security systems quantum-resistant by 2035.",
    ),
    sources=("NSA, CNSA 2.0 algorithms and FAQ", "NSA, quantum computing and "
             "post-quantum FAQ / CNSSP 15 transition timeline"),
    rules={
        **_for_all(QUANTUM_BROKEN, Verdict(
            note="CNSA 2.0: replace with ML-KEM-1024 or ML-DSA-87.",
            fix=_CNSA_FIX)),
        "PQ006": Verdict(severity="high", note="CNSA 2.0 requires AES-256.",
                         fix="Use AES-256 (for example AES-256-GCM)."),
        "PQ012": Verdict(severity="low", category=NOT_ALLOWED,
                         note="CNSA 2.0 requires SHA-384 or SHA-512.",
                         fix="Use SHA-384 or SHA-512."),
        "PQ901": Verdict(severity="high", category=NOT_ALLOWED,
                         note="CNSA 2.0 requires ML-KEM-1024.", fix=_CNSA_KEM_FIX),
        "PQ902": Verdict(severity="high", category=NOT_ALLOWED,
                         note="CNSA 2.0 requires ML-KEM-1024.", fix=_CNSA_KEM_FIX),
        "PQ903": Verdict(note="CNSA 2.0 algorithm."),
        "PQ904": Verdict(severity="high", category=NOT_ALLOWED,
                         note="CNSA 2.0 requires ML-DSA-87.", fix=_CNSA_SIG_FIX),
        "PQ905": Verdict(severity="high", category=NOT_ALLOWED,
                         note="CNSA 2.0 requires ML-DSA-87.", fix=_CNSA_SIG_FIX),
        "PQ906": Verdict(note="CNSA 2.0 algorithm."),
        "PQ907": Verdict(severity="high", category=NOT_ALLOWED,
                         note="SLH-DSA is not part of CNSA 2.0: use ML-DSA-87, or LMS/XMSS "
                              "for firmware signing.", fix=_CNSA_SIG_FIX),
        "PQ908": Verdict(severity="high", category=NOT_ALLOWED,
                         note="FN-DSA is not part of CNSA 2.0: use ML-DSA-87.",
                         fix=_CNSA_SIG_FIX),
        "PQ909": Verdict(note="CNSA 2.0 allows LMS and XMSS for firmware and software "
                              "signing; the multi-tree variants HSS and XMSS^MT are not "
                              "allowed."),
        "PQ910": Verdict(severity="high", category=NOT_ALLOWED,
                         note="CNSA 2.0 requires ML-KEM-1024, not ML-KEM-768.",
                         fix=_CNSA_KEM_FIX),
        "PQ911": Verdict(note="Uses ML-KEM-1024 as CNSA 2.0 requires."),
        "PQ912": Verdict(severity="high", note="Pre-standard draft: not allowed.",
                         fix=_CNSA_KEM_FIX),
        "PQ900": Verdict(severity="low",
                         note="Check the parameter set: CNSA 2.0 accepts only ML-KEM-1024 "
                              "and ML-DSA-87."),
        "PQ190": Verdict(note="Check that it is used with ML-KEM-1024 and ML-DSA-87."),
    },
)

EU = Policy(
    id="eu",
    name="EU, BSI and ANSSI",
    summary="EU coordinated post-quantum roadmap with German (BSI TR-02102) and French "
            "(ANSSI) guidance: post-quantum algorithms combined with classical ones "
            "(hybrid), at NIST security category 3 or higher.",
    as_of="2026-12",
    milestones=(
        "EU roadmap: cryptographic inventory by the end of 2026, high-risk systems "
        "migrated by 2030, everything else by 2035.",
        "BSI TR-02102-1 (2026-01): classical-only key agreement no longer recommended "
        "after 2031 (after 2030 for the most sensitive uses); run post-quantum algorithms "
        "as hybrids together with a classical one.",
    ),
    sources=("NIS Cooperation Group, coordinated implementation roadmap for the "
             "transition to post-quantum cryptography (June 2025)",
             "BSI TR-02102-1, version 2026-01", "ANSSI position papers on post-quantum "
             "cryptography"),
    rules={
        **_for_all(QUANTUM_BROKEN, Verdict(
            note="BSI: no longer recommended on its own after 2031 (2030 for the most "
                 "sensitive uses).", fix=_EU_FIX)),
        "PQ901": Verdict(severity="medium", category=NOT_ALLOWED,
                         note="BSI and ANSSI recommend ML-KEM-768 or ML-KEM-1024.",
                         fix="Move to ML-KEM-768 or ML-KEM-1024, combined with a classical "
                             "key exchange (X25519MLKEM768 or SecP384r1MLKEM1024)."),
        "PQ902": Verdict(note="Recommended size; BSI and ANSSI want it combined with a "
                              "classical key exchange (hybrid)."),
        "PQ903": Verdict(note="Recommended size; BSI and ANSSI want it combined with a "
                              "classical key exchange (hybrid)."),
        "PQ904": Verdict(severity="medium", category=NOT_ALLOWED,
                         note="BSI recommends ML-DSA-65 or ML-DSA-87.",
                         fix="Move to ML-DSA-65 or ML-DSA-87, combined with a classical "
                             "signature."),
        "PQ905": Verdict(note="Recommended size; use it as a hybrid with a classical "
                              "signature."),
        "PQ906": Verdict(note="Recommended size; use it as a hybrid with a classical "
                              "signature."),
        "PQ907": Verdict(note="BSI: use the 192- or 256-bit parameter sets, as a hybrid."),
        "PQ908": Verdict(severity="low",
                         note="Not recommended yet: FIPS 206 (FN-DSA) isn't final."),
        "PQ909": Verdict(note="Recommended for specific uses such as firmware signing "
                              "(BSI); ANSSI no longer recommends LMS/XMSS."),
        "PQ910": Verdict(note="Hybrid, as BSI and ANSSI recommend."),
        "PQ911": Verdict(note="Hybrid, as BSI and ANSSI recommend."),
        "PQ912": Verdict(note="Pre-standard draft: switch to X25519MLKEM768."),
        "PQ900": Verdict(severity="low",
                         note="Check the parameter set: BSI and ANSSI want security "
                              "category 3 or 5 (ML-KEM-768/1024, ML-DSA-65/87), as a "
                              "hybrid."),
    },
)

POLICIES: Dict[str, Policy] = {p.id: p for p in (NIST, CNSA2, EU)}
DEFAULT_POLICY = "nist"


def get_policy(policy_id: str) -> Policy:
    return POLICIES[policy_id]


def describe(policy: Policy) -> List[str]:
    """Lines for --list-policies."""
    lines = [f"{policy.id:<7} {policy.name}", f"        {policy.summary}"]
    for milestone in policy.milestones:
        lines.append(f"        - {milestone}")
    lines.append(f"        Sources: {'; '.join(policy.sources)} (as of {policy.as_of})")
    return lines
