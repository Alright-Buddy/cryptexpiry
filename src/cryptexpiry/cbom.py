"""CycloneDX 1.6 CBOM (cryptographic bill of materials) output for cryptexpiry.

A CBOM is an inventory: one component per kind of cryptography found in code
(a "cryptographic-asset") and one per crypto library found in a dependency
manifest (a "library" with a package URL), each with every place it occurs
listed as evidence. Unlike the other reports it always
includes post-quantum primitives, because "what we already migrated" belongs
in an inventory too.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional

from . import __version__
from .deps import normalize, purl
from .packages import classify
from .rules import RULES_BY_ID
from .scanner import Finding

# rule id -> how the asset is described in CycloneDX terms.
# nistQuantumSecurityLevel: 0 = broken by a quantum computer, 1 = AES-128 class.
_ASSETS: Dict[str, Dict[str, object]] = {
    "PQ001": {"name": "RSA", "asset": "algorithm", "primitive": "pke", "level": 0},
    "PQ002": {"name": "ECC (ECDSA / ECDH)", "asset": "algorithm", "primitive": "other", "level": 0},
    "PQ003": {"name": "EdDSA", "asset": "algorithm", "primitive": "signature", "level": 0},
    "PQ004": {"name": "X25519 / X448", "asset": "algorithm", "primitive": "key-agree", "level": 0},
    "PQ005": {"name": "DH / DSA", "asset": "algorithm", "primitive": "other", "level": 0},
    "PQ006": {"name": "AES-128", "asset": "algorithm", "primitive": "block-cipher", "level": 1},
    "PQ007": {"name": "MD5 / SHA-1", "asset": "algorithm", "primitive": "hash", "level": 0},
    "PQ008": {"name": "DES / 3DES / RC4", "asset": "algorithm", "primitive": "block-cipher", "level": 0},
    "PQ009": {"name": "Legacy SSL / TLS", "asset": "protocol", "protocol": "tls"},
    "PQ010": {"name": "secp256k1", "asset": "algorithm", "primitive": "signature", "level": 0},
    "PQ011": {"name": "Godot TLS / DTLS", "asset": "protocol", "protocol": "tls"},
    "PQ012": {"name": "SHA-256", "asset": "algorithm", "primitive": "hash", "param": "256"},
    "PQ301": {"name": "RSA / DSA / DH under 2048 bits", "asset": "algorithm", "primitive": "pke",
              "level": 0},
    "PQ302": {"name": "RSA (Godot Crypto)", "asset": "algorithm", "primitive": "pke", "level": 0},
    "PQ303": {"name": "Block cipher in ECB mode", "asset": "algorithm",
              "primitive": "block-cipher", "mode": "ecb"},
    # Post-quantum: NIST security categories 1-5 from FIPS 203/204.
    "PQ901": {"name": "ML-KEM-512", "asset": "algorithm", "primitive": "kem", "level": 1, "param": "512"},
    "PQ902": {"name": "ML-KEM-768", "asset": "algorithm", "primitive": "kem", "level": 3, "param": "768"},
    "PQ903": {"name": "ML-KEM-1024", "asset": "algorithm", "primitive": "kem", "level": 5, "param": "1024"},
    "PQ904": {"name": "ML-DSA-44", "asset": "algorithm", "primitive": "signature", "level": 2, "param": "44"},
    "PQ905": {"name": "ML-DSA-65", "asset": "algorithm", "primitive": "signature", "level": 3, "param": "65"},
    "PQ906": {"name": "ML-DSA-87", "asset": "algorithm", "primitive": "signature", "level": 5, "param": "87"},
    "PQ907": {"name": "SLH-DSA", "asset": "algorithm", "primitive": "signature"},
    "PQ908": {"name": "FN-DSA", "asset": "algorithm", "primitive": "signature"},
    "PQ909": {"name": "LMS / XMSS", "asset": "algorithm", "primitive": "signature"},
    "PQ910": {"name": "Hybrid ECDH + ML-KEM-768", "asset": "algorithm", "primitive": "combiner", "level": 3, "param": "768"},
    "PQ911": {"name": "Hybrid ECDH + ML-KEM-1024", "asset": "algorithm", "primitive": "combiner", "level": 5, "param": "1024"},
    "PQ912": {"name": "X25519Kyber768Draft00", "asset": "algorithm", "primitive": "combiner"},
    "PQ900": {"name": "Post-quantum algorithm", "asset": "algorithm", "primitive": "other"},
}


def _crypto_properties(info: Dict[str, object]) -> Dict[str, object]:
    if info["asset"] == "protocol":
        return {"assetType": "protocol",
                "protocolProperties": {"type": info["protocol"]}}
    algo: Dict[str, object] = {"primitive": info["primitive"]}
    if "param" in info:
        algo["parameterSetIdentifier"] = info["param"]
    if "level" in info:
        algo["nistQuantumSecurityLevel"] = info["level"]
    if "mode" in info:
        algo["mode"] = info["mode"]
    return {"assetType": "algorithm", "algorithmProperties": algo}


def _occurrences(hits: List[Finding]) -> Dict[str, object]:
    return {"occurrences": [
        {"location": f.path.replace("\\", "/"), "line": f.line,
         "offset": f.column, "additionalContext": f.snippet}
        for f in sorted(hits, key=lambda f: (f.path, f.line))
    ]}


def _properties(rule_id: str, detection: str, note: str = "") -> List[Dict[str, str]]:
    rule = RULES_BY_ID[rule_id]
    return [
        {"name": "cryptexpiry:rule", "value": rule_id},
        {"name": "cryptexpiry:severity", "value": rule.severity},
        {"name": "cryptexpiry:category", "value": rule.category},
        {"name": "cryptexpiry:fix", "value": rule.fix},
        {"name": "cryptexpiry:detection", "value": detection},
    ] + ([{"name": "cryptexpiry:policy-note", "value": note}] if note else [])


_KEY_MATERIAL_TYPE = {"private-key": "private-key", "encrypted-private-key": "private-key",
                      "public-key": "public-key", "certificate-request": "public-key",
                      "keystore": "other"}


def _key_component(identity: str, hits: List[Finding]) -> Dict[str, object]:
    first = hits[0]
    d = first.details
    kind = str(d.get("kind", "key"))
    algorithm = str(d.get("algorithm", "unknown"))
    properties = [{"name": "cryptexpiry:rule", "value": rule_id}
                  for rule_id in sorted({h.rule_id for h in hits})]
    properties += [{"name": "cryptexpiry:detection", "value": "key-file"},
                   {"name": "cryptexpiry:key-algorithm", "value": algorithm}]
    if d.get("signature_algorithm"):
        properties.append({"name": "cryptexpiry:signature-algorithm",
                           "value": str(d["signature_algorithm"])})
    if first.policy_note:
        properties.append({"name": "cryptexpiry:policy-note", "value": first.policy_note})
    ref = f"{'cert' if kind == 'certificate' else 'key'}/{identity[:24]}"
    if kind == "certificate":
        cert: Dict[str, object] = {"subjectName": str(d.get("subject", "")),
                                   "issuerName": str(d.get("issuer", "")),
                                   "certificateFormat": "X.509"}
        for ours, theirs in (("not_before", "notValidBefore"), ("not_after", "notValidAfter")):
            if d.get(ours):
                cert[theirs] = d[ours]
        crypto = {"assetType": "certificate", "certificateProperties": cert}
        name = f"Certificate {d.get('subject') or '(no name)'}"
    else:
        material: Dict[str, object] = {"type": _KEY_MATERIAL_TYPE.get(kind, "unknown")}
        if isinstance(d.get("size"), int):
            material["size"] = d["size"]
        crypto = {"assetType": "related-crypto-material",
                  "relatedCryptoMaterialProperties": material}
        name = f"{algorithm} {kind.replace('-', ' ')}"
    return {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
            "cryptoProperties": crypto, "evidence": _occurrences(hits),
            "properties": properties}


def build_cbom(findings: List[Finding], policy=None,
               project: Optional[str] = None) -> Dict[str, object]:
    by_rule: Dict[str, List[Finding]] = {}
    by_package: Dict[str, List[Finding]] = {}
    by_object: Dict[str, List[Finding]] = {}
    for finding in findings:
        if finding.context != "code":
            continue  # a mention in a comment or a README isn't crypto in use
        if finding.source == "key":  # one certificate or key, possibly found twice
            identity = str(finding.details.get("sha256") or
                           f"{finding.path}:{finding.line}:{finding.rule_id}")
            by_object.setdefault(identity, []).append(finding)
        elif finding.ecosystem:  # from a manifest or a lock file
            ref = purl(finding.ecosystem, finding.package, finding.version,
                       str(finding.details.get("distro", "")))
            by_package.setdefault(ref, []).append(finding)
        else:
            by_rule.setdefault(finding.rule_id, []).append(finding)

    components = []

    # Algorithms and protocols seen in code: one component per rule.
    for rule_id in sorted(by_rule):
        rule = RULES_BY_ID[rule_id]
        info = _ASSETS.get(rule_id, {"name": rule.title, "asset": "algorithm",
                                     "primitive": "unknown"})
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto/{rule_id}",
            "name": info["name"],
            "cryptoProperties": _crypto_properties(info),
            "evidence": _occurrences(by_rule[rule_id]),
            "properties": _properties(rule_id, "pattern-match", by_rule[rule_id][0].policy_note),
        })

    # Certificates and keys stored in files: one component per object.
    for identity in sorted(by_object):
        components.append(_key_component(identity, by_object[identity]))

    # Crypto libraries: one component per package (and version, from lock files).
    for package_url in sorted(by_package):
        hits = by_package[package_url]
        first = hits[0]
        detection = "lock-file" if first.source == "lockfile" else "dependency-manifest"
        properties = _properties(first.rule_id, detection, first.policy_note)
        known = classify(first.ecosystem, first.package)
        if known:
            properties.append({"name": "cryptexpiry:provides", "value": known[1]})
        if first.source == "lockfile":
            properties.append({"name": "cryptexpiry:scope",
                               "value": "indirect" if first.indirect else "direct"})
        component = {
            "type": "library",
            "bom-ref": package_url,
            "name": first.package,
            "purl": package_url,
            "evidence": _occurrences(hits),
            "properties": properties,
        }
        if first.version:
            component["version"] = first.version
        if all(f.dev for f in hits):
            # CycloneDX: "excluded" = used for tests or tooling, not part of what runs
            component["scope"] = "excluded"
        components.append(component)

    # Who pulls in whom: the packages on each chain become components too, and
    # the links go into CycloneDX's standard "dependencies" section.
    known_refs = {c["bom-ref"] for c in components}
    links: Dict[str, set] = {}
    for f in findings:
        if f.source != "lockfile" or len(f.chain) < 2:
            continue
        refs = [purl(f.ecosystem, name, version)
                for name, version in zip(f.chain, f.chain_versions)]
        for name, version, ref in zip(f.chain, f.chain_versions, refs):
            if ref not in known_refs:
                known_refs.add(ref)
                intermediate = {
                    "type": "library", "bom-ref": ref,
                    "name": normalize(f.ecosystem, name), "purl": ref,
                    "properties": [{"name": "cryptexpiry:role", "value": "pulls in a crypto library"}],
                }
                if version:
                    intermediate["version"] = version
                components.append(intermediate)
        for parent, child in zip(refs, refs[1:]):
            links.setdefault(parent, set()).add(child)

    document: Dict[str, object] = {}
    if links:
        document["dependencies"] = [{"ref": ref, "dependsOn": sorted(children)}
                                    for ref, children in sorted(links.items())]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [
                {"type": "application", "name": "cryptexpiry", "version": __version__}
            ]},
            # What this inventory describes: cryptexpiry merge labels it by this name.
            **({"component": {"type": "application", "name": project, "bom-ref": "project"}}
               if project else {}),
            **({"properties": [{"name": "cryptexpiry:policy", "value": policy.id}]}
               if policy else {}),
        },
        "components": components,
        **document,
    }


def render_cbom(findings: List[Finding], policy=None, project: Optional[str] = None) -> str:
    return json.dumps(build_cbom(findings, policy, project), indent=2) + "\n"
