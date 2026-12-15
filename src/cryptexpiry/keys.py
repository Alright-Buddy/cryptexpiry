"""Keys and certificates stored in a repository.

What is found, and where:
    PEM blocks (-----BEGIN ...-----)  in any text file: certificates, certificate
                                      requests, public and private keys
    DER files                         .der .cer .crt (binary certificates or keys)
    SSH keys                          "ssh-ed25519 AAAA..." lines (*.pub,
                                      authorized_keys, known_hosts, configs) and
                                      OpenSSH private keys
    JSON Web Keys                     {"kty": ...} objects in .json / .jwk / .jwks files
    Keystores                         .p12 .pfx .jks .jceks .keystore .bks (encrypted
                                      containers: noted, not opened)

Everything is read with a small, strict DER decoder below (no dependencies):
every length is checked against the data, so a corrupt or hostile file is
reported as "not a key" instead of crashing the scan.

Key material never leaves this module: findings carry descriptions (algorithm,
size, names, dates) and a SHA-256 of the encoded object, never the key itself.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Tuple

# ---------------------------------------------------------------- the clock

def today() -> datetime:
    """Now, in UTC. A function so tests can pin the date."""
    return datetime.now(timezone.utc)


# Quantum-breakable algorithms are deprecated after 2030 (NIST IR 8547), so a
# certificate still valid on 1 January 2031 outlives that date.
DEPRECATION = datetime(2031, 1, 1, tzinfo=timezone.utc)

# ---------------------------------------------------------------- DER decoding

class DerError(ValueError):
    pass


def tlv(data: bytes, pos: int, end: Optional[int] = None) -> Tuple[int, int, int]:
    """(tag, value start, value end) of the element at `pos`. Definite lengths only."""
    end = len(data) if end is None else end
    if pos + 2 > end:
        raise DerError("truncated")
    tag = data[pos]
    if tag & 0x1F == 0x1F:
        raise DerError("multi-byte tags are not used in keys")
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or pos + count > end:
            raise DerError("bad length")
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    if pos + length > end:
        raise DerError("length past the end")
    return tag, pos, pos + length


def children(data: bytes, start: int, end: int) -> List[Tuple[int, int, int]]:
    items = []
    pos = start
    while pos < end:
        tag, vstart, vend = tlv(data, pos, end)
        items.append((tag, vstart, vend))
        pos = vend
        if len(items) > 10000:
            raise DerError("too many elements")
    return items


def expect(item: Tuple[int, int, int], tag: int) -> Tuple[int, int, int]:
    if item[0] != tag:
        raise DerError(f"expected tag {tag:#x}, found {item[0]:#x}")
    return item


def oid(data: bytes, start: int, end: int) -> str:
    raw = data[start:end]
    if not raw or len(raw) > 64:
        raise DerError("bad OID")
    parts: List[int] = []
    value = 0
    for byte in raw:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    if value:
        raise DerError("unterminated OID")
    first = parts[0]
    head = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    return ".".join(str(p) for p in head + parts[1:])


def integer_bits(data: bytes, start: int, end: int) -> int:
    return int.from_bytes(data[start:end], "big").bit_length()


def der_time(data: bytes, tag: int, start: int, end: int) -> datetime:
    text = data[start:end].decode("ascii", "strict")
    if tag == 0x17:  # UTCTime YYMMDDHHMM[SS]Z
        match = re.fullmatch(r"(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z", text)
        if not match:
            raise DerError("bad UTCTime")
        year = int(match.group(1))
        year += 2000 if year < 50 else 1900
        rest = match.groups()[1:]
    elif tag == 0x18:  # GeneralizedTime YYYYMMDDHHMMSS[.fff]Z
        match = re.fullmatch(r"(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.\d+)?Z", text)
        if not match:
            raise DerError("bad GeneralizedTime")
        year = int(match.group(1))
        rest = match.groups()[1:]
    else:
        raise DerError("not a time")
    month, day, hour, minute = (int(x) for x in rest[:4])
    second = int(rest[4]) if rest[4] else 0
    return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)


_STRING_TAGS = {0x0C: "utf-8", 0x13: "ascii", 0x16: "ascii", 0x14: "latin-1",
                0x1E: "utf-16-be", 0x1A: "ascii"}


def common_name(data: bytes, start: int, end: int) -> str:
    """CN of an X.509 Name, or its first attribute, or ""."""
    first = ""
    for _, set_start, set_end in children(data, start, end):
        for _, seq_start, seq_end in children(data, set_start, set_end):
            parts = children(data, seq_start, seq_end)
            if len(parts) != 2 or parts[0][0] != 0x06:
                continue
            kind = oid(data, parts[0][1], parts[0][2])
            encoding = _STRING_TAGS.get(parts[1][0])
            if not encoding:
                continue
            value = data[parts[1][1]:parts[1][2]].decode(encoding, "replace")
            value = re.sub(r"[\x00-\x1f\x7f]", "?", value)[:120]  # nothing that breaks a terminal
            if kind == "2.5.4.3":
                return value
            first = first or value
    return first


# ---------------------------------------------------------------- algorithms

@dataclass
class KeyInfo:
    algorithm: str              # display name, e.g. "RSA-2048", "ECDSA P-256", "ML-DSA-65"
    family: str                 # rsa, ec, eddsa, xdh, dsa, ml-dsa, ml-kem, slh-dsa, unknown
    size: Optional[int] = None  # bits, when meaningful
    oid: str = ""
    pq_rule: Optional[str] = None   # PQ901..PQ907 for post-quantum algorithms

    @property
    def quantum_broken(self) -> bool:
        return self.family in ("rsa", "ec", "eddsa", "xdh", "dsa")

    @property
    def weak(self) -> bool:
        """Weak today, quantum computer or not: short RSA, any DSA, small curves."""
        if self.family == "rsa":
            return bool(self.size) and self.size < 2048
        if self.family == "dsa":
            return True
        return self.family == "ec" and self.algorithm in ("ECDSA P-192", "ECDSA P-224")


_CURVES = {
    "1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521",
    "1.3.132.0.10": "secp256k1", "1.2.840.10045.3.1.1": "P-192", "1.3.132.0.33": "P-224",
    "1.3.36.3.3.2.8.1.1.7": "brainpoolP256r1", "1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1",
    "1.3.36.3.3.2.8.1.1.13": "brainpoolP512r1",
}
_FIXED_KEYS = {  # oid -> (display, family, pq rule)
    "1.3.101.112": ("Ed25519", "eddsa", None), "1.3.101.113": ("Ed448", "eddsa", None),
    "1.3.101.110": ("X25519", "xdh", None), "1.3.101.111": ("X448", "xdh", None),
    "2.16.840.1.101.3.4.3.17": ("ML-DSA-44", "ml-dsa", "PQ904"),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA-65", "ml-dsa", "PQ905"),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA-87", "ml-dsa", "PQ906"),
    "2.16.840.1.101.3.4.4.1": ("ML-KEM-512", "ml-kem", "PQ901"),
    "2.16.840.1.101.3.4.4.2": ("ML-KEM-768", "ml-kem", "PQ902"),
    "2.16.840.1.101.3.4.4.3": ("ML-KEM-1024", "ml-kem", "PQ903"),
}
for _n, _name in enumerate(("SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s",
                            "SHA2-256f", "SHAKE-128s", "SHAKE-128f", "SHAKE-192s",
                            "SHAKE-192f", "SHAKE-256s", "SHAKE-256f")):
    _FIXED_KEYS[f"2.16.840.1.101.3.4.3.{20 + _n}"] = (f"SLH-DSA-{_name}", "slh-dsa", "PQ907")

RSA_OIDS = {"1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10", "1.2.840.113549.1.1.7"}
EC_OID = "1.2.840.10045.2.1"
DSA_OID = "1.2.840.10040.4.1"

# Signature algorithms of certificates, with whether their hash is broken.
SIGNATURES = {
    "1.2.840.113549.1.1.2": ("MD2 with RSA", True), "1.2.840.113549.1.1.4": ("MD5 with RSA", True),
    "1.2.840.113549.1.1.5": ("SHA-1 with RSA", True), "1.2.840.113549.1.1.14": ("SHA-224 with RSA", False),
    "1.2.840.113549.1.1.11": ("SHA-256 with RSA", False), "1.2.840.113549.1.1.12": ("SHA-384 with RSA", False),
    "1.2.840.113549.1.1.13": ("SHA-512 with RSA", False), "1.2.840.113549.1.1.10": ("RSASSA-PSS", False),
    "1.2.840.10045.4.1": ("ECDSA with SHA-1", True), "1.2.840.10045.4.3.1": ("ECDSA with SHA-224", False),
    "1.2.840.10045.4.3.2": ("ECDSA with SHA-256", False), "1.2.840.10045.4.3.3": ("ECDSA with SHA-384", False),
    "1.2.840.10045.4.3.4": ("ECDSA with SHA-512", False), "1.2.840.10040.4.3": ("DSA with SHA-1", True),
    "2.16.840.1.101.3.4.3.2": ("DSA with SHA-256", False),
    "1.3.101.112": ("Ed25519", False), "1.3.101.113": ("Ed448", False),
}
for _oid, (_display, _family, _rule) in _FIXED_KEYS.items():
    if _family in ("ml-dsa", "slh-dsa"):
        SIGNATURES[_oid] = (_display, False)


def algorithm_identifier(data: bytes, start: int, end: int) -> Tuple[str, Optional[Tuple[int, int, int]]]:
    parts = children(data, start, end)
    if not parts:
        raise DerError("empty AlgorithmIdentifier")
    expect(parts[0], 0x06)
    return oid(data, parts[0][1], parts[0][2]), (parts[1] if len(parts) > 1 else None)


def key_from_algorithm(data: bytes, alg_oid: str, params, payload: Optional[Tuple[int, int]]) -> KeyInfo:
    """KeyInfo from an algorithm OID, its parameters, and (for RSA) the key bytes
    holding the modulus: an RSAPublicKey or RSAPrivateKey structure."""
    if alg_oid in RSA_OIDS:
        size = None
        if payload:
            fields = children(data, *expect(tlv(data, payload[0], payload[1]), 0x30)[1:])
            # RSAPublicKey: n, e.   RSAPrivateKey: version, n, e, ...
            modulus = fields[1] if len(fields) > 2 and fields[0][2] - fields[0][1] == 1 else fields[0]
            size = integer_bits(data, modulus[1], modulus[2])
        return KeyInfo(f"RSA-{size}" if size else "RSA", "rsa", size, alg_oid)
    if alg_oid == EC_OID:
        curve = "unknown curve"
        if params and params[0] == 0x06:
            curve_oid = oid(data, params[1], params[2])
            curve = _CURVES.get(curve_oid, curve_oid)
        display = "secp256k1" if curve == "secp256k1" else f"ECDSA {curve}"
        return KeyInfo(display, "ec", None, alg_oid)
    if alg_oid == DSA_OID:
        size = None
        if params and params[0] == 0x30:
            dsa_params = children(data, params[1], params[2])
            if dsa_params:
                size = integer_bits(data, dsa_params[0][1], dsa_params[0][2])
        return KeyInfo(f"DSA-{size}" if size else "DSA", "dsa", size, alg_oid)
    if alg_oid in _FIXED_KEYS:
        display, family, rule = _FIXED_KEYS[alg_oid]
        return KeyInfo(display, family, None, alg_oid, rule)
    return KeyInfo(f"unknown algorithm {alg_oid}", "unknown", None, alg_oid)


def parse_spki(data: bytes, start: int, end: int) -> KeyInfo:
    """SubjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier, BIT STRING key }."""
    parts = children(data, start, end)
    alg_oid, params = algorithm_identifier(data, *expect(parts[0], 0x30)[1:])
    bits = expect(parts[1], 0x03)
    return key_from_algorithm(data, alg_oid, params, (bits[1] + 1, bits[2]))


# ---------------------------------------------------------------- objects

@dataclass
class KeyFinding:
    rule_id: str
    title: str
    line: int
    snippet: str
    details: Dict[str, object] = field(default_factory=dict)


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def describe_certificate(der: bytes) -> Dict[str, object]:
    top = expect(tlv(der, 0), 0x30)
    parts = children(der, top[1], top[2])
    tbs = children(der, *expect(parts[0], 0x30)[1:])
    sig_oid, _ = algorithm_identifier(der, *expect(parts[1], 0x30)[1:])
    index = 1 if tbs[0][0] == 0xA0 else 0  # optional [0] version
    issuer = common_name(der, *expect(tbs[index + 2], 0x30)[1:])
    validity = children(der, *expect(tbs[index + 3], 0x30)[1:])
    not_before = der_time(der, *validity[0])
    not_after = der_time(der, *validity[1])
    subject = common_name(der, *expect(tbs[index + 4], 0x30)[1:])
    key = parse_spki(der, *expect(tbs[index + 5], 0x30)[1:])
    signature, weak_hash = SIGNATURES.get(sig_oid, (f"unknown ({sig_oid})", False))
    return {"kind": "certificate", "key": key, "subject": subject, "issuer": issuer,
            "not_before": not_before, "not_after": not_after,
            "signature_algorithm": signature, "weak_signature": weak_hash,
            "sha256": _sha256(der)}


def describe_csr(der: bytes) -> Dict[str, object]:
    top = expect(tlv(der, 0), 0x30)
    info = children(der, *expect(children(der, top[1], top[2])[0], 0x30)[1:])
    subject = common_name(der, *expect(info[1], 0x30)[1:])
    key = parse_spki(der, *expect(info[2], 0x30)[1:])
    return {"kind": "certificate-request", "key": key, "subject": subject,
            "sha256": _sha256(der)}


def describe_private_key(der: bytes, label: str) -> Dict[str, object]:
    top = expect(tlv(der, 0), 0x30)
    parts = children(der, top[1], top[2])
    if label == "RSA PRIVATE KEY":  # PKCS#1: version, n, e, d, p, q, dp, dq, qinv
        if len(parts) < 9 or any(tag != 0x02 for tag, _, _ in parts[:9]):
            raise DerError("not an RSA private key")
        key = KeyInfo(f"RSA-{integer_bits(der, parts[1][1], parts[1][2])}", "rsa",
                      integer_bits(der, parts[1][1], parts[1][2]), "1.2.840.113549.1.1.1")
    elif label == "EC PRIVATE KEY":  # SEC1: version, privateKey, [0] curve, [1] public
        curve = next((p for p in parts if p[0] == 0xA0), None)
        params = tlv(der, curve[1], curve[2]) if curve else None
        key = key_from_algorithm(der, EC_OID, params, None)
    elif label == "DSA PRIVATE KEY":  # OpenSSL: version, p, q, g, y, x
        size = integer_bits(der, parts[1][1], parts[1][2])
        key = KeyInfo(f"DSA-{size}", "dsa", size, DSA_OID)
    else:  # PKCS#8 / OneAsymmetricKey: version, AlgorithmIdentifier, OCTET STRING key
        alg_oid, params = algorithm_identifier(der, *expect(parts[1], 0x30)[1:])
        octets = expect(parts[2], 0x04)
        key = key_from_algorithm(der, alg_oid, params, (octets[1], octets[2]))
    return {"kind": "private-key", "key": key, "sha256": _sha256(der)}


def describe_public_key(der: bytes, label: str) -> Dict[str, object]:
    top = expect(tlv(der, 0), 0x30)
    if label == "RSA PUBLIC KEY":  # PKCS#1 RSAPublicKey: n, e
        key = key_from_algorithm(der, "1.2.840.113549.1.1.1", None, (0, len(der)))
    else:
        key = parse_spki(der, top[1], top[2])
    return {"kind": "public-key", "key": key, "sha256": _sha256(der)}


# ---------------------------------------------------------------- SSH

class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data, self.pos = data, 0

    def uint32(self) -> int:
        if self.pos + 4 > len(self.data):
            raise DerError("truncated SSH data")
        value = struct.unpack(">I", self.data[self.pos:self.pos + 4])[0]
        self.pos += 4
        return value

    def string(self) -> bytes:
        length = self.uint32()
        if length > len(self.data) - self.pos:
            raise DerError("SSH string past the end")
        value = self.data[self.pos:self.pos + length]
        self.pos += length
        return value


_SSH_CURVES = {"nistp256": "P-256", "nistp384": "P-384", "nistp521": "P-521"}


def ssh_key_info(blob: bytes) -> KeyInfo:
    reader = _Reader(blob)
    kind = reader.string().decode("ascii", "replace")
    if kind == "ssh-rsa":
        reader.string()  # e
        size = int.from_bytes(reader.string(), "big").bit_length()
        return KeyInfo(f"RSA-{size}", "rsa", size)
    if kind == "ssh-dss":
        size = int.from_bytes(reader.string(), "big").bit_length()
        return KeyInfo(f"DSA-{size}", "dsa", size)
    if kind.startswith(("ecdsa-sha2-", "sk-ecdsa-sha2-")):
        curve = _SSH_CURVES.get(kind.split("-")[-1].split("@")[0], kind)
        return KeyInfo(f"ECDSA {curve}", "ec")
    if kind in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com"):
        return KeyInfo("Ed25519", "eddsa")
    if kind == "ssh-ed448":
        return KeyInfo("Ed448", "eddsa")
    return KeyInfo(f"unknown SSH key type {kind[:40]}", "unknown")


SSH_KEY_TYPES = ("ssh-rsa", "ssh-dss", "ssh-ed25519", "ssh-ed448", "ecdsa-sha2-nistp256",
                 "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com",
                 "sk-ecdsa-sha2-nistp256@openssh.com")
_SSH_LINE = re.compile(r"(?:^|\s)(" + "|".join(re.escape(t) for t in SSH_KEY_TYPES)
                       + r")\s+(AAAA[0-9A-Za-z+/]+={0,3})(?:\s|$)")


def describe_openssh_private(raw: bytes) -> Dict[str, object]:
    if not raw.startswith(b"openssh-key-v1\0"):
        raise DerError("not an OpenSSH private key")
    reader = _Reader(raw[len(b"openssh-key-v1\0"):])
    cipher = reader.string().decode("ascii", "replace")
    reader.string()  # kdf name
    reader.string()  # kdf options
    if reader.uint32() < 1:
        raise DerError("no keys")
    key = ssh_key_info(reader.string())  # the public half is never encrypted
    return {"kind": "private-key" if cipher == "none" else "encrypted-private-key",
            "key": key, "sha256": _sha256(raw)}


# ---------------------------------------------------------------- JWK

_JWK_CURVES = {"P-256": "ECDSA P-256", "P-384": "ECDSA P-384", "P-521": "ECDSA P-521",
               "secp256k1": "secp256k1", "Ed25519": "Ed25519", "Ed448": "Ed448",
               "X25519": "X25519", "X448": "X448"}


def jwk_info(jwk: Dict[str, object]) -> Tuple[KeyInfo, bool]:
    """(key, is private) for one JSON Web Key."""
    kty = str(jwk.get("kty", ""))
    if kty == "RSA":
        try:
            raw = base64.urlsafe_b64decode(str(jwk.get("n", "")) + "==")
            size = int.from_bytes(raw, "big").bit_length() or None
        except (binascii.Error, ValueError):
            size = None
        key = KeyInfo(f"RSA-{size}" if size else "RSA", "rsa", size)
        return key, "d" in jwk
    if kty in ("EC", "OKP"):
        curve = str(jwk.get("crv", ""))
        display = _JWK_CURVES.get(curve, f"{kty} {curve}".strip())
        family = ("eddsa" if curve.startswith("Ed") else "xdh" if curve.startswith("X")
                  else "ec")
        return KeyInfo(display, family), "d" in jwk
    if kty == "AKP":  # draft JOSE type for ML-DSA
        alg = str(jwk.get("alg", ""))
        for display, family, rule in _FIXED_KEYS.values():
            if display == alg:
                return KeyInfo(display, family, None, "", rule), "priv" in jwk
        return KeyInfo(f"unknown algorithm {alg[:40]}", "unknown"), "priv" in jwk
    raise DerError("not an asymmetric JWK")


def _jwks(value: object, depth: int = 0) -> List[Dict[str, object]]:
    if depth > 6:
        return []
    if isinstance(value, dict):
        if "kty" in value and isinstance(value.get("kty"), str):
            return [value]
        return [jwk for v in value.values() for jwk in _jwks(v, depth + 1)]
    if isinstance(value, list):
        return [jwk for v in value[:1000] for jwk in _jwks(v, depth + 1)]
    return []


# ---------------------------------------------------------------- turning objects into findings

_TEST_PATH = re.compile(r"(?:^|[/\\._-])(?:tests?|testing|testdata|test-data|fixtures?|"
                        r"examples?|samples?|demo|dummy|mocks?|spec|specs|fake)(?:[/\\._-]|$)",
                        re.IGNORECASE)


def looks_like_test(path: str) -> bool:
    return bool(_TEST_PATH.search(path.replace("\\", "/")))


def _date(value: datetime) -> str:
    return value.strftime("%Y-%m-%d")


def _public_details(info: Dict[str, object]) -> Dict[str, object]:
    """JSON-friendly details for reports and the CBOM. No key material."""
    key: KeyInfo = info["key"]  # type: ignore[assignment]
    out: Dict[str, object] = {"kind": info["kind"], "algorithm": key.algorithm,
                              "family": key.family, "sha256": info.get("sha256", "")}
    if key.size:
        out["size"] = key.size
    for name in ("subject", "issuer", "signature_algorithm"):
        if info.get(name):
            out[name] = info[name]
    for name in ("not_before", "not_after"):
        if isinstance(info.get(name), datetime):
            out[name] = info[name].strftime("%Y-%m-%dT%H:%M:%SZ")  # type: ignore[union-attr]
    return out


def findings_for(info: Dict[str, object], line: int, snippet: str, path: str) -> List[KeyFinding]:
    """The findings one decoded object produces. See the rule list in rules.py."""
    key: KeyInfo = info["key"]  # type: ignore[assignment]
    kind = str(info["kind"])
    details = _public_details(info)
    out: List[KeyFinding] = []

    def add(rule_id: str, title: str) -> None:
        out.append(KeyFinding(rule_id, title, line, snippet, details))

    if kind in ("private-key", "encrypted-private-key"):
        if kind == "encrypted-private-key":
            add("PQ213", f"Encrypted private key ({key.algorithm})")
        elif looks_like_test(path):
            add("PQ211", f"Private key in test or example files ({key.algorithm})")
        else:
            add("PQ210", f"Private key in the repository ({key.algorithm})")
        if key.weak:
            add("PQ204", f"Weak private key: {key.algorithm}")
        return out

    if kind == "certificate":
        name = info.get("subject") or "(no name)"
        not_after: datetime = info["not_after"]  # type: ignore[assignment]
        if not_after < today():
            add("PQ203", f"Expired {key.algorithm} certificate for {name} ({_date(not_after)})")
            return out
        reasons = []
        if key.weak:
            reasons.append(f"{key.algorithm} key")
        if info.get("weak_signature"):
            reasons.append(f"{str(info['signature_algorithm']).split(' with ')[0]} signature")
        if reasons:
            add("PQ204", f"Weak certificate for {name}: {', '.join(reasons)}")
        if key.quantum_broken and not key.weak:
            until = _date(not_after)
            if not_after >= DEPRECATION:
                add("PQ201", f"{key.algorithm} certificate for {name}, valid until {until}")
            else:
                add("PQ202", f"{key.algorithm} certificate for {name}, valid until {until}")
        elif key.pq_rule:
            add(key.pq_rule, f"{key.algorithm} certificate for {name}, valid until "
                             f"{_date(not_after)}")
        elif key.family == "unknown":
            add("PQ205", f"Certificate for {name} with an {key.algorithm}")
        return out

    # public keys and certificate requests
    what = "certificate request" if kind == "certificate-request" else "public key"
    if key.weak:
        add("PQ204", f"Weak {what}: {key.algorithm}")
    elif key.quantum_broken:
        add("PQ212", f"{key.algorithm} {what}")
    elif key.pq_rule:
        add(key.pq_rule, f"{key.algorithm} {what}")
    else:
        add("PQ205", f"{what.capitalize()} with an {key.algorithm}")
    return out


# ---------------------------------------------------------------- scanning a file

_PEM = re.compile(r"-----BEGIN ([A-Z0-9 ]{3,40})-----")
_PEM_PRIVATE = ("PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY")
_PEM_PUBLIC = ("PUBLIC KEY", "RSA PUBLIC KEY")
_PEM_CERTS = ("CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE")
_PEM_CSR = ("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST")
KEYSTORE_EXTS = {"p12", "pfx", "jks", "jceks", "keystore", "bks"}
DER_EXTS = {"der", "cer", "crt", "key", "pk8", "p8"}
JSON_KEY_EXTS = {"json", "jwk", "jwks"}


def _describe_pem(label: str, raw: bytes, headers: Dict[str, str]) -> Optional[Dict[str, object]]:
    if label in _PEM_CERTS:
        return describe_certificate(raw)
    if label in _PEM_CSR:
        return describe_csr(raw)
    if label in _PEM_PUBLIC:
        return describe_public_key(raw, label)
    if label == "ENCRYPTED PRIVATE KEY":
        return {"kind": "encrypted-private-key", "sha256": _sha256(raw),
                "key": KeyInfo("algorithm hidden", "unknown")}
    if label == "OPENSSH PRIVATE KEY":
        return describe_openssh_private(raw)
    if label in _PEM_PRIVATE:
        if "ENCRYPTED" in headers.get("Proc-Type", ""):  # legacy OpenSSL encryption
            return {"kind": "encrypted-private-key", "sha256": _sha256(raw),
                    "key": KeyInfo("algorithm hidden", "unknown")}
        return describe_private_key(raw, label)
    if label in ("PGP PRIVATE KEY BLOCK",):
        return {"kind": "private-key", "sha256": _sha256(raw),
                "key": KeyInfo("PGP, not inspected", "unknown")}
    return None  # some other PEM type: leave it to the code rules


def scan_text(text: str, path: str) -> Tuple[List[KeyFinding], Set[int]]:
    """Key material in a text file: (findings, line numbers it occupies). The
    caller skips code rules on those lines, so "BEGIN RSA PRIVATE KEY" or
    "ssh-rsa AAAA..." isn't also reported as "RSA in code"."""
    findings: List[KeyFinding] = []
    consumed: Set[int] = set()
    if "-----BEGIN " in text:
        _scan_pem(text, path, findings, consumed)
    if any(t in text for t in SSH_KEY_TYPES):
        for number, line in enumerate(text.split("\n"), start=1):
            if number in consumed or "AAAA" not in line:
                continue
            match = _SSH_LINE.search(line)
            if not match:
                continue
            try:
                blob = base64.b64decode(match.group(2), validate=True)
                key = ssh_key_info(blob)
            except (DerError, binascii.Error, ValueError):
                continue
            info = {"kind": "public-key", "key": key, "sha256": _sha256(blob)}
            findings.extend(findings_for(info, number, f"{match.group(1)} key", path))
            consumed.add(number)
    lower = path.lower()
    if lower.rsplit(".", 1)[-1] in JSON_KEY_EXTS and '"kty"' in text:
        _scan_jwk(text, path, findings, consumed)
    return findings, consumed


_B64_LINE = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_PGP_CHECKSUM = re.compile(r"=[A-Za-z0-9+/]{4}")  # last line of ASCII-armoured PGP
_HEADER_LINE = re.compile(r"[A-Za-z][A-Za-z0-9-]*:.*|\s+\S.*")  # RFC 1421 header or continuation
# PEM squeezed onto one line with escaped newlines, as in JSON (cloud service-account keys)
_PEM_INLINE = re.compile(r"-----BEGIN ([A-Z0-9 ]{3,40})-----((?:\\r|\\n|[A-Za-z0-9+/=]){16,}?)"
                         r"-----END \1-----")


def _report_pem(label: str, body: str, headers: Dict[str, str], line: int, snippet: str,
                path: str, findings: List[KeyFinding]) -> None:
    try:
        raw = base64.b64decode(body, validate=True)
        info = _describe_pem(label, raw, headers)
    except (DerError, binascii.Error, ValueError, IndexError, UnicodeDecodeError):
        info = None
        if "PRIVATE KEY" in label:  # unreadable, but a private key is still a secret
            info = {"kind": "private-key", "sha256": _sha256(body.encode()),
                    "key": KeyInfo("unreadable", "unknown")}
    if info is not None:
        findings.extend(findings_for(info, line, snippet, path))


def _pem_block(lines: List[str], begin: int, end_marker: str):
    """(end line index, headers, base64 body) of the block starting at `begin`,
    or None when the lines that follow aren't a PEM body. Stops at the first line
    that can't be part of one, so a stray BEGIN in code costs nothing."""
    headers: Dict[str, str] = {}
    body: List[str] = []
    last_header = ""
    for index in range(begin + 1, len(lines)):
        raw = lines[index]
        text = raw.strip()
        if end_marker in raw:
            prefix = text.split("-----END", 1)[0].strip()
            if prefix and _B64_LINE.fullmatch(prefix):
                body.append(prefix)
            return (index, headers, "".join(body)) if body else None
        if _B64_LINE.fullmatch(text):
            body.append(text)
        elif body and _PGP_CHECKSUM.fullmatch(text):
            continue
        elif not body and _HEADER_LINE.fullmatch(raw.rstrip()):
            if last_header and not re.match(r"[A-Za-z][A-Za-z0-9-]*:", text):
                headers[last_header] += " " + text  # continuation of the previous header
            else:
                name, _, value = text.partition(":")
                last_header = name.strip()
                headers[last_header] = value.strip()
        elif not text:
            continue
        else:
            return None
    return None


def _scan_pem(text: str, path: str, findings: List[KeyFinding], consumed: Set[int]) -> None:
    lines = text.split("\n")
    number = 0
    while number < len(lines):
        line = lines[number]
        if "-----BEGIN " not in line:
            number += 1
            continue
        inline = list(_PEM_INLINE.finditer(line))
        if inline:  # one or more whole PEM objects on this line
            for match in inline:
                body = re.sub(r"\\[rn]", "", match.group(2))
                _report_pem(match.group(1), body, {}, number + 1,
                            f"{match.group(1)} (one line, escaped newlines)", path, findings)
            consumed.add(number + 1)
            number += 1
            continue
        match = _PEM.search(line)
        block = _pem_block(lines, number, f"-----END {match.group(1)}-----") if match else None
        if block is None:
            number += 1
            continue
        label = match.group(1)
        end, headers, body = block
        start_line, end_line = number + 1, end + 1
        _report_pem(label, body, headers, start_line,
                    f"{label} block, lines {start_line}-{end_line}", path, findings)
        consumed.update(range(start_line, end_line + 1))
        number = end + 1


def _scan_jwk(text: str, path: str, findings: List[KeyFinding], consumed: Set[int]) -> None:
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        return
    lines = text.split("\n")
    for jwk in _jwks(document):
        try:
            key, private = jwk_info(jwk)
        except DerError:
            continue
        kid = str(jwk.get("kid", ""))[:60]
        line = next((i for i, l in enumerate(lines, start=1)
                     if kid and f'"{kid}"' in l), 1)
        info = {"kind": "private-key" if private else "public-key", "key": key,
                "sha256": _sha256(json.dumps({k: jwk.get(k) for k in sorted(jwk)
                                              if k in ("kty", "crv", "n", "x", "y", "pub")},
                                             sort_keys=True).encode())}
        snippet = f'JSON Web Key, kid "{kid}"' if kid else "JSON Web Key"
        findings.extend(findings_for(info, line, snippet, path))
    if findings:
        consumed.update(range(1, len(lines) + 1))  # a key file: no code rules on it


_ENCRYPTION_SCHEMES = ("1.2.840.113549.1.5.13",   # PBES2
                       "1.2.840.113549.1.12.1.")  # PKCS#12 password-based encryption


def describe_encrypted_pkcs8(der: bytes) -> Dict[str, object]:
    """EncryptedPrivateKeyInfo: SEQUENCE { AlgorithmIdentifier, OCTET STRING }."""
    top = expect(tlv(der, 0), 0x30)
    parts = children(der, top[1], top[2])
    if len(parts) != 2 or parts[1][0] != 0x04:
        raise DerError("not an encrypted private key")
    scheme, _ = algorithm_identifier(der, *expect(parts[0], 0x30)[1:])
    if not scheme.startswith(_ENCRYPTION_SCHEMES):
        raise DerError("not an encryption scheme")
    return {"kind": "encrypted-private-key", "sha256": _sha256(der),
            "key": KeyInfo("algorithm hidden", "unknown")}


def scan_binary(raw: bytes, path: str) -> List[KeyFinding]:
    """.der/.cer/.crt/.key files: a certificate or a key in DER form."""
    if len(raw) < 16 or raw[0] != 0x30:
        return []
    for describe in (describe_certificate,
                     lambda d: describe_private_key(d, "PRIVATE KEY"),
                     describe_encrypted_pkcs8,
                     lambda d: describe_private_key(d, "RSA PRIVATE KEY"),
                     lambda d: describe_public_key(d, "PUBLIC KEY")):
        try:
            info = describe(raw)
            if tlv(raw, 0)[2] != len(raw):
                raise DerError("trailing data")  # not one DER object: some other format
        except (DerError, ValueError, IndexError, UnicodeDecodeError):
            continue
        return findings_for(info, 1, f"DER file, {len(raw)} bytes", path)
    return []


def keystore_finding(path: str, size: int) -> List[KeyFinding]:
    info = {"kind": "keystore", "sha256": "", "key": KeyInfo("not inspected", "unknown")}
    details = _public_details(info)
    ext = path.rsplit(".", 1)[-1].lower()
    return [KeyFinding("PQ213", f"Keystore file (.{ext})", 1,
                       f"keystore, {size} bytes", details)]
