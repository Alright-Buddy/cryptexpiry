"""Rule definitions for cryptexpiry.

Two kinds of rules live here, both as plain data:

* Code rules (RULES): a regular expression matched against every line of
  source and config files. Adding one means adding one `_rule(...)` call.
* Dependency rules (DEP_RULES): a table of package names per ecosystem,
  looked up in manifests such as requirements.txt or package.json. Adding a
  package means adding one line to DEPENDENCY_PACKAGES.

Categories:
    quantum-broken    broken by Shor's algorithm on a large quantum computer
    quantum-weakened  security margin reduced by Grover's algorithm
    classical-weak    already weak or deprecated today, quantum or not
    pq-ready          post-quantum primitive found (good news, severity info)
    review            not a vulnerability, worth a look
"""

from __future__ import annotations

import re
from contextlib import contextmanager
from dataclasses import dataclass, replace
from typing import Dict, FrozenSet, Iterator, List, Optional

SEVERITIES = ("info", "low", "medium", "high", "critical")

# One plain-English sentence per category, shown under each finding.
CATEGORY_PLAIN = {
    "quantum-broken": "A large enough quantum computer could break this.",
    "quantum-weakened": "Quantum computers weaken this; it is still OK for most uses.",
    "classical-weak": "Already weak today, no quantum computer needed.",
    "review": "Not a vulnerability, but worth a look.",
    "pq-ready": "Already quantum-safe. Nice.",
    "policy": "Quantum-safe, but not accepted by the selected policy.",
    "secret": "A secret is stored in the repository: anyone who can read it can use it.",
}

# The report's verdict, one phrase per category that has findings, in this order.
# {n} is "1 place" / "3 places"; {s} and {is_are} agree with it.
VERDICT_PHRASES = (
    ("secret", "{n} contain{s} a private key or keystore"),
    ("quantum-broken", "{n} use{s} crypto a quantum computer could break"),
    ("quantum-weakened", "{n} use{s} crypto that quantum computers weaken"),
    ("classical-weak", "{n} use{s} crypto that is already weak today"),
    ("policy", "{n} use{s} quantum-safe crypto that the selected policy doesn't accept"),
    ("review", "{n} {is_are} worth a look"),
)
VERDICT_NOTHING = "No quantum-vulnerable or weak cryptography found."
VERDICT_NOTHING_OWN = "Nothing quantum-vulnerable in your own code or manifests."
VERDICT_SAFE = ("place already uses quantum-safe crypto.",   # 1 place ...
                "places already use quantum-safe crypto.")  # 3 places ...

# Short label for headings and tables.
CATEGORY_LABEL = {
    "quantum-broken": "Quantum-breakable",
    "quantum-weakened": "Quantum-weakened",
    "classical-weak": "Weak today",
    "review": "Review",
    "pq-ready": "Quantum-safe",
    "policy": "Not allowed by policy",
    "secret": "Secret in repository",
}

# Display names for package ecosystems.
ECOSYSTEM_LABEL = {
    "pypi": "PyPI",
    "npm": "npm",
    "cargo": "crates.io",
    "go": "Go modules",
    "maven": "Maven / Gradle",
    "nuget": "NuGet",
    "composer": "Composer",
    "gem": "RubyGems",
    "deb": "Debian / Ubuntu packages",
    "apk": "Alpine packages",
}


def severity_index(name: str) -> int:
    return SEVERITIES.index(name)


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    category: str
    pattern: "re.Pattern[str]"
    why: str
    fix: str
    exts: Optional[FrozenSet[str]] = None  # None = every text file
    match: str = ""  # what the rule looks for, in readable form, shown by --explain
    kind: str = "code"  # "code" (regex on lines), "dependency" (package table) or "key"
    about: str = ""  # plain-English summary of what is matched, for long patterns


def _tok(body: str) -> str:
    """Match `body` only as a standalone token (no letters/digits glued on)."""
    return r"(?<![A-Za-z0-9])(?:" + body + r")(?![A-Za-z0-9])"


_GUARD = re.compile(r"\(\?<?[!=](?:[^()]|\([^()]*\))*\)")  # one level of nesting


def readable(body: str) -> str:
    """The pattern without lookaround guards like (?<!25519-) or (?![-_]?ML[-_]?KEM):
    they keep matches precise but only clutter what --explain and reports show."""
    return _GUARD.sub("", body)


def _one_line(body: str) -> str:
    """Keep every match on one line: whitespace means spaces and tabs, and "not a
    parenthesis" excludes newlines too. Lines are scanned one at a time anyway, so
    this changes no result; it lets the scanner search a whole file at once
    without one hostile file making a pattern run on for megabytes."""
    return body.replace(r"\s", r"[ \t]").replace("[^)]", r"[^)\n]")


def _rule(rule_id, title, severity, category, body, why, fix, exts=None, about="") -> Rule:
    body = _one_line(body)
    return Rule(
        id=rule_id,
        title=title,
        severity=severity,
        category=category,
        pattern=re.compile(_tok(body), re.IGNORECASE),
        why=why,
        fix=fix,
        exts=frozenset(exts) if exts else None,
        match=readable(body),
        about=about,
    )


# A hybrid name like X25519-MLKEM768 must count once, as a hybrid (PQ910/PQ911),
# not also as "X25519 alone", "NIST curve" or "ML-KEM-768 alone".
_NOT_HYBRID_SUFFIX = r"(?![-_]?ML[-_]?KEM)"
_NOT_HYBRID_PREFIX = "".join(f"(?<!{p}{sep})" for p in ("25519", "256r1", "384r1", "X448",
                                                       "P256", "P384") for sep in "-_")

_SMALL_KEY = r"(?:384|512|768|1024|1536)(?!\d)"  # bits: too short for RSA, DSA or DH

_SHOR = (
    "Shor's algorithm breaks this on a large quantum computer, at any key size. "
    "Encrypted traffic recorded today can be decrypted later "
    "(harvest-now-decrypt-later)."
)
_FIX_KEX = "Key exchange / encryption: hybrid X25519 + ML-KEM-768 (FIPS 203)."
_FIX_SIG = "Signatures: ML-DSA (FIPS 204), or SLH-DSA (FIPS 205) for long-lived roots."

RULES = [
    _rule(
        "PQ001", "RSA", "high", "quantum-broken",
        r"RSA\d{3,4}|RSA|RS(?:256|384|512)|PS(?:256|384|512)|"
        # API names that glue RSA to other words (Java, .NET, WebCrypto, Swift, Rust)
        r"RSA(?:SSA|ES)[\w-]*|RSA(?:CryptoServiceProvider|Cng|OpenSsl|Parameters|"
        r"Public\w*|Private\w*|KeyGenParameterSpec|KeyPair\w*|Signer|Engine|Padding|"
        r"Encryption\w*|OAEP\w*|PSS\w*)|kSecAttrKeyTypeRSA|"
        r"[A-Za-z0-9-]*withRSA(?:/PSS|andMGF1)?",
        _SHOR,
        _FIX_KEX + " " + _FIX_SIG,
        about="The name RSA and its spellings (RSA2048, JWT's RS256 and PS256), and API "
              "names that contain it: RSASSA-PKCS1-v1_5, RSA-OAEP, RSACryptoServiceProvider, "
              "RSAPublicKey, kSecAttrKeyTypeRSA, SHA256withRSA.",
    ),
    _rule(
        "PQ002", "Elliptic-curve crypto (ECDSA/ECDH/NIST curves)", "high", "quantum-broken",
        r"ECDSA\w*|ECDH\w*|ECIES\w*|ECDiffieHellman\w*|ES(?:256|384|512)|"
        r"secp(?:256|384|521)r1" + _NOT_HYBRID_SUFFIX + r"|prime256v1|"
        r"P-(?:256|384|521)|nistp(?:256|384|521)|brainpool\w+|"
        r"BEGIN EC (?:PRIVATE KEY|PARAMETERS)|"
        # Java / Kotlin JCA, .NET, Swift CryptoKit and Security framework
        r"getInstance\(\s*\"EC\"|EC(?:PublicKey|PrivateKey|GenParameterSpec|ParameterSpec|"
        r"Point|KeyPair\w*|Curve\w*)|[A-Za-z0-9-]*withECDSA|kSecAttrKeyTypeEC\w*|"
        r"P(?:256|384|521)\.(?:Signing|KeyAgreement)|"
        # Go, Node.js, OpenSSL, Rust, Python cryptography
        r"(?:elliptic|ecdh)\.P(?:224|256|384|521)\(\)|CurveP(?:256|384|521)|"
        r"generateKeyPair(?:Sync)?\(\s*['\"]ec['\"]|createECDH\w*|EC_KEY_\w+|EVP_PKEY_EC|"
        r"p(?:256|384|521)::\w*|ec\.(?:generate_private_key|derive_private_key|"
        r"EllipticCurve\w*)",
        _SHOR,
        _FIX_KEX + " " + _FIX_SIG,
        about="ECDSA, ECDH, ECIES and NIST curve names (P-256, secp384r1, prime256v1, "
              "nistp521, brainpool), and API names: Java getInstance(\"EC\"), ECPublicKey, "
              "SHA256withECDSA; .NET ECDsa, ECDiffieHellman, ECCurve; Swift P256.Signing, "
              "kSecAttrKeyTypeEC; Go elliptic.P256(), ecdh.P384(), tls.CurveP256; Node.js "
              "generateKeyPair('ec'), createECDH; OpenSSL EC_KEY_*, EVP_PKEY_EC; Rust p256::; "
              "Python ec.generate_private_key. Hybrid names like SecP256r1MLKEM768 are "
              "left to PQ910.",
    ),
    _rule(
        "PQ003", "EdDSA (Ed25519 / Ed448)", "high", "quantum-broken",
        r"Ed25519|Ed448|EdDSA",
        _SHOR,
        _FIX_SIG + " Ed25519 can stay as one half of a hybrid signature during migration.",
    ),
    _rule(
        "PQ004", "X25519 / X448 / Curve25519 key exchange", "medium", "quantum-broken",
        r"(?:X25519|X448)" + _NOT_HYBRID_SUFFIX + r"|Curve25519",
        "Broken by Shor's algorithm when used alone. It is fine as one half of a "
        "hybrid, which is why X25519MLKEM768 is deliberately not flagged.",
        "Pair it with ML-KEM-768 (hybrid X25519MLKEM768) instead of using it alone.",
    ),
    _rule(
        "PQ005", "Diffie-Hellman / DSA", "high", "quantum-broken",
        r"Diffie[- ]?Hellman\w*|FFDHE\d*|DHE|dhparam|"
        r"DH[_-]?(?:GROUP|PARAMS?|KEY|1024|2048|3072|4096)\w*|"
        r"(?<!ML-)(?<!ML_)(?<!SLH-)(?<!SLH_)(?<!FN-)(?<!FN_)DSA\w*|"
        # API names: Node.js, Java JCA, OpenSSL, Python cryptography
        r"createDiffieHellman\w*|getInstance\(\s*\"DH\"|[A-Za-z0-9-]*withDSA|"
        r"DH_(?:new|generate_\w+|compute_key\w*|check\w*)|EVP_PKEY_DHX?|"
        r"dh\.(?:generate_parameters|DHParameter\w*)",
        _SHOR,
        _FIX_KEX + " " + _FIX_SIG,
        about="Diffie-Hellman and DSA: FFDHE groups, dhparam, DH_GROUP-style names, and "
              "API names: Node.js createDiffieHellman, Java getInstance(\"DH\") and "
              "SHA256withDSA, OpenSSL DH_new and EVP_PKEY_DH, Python dh.generate_parameters. "
              "ML-DSA, SLH-DSA and FN-DSA are not matched.",
    ),
    _rule(
        "PQ006", "AES-128", "low", "quantum-weakened",
        r"AES[-_ ]?128",
        "Grover's algorithm roughly halves the effective key length. NIST still "
        "accepts AES-128, but the NSA's CNSA 2.0 suite requires AES-256, so "
        "this is a policy and safety-margin call.",
        "Use AES-256 (AES-256-GCM or ChaCha20-Poly1305). It costs almost nothing.",
    ),
    _rule(
        "PQ007", "MD5 / SHA-1", "medium", "classical-weak",
        r"MD5|SHA-?1|SHA_1|(?:MD5|SHA-?1)with\w+",
        "Collision attacks exist today, no quantum computer needed.",
        "Use SHA-256 or SHA-384 (SHA-3 works too). For passwords use Argon2id.",
    ),
    _rule(
        "PQ008", "DES / 3DES / RC4", "high", "classical-weak",
        r"3DES|TripleDES|DESede|DES-EDE3?|DES_EDE3?|RC4|ARCFOUR|DES[-_](?:CBC|ECB|CFB|OFB|CTR)",
        "Broken or deprecated today, independent of quantum computers.",
        "Use AES-256-GCM or ChaCha20-Poly1305.",
    ),
    _rule(
        "PQ009", "Legacy SSL / TLS 1.0 / TLS 1.1", "medium", "classical-weak",
        r"(?:SSLv2|SSLv3|PROTOCOL_SSLv\d|PROTOCOL_TLSv1(?:_1)?|TLSv1(?:\.[01])?|"
        r"TLS ?1\.[01]|TLS_?1_?[01])(?![._\d])",
        "Deprecated, and hybrid post-quantum key exchange only exists in TLS 1.3.",
        "Require TLS 1.3 (minimum 1.2) and enable the X25519MLKEM768 group where "
        "your TLS library supports it.",
    ),
    _rule(
        "PQ010", "secp256k1 / blockchain-style signatures", "high", "quantum-broken",
        r"secp256k1|ES256K|libsecp256k1|k256::\w*",
        _SHOR + " On public chains, a revealed public key is a permanent exposure.",
        "No drop-in fix at the application level. Avoid address reuse, keep "
        "public keys unrevealed until spending, and follow chain-level "
        "post-quantum migration proposals.",
    ),
    _rule(
        "PQ011", "Godot TLS / DTLS networking", "low", "review",
        r"StreamPeerTLS|PacketPeerDTLS|DTLSServer|TLSOptions",
        "Godot's built-in TLS/DTLS uses classical key exchange. As far as I know "
        "there is no post-quantum option exposed yet. This is informational: "
        "fine for most games, relevant if you ship long-lived secrets.",
        "Keep sessions short-lived and don't send long-term secrets over it. "
        "If you need PQ later, wrap liboqs via GDExtension.",
        exts=("gd", "cs"),
    ),
    _rule(
        "PQ012", "SHA-256", "info", "review",
        # not inside hash-based signature names like LMS_SHA256_M32_H10
        r"(?<!LMS_)(?<!LMS-)(?<!OTS_)(?<!OTS-)(?:SHA-?256|SHA_256)",
        "Holds up against known quantum attacks. Only stricter rulebooks (NSA's "
        "CNSA 2.0) ask for SHA-384 or SHA-512 instead.",
        "Nothing to do under NIST rules. For CNSA 2.0, use SHA-384 or SHA-512.",
    ),

    # API-aware rules: what a library call reveals beyond the algorithm's name.
    _rule(
        "PQ301", "Key under 2048 bits (RSA, DSA or DH)", "high", "classical-weak",
        "|".join(f"(?:{call}){_SMALL_KEY}" for call in (
            r"RSA\.generate\(\s*",                                  # PyCryptodome
            r"generate_private_key\([^)]*?key_size\s*=\s*",         # cryptography
            r"generate_private_key\(\s*(?:public_exponent\s*=\s*)?\d+\s*,\s*",
            r"newkeys\(\s*",                                         # python-rsa
            r"(?:\w*(?:kpg|Kpg|KPG|[gG]en\w*)|getInstance\([^)]*\))\.initialize\(\s*",  # Java
            r"GenerateKey\(\s*[\w.]+\s*,\s*",                       # Go crypto/rsa
            r"modulusLength\s*:\s*",                                 # Node.js, WebCrypto
            r"RSA_generate_key\(\s*", r"RSA_generate_key_ex\(\s*\w+\s*,\s*",
            r"EVP_RSA_gen\(\s*", r"set_rsa_keygen_bits\(\s*\w+\s*,\s*",  # OpenSSL C
            r"rsa_keygen_bits:", r"(?:genrsa|gendsa|dhparam|dsaparam)\b[^\n]*?\s",
            r"ssh-keygen\b[^\n]*?-b\s*", r"-keysize\s+", r"<keysize>\s*",  # CLI tools, Maven
            r"RsaPrivateKey::new\(\s*&mut\s+\w+\s*,\s*", r"Rsa::generate\(\s*",  # Rust
            r"(?:RSA|DSA)CryptoServiceProvider\(\s*", r"RSA\.Create\(\s*",
            r"KeySize\s*=\s*",                                        # .NET
            r"generate_rsa\(\s*", r"GenerateRsa\(\s*",                # Godot
            r"PKey::RSA\.(?:new|generate)\(\s*",                      # Ruby
            r"private_key_bits['\"]?\s*=>\s*",                        # PHP
        )),
        "Keys this short are breakable or close to it today, no quantum computer "
        "needed. NIST disallowed RSA, DSA and DH keys under 2048 bits years ago.",
        "Use at least 3072 bits for now (or ECDSA P-256), and plan the move to ML-KEM "
        "and ML-DSA.",
        about="A size of 384 to 1536 bits passed to a key generator. Python: RSA.generate, "
              "generate_private_key(key_size=...), rsa.newkeys. Java: KeyPairGenerator "
              ".initialize. Go: rsa.GenerateKey. Node.js and WebCrypto: modulusLength. "
              "OpenSSL: RSA_generate_key(_ex), EVP_RSA_gen, set_rsa_keygen_bits. Command "
              "line: openssl genrsa, gendsa, dhparam, dsaparam, ssh-keygen -b, keytool "
              "-keysize (and <keysize> in Maven plugin settings). Rust: RsaPrivateKey::new, Rsa::generate. .NET: "
              "RSACryptoServiceProvider, RSA.Create, KeySize. Godot: generate_rsa. Ruby: "
              "PKey::RSA.new. PHP: private_key_bits.",
    ),
    _rule(
        "PQ302", "Godot Crypto / CryptoKey (always RSA)", "high", "quantum-broken",
        r"CryptoKey|X509Certificate|generate_self_signed_certificate|"
        r"GenerateSelfSignedCertificate|Crypto\.new\(\)|new\s+Crypto\(\)",
        "Godot's Crypto class generates, signs, verifies and encrypts with RSA keys "
        "only, so CryptoKey and its self-signed certificates are RSA even where the "
        "code never says so. " + _SHOR,
        "Fine for short-lived uses (a save-file signature you can rotate). For "
        "long-lived secrets or signatures, plan a post-quantum option through a "
        "GDExtension wrapping liboqs.",
        exts=("gd", "cs"),
    ),
    _rule(
        "PQ303", "ECB mode", "medium", "classical-weak",
        r"MODE_ECB\w*|CipherMode\.ECB|modes\.ECB|NewECB\w*|ecb::\w*|kCCOptionECBMode|"
        r"(?:AES|DES|DESede|DES3|DES-EDE3?|BF|Blowfish|SM4|Camellia|ARIA|CAST5?|IDEA|SEED|RC2)"
        r"[-_ /]?(?:\d{3}[-_ /]?)?ECB",
        "ECB encrypts identical blocks to identical output, so patterns in the data "
        "show through (the well-known 'ECB penguin'). Weak today, unrelated to "
        "quantum computers.",
        "Use an authenticated mode: AES-256-GCM or ChaCha20-Poly1305. Where only CBC "
        "is available (Godot's AESContext), use a random IV and add an HMAC.",
        about="ECB after a cipher name (AES-128-ECB, AES/ECB, EVP_aes_128_ecb, DES-ECB) or "
              "as a mode constant (MODE_ECB, CipherMode.ECB, modes.ECB, kCCOptionECBMode, "
              "Rust ecb::). A bare \"ECB\" (the European Central Bank, say) is not matched.",
    ),

    # Post-quantum algorithms, by parameter set. Which sizes are acceptable
    # depends on the rulebook: see policies.py (--policy).
    _rule(
        "PQ901", "ML-KEM-512 (Kyber512)", "info", "pq-ready",
        _NOT_HYBRID_PREFIX + r"ML[-_ ]?KEM[-_ ]?512|Kyber[-_ ]?512",
        "Post-quantum key exchange (FIPS 203) at NIST security category 1, the "
        "smallest parameter set.",
        "Fine under NIST. Stricter rulebooks want ML-KEM-768 (EU) or ML-KEM-1024 (CNSA 2.0).",
    ),
    _rule(
        "PQ902", "ML-KEM-768 (Kyber768)", "info", "pq-ready",
        _NOT_HYBRID_PREFIX + r"ML[-_ ]?KEM[-_ ]?768|Kyber[-_ ]?768(?![-_ ]?Draft)",
        "Post-quantum key exchange (FIPS 203) at NIST security category 3, the "
        "common default.",
        "Use it as a hybrid with a classical key exchange (X25519MLKEM768) during "
        "the transition.",
    ),
    _rule(
        "PQ903", "ML-KEM-1024 (Kyber1024)", "info", "pq-ready",
        _NOT_HYBRID_PREFIX + r"ML[-_ ]?KEM[-_ ]?1024|Kyber[-_ ]?1024",
        "Post-quantum key exchange (FIPS 203) at NIST security category 5, the "
        "largest parameter set.",
        "Nothing to change. This is the size CNSA 2.0 requires.",
    ),
    _rule(
        "PQ904", "ML-DSA-44 (Dilithium2)", "info", "pq-ready",
        r"ML[-_ ]?DSA[-_ ]?44|Dilithium[-_ ]?2",
        "Post-quantum signatures (FIPS 204) at NIST security category 2.",
        "Fine under NIST. Stricter rulebooks want ML-DSA-65 (EU) or ML-DSA-87 (CNSA 2.0).",
    ),
    _rule(
        "PQ905", "ML-DSA-65 (Dilithium3)", "info", "pq-ready",
        r"ML[-_ ]?DSA[-_ ]?65|Dilithium[-_ ]?3",
        "Post-quantum signatures (FIPS 204) at NIST security category 3.",
        "Nothing to change under NIST or EU guidance; CNSA 2.0 wants ML-DSA-87.",
    ),
    _rule(
        "PQ906", "ML-DSA-87 (Dilithium5)", "info", "pq-ready",
        r"ML[-_ ]?DSA[-_ ]?87|Dilithium[-_ ]?5",
        "Post-quantum signatures (FIPS 204) at NIST security category 5.",
        "Nothing to change. This is the size CNSA 2.0 requires.",
    ),
    _rule(
        "PQ907", "SLH-DSA (SPHINCS+)", "info", "pq-ready",
        r"SLH[-_ ]?DSA(?:[-_][A-Za-z0-9]+)*|SPHINCS\+?(?:[-_][A-Za-z0-9]+)*",
        "Hash-based post-quantum signatures (FIPS 205): very conservative, with "
        "large signatures.",
        "Good for long-lived roots. Not part of CNSA 2.0, and the EU wants the "
        "192- or 256-bit parameter sets.",
    ),
    _rule(
        "PQ908", "FN-DSA (Falcon)", "low", "pq-ready",
        r"FN[-_ ]?DSA(?:[-_ ]?(?:512|1024))?|Falcon[-_ ]?(?:512|1024)",
        "Compact lattice signatures, to be standardised as FIPS 206. The standard "
        "isn't final yet, so details can still change.",
        "Keep it in testing until FIPS 206 is final; use ML-DSA in production.",
    ),
    _rule(
        "PQ909", "LMS / XMSS (stateful hash-based signatures)", "info", "pq-ready",
        r"XMSS(?:MT)?(?:[-_][A-Za-z0-9]+)*|LMS[-_]SHA\w*|HSS[-_]LMS\w*|LM[-_]?OTS\w*",
        "Post-quantum signatures for firmware and software signing (NIST SP 800-208). "
        "Each one-time key must never be used twice.",
        "Keep them to signing firmware or software, where the signing state can be "
        "managed safely.",
    ),
    _rule(
        "PQ910", "Hybrid key exchange with ML-KEM-768", "info", "pq-ready",
        r"(?:X25519|SecP256r1|P256)[-_]?ML[-_]?KEM[-_]?768",
        "A classical and a post-quantum key exchange combined, so the session stays "
        "safe if either one holds. This is what browsers use today.",
        "Nothing to change under NIST or EU guidance. CNSA 2.0 needs ML-KEM-1024.",
    ),
    _rule(
        "PQ911", "Hybrid key exchange with ML-KEM-1024", "info", "pq-ready",
        r"(?:SecP384r1|P384|X448)[-_]?ML[-_]?KEM[-_]?1024",
        "A classical and a post-quantum key exchange combined, at the highest "
        "post-quantum security level.",
        "Nothing to change.",
    ),
    _rule(
        "PQ912", "Pre-standard Kyber key exchange (draft)", "medium", "review",
        r"X25519Kyber768(?:Draft00)?|X25519[-_]Kyber768|P256Kyber768(?:Draft00)?|"
        r"Kyber768Draft00",
        "An experimental draft from before ML-KEM was standardised. Browsers have "
        "removed it, and it doesn't interoperate with the final standard.",
        "Switch to the standard hybrid X25519MLKEM768.",
    ),
    _rule(
        "PQ900", "Post-quantum algorithm (size not visible)", "info", "pq-ready",
        r"ML[-_]?KEM(?![-_ ]?(?:512|768|1024))|ML[-_]?DSA(?![-_ ]?(?:44|65|87))|"
        r"kyber(?![-_ ]?(?:512|768|1024))|dilithium(?![-_ ]?[235])|"
        r"liboqs|python-oqs|oqs",
        "Good news: a post-quantum algorithm or library is referenced here. The "
        "line doesn't show which parameter set is used.",
        "Make sure it is combined with a classical algorithm (hybrid) until you "
        "have a reason to go PQ-only, and that the parameter set fits your rules.",
    ),
]


# --------------------------------------------------------------------------
# Dependency rules
#
# rule id -> ecosystem -> package name -> what the package does.
# Names are written the way the ecosystem normalises them:
#   pypi  lowercase, runs of "-", "_" and "." become "-"  (PyNaCl -> pynacl)
#   npm   lowercase, scope included                        (@noble/curves)
#   cargo lowercase, "_" becomes "-"                       (ed25519_dalek -> ed25519-dalek)
#   go    the module path; it also matches deeper paths and /vN suffixes
# A trailing "*" matches any name with that prefix (pqcrypto-* -> pqcrypto-mlkem).
# --------------------------------------------------------------------------

_OPENSSL = "OpenSSL: TLS, RSA, ECC; from version 3.5 also ML-KEM, ML-DSA and SLH-DSA"

DEPENDENCY_PACKAGES: Dict[str, Dict[str, Dict[str, str]]] = {
    "PQ101": {
        "pypi": {
            "rsa": "RSA",
            "ecdsa": "ECDSA",
            "pynacl": "X25519 and Ed25519",
            "ed25519": "Ed25519",
            "coincurve": "secp256k1",
            "secp256k1": "secp256k1",
            "eth-keys": "secp256k1",
        },
        "npm": {
            "node-rsa": "RSA",
            "jsrsasign": "RSA and ECDSA",
            "elliptic": "elliptic curves",
            "tweetnacl": "X25519 and Ed25519",
            "@noble/curves": "elliptic curves",
            "@noble/secp256k1": "secp256k1",
            "@noble/ed25519": "Ed25519",
            "secp256k1": "secp256k1",
        },
        "cargo": {
            "rsa": "RSA",
            "ecdsa": "ECDSA",
            "p256": "NIST P-256",
            "p384": "NIST P-384",
            "k256": "secp256k1",
            "secp256k1": "secp256k1",
            "ed25519": "Ed25519",
            "ed25519-dalek": "Ed25519",
            "x25519-dalek": "X25519",
            "curve25519-dalek": "Curve25519",
        },
        "go": {
            "github.com/decred/dcrd/dcrec/secp256k1": "secp256k1",
            "github.com/btcsuite/btcd/btcec": "secp256k1",
        },
        "maven": {
            "net.i2p.crypto:eddsa": "Ed25519",
            "org.bitcoinj:bitcoinj-core": "secp256k1",
            "org.web3j:crypto": "secp256k1",
        },
        "nuget": {
            "nbitcoin": "secp256k1",
            "nethereum.signer": "secp256k1",
            "chaos.nacl": "X25519 and Ed25519",
        },
        "composer": {
            "simplito/elliptic-php": "elliptic curves",
            "mdanter/ecc": "elliptic curves",
            "kornrunner/secp256k1": "secp256k1",
        },
        "gem": {
            "ed25519": "Ed25519",
            "ecdsa": "ECDSA",
            "x25519": "X25519",
        },
    },
    "PQ102": {
        "pypi": {
            "pycrypto": "abandoned since 2013, known vulnerabilities",
        },
        "npm": {
            "md5": "MD5",
            "js-md5": "MD5",
            "sha1": "SHA-1",
        },
        "cargo": {
            "md5": "MD5",
            "md-5": "MD5",
            "sha1": "SHA-1",
            "rust-crypto": "abandoned",
        },
        "go": {},
        "maven": {
            "org.bouncycastle:bcprov-jdk15on": "outdated: Bouncy Castle moved to bcprov-jdk18on",
            "org.bouncycastle:bcprov-jdk16": "outdated: Bouncy Castle moved to bcprov-jdk18on",
        },
        "nuget": {
            "portable.bouncycastle": "deprecated: replaced by BouncyCastle.Cryptography",
        },
        "composer": {},
        "gem": {},
        "deb": {
            "libssl1.0.0": "OpenSSL 1.0: end of life since 2019",
            "libssl1.0.2": "OpenSSL 1.0: end of life since 2019",
            "libssl1.1": "OpenSSL 1.1.1: end of life since 2023",
        },
        "apk": {
            "libssl1.1": "OpenSSL 1.1.1: end of life since 2023",
            "libcrypto1.1": "OpenSSL 1.1.1: end of life since 2023",
        },
    },
    "PQ103": {
        "pypi": {
            "cryptography": "general crypto toolbox",
            "pycryptodome": "general crypto toolbox",
            "pycryptodomex": "general crypto toolbox",
            "pyopenssl": "OpenSSL bindings",
            "paramiko": "SSH",
            "pyjwt": "JWT signing",
            "python-jose": "JWT / JOSE",
            "jwcrypto": "JWT / JOSE",
        },
        "npm": {
            "node-forge": "general crypto toolbox",
            "crypto-js": "general crypto toolbox",
            "jsonwebtoken": "JWT signing",
            "jose": "JWT / JOSE",
            "ssh2": "SSH",
        },
        "cargo": {
            "ring": "general crypto toolbox",
            "openssl": "OpenSSL bindings",
            "rustls": "TLS",
            "jsonwebtoken": "JWT signing",
        },
        "go": {
            "golang.org/x/crypto": "SSH, curve25519 and more",
            "github.com/golang-jwt/jwt": "JWT signing",
        },
        "maven": {
            "org.bouncycastle:bc*": "Bouncy Castle: general crypto toolbox",
            "com.google.crypto.tink:tink": "general crypto toolbox",
            "io.jsonwebtoken:jjwt*": "JWT signing",
            "com.nimbusds:nimbus-jose-jwt": "JWT / JOSE",
            "com.auth0:java-jwt": "JWT signing",
            "org.apache.sshd:sshd-*": "SSH",
            "com.jcraft:jsch": "SSH",
            "com.github.mwiede:jsch": "SSH",
            "org.conscrypt:conscrypt-*": "TLS",
        },
        "nuget": {
            "bouncycastle.cryptography": "general crypto toolbox",
            "nsec.cryptography": "X25519, Ed25519 and more",
            "system.identitymodel.tokens.jwt": "JWT signing",
            "microsoft.identitymodel.tokens": "JWT signing",
            "jose-jwt": "JWT / JOSE",
            "ssh.net": "SSH",
            "sodium.core": "libsodium bindings",
        },
        "composer": {
            "phpseclib/phpseclib": "RSA, SSH and more",
            "firebase/php-jwt": "JWT signing",
            "lcobucci/jwt": "JWT signing",
            "web-token/*": "JWT / JOSE",
            "paragonie/sodium_compat": "libsodium",
            "paragonie/halite": "libsodium",
        },
        "gem": {
            "jwt": "JWT signing",
            "json-jwt": "JWT / JOSE",
            "net-ssh": "SSH",
            "rbnacl": "libsodium",
            "openssl": "OpenSSL bindings",
        },
        "deb": {
            "openssl": _OPENSSL, "libssl3": _OPENSSL, "libssl3t64": _OPENSSL,
            "libgnutls30": "GnuTLS", "libgnutls30t64": "GnuTLS",
            "libgcrypt20": "libgcrypt", "libnettle8": "Nettle", "libnettle8t64": "Nettle",
            "libsodium23": "libsodium", "openssh-server": "SSH", "openssh-client": "SSH",
            "libssh-4": "SSH", "libnss3": "NSS", "libmbedcrypto7": "Mbed TLS",
            "libmbedcrypto7t64": "Mbed TLS", "libwolfssl*": "wolfSSL",
        },
        "apk": {
            "openssl": _OPENSSL, "libssl3": _OPENSSL, "libcrypto3": _OPENSSL,
            "gnutls": "GnuTLS", "libgcrypt": "libgcrypt", "nettle": "Nettle",
            "libsodium": "libsodium", "openssh-server": "SSH", "openssh-client": "SSH",
            "openssh": "SSH", "libssh": "SSH", "nss": "NSS", "mbedtls": "Mbed TLS",
            "wolfssl": "wolfSSL",
        },
    },
    "PQ190": {
        "pypi": {
            "liboqs-python": "liboqs: ML-KEM, ML-DSA and more",
            "pqcrypto": "PQClean algorithms",
            "kyber-py": "ML-KEM",
            "dilithium-py": "ML-DSA",
        },
        "npm": {
            "@noble/post-quantum": "ML-KEM, ML-DSA, SLH-DSA",
            "crystals-kyber": "Kyber",
            "mlkem": "ML-KEM",
        },
        "cargo": {
            "ml-kem": "ML-KEM",
            "ml-dsa": "ML-DSA",
            "slh-dsa": "SLH-DSA",
            "libcrux-ml-kem": "ML-KEM",
            "oqs": "liboqs",
            "pqcrypto": "PQClean algorithms",
            "pqcrypto-*": "PQClean algorithms",
        },
        "go": {
            "github.com/cloudflare/circl": "ML-KEM, ML-DSA and more",
            "github.com/open-quantum-safe/liboqs-go": "liboqs",
        },
        "maven": {},
        "nuget": {},
        "composer": {},
        "gem": {},
        "deb": {"liboqs*": "liboqs: ML-KEM, ML-DSA and more"},
        "apk": {"liboqs*": "liboqs: ML-KEM, ML-DSA and more"},
    },
}


def _package_list(rule_id: str) -> str:
    parts = []
    for eco, packages in DEPENDENCY_PACKAGES[rule_id].items():
        if packages:
            parts.append(f"{ECOSYSTEM_LABEL[eco]}: " + ", ".join(sorted(packages)))
    return "; ".join(parts)


def _dep_rule(rule_id, title, severity, category, why, fix) -> Rule:
    return Rule(
        id=rule_id,
        title=title,
        severity=severity,
        category=category,
        pattern=re.compile(r"(?!)"),  # never matches: dependency rules use the table
        why=why,
        fix=fix,
        match=_package_list(rule_id),
        kind="dependency",
    )


_DEP_CAVEAT = (" Having it installed is a strong hint, not proof, that your app "
               "relies on it.")

DEP_RULES = [
    _dep_rule(
        "PQ101", "Dependency built on quantum-breakable crypto", "medium", "quantum-broken",
        "This library exists to do RSA, elliptic-curve or similar public-key crypto, "
        "which a large quantum computer could break." + _DEP_CAVEAT,
        "Find where your code calls it (cryptexpiry's code rules flag those lines). Plan a "
        "move to ML-KEM / ML-DSA, ideally as a hybrid, with a library that offers them.",
    ),
    _dep_rule(
        "PQ102", "Dependency for weak or abandoned crypto", "medium", "classical-weak",
        "This library provides algorithms that are already broken today (MD5, SHA-1) "
        "or is no longer maintained, quantum or not." + _DEP_CAVEAT,
        "Replace pycrypto with pycryptodome or cryptography. Replace MD5 / SHA-1 "
        "packages with SHA-256 from your platform's standard crypto.",
    ),
    _dep_rule(
        "PQ103", "General-purpose crypto dependency", "low", "review",
        "This library offers both safe and quantum-breakable algorithms. Whether you "
        "are exposed depends on which parts you call.",
        "Check the code findings for how you use it. Prefer versions or settings that "
        "offer ML-KEM / ML-DSA or hybrid post-quantum TLS where available.",
    ),
    _dep_rule(
        "PQ190", "Post-quantum crypto dependency", "info", "pq-ready",
        "This library implements NIST post-quantum algorithms. Good news.",
        "Use it as a hybrid with a classical algorithm and keep it updated: "
        "post-quantum implementations are still young.",
    ),
]

# --------------------------------------------------------------------------
# Key and certificate rules (keys.py decodes the objects; these say what a hit means)
# --------------------------------------------------------------------------

_KEY_SOURCES = ("PEM blocks in any text file (certificates, certificate requests, public and "
                "private keys), DER files (.der .cer .crt), SSH keys (*.pub, authorized_keys, "
                "known_hosts, OpenSSH private keys), JSON Web Keys (.json .jwk .jwks) and "
                "keystores (.p12 .pfx .jks .jceks .keystore .bks)")


def _key_rule(rule_id, title, severity, category, why, fix) -> Rule:
    return Rule(id=rule_id, title=title, severity=severity, category=category,
                pattern=re.compile(r"(?!)"), why=why, fix=fix, match=_KEY_SOURCES, kind="key")


_REISSUE = ("Plan a replacement certificate with a post-quantum or hybrid key once your "
            "certificate authority and clients support it; until then, prefer shorter "
            "lifetimes.")

KEY_RULES = [
    _key_rule(
        "PQ201", "Certificate valid past 2030 with a quantum-breakable key", "high",
        "quantum-broken",
        "This certificate is still valid after 2030, when NIST deprecates RSA, ECDSA and "
        "EdDSA. Whatever it protects or signs will rely on a key a quantum computer could "
        "break.",
        "Shorten its lifetime so it ends by 2030, or plan its replacement with a "
        "post-quantum or hybrid certificate once your certificate authority and clients "
        "support one.",
    ),
    _key_rule(
        "PQ202", "Certificate with a quantum-breakable key", "medium", "quantum-broken",
        "The certificate's key (RSA, ECDSA or EdDSA) could be broken by a large quantum "
        "computer. It expires before the 2030 deprecation date.",
        _REISSUE,
    ),
    _key_rule(
        "PQ203", "Expired certificate", "info", "review",
        "The certificate has expired. It no longer protects anything, but it may still be "
        "loaded somewhere, or be left over.",
        "Remove it if nothing uses it.",
    ),
    _key_rule(
        "PQ204", "Weak key or certificate (RSA under 2048 bits, DSA, SHA-1 or MD5)", "high",
        "classical-weak",
        "Short RSA keys, DSA and SHA-1 or MD5 signatures are weak today, without any "
        "quantum computer.",
        "Replace the key or certificate: at least RSA-3072 or ECDSA P-256 for now, and plan "
        "for ML-DSA.",
    ),
    _key_rule(
        "PQ205", "Certificate or key with an unrecognised algorithm", "low", "review",
        "cryptexpiry doesn't know this algorithm identifier (OID). It may be an experimental "
        "or composite post-quantum scheme, or something proprietary.",
        "Check what it is. If it should be known, add it to the table in keys.py.",
    ),
    _key_rule(
        "PQ210", "Private key in the repository", "critical", "secret",
        "Anyone who can read the repository, now or in its history, can use this key to "
        "impersonate you or decrypt your traffic. This matters whatever the algorithm.",
        "Revoke or rotate the key, remove it from the repository and its history (git "
        "filter-repo), and load keys from a secret store or environment at runtime.",
    ),
    _key_rule(
        "PQ211", "Private key in test or example files", "low", "secret",
        "A private key in a test, example or fixture folder. Usually a throwaway key, but "
        "it shouldn't be used anywhere real.",
        "Make sure the key protects nothing real. Generating test keys at test time avoids "
        "the question altogether.",
    ),
    _key_rule(
        "PQ212", "Public key with a quantum-breakable algorithm", "medium", "quantum-broken",
        "A public key (PEM, SSH or JSON Web Key) for RSA, ECDSA or EdDSA. A large quantum "
        "computer could derive the private key from it.",
        "Inventory where it is trusted (SSH logins, token verification, pinning) and plan "
        "its replacement with ML-DSA or a hybrid as your tools add support.",
    ),
    _key_rule(
        "PQ213", "Encrypted private key or keystore", "medium", "secret",
        "An encrypted private key or a keystore (.p12, .jks...). Its contents can't be "
        "inspected, and an encrypted key in a repository can still be attacked offline.",
        "Keep keys and keystores out of the repository; make sure the password isn't "
        "stored next to it.",
    ),
]

ALL_RULES = RULES + DEP_RULES + KEY_RULES
RULES_BY_ID = {r.id: r for r in ALL_RULES}


def make_code_rule(rule_id: str, title: str, severity: str, category: str, pattern: str,
                   why: str, fix: str, exts=None, whole_word: bool = True,
                   case_sensitive: bool = False) -> Rule:
    """A code rule built from config values (see config.py). Raises re.error on a
    bad pattern."""
    flags = 0 if case_sensitive else re.IGNORECASE
    return Rule(id=rule_id, title=title, severity=severity, category=category,
                pattern=re.compile(_tok(pattern) if whole_word else pattern, flags),
                why=why, fix=fix, exts=frozenset(exts) if exts else None, match=pattern)


@contextmanager
def customized(severity: Optional[Dict[str, str]] = None,
               custom: Optional[List[Rule]] = None,
               category: Optional[Dict[str, str]] = None,
               fix: Optional[Dict[str, str]] = None) -> Iterator[None]:
    """Apply severity / category overrides and add custom rules for one run.
    RULES_BY_ID and ALL_RULES are changed in place (the reports read them) and
    restored afterwards, so one run's config can't leak into the next."""
    saved_by_id = dict(RULES_BY_ID)
    saved_all = list(ALL_RULES)
    try:
        for rule in custom or []:
            RULES_BY_ID[rule.id] = rule
            ALL_RULES.append(rule)
        changes: Dict[str, Dict[str, str]] = {}
        for rule_id, level in (severity or {}).items():
            changes.setdefault(rule_id, {})["severity"] = level
        for rule_id, kind in (category or {}).items():
            changes.setdefault(rule_id, {})["category"] = kind
        for rule_id, text in (fix or {}).items():
            changes.setdefault(rule_id, {})["fix"] = text
        for rule_id, fields in changes.items():
            changed = replace(RULES_BY_ID[rule_id], **fields)
            RULES_BY_ID[rule_id] = changed
            ALL_RULES[:] = [changed if r.id == rule_id else r for r in ALL_RULES]
        yield
    finally:
        RULES_BY_ID.clear()
        RULES_BY_ID.update(saved_by_id)
        ALL_RULES[:] = saved_all
