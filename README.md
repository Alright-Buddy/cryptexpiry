# cryptexpiry

```
                       _                  _
  ___ _ __ _   _ _ __ | |_ _____  ___ __ (_)_ __ _   _
 / __| '__| | | | '_ \| __/ _ \ \/ / '_ \| | '__| | | |
| (__| |  | |_| | |_) | ||  __/>  <| |_) | | |  | |_| |
 \___|_|   \__, | .__/ \__\___/_/\_\ .__/|_|_|   \__, |
           |___/|_|                |_|           |___/
```

**Find the cryptography in your code that a quantum computer could break, and learn what to replace it with.**

*RSA and elliptic curves have an expiry date: the day a quantum computer can run Peter Shor's 1994 algorithm. cryptexpiry finds them before then.*

Most software protects data with a handful of algorithms (RSA, elliptic curves) that a large
enough quantum computer will be able to break. Data sent today can be recorded now and
decrypted later ("harvest now, decrypt later"), and standards bodies have set dates for
retiring these algorithms: NIST deprecates them after 2030 and disallows them after 2035.

Before anyone can replace them, they have to find them. cryptexpiry does that: it reads a
project (its code, its dependencies and the dependencies of those, and the keys and
certificates stored in it) and produces a list of
every place that uses quantum-breakable or already-weak cryptography, how serious each one
is, and what to switch to. It can grade the project against different rulebooks (NIST, the
NSA's CNSA 2.0, or EU guidance), track progress over time, and hand the list to other tools
in standard formats.

It reads files; it doesn't connect to servers, change any code, or encrypt anything.

- No dependencies, pure Python 3.11+
- Plain-English results, with the technical detail one command away
- Reports for people (terminal, HTML, Markdown) and for tools (JSON, SARIF, CycloneDX CBOM)
- CI friendly: `--fail-on high` returns exit code 1
- Checks your dependencies too, including the ones your dependencies pull in, and shows
  who pulled each crypto library in (`ethers → @ethersproject/signing-key → elliptic`)
- Grades against NIST, CNSA 2.0 or EU (BSI/ANSSI) rules, down to parameter sizes like ML-KEM-768
- Finds certificates and keys in the repository: algorithm, key size, certificates still valid
  after 2030, and private keys that shouldn't be committed (key material is never printed)
- Baseline mode, so CI only fails on newly added crypto
- Knows about Godot projects (`.gd`, `.cs`, skips `.godot/`)

<!--
## Why this exists

A couple of sentences in your own words: why you built cryptexpiry, and who it's for.
Remove the comment markers around this section to show it.
-->

## Quick start

```bash
pip install cryptexpiry          # from PyPI
cryptexpiry .                    # scan the current folder
```

Other ways to install: `pip install "git+https://github.com/Alright-Buddy/cryptexpiry"` for the
latest code, or `pip install .` in a checkout. No install needed at all:
`PYTHONPATH=src python -m cryptexpiry .`

### In CI or as a commit hook

As a GitHub Action (see `examples/github-action.yml` for code-scanning upload):

```yaml
- uses: actions/checkout@v4
- uses: Alright-Buddy/cryptexpiry@v1.0.0
  with:
    args: "--skip-dev --fail-on high"
```

With [pre-commit](https://pre-commit.com), in `.pre-commit-config.yaml`:

```yaml
- repo: https://github.com/Alright-Buddy/cryptexpiry
  rev: v1.0.0
  hooks:
    - id: cryptexpiry
```

## What you get

```
cryptexpiry 1.0.0  ·  scanned 2 files, skipped 0

Verdict: 2 places use crypto a quantum computer could break and 1 place uses
crypto that is already weak today. 1 place already uses quantum-safe crypto.

server/auth.py
  line 3:7     HIGH     PQ001 RSA
      key = rsa.generate_private_key(65537, 2048)
      A large enough quantum computer could break this.
  ...

What to do first
  1. RSA  ·  high  ·  2 places  (PQ001)
     Key exchange / encryption: hybrid X25519 + ML-KEM-768 (FIPS 203).
     Signatures: ML-DSA (FIPS 204), or SLH-DSA (FIPS 205) for long-lived roots.
  2. MD5 / SHA-1  ·  medium  ·  1 place  (PQ007)
     Use SHA-256 or SHA-384 (SHA-3 works too). For passwords use Argon2id.

Full background on any rule: cryptexpiry --explain PQ001
```

Files are listed worst-first. Every hit shows the code, what it means in one sentence, and
the to-do list tells you what to switch to.

## Want the details on a rule?

```bash
cryptexpiry --explain PQ001    # what it is, why it matters, what to use, the exact regex
cryptexpiry --list-rules       # every rule at a glance
```

## Report formats

| Format | Use it for | Command |
|---|---|---|
| `text` | Reading in your terminal (default) | `cryptexpiry .` |
| `html` | A single page to open or send to someone, works offline, light and dark mode | `cryptexpiry . -f html -o report.html` |
| `markdown` | Pull requests and wikis | `cryptexpiry . -f markdown -o report.md` |
| `compact` | One `file:line:col` line per hit, so editors and grep can jump to it | `cryptexpiry . -f compact` |
| `json` | Your own scripts: a stable, versioned format (see below) | `cryptexpiry . -f json` |
| `sarif` | GitHub code scanning alerts | `cryptexpiry . -f sarif -o cryptexpiry.sarif` |
| `cbom` | A CycloneDX 1.6 cryptographic bill of materials | `cryptexpiry . -f cbom -o cbom.json` |

### The JSON format is stable

`--format json` writes format version 1, described by a JSON Schema in
[`schema/report-v1.json`](schema/report-v1.json). Within version 1, fields are only ever
*added*: none is renamed, removed or given another meaning, so scripts keep working across
cryptexpiry releases. Each report says what it is:

```json
{
  "$schema": "https://raw.githubusercontent.com/Alright-Buddy/cryptexpiry/main/schema/report-v1.json",
  "format": "cryptexpiry-report",
  "format_version": 1,
  "summary": { "by_severity": { "critical": 0, "high": 2, "...": 0 }, "...": "..." },
  "findings": [ { "rule_id": "PQ001", "severity": "high", "path": "src/keys.py", "line": 7, "...": "..." } ]
}
```

Read fields you need and ignore ones you don't know. The `verdict` sentence is for people
and its wording may change; count findings from `summary.by_severity` instead. SARIF and the
CBOM follow their own standards (SARIF 2.1.0, CycloneDX 1.6).

## Useful options

| Option | What it does |
|---|---|
| `--min-severity medium` | Hide findings below this level (default `low`; `info` also shows quantum-safe crypto) |
| `--fail-on high` | Exit with code 1 if anything at this level or above is found (`never` turns it off, even when the config sets it) |
| `--exclude "vendor/"` | Skip matching files or folders (repeatable) |
| `--max-size 500000` | Skip files larger than this many bytes (default 1 MB; lock files up to 50 MB) |
| `--skip-dev` | Leave out dev, test and build dependencies: they don't ship to your users |
| `--direct-only` | Skip lock files: only report crypto you use or depend on directly |
| `--comments skip` | What to do with matches that are only mentioned in a comment or a docs file: `lower` (default: report as info), `skip`, or `keep` at full severity |
| `--write-baseline [FILE]` | Save every current finding as the baseline (default `cryptexpiry-baseline.json`) |
| `--baseline FILE` | Only report findings that are new since the baseline |
| `--config FILE` / `--no-config` | Use this config file / ignore config files |
| `--no-color` | Plain terminal output (also respects `NO_COLOR`) |

Exit codes: `0` fine, `1` a finding reached `--fail-on`, `2` usage error.

## What it looks for

| Rule | Finds | Meaning |
|---|---|---|
| PQ001 | RSA, JWT `RS*`/`PS*` | Quantum-breakable |
| PQ002 | ECDSA, ECDH, NIST/brainpool curves, JWT `ES*` | Quantum-breakable |
| PQ003 | Ed25519, Ed448, EdDSA | Quantum-breakable |
| PQ004 | X25519 / X448 used alone (hybrid `X25519MLKEM768` is fine) | Quantum-breakable |
| PQ005 | Diffie-Hellman, DSA (ML-DSA and SLH-DSA are fine) | Quantum-breakable |
| PQ006 | AES-128 | Quantum-weakened, still OK for most uses |
| PQ007 | MD5, SHA-1 | Weak today |
| PQ008 | DES, 3DES, RC4 | Weak today |
| PQ009 | SSLv2/3, TLS 1.0/1.1 | Weak today |
| PQ010 | secp256k1 (Bitcoin/Ethereum-style signatures) | Quantum-breakable |
| PQ011 | Godot TLS/DTLS networking | Worth a look |
| PQ012 | SHA-256 (info; only CNSA 2.0 asks for SHA-384/512) | Worth a look |
| PQ301 | RSA, DSA or DH key generated with fewer than 2048 bits (`RSA.generate(1024)`, `modulusLength: 1024`, `ssh-keygen -b 1024`...) | Weak today |
| PQ302 | Godot `Crypto`, `CryptoKey`, self-signed certificates (always RSA under the hood) | Quantum-breakable |
| PQ303 | ECB mode (`AES/ECB`, `MODE_ECB`, `aes-128-ecb`...) | Weak today |
| PQ901–PQ903 | ML-KEM-512 / -768 / -1024 (Kyber) | Quantum-safe |
| PQ904–PQ906 | ML-DSA-44 / -65 / -87 (Dilithium) | Quantum-safe |
| PQ907 | SLH-DSA (SPHINCS+) | Quantum-safe |
| PQ908 | FN-DSA (Falcon): FIPS 206 isn't final yet | Quantum-safe, not yet standard |
| PQ909 | LMS / XMSS stateful hash-based signatures | Quantum-safe |
| PQ910, PQ911 | Hybrid key exchange: X25519MLKEM768, SecP384r1MLKEM1024 and other spellings | Quantum-safe |
| PQ912 | Pre-standard draft `X25519Kyber768Draft00` | Worth a look: switch to the standard |
| PQ900 | ML-KEM, ML-DSA, liboqs... where the parameter set isn't visible | Quantum-safe |

Whether a quantum-safe algorithm is *acceptable* depends on the rulebook: see Policies below.

These are code rules: patterns matched in source and config files. They know the API
names of the common crypto libraries too, where the algorithm isn't spelled out:
`KeyPairGenerator.getInstance("EC")` and `SHA256withRSA` in Java, `RSACryptoServiceProvider`
and `ECDsa` in .NET, `elliptic.P256()` and `tls.CurveP256` in Go, `createECDH` and
`generateKeyPair('ec')` in Node.js, `EC_KEY_new_by_curve_name` and `EVP_PKEY_EC` in OpenSSL,
`p256::` and `k256::` in Rust, `P256.Signing` in Swift, and Godot's `Crypto` class.
`cryptexpiry --explain <rule>` lists what each rule recognises. The dependency rules are
described in the next section.

### Comments and documentation

A match in a comment, a docstring or a documentation file (`.md`, `.rst`, `.txt`...) is a
*mention*, not crypto in use: `# TODO: replace RSA` doesn't make a program use RSA. By
default mentions are reported as `info` with "(in a comment)" or "(in documentation)" after
the title, so they stay out of the list and out of `--fail-on`, and the CBOM leaves them
out. The text report says how many it didn't list.

| `--comments` / `comments = ...` | Mentions are |
|---|---|
| `lower` (default) | reported as `info` (see them with `--min-severity info`) |
| `skip` | left out |
| `keep` | reported at the rule's full severity, like code |

cryptexpiry finds comments with a small tokenizer for each language family (C-like, `#`
comments, `--` comments, markup, INI files...). It skips over strings, so the `//` in
`"https://..."` isn't a comment, and when unsure it treats text as code, so a real finding
is never hidden by mistake.

The suggested replacements follow the NIST standards: ML-KEM (FIPS 203) for key exchange,
ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) for signatures, combined with a classical algorithm
(a "hybrid") during the transition. AES-256 and SHA-256/384 hold up against known quantum
attacks.

## Policies: NIST, CNSA 2.0 or EU

Rulebooks disagree on details, so `--policy` (or `policy = "..."` in the config) grades the
same scan against a specific one:

| Policy | For | What changes |
|---|---|---|
| `nist` (default) | Most projects | FIPS 203/204/205 and the NIST IR 8547 schedule (final since October 2026): RSA, ECC and DH deprecated after 2030, disallowed after 2035 |
| `cnsa2` | US national security systems and their suppliers | Only ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384/512; LMS/XMSS for firmware signing. ML-KEM-768, ML-DSA-65, SLH-DSA and FN-DSA are "not allowed by policy" |
| `eu` | European organisations (BSI, ANSSI) | Security category 3 or higher (ML-KEM-768+, ML-DSA-65+), deployed as a hybrid with a classical algorithm; EU roadmap and BSI end dates |

Under a policy, each finding shows what that rulebook says ("CNSA 2.0 requires ML-KEM-1024."),
the to-do list gives that rulebook's fix, and the report lists its deadlines. Quantum-safe
crypto a rulebook rejects gets its own category, "not allowed by policy", so it is counted
rather than praised.

```bash
cryptexpiry . --policy cnsa2
cryptexpiry --list-policies          # every policy with its deadlines and sources
cryptexpiry --explain PQ902          # how each policy judges ML-KEM-768
```

Policies are plain data in `src/cryptexpiry/policies.py`, with their sources and an "as of"
date. Rulebooks change; when one does, that file is the one place to update. Your config's
own `[rules] severity` overrides still win over the policy.

## Container images

Point cryptexpiry at a saved image to see what crypto it actually ships:

```bash
docker save myapp:latest -o myapp.tar      # or: podman save, skopeo copy ... oci-archive:myapp.tar
cryptexpiry myapp.tar
```

```
myapp.tar:/etc/ssh/ssh_host_ed25519_key
  line 1:1       CRITICAL PQ210 Private key in the image (Ed25519)
myapp.tar:/var/lib/dpkg/status
  line 5:1       LOW      PQ103 libssl3t64 3.0.13-0ubuntu3.4 (OpenSSL: TLS, RSA, ECC; ...)
```

Docker does not have to be installed: cryptexpiry reads the tar file itself, Docker's
`manifest.json` layout and the OCI image layout, with plain or gzip-compressed layers. It
looks at the image the way a container sees it: a file comes from the highest layer that
has it, and files deleted in a later layer are gone.

| What | Where | Reported as |
|---|---|---|
| OS packages | `dpkg` (Debian, Ubuntu, distroless) and `apk` (Alpine): OpenSSL, GnuTLS, libgcrypt, OpenSSH... | PQ102 (OpenSSL 1.x is end of life) or PQ103; OpenSSL 3.5 and later is marked as offering ML-KEM and ML-DSA |
| Installed libraries | Python `site-packages`, `node_modules`, Ruby gems, Java jars (also inside Spring Boot and WAR files), .NET `*.deps.json`, Composer's `installed.json` | PQ101 to PQ190, with the installed version |
| Keys and certificates | Anywhere, such as SSH host keys baked into the image, which every container then shares | PQ201 to PQ213 |
| Code and settings | The application's own files, and server settings in `/etc` (nginx, Apache, HAProxy, sshd...) | The code rules |

Skipped on purpose: the system's public CA bundle, test keys inside third-party packages,
and the operating system's own files (they'd bury your findings). Lock files inside the
image are skipped too, since the installed packages are the truth. `--exclude` works on
paths inside the image (`--exclude "app/tests/"`). Images are read as streams and nothing
is unpacked to disk; links inside the image are never followed, and reading stops at 16 GB
decompressed, so a hostile image can't fill your disk or memory.

Not yet: zstd-compressed layers (save with gzip or none), RPM databases (Red Hat, Fedora),
and the libraries compiled into Go and Rust binaries.

## Combining projects: cryptexpiry merge

Each project's CI can write its own CBOM; `cryptexpiry merge` turns them into one inventory for
a whole organisation:

```bash
cryptexpiry . -f cbom -o api.cbom.json            # in each repository's CI (--name sets the label)
cryptexpiry merge api.cbom.json web.cbom.json worker.cbom.json -o company.cbom.json
cryptexpiry merge *.cbom.json -f text              # a table: what is used where
```

```
Merged 3 CBOMs: api, web, worker

Crypto / library                  Places  Projects
RSA                                   36  api, web, worker
Certificate api.example.com            2  api, worker
org.bouncycastle:bcprov-jdk15on        1  worker
```

The same algorithm, library (same package URL) or certificate (same hash) in several inputs
becomes one component, with every occurrence prefixed by its project (`api:src/keys.py`)
and a `cryptexpiry:source` property per project. Each input is labelled with the name in its
CBOM, which is the scanned folder's name or the image's tag unless you pass `--name`.
CBOMs from other tools can be merged too. The result is a valid CycloneDX 1.6 document.

## Keys and certificates

Certificates and keys committed to a repository are crypto too, and often the easiest to
forget. cryptexpiry decodes them (with its own small DER reader, no OpenSSL needed) and reports
the algorithm, key size, names and dates:

```
deploy/api.pem
  line 1:1       HIGH     PQ201 RSA-2048 certificate for api.example.com, valid until 2040-01-01
config/server.key
  line 1:1       CRITICAL PQ210 Private key in the repository (ECDSA P-256)
```

| Rule | What | Severity |
|---|---|---|
| PQ201 | Certificate with an RSA/ECDSA/EdDSA key, still valid after 2030 | high |
| PQ202 | Certificate with an RSA/ECDSA/EdDSA key, expiring by 2030 | medium |
| PQ203 | Expired certificate | info |
| PQ204 | Weak today: RSA under 2048 bits, DSA, SHA-1 or MD5 signature | high |
| PQ205 | Algorithm cryptexpiry doesn't recognise (maybe an experimental PQ scheme) | low |
| PQ210 | Private key in the repository | critical |
| PQ211 | Private key in a test, example or fixture folder | low |
| PQ212 | Public key (PEM, SSH, JSON Web Key) with an RSA/ECDSA/EdDSA algorithm | medium |
| PQ213 | Encrypted private key or keystore (`.p12`, `.jks`...) | medium |

Post-quantum certificates and keys (ML-DSA, ML-KEM, SLH-DSA) are reported under the same
rules as in code (PQ901 to PQ907), so policies grade them by parameter size: an ML-DSA-65
certificate is fine under NIST but not under CNSA 2.0.

Where it looks:

- **PEM blocks** in any text file: `.pem`, `.crt`, `.key`, but also a certificate pasted into a
  YAML file, a Go raw string, or a JSON file with escaped newlines (cloud service-account keys)
- **Binary DER files**: `.der`, `.cer`, `.crt`, `.key`, `.pk8`, `.p8`
- **SSH keys**: `*.pub`, `authorized_keys`, `known_hosts`, OpenSSH private keys
- **JSON Web Keys** in `.json`, `.jwk` and `.jwks` files
- **Keystores**: `.p12`, `.pfx`, `.jks`, `.jceks`, `.keystore`, `.bks` are reported without
  being opened (they're encrypted)

Reports describe a key, they never contain it: no report format includes key material,
and the test suite checks that. Each key or certificate is identified by the SHA-256 of
its encoding, so a baseline entry stays valid when the key moves within its file, and the
CBOM lists a certificate that appears in two files once, with two occurrences.

To silence one, put the comment on the line above it (PEM blocks have no room for one):

```
# cryptexpiry:ignore=PQ211 throwaway key, generated for the integration tests
-----BEGIN PRIVATE KEY-----
```

## Dependencies

A crypto library's name often doesn't say what it does: `elliptic`, `k256` or `PyNaCl` are
all quantum-breakable public-key crypto. So cryptexpiry also reads your dependency manifests and
looks each package up in a table of known crypto libraries.

| Manifest | What is read |
|---|---|
| `requirements*.txt`, `requirements*.in` | every requirement line (options like `-r`, `-e` and URLs are skipped) |
| `pyproject.toml` | `[project]` dependencies, optional dependencies, dependency groups, Poetry dependencies |
| `Pipfile` | `[packages]` and `[dev-packages]` |
| `package.json` | dependencies, devDependencies, peerDependencies, optionalDependencies (npm aliases like `"npm:elliptic@6"` resolve to the real package) |
| `Cargo.toml` | all `dependencies` tables, including dev, build, target and workspace ones, and renamed crates |
| `go.mod` | `require` lines and blocks; `// indirect` entries count as pulled in |
| `pom.xml` (Maven) | `<dependency>` entries; `test` scope and build plugin dependencies are dev; `<dependencyManagement>` (version pins only) and exclusions are skipped |
| `build.gradle`, `build.gradle.kts` | `"group:artifact:version"` and `group = ..., name = ...` forms; `test*`, `kapt`, `ksp`, `annotationProcessor` and `classpath` configurations are dev |
| `gradle/libs.versions.toml` | the `[libraries]` of a Gradle version catalog |
| `*.csproj`, `*.fsproj`, `*.vbproj`, `packages.config` (NuGet) | `PackageReference` / `package` entries; `PrivateAssets="all"` (analyzers, build tools) is dev |
| `composer.json` (PHP) | `require` and `require-dev`; platform requirements like `php` and `ext-openssl` are skipped |
| `Gemfile`, `*.gemspec` (Ruby) | `gem` lines, `group :development, :test do` blocks and `group:` options; `add_development_dependency` is dev |

XML build files (`pom.xml`, `*.csproj`, `packages.config`) are read with a strict parser that
refuses DOCTYPE and entity declarations, so a hostile build file can't make cryptexpiry expand
an "XML bomb" or read other files.

| Rule | Meaning | Examples |
|---|---|---|
| PQ101 | Library built on quantum-breakable crypto | `ecdsa`, `PyNaCl`, `elliptic`, `@noble/curves`, `k256`, `ed25519-dalek`, `NBitcoin`, `net.i2p.crypto:eddsa` |
| PQ102 | Library for weak or abandoned crypto | `pycrypto`, `md5`, `sha1`, `bcprov-jdk15on`, `Portable.BouncyCastle` |
| PQ103 | General crypto toolbox, depends on what you call | `cryptography`, `jsonwebtoken`, `ring`, `golang.org/x/crypto`, Bouncy Castle, Tink, `phpseclib`, `jwt` (Ruby) |
| PQ190 | Post-quantum library (good news) | `liboqs-python`, `@noble/post-quantum`, `ml-kem`, `github.com/cloudflare/circl` |

`cryptexpiry --explain PQ101` lists every package it knows. Names are matched the way each
ecosystem compares them, so `PyNaCl`, `pynacl` and `py.nacl` count as the same PyPI package.

Things to know:

- A library being installed is a strong hint, not proof, that your app uses that crypto.
  The code rules show where you actually call it.
- Manifests get only the dependency check. Otherwise `rsa==4.9` would be reported twice,
  once as a library and once as "RSA in code".
- In the CBOM, each crypto library becomes a CycloneDX `library` component with a package
  URL such as `pkg:npm/elliptic`.
- To add a package, add one line to `DEPENDENCY_PACKAGES` in `src/cryptexpiry/rules.py`.

### Dev-only dependencies

Crypto that only runs in tests, linters or build scripts never reaches your users, so
cryptexpiry tags it `dev only`, lists it after the rest and mentions it in the verdict. It keeps
its real severity; `--skip-dev` leaves it out entirely (handy with `--fail-on` in CI).

What counts as dev-only:

| Where | Dev-only |
|---|---|
| `package.json` | `devDependencies` |
| `Cargo.toml` | `[dev-dependencies]` and `[build-dependencies]` |
| `pyproject.toml` | `[dependency-groups]`, Poetry `dev-dependencies` and groups other than `main` (extras in `optional-dependencies` ship, so they count as normal) |
| `Pipfile` | `[dev-packages]` |
| requirements files | names like `requirements-dev.txt`, `-test`, `-lint`, `-docs`, `-ci`, `-build` |
| lock files | a library counts as dev-only when it can **only** be reached through dev dependencies; if anything that ships needs it too, it ships |

In the CBOM, dev-only libraries get the standard CycloneDX `scope: excluded`.

When a lock file sits next to a manifest (or above it, in workspaces), manifest findings
also show the installed version: `ecdsa 0.19.2 (ECDSA)`.

### What your dependencies pull in (lock files)

Most crypto in a project arrives indirectly: you add `python-jose`, and it brings `ecdsa`
and `rsa` along. Lock files list every installed package, so cryptexpiry reads them too and
traces each crypto library back to the dependency you actually chose:

```
Pulled in by your dependencies

api/uv.lock
  python-jose brings in:
    MEDIUM   PQ101 ecdsa 0.19.2 (ECDSA)  line 418
             python-jose → ecdsa
```

The to-do list then names the dependencies to look at first ("Start with paramiko (2),
python-jose (2)"), since upgrading or replacing those is what removes the crypto.

| Lock file | Chains? | Notes |
|---|---|---|
| `package-lock.json`, `npm-shrinkwrap.json` | yes | lockfile versions 1, 2 and 3, workspaces, nested `node_modules` versions |
| `yarn.lock` | yes | yarn 1 and yarn 2+ ("berry") |
| `pnpm-lock.yaml` | yes | lockfile versions 5, 6 and 9, workspaces (importers) |
| `Cargo.lock` | yes | workspaces, several versions of one crate |
| `uv.lock` | yes | extras and dev groups count only for your own project |
| `poetry.lock` | yes | your direct dependencies come from the `pyproject.toml` next to it |
| `Pipfile.lock` | no | the format doesn't record who depends on whom |
| `go.sum` | no | same; modules listed only for version resolution (`/go.mod` lines) are skipped |
| `gradle.lockfile` | no | a library used only in test or build configurations counts as dev |
| `packages.lock.json` (NuGet) | yes | every target framework; project references pass their dependencies on |
| `composer.lock` | yes | `packages-dev` counts as dev |
| `Gemfile.lock` | yes | gems from a local `path:` pass their dependencies on |

When a chain is unknown, the report says so and suggests your package manager's "why"
command (`npm explain`, `pnpm why`, `cargo tree -i`, `go mod why`).

Details:

- Lock-file findings are listed in their own section and counted separately in the verdict,
  so they don't drown out your own code. A package you already declare in a manifest is
  reported once, from the manifest.
- If two lock files in one folder describe the same package version (a leftover
  `package-lock.json` next to `pnpm-lock.yaml`, say), it is reported once.
- Lock files may be up to 50 MB; `--max-size` applies to other files only.
- `--direct-only` skips lock files entirely. Handy in CI if indirect findings shouldn't fail
  a build: note that `--fail-on` counts them otherwise.
- In the CBOM, lock-file libraries carry their version (`pkg:npm/elliptic@6.5.4`), the
  packages along each chain are included, and the links go into CycloneDX's standard
  `dependencies` section.
- Each package manager's lock format was tested against files produced by the real tool
  (see `tests/fixtures/locks`). Readers are dependency-free and keep exact line numbers.

## Config file

Put settings in `cryptexpiry.toml`, or in `[tool.cryptexpiry]` in your `pyproject.toml`. cryptexpiry
looks in the scanned folder and then every folder above it, up to the repository root (the
folder with `.git`). Flags on the command line override the file. Every key is optional:

```toml
min-severity = "low"
fail-on = "high"
skip-dev = true
exclude = ["vendor/", "legacy/*"]      # relative to this file's folder
baseline = "cryptexpiry-baseline.json"    # relative to this file's folder
comments = "lower"                     # mentions in comments/docs: lower, skip or keep

[rules]
disable = ["PQ011"]                    # turn rules off
severity = { PQ006 = "info" }          # change a rule's severity

[[rules.custom]]                       # your own code rules
id = "ACME001"
title = "In-house AcmeCipher"
severity = "high"
category = "classical-weak"            # quantum-broken, quantum-weakened, classical-weak, review, pq-ready
pattern = "AcmeCipher|acme_encrypt"    # regex, case-insensitive, whole words
why = "Home-grown cipher, never reviewed."
fix = "Use AES-256-GCM."
extensions = ["py", "js"]              # optional: only these file types

[[packages]]                           # teach cryptexpiry about more packages
ecosystem = "pypi"                     # pypi, npm, cargo or go
name = "acme-crypto"
rule = "PQ101"                         # PQ101, PQ102, PQ103 or PQ190
note = "wraps RSA"
```

A misspelled key is an error, with a suggestion ("unknown setting 'fail_on'. Did you mean
'fail-on'?"), so a typo can never silently switch a setting off. Custom rule ids can't start
with `PQ` (reserved for built-in rules), and a pattern that would match empty text, and so
flag every line, is refused. `cryptexpiry.toml` and `.cryptexpiryignore` themselves are never
scanned.

## Baseline: only report what's new

Most projects can't fix everything at once. A baseline records what exists today, so CI
only fails on crypto that gets **added**:

```bash
cryptexpiry . --write-baseline                          # accept today's findings
git add cryptexpiry-baseline.json
cryptexpiry . --baseline cryptexpiry-baseline.json --fail-on high   # in CI
```

The report then says "Baseline: 12 known findings hidden, 3 fixed since the baseline", and
the verdict starts with "New since the baseline:". Set `baseline = "..."` in the config to
use it on every run.

How findings are matched:

- Each finding gets a fingerprint from the rule, the file path **relative to the scanned
  folder**, and the code line itself (or the package name for dependencies). Line numbers
  aren't part of it, so adding lines above a finding doesn't make it new, and the baseline
  works on every machine.
- Identical findings are counted: a baseline with two `key = RSA` lines in a file reports a
  third one as new.
- The baseline remembers each finding's severity. Anything rated more serious now (a
  stricter `--policy`, a config override) comes back as new: accepting something as "info"
  isn't the same as accepting it as "high".
- A new version of the same dependency isn't new. Moving a file or editing the flagged line
  is: the finding then shows up again, on purpose.
- The baseline records every finding, whatever `--min-severity` or `--skip-dev` say, so
  changing those later can't make old findings look new. Options that change *what is
  scanned* (`--direct-only`, `--exclude`) do matter: findings they leave out count as fixed.
- The file has no timestamp, so rewriting it with nothing changed gives an identical file.
- The fingerprint also appears in JSON output and in SARIF's `partialFingerprints`, which
  GitHub uses to track the same alert across commits.

## Silencing false alarms

On a single line:

```python
key = RSA.generate(2048)  # cryptexpiry:ignore                    (all rules)
key = RSA.generate(2048)  # cryptexpiry:ignore=PQ001              (one rule)
key = RSA.generate(2048)  # cryptexpiry:ignore=PQ001 legacy API   (a reason after the ids is fine)
```

A mere mention in a comment doesn't need this: see "Comments and documentation".

Custom rule ids from your config work the same way (`# cryptexpiry:ignore=ACME-001`). For keys
and certificates, put the comment on the line above the key.

For whole folders, add a `.cryptexpiryignore` file at the scan root, one glob per line:

```
vendor/
tests/*
```

Always skipped: `.git`, `node_modules`, virtualenvs, `.godot`, `build`, `dist`, binaries,
files over 1 MB, the file you are writing with `-o`, and reports cryptexpiry wrote earlier (text,
HTML, Markdown, JSON, SARIF and CBOM are recognised by their header). Old `compact` output has
no header, so add it to `.cryptexpiryignore` if you keep it inside the scanned folder.

## The CBOM (cryptographic bill of materials)

`-f cbom` writes a CycloneDX 1.6 document. Each kind of cryptography found in code becomes
one `cryptographic-asset` component, each crypto library from a manifest becomes a `library`
component with a package URL, and every place they appear is listed under
`evidence.occurrences` with file, line and column. Algorithms carry a
`nistQuantumSecurityLevel` (0 means broken by a quantum computer); TLS findings become
`protocol` assets. Certificates become `certificate` assets (subject, issuer, validity dates)
and keys become `related-crypto-material` (private or public key, size). The CBOM ignores `--min-severity` and always includes quantum-safe
algorithms, because an inventory should show what you already migrated too.

The output is checked against the official CycloneDX 1.6 schema in the test suite (see
"Developing cryptexpiry"). Every component is marked `cryptexpiry:detection = pattern-match`, so
tools reading it know how each entry was found (`dependency-manifest` for libraries).

## Developing cryptexpiry

```bash
pip install -e ".[dev]"                     # adds the CycloneDX validator and Hypothesis
python -m unittest discover -v tests
```

Without the dev extra the schema and property tests are skipped and everything else still
runs. [CONTRIBUTING.md](CONTRIBUTING.md) explains the common changes: a library cryptexpiry
doesn't know, an API spelling it misses, a false alarm.
`.github/workflows/ci.yml` runs the tests on Python 3.11 to 3.14 and checks that cryptexpiry's
own repo scans clean.

## Running it in CI

`examples/github-action.yml` is a ready workflow that uploads SARIF results to GitHub code
scanning, so findings show up as alerts on pull requests.

## Adding a rule

Every rule is one entry in `src/cryptexpiry/rules.py`:

```python
_rule(
    "PQ0xx", "Title", "high", "quantum-broken",
    r"SomeAlgorithm|OtherSpelling",     # case-insensitive, whole words only
    "Why this is a problem.",
    "What to use instead.",
    exts=("py",),                       # optional: only these file extensions
),
```

Then add example lines to `tests/fixtures/api/`, each with an `@expect` comment naming the
rules it must trigger, and run `PYTHONPATH=src python -m unittest discover tests`. Patterns
must not match across lines (whitespace is spaces and tabs); a test checks that.

## FAQ

**Is the quantum apocalypse tomorrow?**
No. Today's quantum computers are nowhere near breaking RSA-2048, and nobody can tell you
the year one will. But two things don't wait for that day. Encrypted traffic recorded now
can be decrypted later ("harvest now, decrypt later"), so data that must stay secret for
ten years is already at risk if the crypto protecting it falls in ten years. And the
deadlines are already set: NIST deprecates RSA and elliptic curves after 2030 and disallows
them after 2035, and migrations of this size take years. So: no panic, but a list is a
good idea, and that's what cryptexpiry gives you.

**Do I have to fix everything it finds?**
No. Start with "What to do first" in the report: it lists the most serious findings first,
such as committed private keys and certificates still valid after 2030. Many findings
are a library upgrade or a config change. Use a baseline
(`--write-baseline`) so CI only complains about new crypto while you work through the rest.

## Limitations

`cryptexpiry` matches patterns in text. It tells code from comments, but it does not parse
code, follow data flow, open binaries (other than DER certificates and keys), or check what
your servers actually negotiate over the network. So:

- It can raise false alarms (a variable that happens to be called `rsa_count`) and miss
  things (crypto inside a dependency, a binary, or a config stored in a database; a key size
  set on a different line from the key generator).
- Lines longer than 5,000 characters are skipped, since they are almost always minified or
  generated code.
- A package installed under an alias in yarn (`"my-ec@npm:elliptic@6"`) is looked up by the
  alias name, so it can be missed in `yarn.lock`. npm aliases in `package.json` are handled.
- It can't judge how sensitive your data is or how long it has to stay secret. That is what
  decides how urgent a migration really is.
- Keystores (`.p12`, `.jks`...) and PGP keys are reported but not opened, so their algorithms
  are unknown. Private keys are found only in the formats listed above; it isn't a general
  secret scanner (for API tokens and passwords, use gitleaks or trufflehog).
- It's the start of an inventory, not a replacement for a security audit.

## Safe to run on code you don't trust

cryptexpiry is meant for CI, where it reads pull requests from anyone. It never runs code from
the repository and never uses the network. It doesn't follow symlinks out of the repository,
skips FIFOs and devices, refuses XML entity tricks, and no file can make it hang. Reports
show control characters and invisible Unicode (zero-width and tag characters, which can
carry hidden instructions for AI tools that read the report) as escapes, escape everything
in Markdown and HTML, hide secret-looking values in snippets, and never contain key
material. Nothing pasted into a file makes cryptexpiry skip it. A report written with
`-o` replaces a symlink planted at that path instead of writing through it.
[SECURITY.md](SECURITY.md) lists these promises and how to report a problem privately.

One thing is up to you: **start it with the `cryptexpiry` command** (as the GitHub Action and
the pre-commit hook do). `python -m cryptexpiry` puts the current folder first on Python's
import path, so run from inside an untrusted folder, a `cryptexpiry/` folder in it would run
instead of cryptexpiry. If you prefer `python -m`, use `python -P -m cryptexpiry`, which leaves
the current folder out.

## Related tools: scanning live servers

cryptexpiry reads code, manifests and lock files. It does not connect to servers. To check what
a running TLS or SSH endpoint actually negotiates (hybrid key exchange, certificate
signatures), use an endpoint scanner, for example:

- [pqscan.io](https://pqscan.io), a web-based checker for public and private sites
- [NFH26/pqscan](https://github.com/NFH26/pqscan), a CLI for TLS, SSH, IPsec and email (on PyPI as `pqscan`)
- [Hacker21-punk/pqscan](https://github.com/Hacker21-punk/pqscan), a Go CLI for TLS, SSH, mail and database protocols with CBOM output

Together they cover both halves: what your software contains, and what your servers offer.

## Roadmap

**After 1.0:** link each finding to the data it protects and how long that data must stay secret, estimate how hard each one is to migrate, and flag quantum-forgeable signed git history and files encrypted to RSA/ECC keys. cryptexpiry stays read-only.

## License

MIT
