# Changelog

All notable changes. Versions follow [semantic versioning](https://semver.org): within a
major version, the JSON report, SARIF and CBOM output only change in compatible ways
(fields are added, never renamed or removed).

## 1.0.0: first release

### What it scans
- **Code**: rules for RSA, elliptic curves, Diffie-Hellman/DSA, short key sizes, MD5/SHA-1,
  DES/3DES/RC4, ECB mode and legacy TLS, and recognition of the post-quantum algorithms
  (ML-KEM, ML-DSA, SLH-DSA, FN-DSA, LMS/XMSS, hybrids). API-aware rules for Java,
  .NET, Go, Node.js, OpenSSL, Rust, Swift and Godot. Mentions in comments and docs are
  reported separately, as info.
- **Dependencies**: manifests and lock files for Python, JavaScript, Rust, Go, Maven,
  Gradle, NuGet, Composer and Bundler, with dev-only detection and the chain that pulls
  each crypto library in.
- **Keys and certificates** committed to the repository: X.509, PEM, DER, SSH, JSON Web
  Keys and keystores, private keys, and certificates valid past 2030.
- **Container images** saved with `docker save`, `podman save` or as OCI archives, without
  Docker: OS packages (dpkg, apk), language libraries including fat jars, keys baked into
  the image, the application's code and server TLS settings.

### What it produces
- Text, Markdown, HTML, JSON, SARIF (for GitHub code scanning) and a CycloneDX 1.6 CBOM.
- The JSON report is a stable format, version 1, described by `schema/report-v1.json`.
- `cryptexpiry merge` combines CBOMs from many projects into one inventory.
- Policies (NIST, CNSA 2.0, EU) that grade findings against a deadline.
- Baselines to report only what's new, a config file, inline ignores, a GitHub Action and
  a pre-commit hook.

### Safe on untrusted code
- Reads only: no network, no subprocesses, and files are only written where you ask.
- Doesn't follow symlinks or junctions out of the scanned folder and never reads FIFOs or
  devices; report files replace a symlink at their path instead of writing through it.
- Everything that comes from the scanned files is escaped in reports: control characters,
  direction overrides, invisible Unicode, Markdown and HTML.
- Caps on file sizes, line lengths, nesting, archive entries and config limits, and
  custom patterns that could backtrack for ages are refused. See `SECURITY.md`.
