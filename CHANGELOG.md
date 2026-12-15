# Changelog

All notable changes. Versions follow [semantic versioning](https://semver.org): within a
major version, the JSON report, SARIF and CBOM output only change in compatible ways
(fields are added, never renamed or removed).

## 1.0.0: first public release

The formats are stable from here: the JSON report (format version 1), SARIF and the CBOM.

### Security
- Invisible Unicode is shown as escapes in every report: tag characters, zero-width
  characters, invisible fillers and variation selectors, which can carry text a reader
  can't see but an AI tool reading the report would. This also covers certificate names
  and the names in `cryptexpiry merge -f text`.
- A file is only skipped as "a cryptexpiry report" if its extension fits and it starts the
  way that report format starts; key detection runs even then. Before, pasting a report
  marker into any file made the scan skip it, hiding code and private keys.
- Custom rules' texts (title, why, fix) from a config file are cleaned when loaded, and
  every dynamic part of the Markdown report is escaped. Error messages that quote a config
  file are cleaned too.
- A newline in a file or package name is shown as `\x0a`: before, a file name could forge
  an extra line in the compact report or a CI log.
- Custom patterns that can match the same text in several ways inside a repetition, like
  `(a|ab)+` or `(a?a)+`, are refused along with `(a+)+`: on some lines they take
  practically forever.
- Container images: a cap on files per image and entries per jar, and tarfile no longer
  keeps every entry in memory, so a layer of millions of empty files can't exhaust memory;
  nested jars stop unpacking past 500 MB.
- Limits on what a repository's config can ask for: `max-size` at most 100 MB, at most
  1,000 exclude patterns (also in `.cryptexpiryignore`), baselines up to 50 MB.
- Folders that are Windows junctions are not followed (Python 3.12 and later).
- HTML attribute values are escaped too, as defence in depth.
- `python -m cryptexpiry` takes the current folder off the import path before importing
  anything, so a `json.py` (or similar) in the scanned folder can't run. The docs say to
  use the `cryptexpiry` command, or `python -P -m cryptexpiry`, on untrusted code.

### Changed
- Package classification moved to `packages.py`; manifest and lock file parsing no longer
  depend on the crypto package table. Tool names (config file, ignore file, ignore marker)
  live in `identity.py`, and all report wording about crypto in `rules.py`. No change in
  output.

### Added
- Container images: `cryptexpiry myapp.tar` scans an image saved with `docker save`,
  `podman save` or as an OCI archive, without Docker: installed OS packages (dpkg, apk),
  Python, npm, Ruby, Java (including fat jars), .NET and Composer libraries, keys and
  certificates baked into the image, the application's code and server TLS settings.
  Layers and deleted files are handled the way a container sees them.
- `cryptexpiry merge`: combines CBOMs from many projects into one CycloneDX inventory, with
  each occurrence labelled by project; `-f text` prints what is used where.
- `--name` sets the project name in the CBOM (default: the folder's name, or the image tag).
- The JSON report is a stable format, version 1, described by `schema/report-v1.json`:
  fields are only ever added. Reports carry `format`, `format_version` and `$schema`.
- OS packages in the package table: OpenSSL (1.x marked end of life; 3.5 and later marked
  as offering ML-KEM and ML-DSA), GnuTLS, libgcrypt, Nettle, libsodium, OpenSSH, NSS,
  Mbed TLS, wolfSSL, liboqs.

### Fixed
- SARIF file locations are now proper URIs: a file name with a space, `#` or `%` no longer
  breaks the link to the file in GitHub code scanning.

## 0.11.0 (not published)

### Added
- More ecosystems: Maven (`pom.xml`), Gradle (`build.gradle`, `build.gradle.kts`, version
  catalogs, `gradle.lockfile`), NuGet (`*.csproj`, `packages.config`, `packages.lock.json`),
  Composer (`composer.json`, `composer.lock`) and Bundler (`Gemfile`, `*.gemspec`,
  `Gemfile.lock`), with dev-only detection and dependency chains where the lock file has them.
- Known crypto libraries for those ecosystems: Bouncy Castle, Tink, JJWT, Nimbus, NBitcoin,
  phpseclib, firebase/php-jwt, ruby-jwt and others.
- `SECURITY.md`, `CONTRIBUTING.md`, issue templates.

### Security
- Symlinks inside a scanned repository are not followed, and FIFOs and devices are never
  read, so a repository can't make cryptexpiry read files outside it or hang.
- Reports written with `-o` and baselines replace a symlink at that path instead of writing
  through it.
- Control characters and Unicode direction overrides from scanned files are shown as
  escapes in every report, so a file or file name can't control the terminal.
- Markdown reports escape everything that comes from the repository (no injected links,
  images or HTML).
- Secret-looking values (long random strings) are hidden in code snippets.
- XML build files with DOCTYPE or entity declarations are refused ("billion laughs", XXE).
- Deeply nested JSON skips that file instead of stopping the scan.
- Built-in patterns never match across lines, and over-long lines are never searched, so
  no file can make a pattern run on for megabytes. Custom patterns that would backtrack
  for ages, like `(a+)+`, are refused.
- The GitHub Action passes the scan path after `--`; the workflows don't keep the GitHub
  token after checkout; Dependabot watches the actions they use.

## Before 0.11 (not published)

Development names: pqscan, then shorscan. Neither was ever published.

- **0.10**: comment-aware scanning (mentions in comments and docs are reported as info),
  API-aware rules for Java, .NET, Go, Node.js, OpenSSL, Rust, Swift and Godot, short key
  sizes (PQ301), Godot `Crypto` (PQ302), ECB mode (PQ303), and a prefilter that made
  scanning several times faster.
- **0.9**: certificates and keys in repositories: X.509, PEM, DER, SSH and JSON Web Keys,
  committed private keys, certificates valid past 2030, keystores.
- **0.8**: policies (NIST, CNSA 2.0, EU) that grade findings against a rulebook.
- **Earlier**: code rules, dependency manifests and lock files for Python, JavaScript,
  Rust and Go, the CycloneDX CBOM, SARIF, HTML and Markdown reports, baselines,
  configuration files, dev-only dependencies, the GitHub Action and pre-commit hook.
