"""Container images: what crypto is actually inside.

Input is an image saved as a tar file, from any of:

    docker save myapp:latest -o myapp.tar
    podman save myapp:latest -o myapp.tar
    skopeo copy docker://registry/myapp:latest oci-archive:myapp.tar

Both layouts inside are understood: Docker's manifest.json and the OCI image
layout (index.json and blobs/). Layers can be plain tar or gzip.

What is reported:
    installed packages   OS packages (dpkg, apk), Python, npm, Ruby gems, Java
                         jars (also inside Spring Boot fat jars), .NET *.deps.json,
                         Composer: the truth of what the image ships
    keys, certificates   anywhere in the image, such as SSH host keys that every
                         container would share; the system's public CA bundle is
                         skipped
    code rules           the application's own files, and server TLS settings
                         (nginx, Apache, HAProxy, sshd...); not the OS's own files

Images are untrusted input, so nothing is ever written to disk. Layers are read
as streams, from the top layer down: a file is taken from the highest layer that
has it, and deleted files ("whiteouts") hide what the layers below contain.
Symlinks and devices inside the image are never followed, and every read is
capped, so a compression bomb can't fill memory.
"""

from __future__ import annotations

import gzip
import io
import json
import posixpath
import re
import tarfile
import zipfile
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterator, List, Set, Tuple

from . import deps, keys, packages
from .rules import RULES_BY_ID, Rule

MAX_DECOMPRESSED = 16 * 1024 ** 3   # all layers together
MAX_METADATA = 5_000_000            # package metadata, JSON, config files
MAX_PACKAGE_DB = 64_000_000         # dpkg status, apk installed
MAX_JAR = 200_000_000               # a jar or war, and each jar inside it
MAX_JAR_ENTRIES = 200_000           # files in one jar (Spring Boot apps have ~20,000)
MAX_JAR_INFLATED = 500_000_000      # bytes unpacked from the jars inside one jar
MAX_JSON = 10_000_000               # image manifests
MAX_ENTRIES = 3_000_000             # files in all layers (large real images: ~300,000)
MAX_ARCHIVE_ENTRIES = 100_000       # entries in the saved-image tar itself


class ImageError(ValueError):
    """Not an image, or one that can't be read."""


# ---------------------------------------------------------------- reading the archive

class _Counter(io.RawIOBase):
    """Counts the bytes read through it and stops past the budget: a layer that
    claims to be small but decompresses to terabytes ends there."""

    def __init__(self, raw, budget: "List[int]") -> None:
        self.raw, self.budget = raw, budget

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        data = self.raw.read(len(buffer))
        self.budget[0] -= len(data)
        if self.budget[0] < 0:
            raise ImageError("the image decompresses to more than 16 GB")
        buffer[:len(data)] = data
        return len(data)


def _clean(name: str) -> str:
    """A path inside the image, as /-free relative text. Never used on disk."""
    name = posixpath.normpath("/" + name.replace("\\", "/")).lstrip("/")
    return "" if name == "." else name


@dataclass
class _Archive:
    path: str
    tar: tarfile.TarFile
    members: Dict[str, tarfile.TarInfo]
    budget: List[int] = field(default_factory=lambda: [MAX_DECOMPRESSED])

    def read_json(self, name: str) -> object:
        member = self.members.get(_clean(name))
        if member is None or not member.isreg() or member.size > MAX_JSON:
            raise ImageError(f"{name} is missing or too big")
        handle = self.tar.extractfile(member)
        try:
            return json.loads(handle.read(MAX_JSON).decode("utf-8", "replace"))
        except (ValueError, RecursionError):
            raise ImageError(f"{name} is not valid JSON") from None

    def layer(self, name: str) -> tarfile.TarFile:
        member = self.members.get(_clean(name))
        if member is None or not member.isreg():
            raise ImageError(f"layer {name} is missing")
        raw = self.tar.extractfile(member)
        head = raw.peek(4)[:4] if hasattr(raw, "peek") else b""
        if head[:2] == b"\x1f\x8b":
            stream = io.BufferedReader(_Counter(gzip.GzipFile(fileobj=raw), self.budget))
        elif head == b"\x28\xb5\x2f\xfd":
            raise ImageError("zstd-compressed layers aren't supported yet; "
                             "save the image with gzip or no compression")
        else:
            stream = io.BufferedReader(_Counter(raw, self.budget))
        return tarfile.open(fileobj=stream, mode="r|")


def open_image(path: str) -> Tuple[_Archive, List[str], str]:
    """(archive, layer names from bottom to top, image name)."""
    try:
        tar = tarfile.open(path, "r:*")
        members: Dict[str, tarfile.TarInfo] = {}
        for member in tar:
            members[_clean(member.name)] = member
            if len(members) > MAX_ARCHIVE_ENTRIES:
                raise ImageError("more entries than a saved image has: not an image")
    except (tarfile.TarError, OSError, EOFError) as error:
        raise ImageError(f"not a readable tar file ({error})") from None
    archive = _Archive(path, tar, members)
    if "manifest.json" in members:  # docker save (also podman, and docker's OCI output)
        manifest = archive.read_json("manifest.json")
        if not isinstance(manifest, list) or not manifest or not isinstance(manifest[0], dict):
            raise ImageError("manifest.json has no image in it")
        layers = manifest[0].get("Layers") or []
        tags = manifest[0].get("RepoTags") or []
        return archive, [str(l) for l in layers], str(tags[0]) if tags else ""
    if "index.json" in members:  # OCI image layout
        document = archive.read_json("index.json")
        for _ in range(4):  # index -> (platform index ->) manifest
            entries = document.get("manifests") if isinstance(document, dict) else None
            if not entries:
                break
            chosen = next((m for m in entries if isinstance(m, dict) and
                           (m.get("platform") or {}).get("architecture") == "amd64"),
                          entries[0])
            name = ((chosen.get("annotations") or {})
                    .get("org.opencontainers.image.ref.name", "")) if isinstance(chosen, dict) else ""
            document = archive.read_json(_blob(chosen))
        layers = document.get("layers") if isinstance(document, dict) else None
        if not isinstance(layers, list):
            raise ImageError("index.json doesn't lead to an image manifest")
        return archive, [_blob(l) for l in layers], name
    raise ImageError("no manifest.json or index.json: not a saved container image")


def _blob(descriptor: object) -> str:
    digest = str((descriptor or {}).get("digest", "")) if isinstance(descriptor, dict) else ""
    algorithm, _, value = digest.partition(":")
    if not re.fullmatch(r"[a-z0-9]+", algorithm) or not re.fullmatch(r"[a-f0-9]+", value):
        raise ImageError(f"bad digest {digest[:80]!r}")
    return f"blobs/{algorithm}/{value}"


def is_image(path: str) -> bool:
    """A tar file with an image manifest at the top. Only checked for files named
    on the command line, never for files found inside a repository."""
    try:
        with tarfile.open(path, "r:*") as tar:
            for count, member in enumerate(tar):
                if _clean(member.name) in ("manifest.json", "index.json", "oci-layout"):
                    return True
                if count > MAX_ARCHIVE_ENTRIES:
                    return False
                tar.members = []  # tarfile remembers every entry: don't let it pile up
    except (tarfile.TarError, OSError, EOFError):
        return False
    return False


def files(archive: _Archive, layers: List[str]) -> Iterator[Tuple[str, tarfile.TarInfo,
                                                                     Callable[[int], bytes]]]:
    """The image's files as the container sees them: (path, info, read). Layers
    are read once each, top down. read(limit) returns up to `limit` bytes."""
    seen: Set[str] = set()
    hidden: Set[str] = set()   # deleted in a higher layer
    opaque: Set[str] = set()   # folders a higher layer replaced entirely

    def covered(name: str) -> bool:
        if name in seen or name in hidden:
            return True
        parent = name
        while "/" in parent:
            parent = parent.rsplit("/", 1)[0]
            if parent in hidden or parent in opaque:
                return True
        return False

    entries = 0
    for layer_name in reversed(layers):
        new_hidden, new_opaque = set(), set()
        with archive.layer(layer_name) as layer:
            for member in layer:
                layer.members = []  # tarfile remembers every entry: a layer of millions
                entries += 1        # of empty files would fill memory otherwise
                if entries > MAX_ENTRIES:
                    raise ImageError(f"more than {MAX_ENTRIES:,} files in the image")
                name = _clean(member.name)
                if not name:
                    continue
                folder, base = posixpath.split(name)
                if base.startswith(".wh."):
                    if base == ".wh..wh..opq":
                        new_opaque.add(folder)
                    else:
                        new_hidden.add(posixpath.join(folder, base[4:]))
                    continue
                if covered(name):
                    continue
                seen.add(name)
                if member.isreg():
                    handle = layer.extractfile(member)
                    yield name, member, (lambda limit, h=handle: h.read(limit))
        hidden |= new_hidden
        opaque |= {f for f in new_opaque}


# ---------------------------------------------------------------- installed packages

@dataclass
class Installed:
    ecosystem: str
    name: str
    version: str
    path: str
    line: int = 1


def _fields(text: str, keys_wanted: Tuple[str, ...], separator: str = ":") -> Iterator[
        Tuple[Dict[str, str], int]]:
    """Blank-line separated records of "Key: value" lines (dpkg status, apk
    installed, Python METADATA): (fields, line where the record starts)."""
    record: Dict[str, str] = {}
    start = 1
    for number, line in enumerate(text.split("\n") + [""], start=1):
        if not line.strip():
            if record:
                yield record, start
            record = {}
            continue
        if not record:
            start = number
        key, found, value = line.partition(separator)
        if found and key in keys_wanted and key not in record:
            record[key] = value.strip()


def parse_dpkg(text: str, path: str, require_status: bool = True) -> List[Installed]:
    out = []
    for record, line in _fields(text, ("Package", "Version", "Status")):
        status = record.get("Status", "install ok installed")
        if "Package" in record and (status.endswith(" installed") or not require_status):
            out.append(Installed("deb", record["Package"], record.get("Version", ""), path, line))
    return out


def parse_apk(text: str, path: str) -> List[Installed]:
    return [Installed("apk", record["P"], record.get("V", ""), path, line)
            for record, line in _fields(text, ("P", "V")) if "P" in record]


def parse_python_metadata(text: str, path: str) -> List[Installed]:
    for record, _ in _fields(text, ("Name", "Version")):
        if "Name" in record:
            return [Installed("pypi", record["Name"], record.get("Version", ""), path)]
        break
    return []


def _json(text: str) -> object:
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def parse_npm_package(text: str, path: str) -> List[Installed]:
    data = _json(text)
    if isinstance(data, dict) and isinstance(data.get("name"), str):
        return [Installed("npm", data["name"], str(data.get("version", "")), path)]
    return []


def parse_gemspec_installed(text: str, path: str) -> List[Installed]:
    name = re.search(r"""\.name\s*=\s*["']([^"']+)["']""", text)
    version = re.search(r"""\.version\s*=\s*["']([^"']+)["']""", text)
    return [Installed("gem", name.group(1), version.group(1) if version else "", path)] \
        if name else []


def parse_deps_json(text: str, path: str) -> List[Installed]:
    data = _json(text)
    libraries = data.get("libraries") if isinstance(data, dict) else None
    out = []
    if isinstance(libraries, dict):
        for key, info in libraries.items():
            if isinstance(info, dict) and info.get("type") == "package" and "/" in key:
                name, version = key.rsplit("/", 1)
                out.append(Installed("nuget", name, version, path))
    return out


def parse_composer_installed(text: str, path: str) -> List[Installed]:
    data = _json(text)
    packages = data.get("packages") if isinstance(data, dict) else data
    return [Installed("composer", p["name"], str(p.get("version", "")), path)
            for p in packages or [] if isinstance(p, dict) and isinstance(p.get("name"), str)]


_POM_PROPERTIES = re.compile(r"^META-INF/maven/[^/]+/[^/]+/pom\.properties$")
_NESTED_JAR = re.compile(r"^(?:BOOT-INF/lib|WEB-INF/lib|lib)/[^/]+\.jar$")


def parse_jar(data: bytes, path: str, nested: bool = True) -> List[Installed]:
    """Maven coordinates from META-INF/maven/*/*/pom.properties, and from the
    jars inside a fat jar (one level deep)."""
    out: List[Installed] = []
    if _zip_entry_count(data) > MAX_JAR_ENTRIES:
        return out  # zipfile would build a list of millions of entries first
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        entries = archive.infolist()
    except (zipfile.BadZipFile, OSError, ValueError, EOFError):
        return out
    inflated = 0
    for entry in entries:
        try:
            if _POM_PROPERTIES.match(entry.filename) and entry.file_size < MAX_METADATA:
                props = dict(line.partition("=")[::2] for line in
                             archive.read(entry).decode("utf-8", "replace").splitlines()
                             if "=" in line and not line.startswith("#"))
                group, artifact = props.get("groupId", "").strip(), props.get("artifactId", "").strip()
                if group and artifact:
                    out.append(Installed("maven", f"{group}:{artifact}",
                                         props.get("version", "").strip(), path))
            elif nested and _NESTED_JAR.match(entry.filename) and entry.file_size < MAX_JAR:
                inflated += entry.file_size
                if inflated > MAX_JAR_INFLATED:
                    break  # a "zip bomb" of nested jars: stop unpacking
                out += parse_jar(archive.read(entry), f"{path}!/{entry.filename}", nested=False)
        except (zipfile.BadZipFile, OSError, ValueError, EOFError, RuntimeError,
                NotImplementedError):
            continue  # encrypted, damaged or exotic entry: skip it
    return out


def _zip_entry_count(data: bytes) -> int:
    """How many entries a zip says it has (its end record), without reading them."""
    end = data.rfind(b"PK\x05\x06", max(0, len(data) - 70_000))
    if end < 0 or end + 12 > len(data):
        return 0  # no end record: zipfile will refuse it anyway
    count = int.from_bytes(data[end + 10:end + 12], "little")
    return MAX_JAR_ENTRIES + 1 if count == 0xFFFF else count  # 0xFFFF: zip64, huge


_TEXT_PACKAGE_FILES: List[Tuple["re.Pattern[str]", Callable[[str, str], List[Installed]], int]] = [
    (re.compile(r"(?:^|/)var/lib/dpkg/status$"), parse_dpkg, MAX_PACKAGE_DB),
    (re.compile(r"(?:^|/)var/lib/dpkg/status\.d/[^/]+$"),  # distroless images
     lambda text, path: parse_dpkg(text, path, require_status=False), MAX_METADATA),
    (re.compile(r"(?:^|/)lib/apk/db/installed$"), parse_apk, MAX_PACKAGE_DB),
    (re.compile(r"/(?:site|dist)-packages/[^/]+\.dist-info/METADATA$"),
     parse_python_metadata, MAX_METADATA),
    (re.compile(r"/(?:site|dist)-packages/[^/]+\.egg-info/PKG-INFO$"),
     parse_python_metadata, MAX_METADATA),
    (re.compile(r"(?:^|/)node_modules/(?:@[^/]+/)?[^/@][^/]*/package\.json$"),
     parse_npm_package, MAX_METADATA),
    (re.compile(r"/specifications/[^/]+\.gemspec$"), parse_gemspec_installed, MAX_METADATA),
    (re.compile(r"\.deps\.json$"), parse_deps_json, MAX_METADATA),
    (re.compile(r"(?:^|/)vendor/composer/installed\.json$"), parse_composer_installed,
     MAX_METADATA),
]

_OPENSSL_PACKAGES = re.compile(r"^(?:openssl|libssl3(?:t64)?|libcrypto3)$")


def openssl_with_pq(item: Installed) -> bool:
    """OpenSSL 3.5 and later ship ML-KEM, ML-DSA and SLH-DSA."""
    if item.ecosystem not in ("deb", "apk") or not _OPENSSL_PACKAGES.match(item.name):
        return False
    match = re.match(r"(?:\d+:)?(\d+)\.(\d+)", item.version)
    return bool(match) and (int(match.group(1)), int(match.group(2))) >= (3, 5)


# ---------------------------------------------------------------- what to look at

# The public CA bundle every distribution ships: hundreds of root certificates that
# aren't the image's own. Custom CAs added to /usr/local/share/ca-certificates are.
_CA_BUNDLES = re.compile(
    r"^(?:etc/ssl/certs/|usr/share/ca-certificates/|etc/pki/(?:ca-trust|tls/certs)/|"
    r"usr/share/pki/|etc/ca-certificates/|usr/lib/ssl/certs/|"
    r"etc/ssl/cert\.pem$|usr/lib/jvm/.*/cacerts$|etc/java-\d+-openjdk/security/cacerts$)"
    r"|/certifi/cacert\.pem$|/ca-certificates\.crt$|/ca-bundle\.crt$")
# Third-party package folders: their test keys and source aren't the app's.
_PACKAGE_DIRS = re.compile(r"(?:^|/)(?:site-packages|dist-packages|node_modules|gems|"
                           r"vendor|\.cache|\.npm|\.cargo/registry|go/pkg/mod)/")
# The operating system's own files: code rules don't run here.
_SYSTEM = re.compile(r"^(?:usr/(?!src/|local/src/)|lib/|lib32/|lib64/|libx32/|bin/|sbin/|"
                     r"var/(?!www/)|etc/|proc/|sys/|dev/|run/|tmp/|boot/|root/\.cache/|"
                     r"snap/|nix/)")
# Server settings under /etc that do decide which crypto is offered.
_SERVER_CONFIG = re.compile(r"^etc/(?:nginx|apache2|httpd|haproxy|envoy|traefik|caddy|"
                            r"postfix|dovecot|lighttpd|stunnel)/|^etc/ssh/ssh(?:d)?_config(?:\.d/|$)")
_KEY_NAMES = re.compile(r"(?:^|/)(?:authorized_keys|known_hosts|ssh_host_[a-z0-9]+_key(?:\.pub)?|"
                        r"id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?)$")
_KEY_EXTS = keys.DER_EXTS | keys.KEYSTORE_EXTS | keys.JSON_KEY_EXTS | {"pem", "pub", "asc"}


def wants_keys(name: str) -> bool:
    if _CA_BUNDLES.search(name) or _PACKAGE_DIRS.search(name):
        return False
    ext = name.rsplit(".", 1)[-1].lower() if "." in posixpath.basename(name) else ""
    return ext in (_KEY_EXTS - {"json"}) or bool(_KEY_NAMES.search(name))


def wants_code(name: str) -> bool:
    if _SERVER_CONFIG.match(name):
        return True
    return not (_SYSTEM.match(name) or _PACKAGE_DIRS.search(name))


# ---------------------------------------------------------------- scanning

@dataclass
class ImageScan:
    findings: list = field(default_factory=list)
    files_scanned: int = 0
    notes: List[str] = field(default_factory=list)
    name: str = ""


def _distro(text: str) -> str:
    match = re.search(r'^ID="?([a-z0-9._-]+)"?', text, re.MULTILINE)
    return match.group(1) if match else ""


def scan_image(path: str, rules: List[Rule], comments: str = "lower",
               max_size: int = 1_000_000,
               excluded: Callable[[str], bool] = lambda name: False) -> ImageScan:
    from .scanner import Finding, _key_findings, scan_text  # scanner imports this module
    result = ImageScan()
    archive, layers, result.name = open_image(path)
    label = path.replace("\\", "/")
    installed: List[Installed] = []
    distro = ""
    try:
        try:
            for name, member, read in files(archive, layers):
                if excluded(name):  # --exclude and the config's exclude, inside the image
                    continue
                display = f"{label}:/{name}"
                if name in ("etc/os-release", "usr/lib/os-release"):
                    distro = distro or _distro(read(MAX_METADATA).decode("utf-8", "replace"))
                    continue
                parser = next(((p, cap) for pattern, p, cap in _TEXT_PACKAGE_FILES
                               if pattern.search(name)), None)
                if parser is not None:
                    function, cap = parser
                    if member.size <= cap:
                        installed += function(read(cap).decode("utf-8", "replace"), display)
                        result.files_scanned += 1
                    continue
                ext = name.rsplit(".", 1)[-1].lower() if "." in posixpath.basename(name) else ""
                if ext in ("jar", "war", "ear") and not _PACKAGE_DIRS.search(name):
                    if member.size <= MAX_JAR:
                        installed += parse_jar(read(MAX_JAR), display)
                        result.files_scanned += 1
                    continue
                if wants_keys(name):
                    result.files_scanned += 1
                    if ext in keys.KEYSTORE_EXTS:
                        result.findings += _key_findings(
                            keys.keystore_finding(display, member.size), display)
                        continue
                    data = read(MAX_METADATA)
                    if ext in keys.DER_EXTS and not data.lstrip().startswith(b"-----"):
                        found = keys.scan_binary(data, display)
                        if found:
                            result.findings += _key_findings(found, display)
                            continue
                    if b"\0" not in data[:4096]:
                        result.findings += scan_text(data.decode("utf-8", "replace"), name,
                                                     display, rules, comments)
                    continue
                if not wants_code(name) or member.size > max_size or _skipped_ext(name):
                    continue
                data = read(max_size)
                if b"\0" in data[:4096]:
                    continue  # a binary
                text = data.decode("utf-8", "replace")
                result.files_scanned += 1
                result.findings += _scan_app_file(text, name, display, rules, comments)
        except (tarfile.TarError, OSError, EOFError, ValueError) as error:
            # A damaged or hostile layer: keep what was read, say what happened.
            result.notes.append(f"stopped reading the image early: {error}")
    finally:
        archive.tar.close()
    result.findings += _installed_findings(installed, distro, Finding)
    for finding in result.findings:  # "in the repository" means the image here
        finding.title = finding.title.replace("in the repository", "in the image")
    return result


def _skipped_ext(name: str) -> bool:
    from .scanner import SKIP_EXTS
    from .lockfiles import is_lockfile
    ext = name.rsplit(".", 1)[-1].lower() if "." in posixpath.basename(name) else ""
    return ext in SKIP_EXTS or is_lockfile(name)


def _scan_app_file(text: str, name: str, display: str, rules: List[Rule], comments: str):
    """An application file. Manifests get the code rules except on the lines that
    declare a dependency: what is *installed* is reported from the package
    databases instead, which is what the image really ships."""
    from .scanner import scan_text
    declared: Set[int] = set()
    parser = deps._parser_for(posixpath.basename(name))
    if parser is not None:
        try:
            declared = {dep.line for dep in parser(text)}
        except (RecursionError, MemoryError):
            return []
    return scan_text(text, name, display, rules, comments, skip_lines=declared)


def _installed_findings(installed: List[Installed], distro: str, Finding) -> list:
    out = []
    seen: Set[Tuple[str, str, str]] = set()
    for item in installed:
        key = (item.ecosystem, deps.normalize(item.ecosystem, item.name), item.version)
        hit = packages.classify(item.ecosystem, item.name)
        if hit is None or key in seen:
            continue
        seen.add(key)
        rule_id, note = hit
        if openssl_with_pq(item):
            note = "OpenSSL 3.5 or later: ML-KEM, ML-DSA and SLH-DSA are available"
        rule = RULES_BY_ID[rule_id]
        label = f"{item.name} {item.version}".strip()
        out.append(Finding(
            rule_id=rule.id, title=f"{label} ({note})", severity=rule.severity,
            category=rule.category, path=item.path, line=item.line, column=1,
            snippet=f"installed: {label}", why=rule.why, fix=rule.fix, source="installed",
            ecosystem=item.ecosystem, package=key[1], version=item.version,
            details={"distro": distro} if item.ecosystem in ("deb", "apk") and distro else {},
            match_key=f"installed:{item.ecosystem}:{key[1]}",
        ))
    return out
