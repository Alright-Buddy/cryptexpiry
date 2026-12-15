"""Dependency manifest parsing for cryptexpiry.

Each parser reads a manifest line by line and returns the dependencies it
declares, with the line they are on. Line-by-line parsing (instead of a full
TOML/JSON parser) keeps exact line numbers and works on every Python version
cryptexpiry supports. It covers the forms people actually write; exotic syntax is
skipped rather than guessed.

Lock files (every indirect dependency) are handled in lockfiles.py, which
reuses the name rules and helpers defined here. Which packages are crypto
libraries is decided in packages.py: this module only reads manifests, so it
knows nothing about crypto.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import quote


ECOSYSTEMS = ("pypi", "npm", "cargo", "go", "maven", "nuget", "composer", "gem",
              "deb", "apk")  # deb and apk: OS packages, found in container images


@dataclass
class Dependency:
    ecosystem: str   # one of ECOSYSTEMS
    name: str        # as written in the manifest
    line: int        # 1-based
    column: int      # 1-based, where the name starts
    text: str        # the full line, for the report
    indirect: bool = False  # go.mod marks dependencies of dependencies "// indirect"
    dev: bool = False       # dev / test / build-only: never ships to your users


# ---------------------------------------------------------------- name rules

def normalize(ecosystem: str, name: str) -> str:
    name = name.strip()
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    if ecosystem == "cargo":
        return name.lower().replace("_", "-")
    if ecosystem in ("npm", "maven", "nuget", "composer", "gem", "deb", "apk"):
        return name.lower()
    return name  # go module paths are case-sensitive


def purl(ecosystem: str, name: str, version: str = "", distro: str = "") -> str:
    """Package URL (https://github.com/package-url/purl-spec), version optional.
    OS packages carry their distribution: pkg:deb/ubuntu/openssl@3.0.13."""
    key = normalize(ecosystem, name)
    if ecosystem in ("deb", "apk"):
        key = f"{distro or ('debian' if ecosystem == 'deb' else 'alpine')}/{key}"
    if ecosystem == "npm" and key.startswith("@"):
        key = key.replace("@", "%40", 1)
    kind = {"pypi": "pypi", "npm": "npm", "cargo": "cargo", "go": "golang", "maven": "maven",
            "nuget": "nuget", "composer": "composer", "gem": "gem", "deb": "deb",
            "apk": "apk"}[ecosystem]
    if ecosystem == "maven":  # pkg:maven/group/artifact
        key = key.replace(":", "/", 1)
    result = f"pkg:{kind}/{key}"
    if version:
        result += "@" + quote(version, safe=".-_~")
    return result


# ---------------------------------------------------------------- helpers

_REQ_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"|\'([^\']*)\'')


def _dep(eco: str, name: str, number: int, line: str, indirect: bool = False,
         dev: bool = False) -> Dependency:
    col = line.find(name)
    return Dependency(eco, name, number, col + 1 if col >= 0 else 1, line.strip(),
                      indirect, dev)


def _requirement_name(spec: str) -> Optional[str]:
    """'cryptography[ssh]>=42 ; python_version>"3.9"' -> 'cryptography'."""
    match = _REQ_NAME.match(spec.strip())
    return match.group(0) if match else None


_TOML_STRING = re.compile(r'"(?:[^"\\\n]|\\.)*"|\'[^\'\n]*\'')


def _blank(match: "re.Match[str]") -> str:
    text = match.group(0)
    return text[0] + " " * (len(text) - 2) + text[-1]


def mask_toml(line: str) -> str:
    """Same line with string contents blanked out and any comment removed.
    Handles basic strings with backslash escapes ("a \\" b") and literal
    strings ('a'), so brackets, quotes or # inside strings can't confuse
    the parsers. Regex-based: this runs on every line of big lock files."""
    if '"' not in line and "'" not in line:
        cut = line.find("#")
        return line if cut == -1 else line[:cut]
    masked = _TOML_STRING.sub(_blank, line)
    # Whatever quote is left over opens a string that never closes on this line.
    cut = len(masked)
    for mark in ("#", '"', "'"):
        found = masked.find(mark) if mark == "#" else _unclosed(masked, mark)
        if found != -1 and found < cut:
            cut = found
    if cut < len(masked) and masked[cut] in "\"'":
        return masked[:cut + 1] + " " * (len(masked) - cut - 1)
    return masked[:cut]


def _unclosed(masked: str, mark: str) -> int:
    """Position of a quote left without its partner after masking, or -1."""
    position = 0
    while True:
        found = masked.find(mark, position)
        if found == -1:
            return -1
        closing = masked.find(mark, found + 1)
        if closing == -1:
            return found
        position = closing + 1


def strip_toml_comment(line: str) -> str:
    return line[:len(mask_toml(line))]


def quoted_strings(text: str) -> List[str]:
    return [a or b for a, b in _QUOTED.findall(text)]


def key_name(raw_key: str) -> str:
    """TOML key -> package name. Quoted keys are taken as-is; for bare dotted
    keys like `ring.workspace = true` the package is the part before the dot."""
    if raw_key[:1] in "\"'":
        return raw_key.strip("\"'")
    return raw_key.split(".", 1)[0]


def json_key_lines(lines: List[str], objects_only: bool = False) -> Dict[str, int]:
    """First line number of every `"key":` in a JSON text, in one pass. With
    objects_only, only keys that open an object (`"key": {`) count, so a package
    name inside another package's dependency list isn't mistaken for its entry."""
    found: Dict[str, int] = {}
    tail = r'\s*:\s*\{' if objects_only else r'\s*:'
    pattern = re.compile(r'"((?:[^"\\]|\\.)*)"' + tail)
    for number, line in enumerate(lines, start=1):
        for match in pattern.finditer(line):
            found.setdefault(match.group(1), number)
    return found


TOML_TABLE = re.compile(r"^\s*\[\[?\s*([^\]]+?)\s*\]\]?\s*$")
TOML_KEY = re.compile(r"""^\s*("[^"]+"|'[^']+'|[A-Za-z0-9_.\-]+)\s*=\s*(.*)$""")


# ---------------------------------------------------------------- parsers

def parse_requirements(text: str) -> List[Dependency]:
    found = []
    for number, line in enumerate(text.split("\n"), start=1):
        spec = re.split(r"(?:^|\s)#", line, maxsplit=1)[0].strip()
        if not spec or spec.startswith("-") or "://" in spec.split("@")[0]:
            continue  # options (-r, -e, --hash), bare URLs
        name = _requirement_name(spec)
        if name:
            found.append(_dep("pypi", name, number, line))
    return found


_PYPROJECT_ARRAY_TABLES = {"project.optional-dependencies", "dependency-groups"}
_POETRY_TABLE = re.compile(
    r"^tool\.poetry\.(?:dependencies|dev-dependencies|group\.[^.]+\.dependencies)$")


def parse_pyproject(text: str) -> List[Dependency]:
    found = []
    table = ""
    in_array = False

    def take_strings(chunk: str, number: int, line: str) -> None:
        chunk = re.sub(r"\{[^}]*\}", "", chunk)  # inline tables like {include-group=...}
        for spec in quoted_strings(chunk):
            name = _requirement_name(spec)
            if name:
                # PEP 735 dependency groups (test, lint, docs...) are never published
                found.append(_dep("pypi", name, number, line,
                                  dev=table == "dependency-groups"))

    for number, raw in enumerate(text.split("\n"), start=1):
        line = strip_toml_comment(raw)
        if in_array:
            take_strings(line, number, raw)
            if "]" in mask_toml(line):
                in_array = False
            continue
        header = TOML_TABLE.match(line)
        if header:
            table = header.group(1).replace(" ", "")
            continue
        key_match = TOML_KEY.match(line)
        if not key_match:
            continue
        key = key_name(key_match.group(1))
        value = key_match.group(2)
        is_array_key = ((table == "project" and key == "dependencies")
                        or table in _PYPROJECT_ARRAY_TABLES)
        if is_array_key and value.lstrip().startswith("["):
            take_strings(value, number, raw)
            if "]" not in mask_toml(value):
                in_array = True
        elif _POETRY_TABLE.match(table) and key.lower() != "python":
            group = re.match(r"^tool\.poetry\.group\.([^.]+)\.dependencies$", table)
            dev = table == "tool.poetry.dev-dependencies" or bool(group and group.group(1) != "main")
            found.append(_dep("pypi", key, number, raw, dev=dev))
    return found


def parse_pipfile(text: str) -> List[Dependency]:
    """Pipfile (pipenv): package names are the keys of [packages] and [dev-packages]."""
    found = []
    section = ""
    for number, raw in enumerate(text.split("\n"), start=1):
        line = strip_toml_comment(raw)
        header = TOML_TABLE.match(line)
        if header:
            section = header.group(1).replace(" ", "")
            continue
        key_match = TOML_KEY.match(line) if section in ("packages", "dev-packages") else None
        if key_match:
            found.append(_dep("pypi", key_name(key_match.group(1)), number, raw,
                              dev=section == "dev-packages"))
    return found


_CARGO_DEP_TABLE = re.compile(
    r"^(?:target\..+\.|workspace\.)?(?:dev-|build-)?dependencies$")
_CARGO_DEP_SUBTABLE = re.compile(
    r"^(?:target\..+\.|workspace\.)?(?:dev-|build-)?dependencies\.(.+)$")


def parse_cargo(text: str) -> List[Dependency]:
    found = []
    in_deps = False
    dev = False
    for number, raw in enumerate(text.split("\n"), start=1):
        line = strip_toml_comment(raw)
        header = TOML_TABLE.match(line)
        if header:
            table = header.group(1).replace(" ", "")
            in_deps = bool(_CARGO_DEP_TABLE.match(table))
            sub = _CARGO_DEP_SUBTABLE.match(table)
            # dev-dependencies (tests) and build-dependencies (build scripts) don't
            # end up in the binary you ship
            dev = bool(re.search(r"(?:^|\.)(?:dev|build)-dependencies(?:$|\.)", table))
            if sub:  # [dependencies.serde]
                found.append(_dep("cargo", sub.group(1).strip("\"'"), number, raw, dev=dev))
            continue
        if not in_deps:
            continue
        key_match = TOML_KEY.match(line)
        if key_match:
            name = key_name(key_match.group(1))
            renamed = re.search(r"""package\s*=\s*["']([^"']+)["']""", key_match.group(2))
            found.append(_dep("cargo", renamed.group(1) if renamed else name, number, raw,
                              dev=dev))
    return found


_NPM_SECTIONS = ("dependencies", "devDependencies", "peerDependencies",
                 "optionalDependencies")


def parse_package_json(text: str) -> List[Dependency]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    lines = text.split("\n")
    key_lines = json_key_lines(lines)
    found = []
    for section in _NPM_SECTIONS:
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            number = key_lines.get(name, 1)
            line = lines[number - 1] if lines else ""
            dep = _dep("npm", name, number, line, dev=section == "devDependencies")
            # "my-ec": "npm:elliptic@^6" installs elliptic under another name
            if isinstance(spec, str) and spec.startswith("npm:"):
                real = spec[4:]
                cut = real.find("@", 1)
                dep.name = real[:cut] if cut != -1 else real
            found.append(dep)
    return found


def parse_go_mod(text: str) -> List[Dependency]:
    found = []
    in_block = False
    for number, raw in enumerate(text.split("\n"), start=1):
        line, _, comment = raw.partition("//")
        line = line.strip()
        indirect = comment.strip().startswith("indirect")
        if in_block:
            if line.startswith(")"):
                in_block = False
            elif line:
                found.append(_dep("go", line.split()[0], number, raw, indirect))
            continue
        if re.match(r"^require\s*\($", line):
            in_block = True
        elif line.startswith("require "):
            parts = line.split()
            if len(parts) >= 2:
                found.append(_dep("go", parts[1], number, raw, indirect))
    return found


# ---------------------------------------------------------------- dispatch

def _parsers() -> Dict[str, Tuple[str, Callable[[str], List[Dependency]]]]:
    from . import ecosystems as more  # imported late: it builds on this module
    return {
        "pyproject.toml": ("pypi", parse_pyproject),
        "pipfile": ("pypi", parse_pipfile),
        "package.json": ("npm", parse_package_json),
        "cargo.toml": ("cargo", parse_cargo),
        "go.mod": ("go", parse_go_mod),
        "pom.xml": ("maven", more.parse_pom),
        "build.gradle": ("maven", more.parse_gradle),
        "build.gradle.kts": ("maven", more.parse_gradle),
        "libs.versions.toml": ("maven", more.parse_version_catalog),
        "packages.config": ("nuget", more.parse_packages_config),
        "composer.json": ("composer", more.parse_composer_json),
        "gemfile": ("gem", more.parse_gemfile),
        ".csproj": ("nuget", more.parse_msbuild_project),  # by extension
        ".fsproj": ("nuget", more.parse_msbuild_project),
        ".vbproj": ("nuget", more.parse_msbuild_project),
        ".gemspec": ("gem", more.parse_gemspec),
    }


_PARSERS: Dict[str, Tuple[str, Callable[[str], List[Dependency]]]] = {}


def _lookup(filename: str) -> Optional[Tuple[str, Callable[[str], List[Dependency]]]]:
    if not _PARSERS:
        _PARSERS.update(_parsers())
    name = filename.lower()
    if name.startswith("requirements") and name.endswith((".txt", ".in")):
        return "pypi", parse_requirements
    if name in _PARSERS:
        return _PARSERS[name]
    return _PARSERS.get(os.path.splitext(name)[1]) if "." in name else None


def _parser_for(filename: str) -> Optional[Callable[[str], List[Dependency]]]:
    found = _lookup(filename)
    return found[1] if found else None


def manifest_ecosystem(filename: str) -> Optional[str]:
    found = _lookup(filename)
    return found[0] if found else None


def is_manifest(path: str) -> bool:
    return _parser_for(os.path.basename(path)) is not None


# requirements-dev.txt, requirements_test.in, requirements/dev.txt style names
_DEV_REQUIREMENTS = re.compile(
    r"(?:^|[-_./])(?:dev|devel|develop|test|tests|testing|lint|docs|ci|build)(?:[-_.]|$)")


MANIFEST_MAX_SIZE = 50_000_000


def read_manifest(path: str, follow: bool = False) -> List[Dependency]:
    """The dependencies a manifest declares. Symlinks are followed only when
    `follow` is set (a file named on the command line): see safeio.py."""
    from . import safeio
    parser = _parser_for(os.path.basename(path))
    if parser is None:
        return []
    text = safeio.read_text(path, MANIFEST_MAX_SIZE, follow)
    if text is None:
        return []
    try:
        found = parser(text)
    except (RecursionError, MemoryError):
        return []  # absurdly nested JSON: not a real manifest
    name = os.path.basename(path).lower()
    if parser is parse_requirements and _DEV_REQUIREMENTS.search(name[len("requirements"):]):
        for dep in found:
            dep.dev = True
    return found
