"""Manifests for Java/Kotlin (Maven, Gradle), .NET (NuGet), PHP (Composer) and
Ruby (Bundler). The Python, JavaScript, Rust and Go ones are in deps.py.

Package names, as the package table in rules.py writes them:
    maven     group:artifact, lowercase      org.bouncycastle:bcprov-jdk18on
    nuget     package id, lowercase          bouncycastle.cryptography
    composer  vendor/name, lowercase         phpseclib/phpseclib
    gem       gem name                       jwt

"dev" means the dependency doesn't ship: test scopes and configurations, build
plugins and annotation processors, NuGet analyzers (PrivateAssets="all"),
Composer's require-dev, Bundler's development and test groups.
"""

from __future__ import annotations

import json
import re
from typing import List, Optional

from . import safexml
from .deps import Dependency, _dep, json_key_lines

# ---------------------------------------------------------------- Maven

_MAVEN_DEV_SCOPES = {"test"}


def parse_pom(text: str) -> List[Dependency]:
    """pom.xml. Version management (<dependencyManagement>) only pins versions,
    so it isn't a dependency; build plugin dependencies don't ship (dev)."""
    root = safexml.parse(text)
    if root is None:
        return []
    lines = text.split("\n")
    found = []
    for node in root.iter("dependency"):
        above = node.ancestors()
        if "dependencymanagement" in above or "exclusions" in above:
            continue
        group, artifact = node.child_text("groupId"), node.child_text("artifactId")
        if not group or not artifact:
            continue
        where = node.child("artifactId") or node
        line = lines[where.line - 1] if where.line <= len(lines) else ""
        dev = node.child_text("scope").lower() in _MAVEN_DEV_SCOPES or "plugin" in above
        dep = _dep("maven", f"{group}:{artifact}", where.line, line, dev=dev)
        dep.column = max(line.find(artifact), 0) + 1
        found.append(dep)
    return found


# ---------------------------------------------------------------- Gradle

# implementation, api, compileOnly, runtimeOnly, testImplementation,
# androidTestImplementation, debugImplementation, kapt, ksp, annotationProcessor...
_GRADLE_CONFIG = (r"(\w*(?:[Ii]mplementation|[Aa]pi|[Cc]ompile(?:Only)?|[Rr]untime(?:Only)?|"
                  r"kapt\w*|ksp\w*|[Aa]nnotationProcessor|classpath))")
_GRADLE_STRING = re.compile(
    r"^\s*" + _GRADLE_CONFIG + r"\s*\(?\s*(?:(?:enforcedP|p)latform\s*\(\s*)?"
    r"""["']([^"':\s$]+):([^"':\s$]+)(?::[^"'\s]*)?["']""")
_GRADLE_MAP = re.compile(
    r"^\s*" + _GRADLE_CONFIG + r"""\s*\(?\s*group\s*[:=]\s*["']([^"']+)["']\s*,\s*"""
    r"""name\s*[:=]\s*["']([^"']+)["']""")
_GRADLE_CATALOG_REF = re.compile(r"^\s*" + _GRADLE_CONFIG + r"\s*\(?\s*libs\.([\w.]+)")


def gradle_config_is_dev(config: str) -> bool:
    low = config.lower()
    return (low.startswith(("test", "androidtest", "kapt", "ksp", "annotationprocessor",
                            "classpath", "lint", "detekt"))
            or "test" in low)


def parse_gradle(text: str) -> List[Dependency]:
    """build.gradle and build.gradle.kts: "group:artifact:version" strings and the
    group/name map form. References to a version catalog (libs.x) are covered by
    libs.versions.toml itself."""
    found = []
    for number, raw in enumerate(text.split("\n"), start=1):
        if raw.lstrip().startswith(("//", "*", "/*")):
            continue
        match = _GRADLE_STRING.match(raw) or _GRADLE_MAP.match(raw)
        if not match:
            continue
        config, group, artifact = match.groups()
        dep = _dep("maven", f"{group}:{artifact}", number, raw,
                   dev=gradle_config_is_dev(config))
        dep.column = max(raw.find(group), 0) + 1
        found.append(dep)
    return found


_CATALOG_MODULE = re.compile(r"""module\s*=\s*["']([^"':]+):([^"':]+)["']""")
_CATALOG_GROUP_NAME = re.compile(
    r"""group\s*=\s*["']([^"']+)["'].*?\bname\s*=\s*["']([^"']+)["']""")
_CATALOG_STRING = re.compile(r"""^\s*[\w.-]+\s*=\s*["']([^"':]+):([^"':]+)(?::[^"']*)?["']""")


def parse_version_catalog(text: str) -> List[Dependency]:
    """gradle/libs.versions.toml: the [libraries] and [plugins] tables."""
    found = []
    section = ""
    for number, raw in enumerate(text.split("\n"), start=1):
        line = raw.split("#", 1)[0]
        header = re.match(r"^\s*\[([^\]]+)\]\s*$", line)
        if header:
            section = header.group(1).strip()
            continue
        if section != "libraries":
            continue
        match = (_CATALOG_MODULE.search(line) or _CATALOG_GROUP_NAME.search(line)
                 or _CATALOG_STRING.match(line))
        if match:
            group, artifact = match.groups()
            dep = _dep("maven", f"{group}:{artifact}", number, raw)
            dep.column = max(raw.find(group), 0) + 1
            found.append(dep)
    return found


# ---------------------------------------------------------------- NuGet

def _nuget_is_dev(node: "safexml.Element") -> bool:
    private = (node.attr("PrivateAssets") or node.child_text("PrivateAssets")).lower()
    return private == "all" or node.attr("developmentDependency").lower() == "true"


def parse_msbuild_project(text: str) -> List[Dependency]:
    """*.csproj, *.fsproj, *.vbproj: <PackageReference Include="Name" .../>.
    PrivateAssets="all" marks analyzers and build tools: they don't ship."""
    root = safexml.parse(text)
    if root is None:
        return []
    lines = text.split("\n")
    found = []
    for node in root.iter("PackageReference"):
        name = node.attr("Include") or node.attr("Update")
        if not name:
            continue
        line = lines[node.line - 1] if node.line <= len(lines) else ""
        found.append(_dep("nuget", name, node.line, line, dev=_nuget_is_dev(node)))
    return found


def parse_packages_config(text: str) -> List[Dependency]:
    """packages.config, the older NuGet format: <package id="Name" version="1.0"/>."""
    root = safexml.parse(text)
    if root is None:
        return []
    lines = text.split("\n")
    found = []
    for node in root.iter("package"):
        name = node.attr("id")
        if name:
            line = lines[node.line - 1] if node.line <= len(lines) else ""
            found.append(_dep("nuget", name, node.line, line, dev=_nuget_is_dev(node)))
    return found


# ---------------------------------------------------------------- Composer

def composer_is_package(name: str) -> bool:
    """"php", "ext-openssl" and "lib-*" are platform requirements, not packages."""
    low = name.lower()
    return "/" in low and not low.startswith(("ext-", "lib-"))


def parse_composer_json(text: str) -> List[Dependency]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    lines = text.split("\n")
    key_lines = json_key_lines(lines)
    found = []
    for section in ("require", "require-dev"):
        entries = data.get(section)
        if not isinstance(entries, dict):
            continue
        for name in entries:
            if composer_is_package(name):
                number = key_lines.get(name, 1)
                found.append(_dep("composer", name, number, lines[number - 1] if lines else "",
                                  dev=section == "require-dev"))
    return found


# ---------------------------------------------------------------- Bundler

_GEM = re.compile(r"""^\s*gem\s*\(?\s*["']([A-Za-z0-9._-]+)["'](.*)$""")
_GROUP_BLOCK = re.compile(r"^\s*group\s*\(?\s*(.+?)\)?\s+do\s*(?:\|.*\|)?\s*$")
_INLINE_GROUP = re.compile(r"""\bgroups?\s*(?::|=>)\s*(\[[^\]]*\]|:\w+|["']\w+["'])""")
_BLOCK_START = re.compile(r"\b(?:do|if|unless|case|begin|while|until)\b")
_DEV_GROUPS = {"development", "test", "ci", "lint", "rubocop"}


def _groups(text: str) -> set:
    return {g.strip(":'\" ").lower() for g in re.findall(r"""[:'"]?\w+['"]?""", text)}


def parse_gemfile(text: str) -> List[Dependency]:
    """Gemfile: gem lines, with group blocks and group: options. A gem in any
    non-development group ships."""
    found = []
    blocks: List[Optional[set]] = []  # group sets for "group ... do" blocks, None for others
    for number, raw in enumerate(text.split("\n"), start=1):
        line = raw.split("#", 1)[0]
        stripped = line.strip()
        if not stripped:
            continue
        block = _GROUP_BLOCK.match(line)
        if block:
            blocks.append(_groups(block.group(1)))
            continue
        gem = _GEM.match(line)
        if gem:
            groups = set().union(*(g for g in blocks if g)) if any(blocks) else set()
            inline = _INLINE_GROUP.search(gem.group(2))
            if inline:
                groups |= _groups(inline.group(1))
            dev = bool(groups) and groups <= _DEV_GROUPS
            found.append(_dep("gem", gem.group(1), number, raw, dev=dev))
            continue
        if re.match(r"^end\b", stripped):
            if blocks:
                blocks.pop()
        elif _BLOCK_START.search(stripped) and not stripped.startswith(("gem", "source")):
            blocks.append(None)  # some other block: keep "end" counting balanced
    return found


_GEMSPEC = re.compile(
    r"""\.add_(runtime_|development_)?dependency\s*\(?\s*["']([A-Za-z0-9._-]+)["']""")


def parse_gemspec(text: str) -> List[Dependency]:
    found = []
    for number, raw in enumerate(text.split("\n"), start=1):
        match = _GEMSPEC.search(raw.split("#", 1)[0])
        if match:
            found.append(_dep("gem", match.group(2), number, raw,
                              dev=match.group(1) == "development_"))
    return found
