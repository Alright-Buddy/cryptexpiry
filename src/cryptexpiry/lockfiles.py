"""Lock file support for cryptexpiry: every indirect dependency, and who pulled it in.

How it works, for every format:

1. A reader turns the lock file into a graph: one node per installed package
   (name, version, line) with edges to the packages it depends on.
2. The graph's *entry points* are the project's direct dependencies. Most lock
   files record the project itself (Cargo, uv, npm, yarn berry, pnpm), so the
   entry points are whatever the project depends on. For the ones that don't
   (poetry, yarn v1, npm v1, Pipfile.lock, go.sum) the names come from the
   manifest next to the lock file. As a last resort, packages that nothing else
   depends on are taken as direct.
3. One breadth-first search from all entry points at once records, for every
   reachable package, the step it was reached from. Following those steps back
   gives the shortest "pulled in by" chain to each crypto library in O(V + E),
   however many crypto libraries there are.

All readers are dependency-free (no TOML or YAML library) and keep line numbers.
"""

from __future__ import annotations

import json
import os
import re
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

from . import deps, packages, safeio

# Lock files can be large (pnpm monorepos reach tens of MB). They get their own
# size limit instead of the general --max-size, which is meant for source files.
LOCK_MAX_SIZE = 50_000_000


@dataclass
class LockNode:
    id: str
    name: str
    version: str
    line: int
    deps: List[str] = field(default_factory=list)  # ids of nodes this one depends on
    local: bool = False  # the project itself or a workspace member, not a dependency
    dev_deps: List[str] = field(default_factory=list)  # local nodes: dev-only dependencies
    dev_flag: bool = False  # the lock file itself marks this package dev-only


@dataclass
class LockGraph:
    ecosystem: str
    nodes: Dict[str, LockNode] = field(default_factory=dict)
    entries: Set[str] = field(default_factory=set)  # ids of the direct dependencies
    dev_entries: Set[str] = field(default_factory=set)  # the dev-only ones among them
    has_edges: bool = True  # False for flat lists (Pipfile.lock, go.sum)

    def add(self, node: LockNode) -> LockNode:
        self.nodes.setdefault(node.id, node)
        return self.nodes[node.id]

    def entries_from_locals(self) -> None:
        prod: Set[str] = set()
        dev: Set[str] = set()
        for node in self.nodes.values():
            if node.local:
                prod.update(d for d in node.deps
                            if d in self.nodes and not self.nodes[d].local)
                dev.update(d for d in node.dev_deps
                           if d in self.nodes and not self.nodes[d].local)
        self.entries.update(prod | dev)
        self.dev_entries.update(dev - prod)  # listed as both: it ships


@dataclass
class LockHit:
    node: LockNode
    rule_id: str
    note: str
    chain: List[str]           # names from your direct dependency down to this one
    chain_versions: List[str]  # matching versions
    indirect: bool             # False when the package is itself a direct dependency
    dev: bool = False          # only reachable through dev dependencies


# ---------------------------------------------------------------- analysis

def _entries_from_names(graph: LockGraph, direct_names: Set[str],
                        top_level: Optional[Callable[[LockNode], bool]] = None) -> None:
    for node in graph.nodes.values():
        if node.local or deps.normalize(graph.ecosystem, node.name) not in direct_names:
            continue
        if top_level is None or top_level(node):
            graph.entries.add(node.id)


def _fallback_entries(graph: LockGraph) -> None:
    """Nothing tells us what is direct: take packages no other package depends on."""
    if not graph.has_edges:
        graph.entries.update(n.id for n in graph.nodes.values() if not n.local)
        return
    depended_on = {d for n in graph.nodes.values() if not n.local for d in n.deps}
    graph.entries.update(n.id for n in graph.nodes.values()
                         if not n.local and n.id not in depended_on)


def analyze(graph: LockGraph, prod_names: Set[str],
            dev_names: Optional[Set[str]] = None) -> List[LockHit]:
    """Find the crypto libraries in a graph, with chains and dev-only status.
    prod_names / dev_names: direct dependencies declared in the manifests next to
    the lock file (a name in both counts as prod: it ships)."""
    dev_names = (dev_names or set()) - prod_names
    direct_names = prod_names | dev_names
    if not graph.entries and direct_names:
        _entries_from_names(graph, direct_names)
    if not graph.entries:
        _fallback_entries(graph)
    for entry in graph.entries:
        if deps.normalize(graph.ecosystem, graph.nodes[entry].name) in dev_names:
            graph.dev_entries.add(entry)
    prod_entries = graph.entries - graph.dev_entries

    # Two breadth-first passes sharing one parent map: first from what ships,
    # then from dev dependencies for whatever the first pass didn't reach. So a
    # library reachable both ways counts as shipping, with its shipping chain.
    parent: Dict[str, Optional[str]] = {}

    def walk(starts: Iterable[str]) -> Set[str]:
        reached: Set[str] = set()
        queue = deque()
        for entry in sorted(starts):
            if entry not in parent:
                parent[entry] = None
                reached.add(entry)
                queue.append(entry)
        while queue:
            current = queue.popleft()
            for child in graph.nodes[current].deps:
                if child in graph.nodes and child not in parent and not graph.nodes[child].local:
                    parent[child] = current
                    reached.add(child)
                    queue.append(child)
        return reached

    shipping = walk(prod_entries)
    dev_only = walk(graph.dev_entries)

    best: Dict[str, LockHit] = {}
    for node in graph.nodes.values():
        if node.local:
            continue
        hit = packages.classify(graph.ecosystem, node.name)
        if hit is None:
            continue
        chain_ids: List[str] = []
        if node.id in parent:
            step: Optional[str] = node.id
            while step is not None:
                chain_ids.append(step)
                step = parent[step]
            chain_ids.reverse()
        if node.id in shipping:
            is_dev = False
        elif node.id in dev_only:
            is_dev = True
        else:  # not reachable at all: only the lock file's own marking can tell
            is_dev = node.dev_flag
        candidate = LockHit(
            node=node, rule_id=hit[0], note=hit[1],
            chain=[graph.nodes[i].name for i in chain_ids],
            chain_versions=[graph.nodes[i].version for i in chain_ids],
            indirect=node.id not in graph.entries,
            dev=is_dev,
        )
        # One hit per package: prefer shipping, then direct, then the shortest chain.
        key = deps.normalize(graph.ecosystem, node.name)
        current_best = best.get(key)
        if current_best is None or _rank(candidate) < _rank(current_best):
            best[key] = candidate
    return sorted(best.values(), key=lambda h: (h.node.line, h.node.name))


def _rank(hit: LockHit) -> Tuple[int, int, int, int]:
    return (1 if hit.dev else 0, 1 if hit.indirect else 0, 0 if hit.chain else 1,
            len(hit.chain))


# ---------------------------------------------------------------- TOML [[package]]
# Cargo.lock, poetry.lock and uv.lock are all lists of [[package]] tables.

@dataclass
class _TomlPackage:
    line: int
    keys: Dict[str, str] = field(default_factory=dict)  # key -> raw value text
    subtables: Dict[str, Dict[str, str]] = field(default_factory=dict)


def _bracket_depth(text: str) -> int:
    if not any(ch in text for ch in "[]{}"):
        return 0  # fast path: most lines (name = "x", version = "1") have no brackets
    masked = deps.mask_toml(text)
    return (masked.count("[") + masked.count("{")
            - masked.count("]") - masked.count("}"))


def _toml_packages(text: str) -> List[_TomlPackage]:
    packages: List[_TomlPackage] = []
    current: Optional[_TomlPackage] = None
    target: Optional[Dict[str, str]] = None
    pending_key, pending_value, depth = None, "", 0
    for number, raw in enumerate(text.split("\n"), start=1):
        if pending_key is not None:  # inside a multi-line array or inline table
            pending_value += "\n" + raw
            depth += _bracket_depth(raw)
            if depth <= 0:
                if target is not None:
                    target[pending_key] = pending_value
                pending_key = None
            continue
        stripped = raw.strip()
        if stripped == "[[package]]":
            current = _TomlPackage(line=number)
            packages.append(current)
            target = current.keys
            continue
        if stripped.startswith("["):
            sub = re.match(r"^\[\s*package\.([^\]]+?)\s*\]$", stripped)
            if current is not None and sub:
                target = current.subtables.setdefault(sub.group(1), {})
            else:
                current, target = None, None  # [metadata], [manifest], ...
            continue
        key_match = deps.TOML_KEY.match(raw)
        if not key_match:
            continue
        key = key_match.group(1).strip("\"'")
        value = key_match.group(2)
        if key == "name" and current is not None and target is current.keys:
            current.line = number  # point reports at the name, not at [[package]]
        depth = _bracket_depth(value)
        if depth > 0:
            pending_key, pending_value = key, value
        elif target is not None:
            target[key] = value
    return packages


def _toml_string(raw: str) -> str:
    found = deps.quoted_strings(raw or "")
    return found[0] if found else (raw or "").strip()


def _inline_tables(raw: str) -> List[Dict[str, str]]:
    """'[{ name = "a" }, { name = "b", version = "1.0" }]' -> list of dicts."""
    tables = []
    for body in re.findall(r"\{([^{}]*)\}", raw or ""):
        pairs = re.findall(r"""([A-Za-z0-9_-]+)\s*=\s*("(?:[^"\\]|\\.)*"|'[^']*')""", body)
        tables.append({k: v[1:-1] for k, v in pairs})
    return tables


def parse_cargo_lock(text: str, direct_names: Set[str]) -> LockGraph:
    graph = LockGraph("cargo")
    by_name: Dict[str, List[str]] = {}
    raw_deps: Dict[str, List[str]] = {}
    for pkg in _toml_packages(text):
        name = _toml_string(pkg.keys.get("name", ""))
        if not name:
            continue
        version = _toml_string(pkg.keys.get("version", ""))
        node = graph.add(LockNode(f"{name} {version}", name, version, pkg.line,
                                  local="source" not in pkg.keys))
        by_name.setdefault(name, []).append(node.id)
        raw_deps[node.id] = deps.quoted_strings(pkg.keys.get("dependencies", ""))
    for node_id, specs in raw_deps.items():
        for spec in specs:
            # "name", "name version" or "name version (source)" when names repeat
            parts = spec.split()
            if len(parts) >= 2 and f"{parts[0]} {parts[1]}" in graph.nodes:
                graph.nodes[node_id].deps.append(f"{parts[0]} {parts[1]}")
            elif parts and parts[0] in by_name:
                graph.nodes[node_id].deps.append(by_name[parts[0]][0])
    graph.entries_from_locals()
    return graph


def parse_uv_lock(text: str, direct_names: Set[str]) -> LockGraph:
    graph = LockGraph("pypi")
    by_name: Dict[str, List[str]] = {}
    raw_deps: Dict[str, List[Tuple[Dict[str, str], bool]]] = {}
    for pkg in _toml_packages(text):
        name = _toml_string(pkg.keys.get("name", ""))
        if not name:
            continue
        version = _toml_string(pkg.keys.get("version", ""))
        source = pkg.keys.get("source", "")
        local = any(kind in source for kind in ("editable", "virtual", "directory"))
        node = graph.add(LockNode(f"{deps.normalize('pypi', name)} {version}", name,
                                  version, pkg.line, local=local))
        by_name.setdefault(deps.normalize("pypi", name), []).append(node.id)
        refs = [(r, False) for r in _inline_tables(pkg.keys.get("dependencies", ""))]
        if local:  # extras and dev groups only count for your own project
            for raw in pkg.subtables.get("optional-dependencies", {}).values():
                refs += [(r, False) for r in _inline_tables(raw)]  # extras ship
            for raw in pkg.subtables.get("dev-dependencies", {}).values():
                refs += [(r, True) for r in _inline_tables(raw)]
        raw_deps[node.id] = refs
    for node_id, refs in raw_deps.items():
        for ref, is_dev in refs:
            name = deps.normalize("pypi", ref.get("name", ""))
            wanted = f"{name} {ref['version']}" if "version" in ref else None
            target = wanted if wanted in graph.nodes else (by_name.get(name) or [None])[0]
            if target:
                node = graph.nodes[node_id]
                (node.dev_deps if is_dev else node.deps).append(target)
    graph.entries_from_locals()
    return graph


def parse_poetry_lock(text: str, direct_names: Set[str]) -> LockGraph:
    graph = LockGraph("pypi")
    by_name: Dict[str, str] = {}
    raw_deps: Dict[str, List[str]] = {}
    for pkg in _toml_packages(text):
        name = _toml_string(pkg.keys.get("name", ""))
        if not name:
            continue
        version = _toml_string(pkg.keys.get("version", ""))
        node = graph.add(LockNode(f"{deps.normalize('pypi', name)} {version}", name,
                                  version, pkg.line))
        by_name.setdefault(deps.normalize("pypi", name), node.id)
        raw_deps[node.id] = list(pkg.subtables.get("dependencies", {}))
    for node_id, names in raw_deps.items():
        for name in names:
            target = by_name.get(deps.normalize("pypi", name))
            if target:
                graph.nodes[node_id].deps.append(target)
    _entries_from_names(graph, direct_names)  # poetry.lock doesn't record the project
    return graph


# ---------------------------------------------------------------- JSON formats

def parse_package_lock(text: str, direct_names: Set[str]) -> LockGraph:
    """npm package-lock.json / npm-shrinkwrap.json, lockfile versions 1, 2 and 3."""
    graph = LockGraph("npm")
    try:
        data = json.loads(text)
    except ValueError:
        return graph
    if not isinstance(data, dict):
        return graph
    key_lines = deps.json_key_lines(text.split("\n"), objects_only=True)
    packages = data.get("packages")
    if isinstance(packages, dict):
        _package_lock_v2(graph, packages, key_lines)
    elif isinstance(data.get("dependencies"), dict):
        _package_lock_v1(graph, data["dependencies"], key_lines, direct_names)
    return graph


def _npm_name_from_path(path: str) -> str:
    return path.rsplit("node_modules/", 1)[-1]


def _package_lock_v2(graph: LockGraph, packages: Dict[str, dict],
                     key_lines: Dict[str, int]) -> None:
    for path, info in packages.items():
        if not isinstance(info, dict):
            continue
        local = path == "" or "node_modules/" not in path or bool(info.get("link"))
        name = info.get("name") or (_npm_name_from_path(path) if path else "(project)")
        graph.add(LockNode(path, name, str(info.get("version", "")),
                           key_lines.get(path, 1), local=local,
                           dev_flag=bool(info.get("dev"))))

    def resolve(from_path: str, name: str) -> Optional[str]:
        # Node's lookup: own node_modules first, then each parent's, then the top.
        base = from_path
        while True:
            candidate = (base + "/" if base else "") + "node_modules/" + name
            if candidate in packages:
                return candidate
            if not base:
                return None
            cut = base.rfind("/node_modules/")
            base = base[:cut] if cut != -1 else ""

    for path, info in packages.items():
        if not isinstance(info, dict) or path not in graph.nodes:
            continue
        node = graph.nodes[path]
        if info.get("link") and isinstance(info.get("resolved"), str):
            if info["resolved"] in graph.nodes:
                node.deps.append(info["resolved"])  # workspace symlink -> its folder
            continue
        sections = ["dependencies", "optionalDependencies"]
        if node.local:
            sections += ["peerDependencies", "devDependencies"]
        for section in sections:
            for dep_name in (info.get(section) or {}):
                target = resolve(path, dep_name)
                if target:
                    (node.dev_deps if section == "devDependencies" else node.deps).append(target)
    graph.entries_from_locals()


def _package_lock_v1(graph: LockGraph, tree: Dict[str, dict], key_lines: Dict[str, int],
                     direct_names: Set[str]) -> None:
    requires: Dict[Tuple[str, ...], Dict[str, str]] = {}

    pending: List[Tuple[Dict[str, dict], Tuple[str, ...]]] = [(tree, ())]
    while pending:  # iterative, so deeply nested trees can't hit the recursion limit
        subtree, prefix = pending.pop()
        for name, info in subtree.items():
            if not isinstance(info, dict):
                continue
            path = prefix + (name,)
            node_id = "/".join(path)
            graph.add(LockNode(node_id, name, str(info.get("version", "")),
                               key_lines.get(name, 1), dev_flag=bool(info.get("dev"))))
            requires[path] = info.get("requires") or {}
            if isinstance(info.get("dependencies"), dict):
                pending.append((info["dependencies"], path))
    for path, wanted in requires.items():
        for dep_name in wanted:
            for depth in range(len(path), -1, -1):  # own nested deps, then parents'
                candidate = "/".join(path[:depth] + (dep_name,))
                if candidate in graph.nodes:
                    graph.nodes["/".join(path)].deps.append(candidate)
                    break
    _entries_from_names(graph, direct_names, top_level=lambda n: "/" not in n.id
                        or (n.id.startswith("@") and n.id.count("/") == 1))


def parse_pipfile_lock(text: str, direct_names: Set[str]) -> LockGraph:
    graph = LockGraph("pypi", has_edges=False)
    try:
        data = json.loads(text)
    except ValueError:
        return graph
    if not isinstance(data, dict):
        return graph
    key_lines = deps.json_key_lines(text.split("\n"), objects_only=True)
    shipped = set(data.get("default") or {})
    for section in ("default", "develop"):
        for name, info in (data.get(section) or {}).items():
            version = str(info.get("version", "")).lstrip("=") if isinstance(info, dict) else ""
            graph.add(LockNode(deps.normalize("pypi", name), name, version,
                               key_lines.get(name, 1),
                               dev_flag=section == "develop" and name not in shipped))
    _entries_from_names(graph, direct_names)
    return graph


# ---------------------------------------------------------------- yarn.lock

def _split_spec(spec: str) -> Tuple[str, str]:
    """'@scope/name@npm:^1.0' -> ('@scope/name', 'npm:^1.0')."""
    cut = spec.find("@", 1)
    return (spec, "") if cut == -1 else (spec[:cut], spec[cut + 1:])


_YARN_FIELD = re.compile(r'^\s+("[^"]+"|[^\s"]+?):?\s+"?([^"]*?)"?\s*$')
_YARN_SECTION = re.compile(r'^\s+([A-Za-z]+):\s*$')


def parse_yarn_lock(text: str, direct_names: Set[str]) -> LockGraph:
    """yarn.lock from yarn v1 (its own format) and yarn 2+ "berry" (YAML)."""
    graph = LockGraph("npm")
    spec_to_id: Dict[str, str] = {}
    raw_deps: Dict[str, List[Tuple[str, str]]] = {}
    current: Optional[LockNode] = None
    section: Optional[str] = None
    for number, raw in enumerate(text.split("\n"), start=1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 0:
            header = raw.rstrip().rstrip(":")
            section = None
            if header == "__metadata":
                current = None
                continue
            specs = [s.strip().strip('"') for s in header.split(",") if s.strip()]
            if not specs:
                current = None
                continue
            name = _split_spec(specs[0])[0]
            current = graph.add(LockNode(f"#{len(graph.nodes)}", name, "", number,
                                         local=any("@workspace:" in s for s in specs)))
            raw_deps[current.id] = []
            for spec in specs:
                spec_to_id[spec] = current.id
            continue
        if current is None:
            continue
        sec = _YARN_SECTION.match(raw)
        if indent <= 2 and sec:
            section = sec.group(1)
            continue
        field_match = _YARN_FIELD.match(raw)
        if not field_match:
            continue
        key, value = field_match.group(1).strip('"'), field_match.group(2)
        if indent <= 2:
            section = None
            if key == "version":
                current.version = value
            elif key == "resolution" and "@workspace:" in value:
                current.local = True
        elif section in ("dependencies", "optionalDependencies"):
            raw_deps[current.id].append((key, value))

    by_name: Dict[str, List[str]] = {}
    for node in graph.nodes.values():
        by_name.setdefault(node.name, []).append(node.id)
    for node_id, wanted in raw_deps.items():
        for name, value in wanted:
            target = (spec_to_id.get(f"{name}@{value}")
                      or spec_to_id.get(f"{name}@npm:{value}")
                      or (by_name.get(name) or [None])[0])
            if target:
                graph.nodes[node_id].deps.append(target)
    graph.entries_from_locals()  # berry records the workspace; v1 falls back to names
    if not graph.entries:
        _entries_from_names(graph, direct_names)
    return graph


# ---------------------------------------------------------------- pnpm-lock.yaml

class _YamlMap(dict):
    """A mapping that also remembers the line each key was on."""

    def __init__(self) -> None:
        super().__init__()
        self.lines: Dict[str, int] = {}


_YAML_KEY = re.compile(r"""^(?:'((?:[^']|'')*)'|"((?:[^"\\]|\\.)*)"|([^'"](?:[^:]|:(?=\S))*?|[^'"]))"""
                       r""":(?:\s+(.*))?$""")


def parse_yaml_subset(text: str) -> _YamlMap:
    """Just enough YAML for pnpm lock files: nested block mappings with plain,
    single- or double-quoted keys and scalar values. Sequences and flow
    collections ({...}, [...]) are kept as plain strings, since cryptexpiry never
    needs to look inside them."""
    root = _YamlMap()
    stack: List[Tuple[int, _YamlMap]] = [(-1, root)]
    for number, raw in enumerate(text.split("\n"), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("- ") \
                or stripped == "-" or stripped == "---":
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        match = _YAML_KEY.match(stripped)
        if not match:
            # Unknown syntax: give it its own scope, so anything nested under it
            # can't be mistaken for part of the previous key.
            while stack[-1][0] >= indent:
                stack.pop()
            stack.append((indent, _YamlMap()))
            continue
        if match.group(1) is not None:
            key = match.group(1).replace("''", "'")
        elif match.group(2) is not None:
            key = match.group(2)
        else:
            key = match.group(3).strip()
        value = match.group(4)
        while stack[-1][0] >= indent:
            stack.pop()
        parent = stack[-1][1]
        parent.lines.setdefault(key, number)
        if value is None or value == "":
            child = _YamlMap()
            parent[key] = child
            stack.append((indent, child))
        else:
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            parent[key] = value
    return root


def _pnpm_key_name_version(key: str, major: int) -> Tuple[str, str]:
    base = key.split("(", 1)[0]
    if major >= 6:
        base = base.lstrip("/")
        cut = base.rfind("@")
        if cut > 0:
            return base[:cut], base[cut + 1:]
        return base, ""
    base = base.lstrip("/")  # v5: /name/version or /@scope/name/version
    name, _, version = base.rpartition("/")
    return name, version.split("_", 1)[0]


def parse_pnpm_lock(text: str, direct_names: Set[str]) -> LockGraph:
    graph = LockGraph("npm")
    doc = parse_yaml_subset(text)
    try:
        major = int(float(str(doc.get("lockfileVersion", "5"))))
    except ValueError:
        major = 5
    packages = doc.get("snapshots") if isinstance(doc.get("snapshots"), dict) else doc.get("packages")
    if not isinstance(packages, dict):
        packages = _YamlMap()
    meta = doc.get("packages") if isinstance(doc.get("packages"), dict) else _YamlMap()

    base_index: Dict[str, str] = {}
    for key in packages:
        name, version = _pnpm_key_name_version(key, major)
        line = packages.lines.get(key) or meta.lines.get(key.split("(", 1)[0]) or 1
        graph.add(LockNode(key, name, version, line))
        base_index.setdefault(key.split("(", 1)[0], key)

    def resolve(dep_name: str, ref: str) -> Optional[str]:
        if not isinstance(ref, str) or ref.startswith(("link:", "file:", "workspace:")):
            return None
        if major >= 9:
            candidates = [f"{dep_name}@{ref}", ref]
        else:
            sep = "@" if major >= 6 else "/"
            candidates = [f"/{dep_name}{sep}{ref}", ref]
        for candidate in candidates:
            if candidate in graph.nodes:
                return candidate
            stripped = candidate.split("(", 1)[0]
            if stripped in base_index:
                return base_index[stripped]
        return None

    groups = ("dependencies", "optionalDependencies", "devDependencies")
    for key, info in packages.items():
        if not isinstance(info, dict):
            continue
        for group in ("dependencies", "optionalDependencies"):
            for dep_name, ref in (info.get(group) or {}).items():
                target = resolve(dep_name, ref)
                if target:
                    graph.nodes[key].deps.append(target)

    importers = doc.get("importers") if isinstance(doc.get("importers"), dict) else {".": doc}
    for importer_path, importer in importers.items():
        if not isinstance(importer, dict):
            continue
        project = graph.add(LockNode(f"importer:{importer_path}", importer_path, "",
                                     1, local=True))
        for group in groups:
            for dep_name, spec in (importer.get(group) or {}).items():
                ref = spec.get("version") if isinstance(spec, dict) else spec
                target = resolve(dep_name, ref) if isinstance(ref, str) else None
                if target:
                    (project.dev_deps if group == "devDependencies" else project.deps).append(target)
    graph.entries_from_locals()
    return graph


# ---------------------------------------------------------------- go.sum

def parse_go_sum(text: str, direct_names: Set[str]) -> LockGraph:
    """go.sum has no dependency edges. Modules that appear only with a "/go.mod"
    line were needed just for version resolution, not built: they are skipped."""
    graph = LockGraph("go", has_edges=False)
    for number, raw in enumerate(text.split("\n"), start=1):
        parts = raw.split()
        if len(parts) < 3 or parts[1].endswith("/go.mod"):
            continue
        module, version = parts[0], parts[1]
        existing = graph.nodes.get(module)
        if existing is None:
            graph.add(LockNode(module, module, version, number))
        else:  # go.sum keeps old versions too; the last one listed is the newest
            existing.version, existing.line = version, number
    _entries_from_names(graph, direct_names)
    return graph


# ---------------------------------------------------------------- composer.lock

def parse_composer_lock(text: str, direct_names: Set[str]) -> LockGraph:
    """composer.lock: "packages" (ship) and "packages-dev", each with "require"."""
    from .ecosystems import composer_is_package
    graph = LockGraph("composer")
    try:
        data = json.loads(text)
    except ValueError:
        return graph
    if not isinstance(data, dict):
        return graph
    lines = text.split("\n")
    name_lines: Dict[str, int] = {}
    for number, line in enumerate(lines, start=1):
        found = re.match(r'^\s*"name"\s*:\s*"([^"]+)"', line)
        if found:
            name_lines.setdefault(found.group(1).lower(), number)
    for section in ("packages", "packages-dev"):
        for package in data.get(section) or []:
            if not isinstance(package, dict) or not isinstance(package.get("name"), str):
                continue
            key = package["name"].lower()
            requires = package.get("require") if isinstance(package.get("require"), dict) else {}
            graph.add(LockNode(key, package["name"], str(package.get("version", "")),
                               name_lines.get(key, 1),
                               deps=[r.lower() for r in requires if composer_is_package(r)],
                               dev_flag=section == "packages-dev"))
    _entries_from_names(graph, direct_names)
    return graph


# ---------------------------------------------------------------- Gemfile.lock

_GEM_SPEC = re.compile(r"^    ([A-Za-z0-9._-]+) \(([^)]*)\)\s*$")
_GEM_SPEC_DEP = re.compile(r"^      ([A-Za-z0-9._-]+)(?: \(.*\))?\s*$")
_GEM_DIRECT = re.compile(r"^  ([A-Za-z0-9._-]+)!?(?: \(.*\))?\s*$")


def parse_gemfile_lock(text: str, direct_names: Set[str]) -> LockGraph:
    """Gemfile.lock: specs at four spaces, their dependencies at six, and the
    DEPENDENCIES section listing what the Gemfile asks for."""
    graph = LockGraph("gem")
    section = ""
    current: Optional[LockNode] = None
    direct: Set[str] = set()
    for number, raw in enumerate(text.split("\n"), start=1):
        if raw and not raw[0].isspace():
            section, current = raw.strip(), None
            continue
        if section in ("GEM", "GIT", "PATH"):
            spec = _GEM_SPEC.match(raw)
            if spec:
                name = spec.group(1)
                version = spec.group(2).split("-")[0] if "-" in spec.group(2) else spec.group(2)
                current = graph.add(LockNode(name.lower(), name, version, number,
                                             local=section == "PATH"))
                continue
            dep = _GEM_SPEC_DEP.match(raw)
            if dep and current is not None:
                current.deps.append(dep.group(1).lower())
        elif section == "DEPENDENCIES":
            entry = _GEM_DIRECT.match(raw)
            if entry:
                direct.add(entry.group(1).lower())
    graph.entries.update(n for n in direct if n in graph.nodes and not graph.nodes[n].local)
    for node in graph.nodes.values():  # a local gem (PATH) passes its dependencies on
        if node.local and node.id in direct:
            graph.entries.update(d for d in node.deps if d in graph.nodes)
    return graph


# ---------------------------------------------------------------- packages.lock.json

def parse_nuget_lock(text: str, direct_names: Set[str]) -> LockGraph:
    """NuGet packages.lock.json: per target framework, every package with its type
    (Direct, Transitive, Project, CentralTransitive) and its dependencies."""
    graph = LockGraph("nuget")
    try:
        data = json.loads(text)
    except ValueError:
        return graph
    frameworks = data.get("dependencies") if isinstance(data, dict) else None
    if not isinstance(frameworks, dict):
        return graph
    key_lines = deps.json_key_lines(text.split("\n"), objects_only=True)
    for framework in frameworks.values():
        if not isinstance(framework, dict):
            continue
        for name, info in framework.items():
            if not isinstance(info, dict):
                continue
            key = name.lower()
            node = graph.add(LockNode(key, name, str(info.get("resolved", "")),
                                      key_lines.get(name, 1),
                                      local=info.get("type") == "Project"))
            children = info.get("dependencies")
            if isinstance(children, dict):
                node.deps.extend(c.lower() for c in children if c.lower() not in node.deps)
            if info.get("type") == "Direct":
                graph.entries.add(key)
    graph.entries_from_locals()
    return graph


# ---------------------------------------------------------------- gradle.lockfile

def parse_gradle_lockfile(text: str, direct_names: Set[str]) -> LockGraph:
    """gradle.lockfile: "group:artifact:version=configuration,configuration" per
    line, no edges. A library only in test or build configurations doesn't ship."""
    from .ecosystems import gradle_config_is_dev
    graph = LockGraph("maven", has_edges=False)
    for number, raw in enumerate(text.split("\n"), start=1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("empty="):
            continue
        coordinates, _, configs = line.partition("=")
        parts = coordinates.split(":")
        if len(parts) < 3:
            continue
        name = f"{parts[0]}:{parts[1]}"
        configurations = [c for c in configs.split(",") if c]
        dev = bool(configurations) and all(gradle_config_is_dev(c) for c in configurations)
        graph.add(LockNode(name.lower(), name, parts[2], number, dev_flag=dev))
    _entries_from_names(graph, direct_names)
    return graph


# ---------------------------------------------------------------- dispatch

LOCK_PARSERS: Dict[str, Tuple[str, Callable[[str, Set[str]], LockGraph]]] = {
    "cargo.lock": ("cargo", parse_cargo_lock),
    "uv.lock": ("pypi", parse_uv_lock),
    "poetry.lock": ("pypi", parse_poetry_lock),
    "pipfile.lock": ("pypi", parse_pipfile_lock),
    "package-lock.json": ("npm", parse_package_lock),
    "npm-shrinkwrap.json": ("npm", parse_package_lock),
    "yarn.lock": ("npm", parse_yarn_lock),
    "pnpm-lock.yaml": ("npm", parse_pnpm_lock),
    "go.sum": ("go", parse_go_sum),
    "composer.lock": ("composer", parse_composer_lock),
    "gemfile.lock": ("gem", parse_gemfile_lock),
    "packages.lock.json": ("nuget", parse_nuget_lock),
    "gradle.lockfile": ("maven", parse_gradle_lockfile),
}


def is_lockfile(path: str) -> bool:
    return os.path.basename(path).lower() in LOCK_PARSERS


_NO_DESCEND = {".git", "node_modules", "target", ".venv", "venv", "__pycache__",
               "dist", "build", ".godot", ".tox"}
_SEARCH_DEPTH = 3


def names_near(lock_path: str, ecosystem: str) -> Tuple[Set[str], Set[str]]:
    """Direct dependencies declared in the manifests next to a lock file, split
    into (ships, dev-only). Workspace members in subfolders count too, down to a
    few levels, unless a subfolder has its own lock file: then it is a separate
    project and its manifests belong to that lock file."""
    root = os.path.dirname(lock_path) or "."
    lock_names = {name for name, (eco, _) in LOCK_PARSERS.items() if eco == ecosystem}
    prod: Set[str] = set()
    dev: Set[str] = set()
    for folder, subfolders, files in os.walk(root):
        depth = 0 if folder == root else os.path.relpath(folder, root).count(os.sep) + 1
        if folder != root and any(f.lower() in lock_names for f in files):
            subfolders[:] = []
            continue
        subfolders[:] = [] if depth >= _SEARCH_DEPTH else sorted(
            d for d in subfolders if d not in _NO_DESCEND and not d.startswith(".")
            and not safeio.links_elsewhere(os.path.join(folder, d)))
        for entry in files:
            if deps.manifest_ecosystem(entry) != ecosystem:
                continue
            for dep in deps.read_manifest(os.path.join(folder, entry)):
                if dep.indirect:
                    continue
                (dev if dep.dev else prod).add(deps.normalize(ecosystem, dep.name))
    return prod, dev - prod


def direct_names_near(lock_path: str, ecosystem: str) -> Set[str]:
    prod, dev = names_near(lock_path, ecosystem)
    return prod | dev


def read_lockfile(path: str, follow: bool = False) -> Tuple[str, List[LockHit]]:
    ecosystem, parser = LOCK_PARSERS[os.path.basename(path).lower()]
    text = safeio.read_text(path, LOCK_MAX_SIZE, follow)
    if text is None:
        return ecosystem, []
    prod, dev = names_near(path, ecosystem)
    try:
        return ecosystem, analyze(parser(text, prod | dev), prod, dev)
    except (RecursionError, MemoryError):
        return ecosystem, []  # pathological file: skip it rather than stop the scan


def chain_text(chain: Iterable[str]) -> str:
    return " → ".join(chain)
