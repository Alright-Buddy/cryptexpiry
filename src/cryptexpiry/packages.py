"""Which packages are crypto libraries.

deps.py, ecosystems.py and lockfiles.py read manifests and lock files and know
nothing about crypto. This module looks each package up in the table in rules.py
(DEPENDENCY_PACKAGES), plus any [[packages]] entries from the config file.
"""

from __future__ import annotations

import fnmatch
from contextlib import contextmanager
from typing import Dict, Iterator, List, Optional, Tuple

from .deps import ECOSYSTEMS, normalize
from .rules import DEPENDENCY_PACKAGES


def _build_index(extra: Optional[Dict[str, Dict[str, Dict[str, str]]]] = None
                 ) -> Dict[str, Tuple[Dict[str, Tuple[str, str]], List[Tuple[str, str, str]]]]:
    """Per ecosystem: exact names -> (rule, note), plus prefix/wildcard patterns.
    Built once, so classify() is a dict lookup instead of a scan of every rule.
    `extra` (from a config file) comes first, so it can also reclassify a package."""
    index = {}
    tables = [extra, DEPENDENCY_PACKAGES] if extra else [DEPENDENCY_PACKAGES]
    for eco in ECOSYSTEMS:
        exact: Dict[str, Tuple[str, str]] = {}
        patterns: List[Tuple[str, str, str]] = []
        for rule_id, by_eco in ((r, e) for table in tables for r, e in table.items()):
            for pattern, note in by_eco.get(eco, {}).items():
                if pattern.endswith("*") or eco == "go":
                    patterns.append((pattern, rule_id, note))
                if not pattern.endswith("*"):
                    exact.setdefault(pattern, (rule_id, note))
        index[eco] = (exact, patterns)
    return index


_INDEX = _build_index()


@contextmanager
def extra_packages(entries: List[Tuple[str, str, str, str]]) -> Iterator[None]:
    """Add (ecosystem, name, rule_id, note) entries for one run, then restore."""
    global _INDEX
    saved = _INDEX
    table: Dict[str, Dict[str, Dict[str, str]]] = {}
    for eco, name, rule_id, note in entries:
        table.setdefault(rule_id, {}).setdefault(eco, {})[normalize(eco, name)] = note
    try:
        _INDEX = _build_index(table) if entries else saved
        yield
    finally:
        _INDEX = saved


def classify(ecosystem: str, name: str) -> Optional[Tuple[str, str]]:
    """Return (rule_id, what the package does) or None if cryptexpiry doesn't know it."""
    if ecosystem not in _INDEX:
        return None
    key = normalize(ecosystem, name)
    exact, patterns = _INDEX[ecosystem]
    if key in exact:
        return exact[key]
    for pattern, rule_id, note in patterns:
        if ecosystem == "go":
            # A module path also covers deeper paths and major-version suffixes.
            if key.startswith(pattern + "/"):
                return rule_id, note
        elif fnmatch.fnmatchcase(key, pattern):
            return rule_id, note
    return None
