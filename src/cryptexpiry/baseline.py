"""Baseline / diff mode: report only findings that are new since a saved baseline.

A finding's fingerprint is built from:
    rule id + file path relative to the scanned folder + what was found
where "what was found" is the whole code line (whitespace collapsed) for code
findings and "ecosystem:package" for dependency findings. Line numbers are left
out on purpose, so adding lines above a finding doesn't make it look new, and the
relative path keeps a baseline valid on every machine and in CI.

Identical findings (two `key = RSA` lines in one file) share a fingerprint, so
the baseline stores how many there were: a third one shows up as new.

The baseline also stores each finding's severity at the time. A finding that is
rated more serious now (a stricter --policy, a config override) comes back as
new: accepting something as "high" isn't the same as accepting it as "info".
"""

from __future__ import annotations

import hashlib
import json
import os
from collections import Counter
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from . import __version__, safeio
from .rules import SEVERITIES, severity_index
from .scanner import Finding, safe_relpath

FORMAT_VERSION = 1
MAX_SIZE = 50_000_000  # ~150 bytes per finding: room for 300,000 of them


class BaselineError(ValueError):
    pass


@dataclass
class Comparison:
    new: List[Finding]
    known: int   # findings that were already in the baseline (hidden)
    fixed: int   # baseline findings that are gone now
    path: str
    escalated: int = 0  # in the baseline, but rated more serious now (shown as new)


def base_folder(paths: List[str]) -> str:
    """The folder fingerprints are relative to: the first scanned folder (or the
    folder of the first scanned file)."""
    first = os.path.abspath(paths[0] if paths else ".")
    return first if os.path.isdir(first) else os.path.dirname(first)


def relative_path(path: str, base: str) -> str:
    rel = safe_relpath(path, base)
    # Another drive than the base (Windows): fall back to the absolute path.
    return (rel if rel is not None else os.path.abspath(path)).replace(os.sep, "/")


def fingerprint(finding: Finding, base: str) -> str:
    key = "\0".join((finding.rule_id, relative_path(finding.path, base), finding.match_key))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:20]


def assign(findings: List[Finding], base: str) -> None:
    for finding in findings:
        finding.fingerprint = fingerprint(finding, base)


def write(path: str, findings: List[Finding], base: str) -> int:
    """Save every finding's fingerprint. The file has no timestamp, so writing it
    again with nothing changed gives the identical file (clean diffs in git)."""
    entries: Dict[str, Dict[str, object]] = {}
    for f in sorted(findings, key=lambda f: (relative_path(f.path, base), f.line, f.rule_id)):
        entry = entries.setdefault(f.fingerprint, {
            "count": 0, "rule": f.rule_id, "path": relative_path(f.path, base),
            "title": f.title, "severity": f.severity})
        entry["count"] = int(entry["count"]) + 1
        if severity_index(f.severity) > severity_index(str(entry["severity"])):
            entry["severity"] = f.severity
    document = {
        "tool": "cryptexpiry",  # also how the scanner recognises this file and skips it
        "kind": "baseline",
        "format": FORMAT_VERSION,
        "written_by": __version__,
        "findings": dict(sorted(entries.items())),
    }
    safeio.write_text(path, json.dumps(document, indent=2, ensure_ascii=False) + "\n")
    return len(findings)


def load(path: str) -> Tuple[Counter, Dict[str, str]]:
    """(how many of each fingerprint, the severity each was accepted at). Files
    written before severities were stored give an empty severity map."""
    text = safeio.read_text(path, MAX_SIZE, follow=True)
    if text is None:
        if not os.path.exists(path):
            raise BaselineError(f"baseline not found: {path} "
                                "(create it with --write-baseline)") from None
        raise BaselineError(f"could not read baseline {path}: not a regular file") from None
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        raise BaselineError(f"could not read baseline {path}: not valid JSON") from None
    if not isinstance(document, dict) or document.get("kind") != "baseline":
        raise BaselineError(f"{path} is not a cryptexpiry baseline")
    if document.get("format") != FORMAT_VERSION:
        raise BaselineError(f"{path} uses baseline format {document.get('format')!r}; "
                            f"this cryptexpiry reads format {FORMAT_VERSION}. "
                            "Write a new one with --write-baseline.")
    counts: Counter = Counter()
    accepted: Dict[str, str] = {}
    for key, entry in (document.get("findings") or {}).items():
        count = entry.get("count", 1) if isinstance(entry, dict) else 1
        if isinstance(count, int) and count > 0:
            counts[key] = count
            level = entry.get("severity") if isinstance(entry, dict) else None
            if level in SEVERITIES:
                accepted[key] = level
    return counts, accepted


def compare(findings: List[Finding], known: Counter, path: str,
            accepted: Optional[Dict[str, str]] = None) -> Comparison:
    remaining = Counter(known)
    accepted = accepted or {}
    new: List[Finding] = []
    seen = escalated = 0
    for f in sorted(findings, key=lambda f: (f.path, f.line, f.column, f.rule_id)):
        if remaining[f.fingerprint] > 0:
            remaining[f.fingerprint] -= 1  # it is in the baseline, so it isn't "fixed"
            was = accepted.get(f.fingerprint)
            if was is not None and severity_index(f.severity) > severity_index(was):
                new.append(f)  # accepted at a lower severity than it has now
                escalated += 1
            else:
                seen += 1
        else:
            new.append(f)
    fixed = sum(n for n in remaining.values() if n > 0)
    return Comparison(new=new, known=seen, fixed=fixed, path=path, escalated=escalated)


def summary(comparison: Comparison) -> Tuple[str, Dict[str, object]]:
    """(one human sentence, machine-readable dict)."""
    parts = [f"{comparison.known} known finding{'s' if comparison.known != 1 else ''} hidden"]
    if comparison.escalated:
        parts.append(f"{comparison.escalated} shown again because "
                     f"{'it is' if comparison.escalated == 1 else 'they are'} rated more "
                     "serious now")
    if comparison.fixed:
        parts.append(f"{comparison.fixed} fixed since the baseline")
    text = "Baseline: " + ", ".join(parts) + "."
    return text, {"file": comparison.path, "new": len(comparison.new),
                  "known": comparison.known, "fixed": comparison.fixed,
                  "escalated": comparison.escalated}
