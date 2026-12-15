"""Output formats for cryptexpiry: text, compact, json, markdown, sarif, plus --explain."""

from __future__ import annotations

import dataclasses
import html
import json
import os
import re
import textwrap
from urllib.parse import quote
from collections import Counter
from typing import Dict, List, Tuple

from . import __version__
from .rules import (ALL_RULES, CATEGORY_LABEL, CATEGORY_PLAIN, RULES_BY_ID, VERDICT_NOTHING,
                    VERDICT_NOTHING_OWN, VERDICT_PHRASES, VERDICT_SAFE,
                    SEVERITIES, Rule, severity_index)
from . import identity
from .scanner import Finding, ScanResult, safe_relpath

_COLORS = {
    "critical": "\033[1;31m",
    "high": "\033[31m",
    "medium": "\033[33m",
    "low": "\033[36m",
    "info": "\033[32m",
}
_BOLD = "\033[1m"
_DIM = "\033[2m"
_RESET = "\033[0m"
_WIDTH = 78


# ---------------------------------------------------------------- shared helpers

def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(
        findings,
        key=lambda f: (-severity_index(f.severity), f.path, f.line, f.rule_id),
    )


def _plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def summarize(result: ScanResult) -> Dict[str, object]:
    issues = [f for f in result.findings if f.category != "pq-ready"]
    return {
        "files_scanned": result.files_scanned,
        "files_skipped": result.files_skipped,
        "by_severity": {s: sum(1 for f in issues if f.severity == s)
                        for s in reversed(SEVERITIES)},
        "by_category": dict(Counter(f.category for f in issues)),
        "pq_ready_mentions": sum(1 for f in result.findings
                                 if f.category == "pq-ready"),
        "indirect": sum(1 for f in issues if f.indirect),
        "dev_only": sum(1 for f in issues if f.dev),
        "verdict": verdict_for(result, result.findings),
        "config": result.config_path,
        "policy": ({"id": result.policy.id, "name": result.policy.name,
                    "as_of": result.policy.as_of,
                    "milestones": list(result.policy.milestones)}
                   if result.policy else None),
        "baseline": ({k: v for k, v in result.baseline.items() if k != "sentence"}
                     if result.baseline else None),
    }


def context_line(result: ScanResult) -> str:
    """Which config file and baseline were used, or "" when neither."""
    parts = []
    if result.config_path:
        shown_path = safe_relpath(result.config_path) or result.config_path
        if shown_path.startswith(".." + os.sep + ".."):
            shown_path = result.config_path  # far away: the full path is clearer
        parts.append(f"config: {shown_path}")
    if result.baseline:
        parts.append(str(result.baseline["sentence"]))
    return "  ·  ".join(parts)


def verdict(findings: List[Finding], indirect: int = 0) -> str:
    """Plain-English summary. `findings` are your own (code and manifests);
    `indirect` is how many crypto libraries your dependencies pull in."""
    cats = Counter(f.category for f in findings)
    parts = []
    for category, template in VERDICT_PHRASES:
        n = cats.get(category, 0)
        if n:
            parts.append(template.format(
                n=_plural(n, "place", "places"),
                s="s" if n == 1 else "",
                is_are="is" if n == 1 else "are",
            ))
    if not parts and indirect:
        text = VERDICT_NOTHING_OWN
    elif not parts:
        text = VERDICT_NOTHING
    elif len(parts) == 1:
        text = parts[0] + "."
    else:
        text = ", ".join(parts[:-1]) + " and " + parts[-1] + "."
    text = text[0].upper() + text[1:]
    safe = cats.get("pq-ready", 0)
    if safe:
        text += f" {_plural(safe, *VERDICT_SAFE)}"
    if indirect:
        more = " more" if parts else ""
        text += (f" Your dependencies pull in {indirect}{more} crypto "
                 f"{'library' if indirect == 1 else 'libraries'} (see \"Pulled in by your dependencies\").")
    return text


def verdict_for(result: ScanResult, shown: List[Finding]) -> str:
    """Verdict over the shown issues, but always count quantum-safe mentions,
    even when --min-severity hides them from the list."""
    issues = [f for f in shown if f.category != "pq-ready"]
    safe = [f for f in result.findings if f.category == "pq-ready"]
    own = [f for f in issues if not f.indirect]
    indirect = sum(1 for f in issues if f.indirect)
    text = verdict(own + safe, indirect)
    if result.baseline is not None:
        # Comparing with a baseline: everything listed is new, so say so.
        text = ("Nothing new since the baseline." if not issues
                else "New since the baseline: " + text[0].lower() + text[1:])
    dev = sum(1 for f in issues if f.dev)
    if dev:
        text += (f" {_plural(dev, 'finding is', 'findings are')} only in dev, test or "
                 "build dependencies (--skip-dev leaves them out).")
    return text


def dev_tag(f: Finding) -> str:
    return " · dev only" if f.dev else ""


def split_indirect(findings: List[Finding]) -> Tuple[List[Finding], List[Finding]]:
    """(your own findings, findings pulled in by your dependencies)"""
    return ([f for f in findings if not f.indirect], [f for f in findings if f.indirect])


def via_text(f: Finding) -> str:
    if len(f.chain) > 1:
        return " → ".join(f.chain)
    if f.chain:
        return "direct dependency"
    return "chain unknown: this lock file doesn't record who depends on whom"


def _root(f: Finding) -> str:
    return f.chain[0] if len(f.chain) > 1 else ""


def indirect_groups(findings: List[Finding]) -> List[Tuple[str, List[Tuple[str, List[Finding]]]]]:
    """Lock file -> your dependency at the start of the chain -> findings.
    Worst first at every level; unknown chains ("") go last."""
    files: Dict[str, Dict[str, List[Finding]]] = {}
    for f in findings:
        files.setdefault(f.path, {}).setdefault(_root(f), []).append(f)

    def worst(items: List[Finding]) -> int:
        return max(severity_index(f.severity) for f in items)

    ordered = []
    for path, roots in sorted(files.items(),
                              key=lambda kv: (-max(worst(v) for v in kv[1].values()), kv[0])):
        groups = sorted(roots.items(), key=lambda kv: (kv[0] == "", all(f.dev for f in kv[1]),
                                                       -worst(kv[1]), kv[0]))
        ordered.append((path, [(root, sorted(items, key=lambda f: (f.dev,
                                                                   -severity_index(f.severity),
                                                                   f.package)))
                               for root, items in groups]))
    return ordered


def indirect_roots(findings: List[Finding]) -> Tuple[List[Tuple[str, int]], int]:
    """Your dependencies that pull in crypto, with how many libraries each,
    plus the count with an unknown chain. Quantum-safe libraries don't count.
    Dependencies whose crypto ships come first; dev-only ones last."""
    counts: Counter = Counter()
    shipping: Counter = Counter()
    unknown = 0
    for f in findings:
        if not f.indirect or f.category == "pq-ready":
            continue
        if _root(f):
            counts[_root(f)] += 1
            shipping[_root(f)] += 0 if f.dev else 1
        else:
            unknown += 1
    ordered = sorted(counts.items(), key=lambda kv: (shipping[kv[0]] == 0, -kv[1], kv[0]))
    return [(name + (" (dev only)" if shipping[name] == 0 else ""), n)
            for name, n in ordered], unknown


def indirect_step(findings: List[Finding]) -> str:
    """The last to-do item, or "" when nothing is pulled in."""
    roots, unknown = indirect_roots(findings)
    total = sum(n for _, n in roots) + unknown
    if not total:
        return ""
    parts = []
    if roots:
        parts.append("Start with " + ", ".join(f"{name} ({n})" for name, n in roots[:6])
                     + (f" and {len(roots) - 6} more" if len(roots) > 6 else "") + ".")
        parts.append("Upgrading or replacing these removes the crypto they bring along; "
                     "check their changelogs for post-quantum support.")
    if unknown:
        parts.append(f"{_plural(unknown, 'library has', 'libraries have')} no recorded "
                     "chain; run your package manager's \"why\" command "
                     "(npm explain, pnpm why, cargo tree -i, go mod why) to find the source.")
    return " ".join(parts)


def first_steps(findings: List[Finding]) -> List[Tuple[Finding, int]]:
    """One entry per rule, worst first, with how many places it hit. The entry
    carries the rule's title, since a dependency finding is titled after its
    package and one package name shouldn't stand for the whole group."""
    seen: Dict[str, list] = {}
    for f in findings:
        if f.category == "pq-ready":
            continue
        representative = dataclasses.replace(f, title=RULES_BY_ID[f.rule_id].title)
        entry = seen.setdefault(f.rule_id, [representative, 0])
        entry[1] += 1
    return [tuple(e) for e in sorted(
        seen.values(),
        key=lambda e: (-severity_index(e[0].severity), -e[1], e[0].rule_id))]


def group_by_file(findings: List[Finding]) -> List[Tuple[str, List[Finding]]]:
    """Files ordered worst-first, findings inside a file ordered by line."""
    files: Dict[str, List[Finding]] = {}
    for f in findings:
        files.setdefault(f.path, []).append(f)
    ordered = sorted(
        files.items(),
        key=lambda item: (-max(severity_index(f.severity) for f in item[1]), item[0]),
    )
    return [(path, sorted(items, key=lambda f: (f.line, f.column, f.rule_id)))
            for path, items in ordered]


def _wrap(text: str, indent: str) -> str:
    # Never split at hyphens or inside words: "slh-dsa" or a module path must stay whole.
    return textwrap.fill(text, width=_WIDTH, initial_indent=indent,
                         subsequent_indent=indent, break_on_hyphens=False,
                         break_long_words=False)


# ---------------------------------------------------------------- text (default)

def render_text(result: ScanResult, shown: List[Finding], color: bool) -> str:
    def paint(code: str, text: str) -> str:
        return f"{code}{text}{_RESET}" if color else text

    def sev_tag(sev: str) -> str:
        return paint(_COLORS[sev], f"{sev.upper():<8}")

    out = [
        *([paint(_DIM, context_line(result))] if context_line(result) else []),
        paint(_DIM, f"cryptexpiry {__version__}  ·  scanned "
                    f"{_plural(result.files_scanned, 'file', 'files')}, "
                    f"skipped {result.files_skipped}"),
        "",
        _wrap(paint(_BOLD, "Verdict: ") + verdict_for(result, shown), ""),
        *([paint(_DIM, f"Policy: {result.policy.name} (--policy {result.policy.id})")]
          if result.policy else []),
        "",
    ]

    own, pulled = split_indirect(shown)
    for path, items in group_by_file(own):
        out.append(paint(_BOLD, path))
        for f in items:
            location = f"line {f.line}:{f.column}"
            out.append(f"  {location:<14} {sev_tag(f.severity)} {f.rule_id} {f.title}"
                       + paint(_DIM, dev_tag(f)))
            out.append(paint(_DIM, f"      {f.snippet}"))
            out.append(f"      {CATEGORY_PLAIN[f.category]}")
            if f.policy_note:
                out.append(_wrap(f.policy_note, "      "))
        out.append("")

    if pulled:
        out.append(paint(_BOLD, "Pulled in by your dependencies"))
        out.append("")
        for path, groups in indirect_groups(pulled):
            out.append(paint(_BOLD, path))
            for root, items in groups:
                out.append(f"  {root} brings in:" if root else "  Chain unknown:")
                for f in items:
                    out.append(f"    {sev_tag(f.severity)} {f.rule_id} {f.title}  "
                               + paint(_DIM, f"line {f.line}{dev_tag(f)}"))
                    if root:
                        out.append(paint(_DIM, _wrap(via_text(f), "             ")))
            out.append("")

    steps = first_steps(own)
    extra = indirect_step(pulled)
    if steps or extra:
        out.append(paint(_BOLD, "What to do first"))
        for number, (f, count) in enumerate(steps, start=1):
            out.append(f"  {number}. {f.title}  ·  {f.severity}  ·  "
                       f"{_plural(count, 'place', 'places')}  ({f.rule_id})")
            out.append(_wrap(f.fix, "     "))
        if extra:
            roots, unknown = indirect_roots(pulled)
            n = sum(c for _, c in roots) + unknown
            out.append(f"  {len(steps) + 1}. What your dependencies pull in  ·  "
                       f"{_plural(n, 'library', 'libraries')}")
            out.append(_wrap(extra, "     "))
        out.append("")

    if needs_deadlines(result, shown):
        out.append(paint(_BOLD, f"Deadlines ({result.policy.name})"))
        for milestone in result.policy.milestones:
            out.append(textwrap.fill(milestone, width=_WIDTH, initial_indent="  - ",
                                     subsequent_indent="    ", break_on_hyphens=False))
        out.append("")

    hidden_safe = (any(f.category == "pq-ready" for f in result.findings)
                   and not any(f.category == "pq-ready" for f in shown))
    if hidden_safe:
        out.append(paint(_DIM, "List the quantum-safe ones too: add --min-severity info"))
    shown_ids = {id(f) for f in shown}
    mentions = sum(1 for f in result.findings
                   if f.context != "code" and id(f) not in shown_ids)
    if mentions:
        out.append(paint(_DIM, f"Not listed: {_plural(mentions, 'mention', 'mentions')} in comments or "
                               "docs (see them with --min-severity info)"))
    out.append(paint(_DIM, "Full background on any rule: cryptexpiry --explain PQ001"))
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- compact

def render_compact(result: ScanResult, shown: List[Finding]) -> str:
    """One line per finding, in the file:line:col form editors can jump to."""
    def suffix(f: Finding) -> str:
        tags = " [dev]" if f.dev else ""
        if not f.indirect:
            return tags
        return (f" [via {' → '.join(f.chain[:-1])}]" if len(f.chain) > 1
                else " [indirect]") + tags

    lines = [f"{f.path}:{f.line}:{f.column}: {f.severity} {f.rule_id} {f.title}{suffix(f)}"
             for f in sort_findings(shown)]
    return "\n".join(lines) + ("\n" if lines else "")


# ---------------------------------------------------------------- explain

_MANIFESTS = ("requirements*.txt, pyproject.toml, Pipfile, package.json, Cargo.toml, go.mod, "
              "pom.xml, build.gradle(.kts), libs.versions.toml, *.csproj, packages.config, "
              "composer.json, Gemfile, *.gemspec and their lock files")


def needs_deadlines(result: ScanResult, shown: List[Finding]) -> bool:
    """Deadlines matter when something has to move: quantum-breakable crypto or
    crypto the policy doesn't accept."""
    return bool(result.policy) and any(
        f.category in ("quantum-broken", "policy") for f in shown)


def render_explain(rule: Rule, policy=None) -> str:
    if rule.kind == "dependency":
        applies = "dependency manifests: " + _MANIFESTS
    elif rule.kind == "key":
        applies = "keys and certificates stored in files"
    elif rule.exts:
        applies = "files ending in " + ", ".join("." + e for e in sorted(rule.exts))
    else:
        applies = "all text files except dependency manifests"
    out = [
        f"{rule.id}  {rule.title}",
        "",
        f"  Severity:   {rule.severity}",
        f"  Category:   {CATEGORY_LABEL[rule.category]} ({rule.category})",
        f"  Applies to: {applies}",
        "",
        "What it means",
        _wrap(CATEGORY_PLAIN[rule.category], "  "),
        "",
        "Why",
        _wrap(rule.why, "  "),
        "",
        "What to use instead",
        _wrap(rule.fix, "  "),
        "",
    ]
    if rule.kind == "dependency":
        out.append("Packages cryptexpiry knows for this rule")
        for part in rule.match.split("; "):
            out.append(_wrap(part, "  "))
    elif rule.kind == "key":
        out.append("Where cryptexpiry looks")
        out.append(_wrap(rule.match, "  "))
        out.append(_wrap("Reports describe keys (algorithm, size, names, dates); key "
                         "material itself is never printed.", "  "))
    else:
        out.append("What cryptexpiry looks for")
        if rule.about:
            out.append(_wrap(rule.about, "  "))
        if not rule.about or len(rule.match) <= 240:
            out.append("  Pattern (regex, case-insensitive, whole words only):")
            out.append("  " + rule.match)
        else:
            out.append(f"  The full pattern (a regular expression) is in rules.py, "
                       f"rule {rule.id}.")
    from .policies import POLICIES
    from .rules import DEP_RULES, RULES
    base = next((r for r in list(RULES) + list(DEP_RULES) if r.id == rule.id), rule)
    out += ["", "Under each policy (--policy)"]
    for item in POLICIES.values():
        verdict = item.rules.get(rule.id)
        level = (verdict.severity if verdict and verdict.severity else base.severity)
        allowed = " · not allowed" if verdict and verdict.category == "policy" else ""
        selected = "  (selected)" if policy is not None and item.id == policy.id else ""
        out.append(f"  {item.id:<6} {level}{allowed}{selected}")
        if verdict and verdict.note:
            out.append(_wrap(verdict.note, "         "))
    if rule.kind == "key":
        out += ["", f"Silence it with a comment on the line above the key:  "
                    f"# {identity.IGNORE_MARKER}={rule.id}",
                f"(binary files and keystores: list them in {identity.IGNORE_FILE})"]
        return "\n".join(out) + "\n"
    out += ["", f"Silence it on one line with:  # {identity.IGNORE_MARKER}={rule.id}"]
    if rule.kind == "dependency":
        out.append(f"(package.json has no comments: list the file in {identity.IGNORE_FILE} "
                   "instead)")
    return "\n".join(out) + "\n"


def render_rule_list() -> str:
    out = []
    for kind, heading in (("code", "Code rules (patterns in source and config files)"),
                          ("dependency", "Dependency rules (packages in manifests)"),
                          ("key", "Key and certificate rules (keys stored in files)")):
        out.append(heading)
        width = max(len(label) for label in CATEGORY_LABEL.values()) + 1
        out.append(f"  {'Rule':<6} {'Severity':<9} {'Category':<{width}} Title")
        for rule in ALL_RULES:
            if rule.kind == kind:
                out.append(f"  {rule.id:<6} {rule.severity:<9} "
                           f"{CATEGORY_LABEL[rule.category]:<{width}} {rule.title}")
        out.append("")
    out.append("Details: cryptexpiry --explain <rule>")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- json

# The JSON report, format version 1. Stable: within version 1, fields are only ever
# added, never renamed, removed or given another meaning. The schema is
# schema/report-v1.json in the repository; tests/test_json_format.py keeps it honest.
JSON_FORMAT_VERSION = 1
JSON_SCHEMA_URL = ("https://raw.githubusercontent.com/Alright-Buddy/cryptexpiry/main/"
                   "schema/report-v1.json")
JSON_FINDING_FIELDS = (
    "rule_id", "title", "severity", "category", "meaning", "path", "line", "column",
    "snippet", "context", "source", "why", "fix", "policy_note", "fingerprint",
    "ecosystem", "package", "version", "indirect", "dev", "chain", "chain_versions",
    "details",
)


def json_finding(f: Finding) -> Dict[str, object]:
    values = dict(f.__dict__, meaning=CATEGORY_PLAIN[f.category])
    return {name: values[name] for name in JSON_FINDING_FIELDS}


def render_json(result: ScanResult, shown: List[Finding]) -> str:
    payload = {
        "$schema": JSON_SCHEMA_URL,
        "format": "cryptexpiry-report",
        "format_version": JSON_FORMAT_VERSION,
        "tool": "cryptexpiry",
        "version": __version__,
        "summary": summarize(result),
        "findings": [json_finding(f) for f in sort_findings(shown)],
    }
    return json.dumps(payload, indent=2) + "\n"


# ---------------------------------------------------------------- markdown

_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]!~])")  # links need [ ], images ! too


def _md_escape(text: str) -> str:
    """Plain text from a scanned repository (titles, package names) for Markdown:
    no HTML, no links or images (a tracking pixel in a CI summary), no table
    breaks."""
    text = html.escape(text, quote=False).replace("|", "&#124;")
    return _MD_SPECIAL.sub(r"\\\1", text)


def _md_code(text: str) -> str:
    """Code from a scanned repository: shown as code, nothing in it interpreted.
    <code> rather than backticks, which a backtick in the text would close; and
    since Markdown is still parsed inside an inline <code>, its special
    characters become HTML entities, which always show as themselves."""
    text = html.escape(text)
    text = _MD_SPECIAL.sub(lambda m: f"&#{ord(m.group())};", text.replace("|", "&#124;"))
    return "<code>" + text + "</code>"


def render_markdown(result: ScanResult, shown: List[Finding]) -> str:
    out = [
        "# cryptexpiry report",
        "",
        f"**Verdict:** {_md_escape(verdict_for(result, shown))}",
        "",
        *([f"Policy: {result.policy.name} (`--policy {result.policy.id}`)", ""]
          if result.policy else []),
        f"Scanned {_plural(result.files_scanned, 'file', 'files')}, "
        f"skipped {result.files_skipped}."
        + (f" {_md_escape(context_line(result))}" if context_line(result) else ""),
        "",
    ]
    own, pulled = split_indirect(shown)
    steps = first_steps(own)
    extra = indirect_step(pulled)
    if steps or extra:
        out += ["## What to do first", ""]
        for number, (f, count) in enumerate(steps, start=1):
            out.append(f"{number}. **{_md_escape(f.title)}** ({f.rule_id}, {f.severity}, "
                       f"{_plural(count, 'place', 'places')}): {_md_escape(f.fix)}")
        if extra:
            out.append(f"{len(steps) + 1}. **What your dependencies pull in:** "
                       f"{_md_escape(extra)}")
        out.append("")
    if own:
        out += ["## Findings by file", ""]
        for path, items in group_by_file(own):
            out += [f"### {_md_code(path)}", "",
                    "| Line | Severity | Rule | Code | Meaning |",
                    "|---|---|---|---|---|"]
            for f in items:
                out.append(f"| {f.line}:{f.column} | {f.severity} | "
                           f"{f.rule_id} {_md_escape(f.title)}{dev_tag(f)} | {_md_code(f.snippet)} | "
                           f"{CATEGORY_PLAIN[f.category]}"
                           + (f" {_md_escape(f.policy_note)}" if f.policy_note else "") + " |")
            out.append("")
    if needs_deadlines(result, shown):
        out += [f"## Deadlines ({result.policy.name})", ""]
        out += [f"- {m}" for m in result.policy.milestones] + [""]
    if pulled:
        out += ["## Pulled in by your dependencies", ""]
        for path, groups in indirect_groups(pulled):
            out += [f"### {_md_code(path)}", "", "| Severity | Library | Pulled in by | Line |",
                    "|---|---|---|---|"]
            for root, items in groups:
                for f in items:
                    out.append(f"| {f.severity} | {f.rule_id} {_md_escape(f.title)}{dev_tag(f)} | "
                               f"{_md_escape(via_text(f))} | {f.line} |")
            out.append("")
    return "\n".join(out).rstrip() + "\n"


# ---------------------------------------------------------------- sarif

def _sarif_level(severity: str) -> str:
    if severity in ("critical", "high"):
        return "error"
    if severity == "medium":
        return "warning"
    return "note"


def render_sarif(result: ScanResult, shown: List[Finding]) -> str:
    rules = [
        {
            "id": r.id,
            "name": r.title,
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.why},
            "help": {"text": r.fix},
            "defaultConfiguration": {"level": _sarif_level(r.severity)},
        }
        for r in ALL_RULES
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": _sarif_level(f.severity),
            # GitHub uses this to recognise the same alert across commits.
            **({"partialFingerprints": {"cryptexpiryFingerprint/v1": f.fingerprint}}
               if f.fingerprint else {}),
            "message": {"text": f"{f.title}: {CATEGORY_PLAIN[f.category]} "
                                + ("Dev dependency only: does not ship. " if f.dev else "")
                                + ((f"Pulled in via {via_text(f)}. " if len(f.chain) > 1
                                    else "Pulled in indirectly. ") if f.indirect else "")
                                + (f"{f.policy_note} " if f.policy_note else "")
                                + f.fix},
            "locations": [{
                "physicalLocation": {
                    # A URI: "my file#2.py" must not turn "#2.py" into a fragment,
                    # and "image.tar:/app" must not read as a URI scheme.
                    "artifactLocation": {"uri": quote(f.path.replace("\\", "/"), safe="/")},
                    "region": {"startLine": f.line, "startColumn": f.column},
                }
            }],
        }
        for f in sort_findings(shown)
    ]
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "cryptexpiry", "version": __version__,
                                "rules": rules}},
            "results": results,
            **({"properties": {"cryptexpiry-policy": result.policy.id}} if result.policy else {}),
        }],
    }
    return json.dumps(doc, indent=2) + "\n"
