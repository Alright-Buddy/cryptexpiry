"""Self-contained HTML report for cryptexpiry.

One file, no JavaScript, no external requests: open it in a browser or send it
to someone. Light and dark mode follow the reader's system setting.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from html import escape
from typing import List

from . import __version__
from .report import (first_steps, group_by_file, indirect_groups, indirect_roots,
                     indirect_step, split_indirect, verdict_for, via_text, _plural,
                     context_line, needs_deadlines)
from .rules import CATEGORY_LABEL, CATEGORY_PLAIN, RULES_BY_ID, severity_index
from .scanner import Finding, ScanResult

_CSS = """
:root{--bg:#fbfaf7;--card:#fff;--text:#1f1e1c;--muted:#6b6963;--line:#e4e1d8;
--code:#f3f1ea;--critical:#a32d2d;--high:#c0392b;--medium:#a76a0c;--low:#1f6f8b;--info:#3b6d11}
@media (prefers-color-scheme:dark){:root{--bg:#1c1b19;--card:#262522;--text:#ecebe6;
--muted:#a3a19a;--line:#3a3935;--code:#2f2e2a;--critical:#f09595;--high:#f0997b;
--medium:#efb45a;--low:#85c3dc;--info:#97c459}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:16px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:960px;margin:0 auto;padding:40px 20px 80px}
h1{font-size:26px;font-weight:600;margin:0 0 4px}
h2{font-size:19px;font-weight:600;margin:44px 0 12px}
.meta{color:var(--muted);font-size:14px}
.verdict{font-size:19px;margin:22px 0;padding:16px 20px;background:var(--card);border:1px solid var(--line);border-radius:12px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.tile{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.tile b{display:block;font-size:28px;font-weight:600}
.tile span{color:var(--muted);font-size:14px}
ol.steps{padding:0;margin:0;list-style:none;counter-reset:s}
ol.steps li{counter-increment:s;background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 18px 14px 56px;margin-bottom:10px;position:relative}
ol.steps li::before{content:counter(s);position:absolute;left:18px;top:13px;font-weight:600;font-size:18px;color:var(--muted)}
.badge{display:inline-block;font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.04em;padding:1px 8px;border-radius:99px;border:1px solid currentColor}
.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}.info{color:var(--info)}.dev{color:var(--muted)}
details{background:var(--card);border:1px solid var(--line);border-radius:12px;margin-bottom:10px}
summary{cursor:pointer;padding:12px 18px;font-weight:600;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
summary code{font-weight:600}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:8px 18px;border-top:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:500}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px}
td code,.rule pre{background:var(--code);padding:2px 6px;border-radius:6px;overflow-wrap:anywhere}
.rule{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 20px;margin-bottom:10px}
.rule h3{margin:0 0 6px;font-size:16px;font-weight:600}
.rule p{margin:6px 0}
.rule pre{margin:8px 0 0;white-space:pre-wrap;font-size:12px}
.muted{color:var(--muted)}
a{color:inherit}
footer{margin-top:48px;color:var(--muted);font-size:14px}
"""

_TILES = (
    ("secret", "critical"),
    ("quantum-broken", "high"),
    ("classical-weak", "medium"),
    ("quantum-weakened", "low"),
    ("review", "low"),
    ("policy", "high"),
    ("pq-ready", "info"),
)


def _badge(severity: str) -> str:
    return f'<span class="badge {escape(severity)}">{escape(severity)}</span>'


def _dev(f: Finding) -> str:
    return ' <span class="badge dev">dev only</span>' if f.dev else ""


def _rule_link(rule_id: str, title: str) -> str:
    return f'<a href="#{escape(rule_id)}">{escape(rule_id)}</a> {escape(title)}'


def render_html(result: ScanResult, shown: List[Finding]) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    all_counts = Counter(f.category for f in result.findings)
    # Tiles match the verdict: your own findings per category, and everything
    # your dependencies pull in as one extra tile.
    shown_counts = Counter(f.category for f in shown if not f.indirect)
    pulled_count = sum(1 for f in shown if f.indirect and f.category != "pq-ready")
    parts: List[str] = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        "<title>cryptexpiry report</title>",
        f"<style>{_CSS}</style></head><body><main>",
        "<h1>cryptexpiry report</h1>",
        f'<div class="meta">cryptexpiry {escape(__version__)} · {stamp} · scanned '
        f"{_plural(result.files_scanned, 'file', 'files')}, "
        f"skipped {result.files_skipped}"
        + (f" · {escape(context_line(result))}" if context_line(result) else "") + "</div>",
        f'<div class="verdict">{escape(verdict_for(result, shown))}'
        + (f'<div class="muted" style="font-size:14px;margin-top:6px">Policy: '
           f'{escape(result.policy.name)} (--policy {escape(result.policy.id)})</div>'
           if result.policy else "") + '</div>',
        '<div class="tiles">',
    ]
    for category, color in _TILES:
        # Quantum-safe is always counted; issue tiles follow --min-severity.
        n = all_counts[category] if category == "pq-ready" else shown_counts[category]
        parts.append(f'<div class="tile"><b class="{color if n else ""}">{n}</b>'
                     f"<span>{escape(CATEGORY_LABEL[category])}</span></div>")
    if pulled_count:
        parts.append(f'<div class="tile"><b class="medium">{pulled_count}</b>'
                     f"<span>Via dependencies</span></div>")
    parts.append("</div>")

    own, pulled = split_indirect(shown)
    steps = first_steps(own)
    extra = indirect_step(pulled)
    if steps or extra:
        parts.append("<h2>What to do first</h2><ol class=\"steps\">")
        for f, count in steps:
            parts.append(
                f"<li><b>{escape(f.title)}</b> {_badge(f.severity)} "
                f'<span class="muted">{_plural(count, "place", "places")} · '
                f'<a href="#{escape(f.rule_id)}">{escape(f.rule_id)}</a></span>'
                f"<br>{escape(f.fix)}</li>")
        if extra:
            roots, unknown = indirect_roots(pulled)
            n = sum(c for _, c in roots) + unknown
            parts.append(
                f"<li><b>What your dependencies pull in</b> "
                f'<span class="muted">{_plural(n, "library", "libraries")} · '
                f'<a href="#pulled-in">details</a></span><br>{escape(extra)}</li>')
        parts.append("</ol>")

    groups = group_by_file(own)
    if groups:
        parts.append("<h2>Findings by file</h2>")
        for index, (path, items) in enumerate(groups):
            worst = max(items, key=lambda f: severity_index(f.severity)).severity
            open_attr = " open" if index < 3 else ""
            parts.append(
                f"<details{open_attr}><summary><code>{escape(path)}</code>"
                f"{_badge(worst)}<span class=\"muted\">"
                f"{_plural(len(items), 'finding', 'findings')}</span></summary>"
                "<table><tr><th>Line</th><th>Severity</th><th>Rule</th>"
                "<th>Code</th><th>Meaning</th></tr>")
            for f in items:
                parts.append(
                    f"<tr><td>{f.line}:{f.column}</td><td>{_badge(f.severity)}</td>"
                    f"<td>{_rule_link(f.rule_id, f.title)}{_dev(f)}</td>"
                    f"<td><code>{escape(f.snippet)}</code></td>"
                    f"<td>{escape(CATEGORY_PLAIN[f.category])}"
                    + (f'<br><span class="muted">{escape(f.policy_note)}</span>'
                       if f.policy_note else "") + "</td></tr>")
            parts.append("</table></details>")
    else:
        parts.append("<h2>Findings by file</h2><p class=\"muted\">Nothing in your own code or manifests.</p>")

    if needs_deadlines(result, shown):
        parts.append(f"<h2>Deadlines ({escape(result.policy.name)})</h2><ul>")
        parts += [f"<li>{escape(m)}</li>" for m in result.policy.milestones]
        parts.append("</ul>")

    if pulled:
        parts.append('<h2 id="pulled-in">Pulled in by your dependencies</h2>')
        for path, root_groups in indirect_groups(pulled):
            count = sum(len(items) for _, items in root_groups)
            parts.append(
                f"<details open><summary><code>{escape(path)}</code>"
                f"<span class=\"muted\">{_plural(count, 'library', 'libraries')}</span>"
                "</summary><table><tr><th>Severity</th><th>Library</th>"
                "<th>Pulled in by</th><th>Line</th></tr>")
            for root, items in root_groups:
                for f in items:
                    parts.append(
                        f"<tr><td>{_badge(f.severity)}</td>"
                        f"<td>{_rule_link(f.rule_id, f.title)}{_dev(f)}</td>"
                        f"<td>{escape(via_text(f))}</td><td>{f.line}</td></tr>")
            parts.append("</table></details>")

    used = sorted({f.rule_id for f in shown})
    if used:
        parts.append("<h2>Rules in this report</h2>")
        for rule_id in used:
            rule = RULES_BY_ID[rule_id]
            parts.append(
                f'<div class="rule" id="{escape(rule.id)}"><h3>{escape(rule.id)} '
                f"{escape(rule.title)} {_badge(rule.severity)}</h3>"
                f'<p class="muted">{escape(CATEGORY_LABEL[rule.category])}: '
                f"{escape(CATEGORY_PLAIN[rule.category])}</p>"
                f"<p><b>Why:</b> {escape(rule.why)}</p>"
                f"<p><b>Use instead:</b> {escape(rule.fix)}</p>"
                f"<pre>{escape(rule.match)}</pre></div>")

    parts.append(
        "<footer>cryptexpiry matches text patterns line by line. It can miss crypto hidden "
        "in dependencies or binaries and can flag harmless mentions such as comments. "
        "Treat this as the start of an inventory, not a security audit.</footer>")
    parts.append("</main></body></html>")
    return "\n".join(parts) + "\n"
