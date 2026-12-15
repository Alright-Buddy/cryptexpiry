"""File walking and rule matching for cryptexpiry.

Every file takes one of three routes:
    lock file   -> lockfiles.py: crypto libraries anywhere in the dependency tree
    manifest    -> deps.py:      crypto libraries you depend on directly
    anything    -> code rules:   regex patterns matched line by line
"""

from __future__ import annotations

import bisect
import fnmatch
import os
import re
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple

from . import context, deps, identity, keys, lockfiles, packages, prefilter, safeio
from .rules import RULES, RULES_BY_ID, Rule

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__",
    "dist", "build", "target", ".godot", ".import", ".mypy_cache",
    ".pytest_cache", ".tox", "site-packages", ".idea", ".vscode",
    ".hypothesis", ".ruff_cache", ".nox", ".eggs", ".gradle", ".terraform",
}
SKIP_DIR_SUFFIXES = (".egg-info",)  # build metadata: a copy of the README, not code

SKIP_EXTS = {
    "png", "jpg", "jpeg", "gif", "webp", "bmp", "ico", "svg", "psd", "kra",
    "ttf", "otf", "woff", "woff2", "mp3", "wav", "ogg", "flac", "mp4", "mov",
    "webm", "zip", "tar", "gz", "7z", "rar", "exe", "dll", "so", "dylib",
    "pyc", "class", "jar", "bin", "pck", "wasm", "blend", "fbx", "glb",
    "import", "lock",
}

MAX_LINE_LENGTH = 5000
IGNORE_FILE = identity.IGNORE_FILE
MAX_PATTERNS = 1000  # exclude patterns from one ignore file or config: plenty, and bounded
# cryptexpiry's own settings name algorithms and patterns on purpose: never scan them.
OWN_FILES = identity.OWN_FILES

# "cryptexpiry:ignore" alone silences every rule on the line. "cryptexpiry:ignore=PQ001,PQ007"
# silences only those rules; anything after the ids (a reason, say) is ignored.
_RULE_ID = r"[A-Za-z][A-Za-z0-9_-]{1,23}"  # PQ001, or a custom id such as ACME-001
_IGNORE_RE = re.compile(rf"{re.escape(identity.IGNORE_MARKER)}"
                        rf"(?:=({_RULE_ID}(?:\s*,\s*{_RULE_ID})*))?",
                        re.IGNORECASE)

# Reports written by cryptexpiry itself name every algorithm on purpose. Without this,
# scanning a folder that holds an old report would count that report's contents.
_TEXT_REPORT_RE = re.compile(rb"^(?:\x1b\[[0-9;]*m)?cryptexpiry \d+\.\d+\.\d+ ")


def _is_own_report(head: bytes, path: str) -> bool:
    """A report cryptexpiry wrote: the extension fits and the file starts the way
    that format starts. Being strict matters: a skipped file gets no code rules,
    so a loose check would let anyone hide a file by pasting a marker into it."""
    ext = os.path.splitext(path)[1].lower().lstrip(".")
    if ext not in identity.REPORT_EXTENSIONS:
        return False
    top = head[:1024]
    start = top.lstrip()
    if ext in ("html", "htm"):
        return start.lower().startswith(identity.HTML_START) and identity.HTML_TITLE in top
    if ext in ("md", "markdown"):
        return top.startswith(identity.MARKDOWN_START)
    if ext in ("json", "sarif"):
        if not start.startswith(b"{"):
            return False
        if identity.JSON_TOOL in top and any(kind in top for kind in identity.JSON_KINDS):
            return True  # json report, baseline
        return identity.TOOL_COMPONENT in top and (b'"driver"' in top or b'"bomFormat"' in top)
    return bool(_TEXT_REPORT_RE.match(top))  # a text report saved with -o


_SNIPPET_WIDTH = 120


def safe_relpath(path: str, start: Optional[str] = None) -> Optional[str]:
    """os.path.relpath, but None instead of a crash when there is no relative
    path (on Windows, a file on D: seen from C:)."""
    try:
        return os.path.relpath(os.path.abspath(path), os.path.abspath(start or os.curdir))
    except ValueError:
        return None


# Characters a reader can't see but a terminal or a program acts on:
# - control characters, including terminal escape codes
# - direction overrides ("Trojan Source": text shown in another order than stored)
# - invisible characters that can carry hidden text, for example instructions
#   meant for an AI assistant that later reads the report: Unicode tag characters
#   (U+E0000-E007F), zero-width characters, invisible fillers, variation selectors
#   and the soft hyphen
_UNPRINTABLE = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5"
    "\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f"
    "\ufeff\uffa0\ufff9-\ufffb\U0001d173-\U0001d17a\U000e0000-\U000e0fff]")


def printable(text: str, keep_newlines: bool = False) -> str:
    """Text from a scanned repository, safe to show: a file name or a line can't
    move the cursor, recolour the terminal, clear the screen, reorder itself or
    hide text from the reader. Such characters are shown as escapes like \\x1b or
    \\U000e0041; a tab becomes a space. Letters and emoji in any script stay.
    A newline is escaped too, unless `keep_newlines`: in a file name it could
    forge a whole extra line in a report or a CI log."""
    text = text.replace("\t", " ")
    if not keep_newlines:
        text = text.replace("\n", "\\x0a")
    if not _UNPRINTABLE.search(text):
        return text
    return _UNPRINTABLE.sub(_escape_char, text)


def _escape_char(match: "re.Match[str]") -> str:
    code = ord(match.group())
    if code < 0x100:
        return f"\\x{code:02x}"
    return f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}"


# A long run of letters and digits with both kinds in it: a token, a password, a
# key or a hash. Reports often end up public (CI artifacts, code scanning), so
# such values are hidden from snippets. Names like "bcprov-jdk18on" are too short.
_SECRET_LOOKING = re.compile(r"[A-Za-z0-9+/_=-]{32,}")


def _hide_secret(match: "re.Match[str]") -> str:
    value = match.group()
    if not (re.search(r"[0-9]", value) and re.search(r"[A-Za-z]", value)):
        return value  # all letters (a long identifier) or all digits
    return f"{value[:4]}…(hidden, {len(value)} characters)"


def make_snippet(line: str, column: int) -> str:
    """The line, trimmed, with secret-looking values hidden. Long lines (minified
    JSON, one-line configs) show a window around the match instead of a start
    that may not even reach it."""
    raw = line.rstrip("\r\n")
    parts, position, shift = [], 0, 0
    for match in _SECRET_LOOKING.finditer(raw):
        hidden = _hide_secret(match)
        parts += [raw[position:match.start()], hidden]
        if match.end() <= column - 1:  # before the match: it moves left
            shift += len(match.group()) - len(hidden)
        position = match.end()
    text = "".join(parts) + raw[position:]
    column = max(1, column - shift)
    stripped = text.strip()
    if len(stripped) <= _SNIPPET_WIDTH:
        return stripped
    start = max(0, column - 1 - _SNIPPET_WIDTH // 3)
    end = start + _SNIPPET_WIDTH
    window = text[start:end].strip()
    return ("…" if start > 0 else "") + window + ("…" if end < len(text) else "")


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    category: str
    path: str
    line: int
    column: int
    snippet: str
    why: str
    fix: str
    source: str = "code"  # "code", "manifest" or "lockfile"
    ecosystem: str = ""   # dependency findings: pypi, npm, cargo, go
    package: str = ""     # dependency findings: normalised package name
    version: str = ""     # lock file findings: the installed version
    indirect: bool = False  # pulled in by another dependency, not chosen by you
    dev: bool = False       # only in dev / test / build dependencies: doesn't ship
    chain: List[str] = field(default_factory=list)  # who pulled it in, top-down
    chain_versions: List[str] = field(default_factory=list)
    match_key: str = ""     # what the baseline fingerprint is built from (internal)
    fingerprint: str = ""   # stable id across runs, see baseline.py
    policy_note: str = ""   # what the selected policy says about this, if anything
    details: Dict[str, object] = field(default_factory=dict)  # keys/certificates: no key material
    context: str = "code"   # code, comment or docs: where in the file the match is


@dataclass
class ScanResult:
    findings: List[Finding] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0
    config_path: Optional[str] = None
    baseline: Optional[dict] = None  # new / known / fixed counts when comparing
    policy: Optional[object] = None  # policies.Policy used for this run
    notes: List[str] = field(default_factory=list)  # problems worth telling the user
    project: str = ""  # a scanned container image's name (its tag), for the CBOM


def _normalize_glob(pattern: str) -> str:
    pattern = pattern.strip().replace("\\", "/")
    while pattern.startswith("./"):
        pattern = pattern[2:]
    return pattern.rstrip("/")


def _read_ignore_file(root: str) -> List[str]:
    text = safeio.read_text(os.path.join(root, IGNORE_FILE), 1_000_000) or ""
    patterns = [line.strip() for line in text.split("\n")
                if line.strip() and not line.strip().startswith("#")]
    return patterns[:MAX_PATTERNS]  # each is checked against every file


def _is_excluded(rel_posix: str, name: str, patterns: Sequence[str]) -> bool:
    for pat in patterns:
        if not pat:
            continue
        if (
            fnmatch.fnmatch(rel_posix, pat)
            or fnmatch.fnmatch(name, pat)
            or fnmatch.fnmatch(rel_posix, pat + "/*")
        ):
            return True
    return False


def _read_head(path: str, follow: bool = True) -> Optional[bytes]:
    return safeio.read_bytes(path, 4096, follow)


def _suppressed_ids(line: str) -> Optional[Set[str]]:
    """None = no suppression, empty set = suppress everything, else rule ids."""
    match = _IGNORE_RE.search(line)
    if not match:
        return None
    ids = match.group(1)
    if not ids:
        return set()
    return {part.strip().upper() for part in ids.split(",") if part.strip()}


def _ignored(line: str, rule_id: str) -> bool:
    ids = _suppressed_ids(line)
    return ids is not None and (not ids or rule_id in ids)


def _own_config_lines(path: str, text: str) -> Set[int]:
    """Lines of a [tool.cryptexpiry] table in pyproject.toml: cryptexpiry's own settings,
    whose custom patterns would otherwise flag themselves."""
    table = f"tool.{identity.PYPROJECT_TABLE}"
    if os.path.basename(path).lower() != "pyproject.toml" or table not in text:
        return set()
    lines, inside = set(), False
    for number, line in enumerate(text.split("\n"), start=1):
        header = re.match(r"^\s*\[\[?\s*([^\]]+?)\s*\]", line)
        if header:
            inside = header.group(1).strip().startswith(table)
        if inside:
            lines.add(number)
    return lines


def _key_findings(found: List["keys.KeyFinding"], display: str) -> List[Finding]:
    out = []
    for kf in found:
        rule = RULES_BY_ID[kf.rule_id]
        # The object's hash keeps baseline entries stable when a key moves within
        # its file. Keystores aren't opened, so for them the path alone counts.
        identity = kf.details.get("sha256") or ""
        out.append(Finding(
            rule_id=rule.id, title=kf.title, severity=rule.severity, category=rule.category,
            path=display, line=kf.line, column=1, snippet=kf.snippet, why=rule.why,
            fix=rule.fix, source="key", details=dict(kf.details),
            match_key=f"{kf.details.get('kind', 'key')}:{identity}",
        ))
    return out


_MENTION = {context.COMMENT: "in a comment", context.DOCS: "in documentation"}


_WHOLE_TEXT: Dict[Tuple[str, int], "re.Pattern[str]"] = {}
_HINTS: Dict[str, Optional[FrozenSet[str]]] = {}
_ONE_LINE: Dict[Tuple[str, int], bool] = {}


_GROUPED: Dict[FrozenSet[str], Dict[str, List[str]]] = {}


def _any_hint_in(hints: FrozenSet[str], folded: str, present: Dict[str, bool]) -> bool:
    """Is any hint in the text? Hints are grouped by their first three letters
    ("mlkem512", "mlkem-512"... all start "mlk"): one look for the start rules out
    the whole group. `present` remembers answers across rules for this file."""
    groups = _GROUPED.get(hints)
    if groups is None:
        groups = _GROUPED[hints] = {}
        for hint in sorted(hints):
            groups.setdefault(hint[:3], []).append(hint)
    for start, members in groups.items():
        if start not in present:
            present[start] = start in folded
        if not present[start]:
            continue
        for hint in members:
            if hint not in present:
                present[hint] = hint in folded
            if present[hint]:
                return True
    return False


def _candidate_lines(text: str, active: Sequence[Rule]) -> Dict[str, Set[int]]:
    """For each rule, the line numbers (1-based) where it could match.

    Searching the whole text once per rule keeps the work inside the regex engine,
    instead of one Python call per line and rule: several times faster on big
    repositories. After a hit the search jumps to the next line, since only the
    first match per line counts. The caller then runs the rule on each candidate
    line as before, so the results are exactly those of a line-by-line scan."""
    if any(len(line) > MAX_LINE_LENGTH for line in text.split("\n")):
        # Lines this long are skipped anyway (minified or generated). Blank them
        # here, keeping the line count, so no search ever runs through them.
        text = "\n".join("" if len(line) > MAX_LINE_LENGTH else line
                          for line in text.split("\n"))
    lines = text.split("\n")
    starts: List[int] = []  # offset where each line begins, worked out when first needed
    out: Dict[str, Set[int]] = {}
    folded = prefilter.fold(text)
    present: Dict[str, bool] = {}  # hint -> found in this file
    for rule in active:
        if rule.pattern.pattern not in _HINTS:
            _HINTS[rule.pattern.pattern] = prefilter.hints(rule.pattern.pattern)
        hints = _HINTS[rule.pattern.pattern]
        if hints is not None and not _any_hint_in(hints, folded, present):
            out[rule.id] = set()  # none of the text this rule needs is in the file
            continue
        key = (rule.pattern.pattern, rule.pattern.flags)
        if key not in _ONE_LINE:
            _ONE_LINE[key] = prefilter.stays_on_one_line(*key)
        if not _ONE_LINE[key]:
            # A pattern that could match across lines (a custom rule, say) is
            # searched line by line, so it can't run on past a line's end.
            out[rule.id] = {number for number, line in enumerate(lines, start=1)
                            if rule.pattern.search(line)}
            continue
        whole = _WHOLE_TEXT.get(key)
        if whole is None:  # MULTILINE so ^ and $ still mean "start/end of a line"
            whole = _WHOLE_TEXT[key] = re.compile(rule.pattern.pattern,
                                                  rule.pattern.flags | re.MULTILINE)
        found: Set[int] = set()
        position = 0
        while True:
            match = whole.search(text, position)
            if match is None:
                break
            if not starts:
                starts.append(0)
                for line in text.split("\n")[:-1]:
                    starts.append(starts[-1] + len(line) + 1)
            number = bisect.bisect_right(starts, match.start())
            found.add(number)
            if number >= len(starts):
                break
            position = starts[number]  # start of the next line
        out[rule.id] = found
    return out


def scan_file(path: str, display: Optional[str] = None,
              rules: Iterable[Rule] = RULES, comments: str = "lower",
              follow: bool = True, limit: int = 50_000_000,
              skip_lines: Optional[Set[int]] = None) -> List[Finding]:
    """Code rules and key detection for one text file. `comments` decides what
    happens to matches that are only mentions (in a comment or a docs file):
    "lower" reports them as info, "skip" drops them, "keep" leaves them alone."""
    text = safeio.read_text(path, limit, follow)
    if text is None:
        return []
    return scan_text(text, path, display or path, rules, comments, skip_lines)


def scan_text(text: str, path: str, display: str, rules: Iterable[Rule] = RULES,
              comments: str = "lower", skip_lines: Optional[Set[int]] = None,
              keys_too: bool = True) -> List[Finding]:
    """scan_file for text already in memory (a file inside a container image).
    `path` decides the language (comment syntax, rule extensions); `display` is
    what reports show. keys_too=False leaves key detection to the caller."""
    ext = os.path.splitext(path)[1].lower().lstrip(".")
    active = [r for r in rules if r.exts is None or ext in r.exts]
    if not keys_too:
        return _code_findings(text, path, display, active, comments, skip_lines or set(), [])
    # Keys and certificates first. The lines they occupy are left out of the code
    # rules, so "BEGIN RSA PRIVATE KEY" isn't also reported as "RSA in code".
    found, consumed = keys.scan_text(text, display)
    if skip_lines:
        consumed = consumed | skip_lines
    lines = text.split("\n")  # not splitlines(): a form feed isn't a new line
    kept = []
    for kf in found:
        # A PEM block has no room for a comment: an ignore comment on the line
        # above the key counts, as does one on the key's own line (SSH keys).
        around = lines[max(kf.line - 2, 0):kf.line]
        if not any(_ignored(line, kf.rule_id) for line in around):
            kept.append(kf)
    return _code_findings(text, path, display, active, comments, consumed,
                          _key_findings(kept, display))


def _code_findings(text: str, path: str, display: str, active: List[Rule], comments: str,
                   consumed: Set[int], findings: List[Finding]) -> List[Finding]:
    """The code rules on every line not in `consumed`, appended to `findings`."""
    lines = text.split("\n")
    code_findings: List[Finding] = []
    candidates = _candidate_lines(text, active)
    for number in sorted(set().union(*candidates.values())):
        line = lines[number - 1]
        if number in consumed or len(line) > MAX_LINE_LENGTH:
            continue  # key material, or minified / generated code
        suppressed = _suppressed_ids(line)
        if suppressed is not None and not suppressed:
            continue
        for rule in active:
            if number not in candidates[rule.id] or (suppressed and rule.id in suppressed):
                continue
            match = rule.pattern.search(line)
            if match:
                code_findings.append(Finding(
                    rule_id=rule.id,
                    title=rule.title,
                    severity=rule.severity,
                    category=rule.category,
                    path=display,
                    line=number,
                    column=match.start() + 1,
                    snippet=make_snippet(line, match.start() + 1),
                    why=rule.why,
                    fix=rule.fix,
                    match_key=" ".join(line.split()),
                ))
    if code_findings and comments != "keep":
        where = context.Context(text, path)
        by_id = {rule.id: rule for rule in active}
        kept_code = []
        for finding in code_findings:
            finding.context = where.at(finding.line, finding.column)
            if finding.context == context.COMMENT:
                # The first match was in a comment; the same line may still use it
                # in code, as in "/* RSA */ RSA.generate()".
                line = lines[finding.line - 1]
                for later in by_id[finding.rule_id].pattern.finditer(line, finding.column):
                    if where.at(finding.line, later.start() + 1) == context.CODE:
                        finding.context = context.CODE
                        finding.column = later.start() + 1
                        finding.snippet = make_snippet(line, finding.column)
                        break
            if finding.context != context.CODE:
                if comments == "skip":
                    continue
                finding.title = f"{finding.title} ({_MENTION[finding.context]})"
                finding.severity = "info"
            kept_code.append(finding)
        code_findings = kept_code
    return findings + code_findings


def scan_manifest(path: str, display: Optional[str] = None, follow: bool = True,
                  declared: Optional[Set[int]] = None) -> List[Finding]:
    """Check the dependencies a manifest declares against the package table.
    `declared`, if given, collects the lines that declare a dependency."""
    display = display or path
    findings: List[Finding] = []
    for dep in deps.read_manifest(path, follow):
        if declared is not None:
            declared.add(dep.line)
        hit = packages.classify(dep.ecosystem, dep.name)
        if hit is None:
            continue
        rule_id, note = hit
        suppressed = _suppressed_ids(dep.text)
        if suppressed is not None and (not suppressed or rule_id in suppressed):
            continue
        rule = RULES_BY_ID[rule_id]
        findings.append(Finding(
            rule_id=rule.id,
            title=f"{dep.name} ({note})",
            severity=rule.severity,
            category=rule.category,
            path=display,
            line=dep.line,
            column=dep.column,
            snippet=make_snippet(dep.text, dep.text.find(dep.name) + 1 if dep.name in dep.text else 1),
            why=rule.why,
            fix=rule.fix,
            source="manifest",
            ecosystem=dep.ecosystem,
            package=deps.normalize(dep.ecosystem, dep.name),
            indirect=dep.indirect,  # go.mod "// indirect"
            dev=dep.dev,
            match_key=f"{dep.ecosystem}:{deps.normalize(dep.ecosystem, dep.name)}",
        ))
    return findings


def scan_lockfile(path: str, display: Optional[str] = None,
                  follow: bool = True) -> List[Finding]:
    """Crypto libraries anywhere in a lock file's dependency tree."""
    display = display or path
    ecosystem, hits = lockfiles.read_lockfile(path, follow)
    findings: List[Finding] = []
    for hit in hits:
        rule = RULES_BY_ID[hit.rule_id]
        node = hit.node
        label = f"{node.name} {node.version}".strip()
        findings.append(Finding(
            rule_id=rule.id,
            title=f"{label} ({hit.note})",
            severity=rule.severity,
            category=rule.category,
            path=display,
            line=node.line,
            column=1,
            snippet=label,
            why=rule.why,
            fix=rule.fix,
            source="lockfile",
            ecosystem=ecosystem,
            package=deps.normalize(ecosystem, node.name),
            version=node.version,
            indirect=hit.indirect,
            dev=hit.dev,
            chain=hit.chain,
            chain_versions=hit.chain_versions,
            match_key=f"{ecosystem}:{deps.normalize(ecosystem, node.name)}",
        ))
    return findings


def _is_within(folder: str, parent: str) -> bool:
    folder, parent = os.path.abspath(folder), os.path.abspath(parent)
    return folder == parent or folder.startswith(parent.rstrip(os.sep) + os.sep)


def _merge_dependency_findings(findings: List[Finding]) -> List[Finding]:
    """Keep each dependency finding once, and enrich manifest findings:
    - a package found in a manifest is reported from there, not again from a
      lock file; the manifest finding takes over the installed version from the
      nearest lock file in the same folder or above it (workspaces);
    - two lock files in one folder (say a leftover package-lock.json next to
      pnpm-lock.yaml) report the same package version only once."""
    locked: Dict[tuple, List[Finding]] = {}
    for f in findings:
        if f.source == "lockfile":
            locked.setdefault((f.ecosystem, f.package), []).append(f)

    from_manifests = set()
    for f in findings:
        if f.source != "manifest":
            continue
        from_manifests.add((f.ecosystem, f.package))
        here = os.path.dirname(f.path)
        candidates = [lf for lf in locked.get((f.ecosystem, f.package), [])
                      if _is_within(here, os.path.dirname(lf.path))]
        if candidates:
            nearest = max(candidates, key=lambda lf: len(os.path.abspath(lf.path)))
            # Listed under devDependencies but also needed by something that ships:
            # the lock file knows better, it ships.
            f.dev = f.dev and nearest.dev
            if not f.version and nearest.version:
                f.version = nearest.version
                f.title = f.title.replace(" (", f" {f.version} (", 1)

    seen_in_folder: Set[tuple] = set()
    kept = []
    for f in findings:
        if f.source == "lockfile":
            if (f.ecosystem, f.package) in from_manifests:
                continue
            key = (os.path.dirname(f.path), f.ecosystem, f.package, f.version)
            if key in seen_in_folder:
                continue
            seen_in_folder.add(key)
        kept.append(f)
    return kept


_IMAGE_SUFFIXES = (".tar", ".tar.gz", ".tgz", ".oci", ".tar.zst")


def _scan_image(path: str, result: "ScanResult", rules: Optional[List[Rule]] = None,
                comments: str = "lower", max_size: int = 1_000_000,
                excludes: Sequence[str] = ()) -> bool:
    """A saved container image named on the command line. False if `path` isn't
    one (then it's an ordinary file)."""
    from . import image  # only needed for images
    if not image.is_image(path):
        return False
    try:
        patterns = [_normalize_glob(p) for p in excludes]
        scan = image.scan_image(path, rules if rules is not None else list(RULES),
                                comments, max_size,
                                lambda name: _is_excluded(name, name.rsplit("/", 1)[-1],
                                                          patterns))
    except image.ImageError as error:
        result.notes.append(f"{path}: {error}")
        result.files_skipped += 1
        return True
    result.findings.extend(scan.findings)
    result.files_scanned += scan.files_scanned
    result.project = result.project or scan.name
    result.notes.extend(f"{path}: {note}" for note in scan.notes)
    return True


def scan_paths(paths: Sequence[str], excludes: Sequence[str] = (),
               max_size: int = 1_000_000,
               skip_files: Sequence[str] = (),
               direct_only: bool = False,
               skip_dev: bool = False,
               code_rules: Optional[Sequence[Rule]] = None,
               config_excludes: Sequence[str] = (),
               config_folder: Optional[str] = None,
               comments: str = "lower") -> ScanResult:
    """Scan files and folders. `skip_files` are never scanned (cryptexpiry's own
    --output file, for example). A file reachable twice is scanned once.
    `direct_only` skips lock files; `skip_dev` drops findings that only concern
    dev, test or build dependencies. `code_rules` replaces the built-in code rules
    (config overrides and custom rules). `config_excludes` are globs relative to
    `config_folder`, the folder of the config file they came from."""
    active_rules = list(code_rules) if code_rules is not None else RULES
    base_patterns = [_normalize_glob(p) for p in config_excludes]

    def excluded_by_config(full: str, name: str) -> bool:
        if not base_patterns or not config_folder:
            return False
        rel = safe_relpath(full, config_folder)
        if rel is None:
            return False  # different drive: can't be under the config folder
        rel = rel.replace(os.sep, "/")
        return not rel.startswith("../") and _is_excluded(rel, name, base_patterns)
    result = ScanResult()
    seen: Set[str] = {os.path.realpath(p) for p in skip_files}

    def handle_file(full: str, display: str, follow: bool = False) -> None:
        """`follow` is True only for a file named on the command line: inside a
        repository, a symlink may point anywhere, so it isn't followed."""
        size = safeio.regular_size(full, follow)
        if size is None:  # a symlink, FIFO, device or socket: never read
            result.files_skipped += 1
            return
        real = os.path.realpath(full)
        if real in seen:
            return
        seen.add(real)
        if os.path.basename(full).lower() in OWN_FILES:
            result.files_skipped += 1
            return
        is_lock = lockfiles.is_lockfile(full)
        if is_lock and direct_only:
            result.files_skipped += 1
            return
        ext = os.path.splitext(full)[1].lower().lstrip(".")
        if ext in keys.KEYSTORE_EXTS:  # encrypted containers: note them, don't open them
            result.files_scanned += 1
            result.findings.extend(_key_findings(keys.keystore_finding(display, size), display))
            return
        limit = max(max_size, lockfiles.LOCK_MAX_SIZE) if is_lock else max_size
        too_big = size > limit
        if (ext in SKIP_EXTS and not is_lock) or too_big:
            result.files_skipped += 1
            return
        head = _read_head(full, follow)
        if head is not None and ext in keys.DER_EXTS and not head.lstrip().startswith(b"-----"):
            raw = safeio.read_bytes(full, limit, follow)
            found = keys.scan_binary(raw, display) if raw is not None else []
            if found:  # a certificate or key in binary DER form
                result.files_scanned += 1
                result.findings.extend(_key_findings(found, display))
                return
        if head is None or b"\0" in head:
            result.files_skipped += 1
            return
        if _is_own_report(head, full):
            # Not scanned again: it names every algorithm it found. Keys are still
            # looked for, since a real report never contains one.
            result.files_skipped += 1
            text = safeio.read_text(full, limit, follow) or ""
            found, _ = keys.scan_text(text, display)
            result.findings.extend(_key_findings(found, display))
            return
        try:
            found = _scan_one(full, display, is_lock, follow, limit)
        except (RecursionError, MemoryError):
            # A pathological file (JSON nested 100,000 deep, say) is skipped,
            # so one hostile file can't stop the scan of everything else.
            result.files_skipped += 1
            return
        result.files_scanned += 1
        result.findings.extend(found)

    def _scan_one(full: str, display: str, is_lock: bool, follow: bool,
                  limit: int) -> List[Finding]:
        if is_lock:
            return scan_lockfile(full, display, follow)
        if deps.is_manifest(full):
            # The dependency check, then the code rules on every other line:
            # build files hold crypto settings too (a jarsigner <keyalg>RSA</keyalg>,
            # an npm script running "openssl genrsa 1024"). Lines that declare a
            # dependency are left to the dependency check, or "rsa==4.9" would be
            # reported a second time as "RSA in code".
            declared: Set[int] = set()
            found = scan_manifest(full, display, follow, declared)
            text = safeio.read_text(full, limit, follow) or ""
            declared |= _own_config_lines(full, text)
            return found + scan_file(full, display, active_rules, comments, follow, limit,
                                     skip_lines=declared)
        return scan_file(full, display, active_rules, comments, follow, limit)

    for root in paths:
        if os.path.isfile(root):
            if (root.lower().endswith(_IMAGE_SUFFIXES)
                    and _scan_image(root, result, active_rules, comments, max_size,
                                    list(excludes) + list(config_excludes or []))):
                continue
            handle_file(root, os.path.normpath(root), follow=True)
            continue
        patterns = [_normalize_glob(p) for p in list(excludes) + _read_ignore_file(root)]
        for dirpath, dirnames, filenames in os.walk(root):
            rel_dir = os.path.relpath(dirpath, root)
            keep = []
            for name in sorted(dirnames):
                rel = name if rel_dir == "." else os.path.join(rel_dir, name)
                rel_posix = rel.replace(os.sep, "/")
                if (name in SKIP_DIRS or name.endswith(SKIP_DIR_SUFFIXES) or _is_excluded(rel_posix, name, patterns)
                        or safeio.links_elsewhere(os.path.join(dirpath, name))
                        or excluded_by_config(os.path.join(dirpath, name), name)):
                    continue
                keep.append(name)
            dirnames[:] = keep
            for name in sorted(filenames):
                rel = name if rel_dir == "." else os.path.join(rel_dir, name)
                rel_posix = rel.replace(os.sep, "/")
                full = os.path.join(dirpath, name)
                if _is_excluded(rel_posix, name, patterns) or excluded_by_config(full, name):
                    result.files_skipped += 1
                    continue
                handle_file(full, os.path.normpath(full))
    result.findings = _merge_dependency_findings(result.findings)
    for finding in result.findings:  # everything a report shows, made safe to show
        finding.path = printable(finding.path)
        finding.title = printable(finding.title)
        finding.why = printable(finding.why)  # custom rules bring their own texts
        finding.fix = printable(finding.fix)
        finding.policy_note = printable(finding.policy_note)
        finding.snippet = printable(finding.snippet)
        finding.package = printable(finding.package)
        finding.version = printable(finding.version)
        finding.chain = [printable(name) for name in finding.chain]
        finding.chain_versions = [printable(v) for v in finding.chain_versions]
        finding.details = {k: printable(v) if isinstance(v, str) else v  # certificate names
                           for k, v in finding.details.items()}
    if skip_dev:
        result.findings = [f for f in result.findings if not f.dev]
    return result
