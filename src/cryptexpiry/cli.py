"""Command line interface for cryptexpiry."""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional

from . import __version__, baseline, safeio
from .cbom import render_cbom
from .config import Config, ConfigError, applied, find_config, load_config
from .html_report import render_html
from .report import (render_compact, render_explain, render_json,
                     render_markdown, render_rule_list, render_sarif,
                     render_text)
from .policies import DEFAULT_POLICY, POLICIES, describe, get_policy
from .rules import RULES_BY_ID, SEVERITIES, severity_index
from .scanner import printable, scan_paths

FORMATS = ("text", "compact", "html", "markdown", "json", "sarif", "cbom")
DEFAULT_BASELINE = "cryptexpiry-baseline.json"
DEFAULT_MAX_SIZE = 1_000_000

_EPILOG = """\
formats:
  text      readable report grouped by file (default)
  compact   one line per hit as file:line:col, for editors and grep
  html      single shareable page, works offline
  markdown  for pull requests and wikis
  json      for your own scripts (a stable format: schema/report-v1.json)
  sarif     for GitHub code scanning
  cbom      CycloneDX 1.6 cryptographic bill of materials

settings can also live in cryptexpiry.toml or [tool.cryptexpiry] in pyproject.toml,
found in the scanned folder or any folder above it up to the repository root.
Flags given here override the file.

examples:
  cryptexpiry .
  cryptexpiry . --format html -o report.html
  cryptexpiry . --skip-dev --fail-on high      (CI: ignore dev-only dependencies)
  cryptexpiry . --write-baseline               (accept everything found today)
  cryptexpiry . --baseline cryptexpiry-baseline.json --fail-on high   (only new findings)
  cryptexpiry . --policy cnsa2                (grade against NSA's CNSA 2.0)
  cryptexpiry --explain PQ902                 (what each policy says about a rule)
  cryptexpiry myapp.tar                       (a container image from docker save)
  cryptexpiry merge api.cbom.json web.cbom.json -o company.cbom.json
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cryptexpiry",
        description="Find quantum-vulnerable cryptography in your code and "
                    "get a migration hint for each hit.",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    # Options the config file can also set default to None ("not given"), so a
    # flag on the command line wins and an absent flag falls back to the file.
    parser.add_argument("paths", nargs="*", help="files or folders (default: .)")
    parser.add_argument("-f", "--format", choices=FORMATS, default="text",
                        metavar="FORMAT", help="output format, see list below")
    parser.add_argument("-o", "--output", help="write the report to this file")
    parser.add_argument("--min-severity", choices=SEVERITIES, default=None,
                        help="hide findings below this level (default: low; "
                             "cbom always lists everything)")
    parser.add_argument("--fail-on", choices=SEVERITIES[1:] + ("never",), default=None,
                        help="exit 1 if any finding is at or above this level "
                             "(never: always exit 0, even if the config says otherwise)")
    parser.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                        help="skip files/folders matching this glob (repeatable; "
                             "adds to the config file's list)")
    parser.add_argument("--max-size", type=int, default=None,
                        help="skip files larger than this many bytes (default 1 MB; "
                             "lock files may be up to 50 MB)")
    parser.add_argument("--comments", choices=("lower", "skip", "keep"), default=None,
                        help="matches that are only mentioned in a comment or a docs "
                             "file: lower (report as info, the default), skip, or keep "
                             "at full severity")
    parser.add_argument("--skip-dev", action="store_true", default=None,
                        help="leave out dev, test and build dependencies: they "
                             "don't ship to your users")
    parser.add_argument("--direct-only", action="store_true", default=None,
                        help="skip lock files: only report crypto you use or "
                             "depend on directly")
    parser.add_argument("--policy", choices=sorted(POLICIES), default=None,
                        help="grade findings against this rulebook (default: nist; "
                             "see --list-policies)")
    parser.add_argument("--baseline", metavar="FILE", default=None,
                        help="only report findings that are not in this baseline")
    parser.add_argument("--write-baseline", metavar="FILE", nargs="?",
                        const=DEFAULT_BASELINE, default=None,
                        help=f"save every current finding as the baseline "
                             f"(default file: {DEFAULT_BASELINE}) and exit")
    parser.add_argument("--name", metavar="NAME",
                        help="project name in the CBOM, used by 'cryptexpiry merge' "
                             "(default: the scanned folder's name)")
    parser.add_argument("--config", metavar="FILE",
                        help="use this config file instead of searching for one")
    parser.add_argument("--no-config", action="store_true",
                        help="ignore any config file")
    parser.add_argument("--no-color", action="store_true")
    parser.add_argument("--list-rules", action="store_true",
                        help="print all rules and exit")
    parser.add_argument("--list-policies", action="store_true",
                        help="print the policies with their deadlines and sources, and exit")
    parser.add_argument("--explain", metavar="RULE",
                        help="explain one rule in plain language, e.g. PQ001")
    parser.add_argument("--version", action="version", version=f"cryptexpiry {__version__}")
    return parser


def _error(message: str) -> int:
    print(f"cryptexpiry: {printable(message)}", file=sys.stderr)  # may quote a config file
    return 2


def _pick(flag, from_config, default):
    if flag is not None:
        return flag
    return from_config if from_config is not None else default


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["merge"]:  # a folder called "merge": cryptexpiry ./merge
        from .merge import main as merge_main
        return merge_main(argv[1:])
    args = build_parser().parse_args(argv)
    paths = args.paths or ["."]

    try:
        if args.no_config:
            config = Config()
        elif args.config:
            config = load_config(args.config)
        else:
            found = find_config(paths[0]) if os.path.exists(paths[0]) else None
            config = load_config(found) if found else Config()
    except ConfigError as error:
        return _error(str(error))

    policy = get_policy(_pick(args.policy, config.policy, DEFAULT_POLICY))
    with applied(config, policy):
        return _run(args, paths, config, policy)


def _run(args: argparse.Namespace, paths: List[str], config: Config, policy) -> int:
    if args.list_policies:
        for item in POLICIES.values():
            marker = "  (selected)" if item is policy else ""
            lines = describe(item)
            lines[0] += marker
            print("\n".join(lines) + "\n")
        return 0

    if args.list_rules:
        sys.stdout.write(render_rule_list())
        return 0

    if args.explain:
        rule = RULES_BY_ID.get(args.explain.strip().upper())
        if rule is None:
            return _error(f"unknown rule '{args.explain}'. "
                          "Run cryptexpiry --list-rules to see them all.")
        sys.stdout.write(printable(render_explain(rule, policy), keep_newlines=True))
        return 0

    if args.write_baseline and not args.write_baseline.lower().endswith(".json"):
        # nargs="?" happily swallows a folder: `cryptexpiry --write-baseline src`
        return _error(f"--write-baseline expects a .json file name, got "
                      f"'{args.write_baseline}'. To scan a folder, put it first: "
                      f"cryptexpiry {args.write_baseline} --write-baseline")

    for path in paths:
        if not os.path.exists(path):
            return _error(f"no such file or folder: {path}")

    min_severity = _pick(args.min_severity, config.min_severity, "low")
    fail_on = _pick(args.fail_on, config.fail_on, None)
    if fail_on == "never":
        fail_on = None
    skip_dev = _pick(args.skip_dev, config.skip_dev, False)
    direct_only = _pick(args.direct_only, config.direct_only, False)
    comments = _pick(args.comments, config.comments, "lower")
    max_size = _pick(args.max_size, config.max_size, DEFAULT_MAX_SIZE)
    baseline_file = args.baseline or (config.baseline if not args.write_baseline else None)
    if max_size <= 0:
        return _error("--max-size must be greater than 0")

    # Never scan our own output files: the report, or the baseline being written.
    skip = [p for p in (args.output, args.write_baseline) if p]
    result = scan_paths(paths, excludes=args.exclude, max_size=max_size,
                        skip_files=skip, direct_only=direct_only,
                        code_rules=config.code_rules(),
                        config_excludes=config.exclude, config_folder=config.folder,
                        comments=comments)
    for note in result.notes:
        print(f"cryptexpiry: {printable(note)}", file=sys.stderr)
    result.config_path = config.path
    result.policy = policy
    if config.disable:  # also covers dependency rules (PQ101...) and custom ones
        result.findings = [f for f in result.findings if f.rule_id not in config.disable]
    for finding in result.findings:
        finding.policy_note = policy.note(finding.rule_id)
    base = baseline.base_folder(paths)
    baseline.assign(result.findings, base)

    if args.write_baseline:
        # Everything goes in, whatever --skip-dev or --min-severity say, so that
        # changing those later can't make old findings look new.
        try:
            count = baseline.write(args.write_baseline, result.findings, base)
        except OSError as error:
            return _error(f"could not write {args.write_baseline}: {error.strerror}")
        print(f"cryptexpiry: wrote baseline with {count} finding{'s' if count != 1 else ''} "
              f"to {args.write_baseline}", file=sys.stderr)
        return 0

    if skip_dev:
        result.findings = [f for f in result.findings if not f.dev]
    if baseline_file:
        try:
            known, accepted = baseline.load(baseline_file)
        except baseline.BaselineError as error:
            return _error(str(error))
        comparison = baseline.compare(result.findings, known, baseline_file, accepted)
        result.findings = comparison.new
        sentence, numbers = baseline.summary(comparison)
        result.baseline = dict(numbers, sentence=sentence)

    floor = severity_index(min_severity)
    shown = [f for f in result.findings if severity_index(f.severity) >= floor]

    if args.format == "compact":
        text = render_compact(result, shown)
    elif args.format == "html":
        text = render_html(result, shown)
    elif args.format == "markdown":
        text = render_markdown(result, shown)
    elif args.format == "json":
        text = render_json(result, shown)
    elif args.format == "sarif":
        text = render_sarif(result, shown)
    elif args.format == "cbom":
        name = (args.name or result.project
                or os.path.basename(os.path.abspath(paths[0])) or "project")
        text = render_cbom(result.findings, result.policy, name)
    else:
        color = (not args.no_color and not args.output
                 and sys.stdout.isatty() and "NO_COLOR" not in os.environ)
        text = render_text(result, shown, color)

    if args.output:
        try:
            safeio.write_text(args.output, text)
        except OSError as error:
            return _error(f"could not write {args.output}: {error.strerror}")
        print(f"cryptexpiry: wrote {args.format} report to {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text)

    if fail_on:
        limit = severity_index(fail_on)
        if any(severity_index(f.severity) >= limit for f in result.findings):
            return 1
    return 0
