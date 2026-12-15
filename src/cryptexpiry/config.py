"""Configuration file for cryptexpiry: cryptexpiry.toml or [tool.cryptexpiry] in pyproject.toml.

Example cryptexpiry.toml (every key is optional):

    min-severity = "low"
    fail-on = "high"
    skip-dev = true
    direct-only = false
    exclude = ["vendor/", "legacy/*"]   # relative to this file's folder
    max-size = 1000000
    baseline = "cryptexpiry-baseline.json" # relative to this file's folder
    comments = "lower"                  # mentions in comments/docs: lower, skip or keep

    [rules]
    disable = ["PQ011"]
    severity = { PQ006 = "info" }

    [[rules.custom]]
    id = "ACME001"
    title = "In-house AcmeCipher"
    severity = "high"
    category = "classical-weak"
    pattern = "AcmeCipher|acme_encrypt"
    why = "Home-grown cipher, never reviewed."
    fix = "Use AES-256-GCM from the standard library."
    extensions = ["py", "js"]           # optional: only these file types

    [[packages]]
    ecosystem = "pypi"
    name = "acme-crypto"
    rule = "PQ101"
    note = "wraps RSA"

Command line flags override the file; the file overrides the defaults.
"""

from __future__ import annotations

import difflib
import os
import re
import tomllib
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

from . import deps, identity, packages, rules, safeio

_MAX_SIZE = 5_000_000  # a config file bigger than this is not a config file


def _shown(text: str) -> str:
    """A custom rule's text, as reports will show it: a config file arrives with
    the repository, so its texts can't carry escape codes or hidden characters."""
    from .scanner import printable  # scanner imports config's neighbours; import late
    return printable(text)
from .policies import POLICIES, Policy
from .rules import CATEGORY_PLAIN, RULES, RULES_BY_ID, SEVERITIES, Rule

CONFIG_FILE = identity.CONFIG_FILE

_TOP_KEYS = {"min-severity", "fail-on", "skip-dev", "direct-only", "exclude",
             "max-size", "baseline", "policy", "comments", "rules", "packages"}
COMMENT_MODES = ("lower", "skip", "keep")
_RULES_KEYS = {"disable", "severity", "custom"}
_CUSTOM_KEYS = {"id", "title", "severity", "category", "pattern", "why", "fix",
                "extensions", "whole-word", "case-sensitive"}
_CUSTOM_REQUIRED = ("id", "title", "severity", "category", "pattern")
_PACKAGE_KEYS = {"ecosystem", "name", "rule", "note"}
_DEP_RULE_IDS = {r.id for r in rules.DEP_RULES}
_CUSTOM_ID = re.compile(r"^[A-Z][A-Z0-9_-]{1,23}$")


class ConfigError(ValueError):
    """A problem in the config file, worded for the person who wrote it."""


@dataclass
class Config:
    path: Optional[str] = None  # where it came from, None = no config file
    min_severity: Optional[str] = None
    fail_on: Optional[str] = None
    skip_dev: Optional[bool] = None
    direct_only: Optional[bool] = None
    exclude: List[str] = field(default_factory=list)
    max_size: Optional[int] = None
    baseline: Optional[str] = None  # absolute path
    policy: Optional[str] = None
    comments: Optional[str] = None  # lower, skip or keep
    disable: Set[str] = field(default_factory=set)
    severity: Dict[str, str] = field(default_factory=dict)
    custom_rules: List[Rule] = field(default_factory=list)
    packages: List[Tuple[str, str, str, str]] = field(default_factory=list)

    @property
    def folder(self) -> Optional[str]:
        return os.path.dirname(os.path.abspath(self.path)) if self.path else None

    def code_rules(self) -> List[Rule]:
        """Built-in code rules (with severity overrides) plus custom ones, minus
        disabled ones. Call inside applied()."""
        active = [RULES_BY_ID[r.id] for r in RULES] + self.custom_rules
        return [r for r in active if r.id not in self.disable]


# ---------------------------------------------------------------- discovery

def find_config(start: str) -> Optional[str]:
    """cryptexpiry.toml, or a pyproject.toml with [tool.cryptexpiry], in `start` or any
    folder above it, stopping at the repository root (the folder with .git)."""
    folder = os.path.abspath(start if os.path.isdir(start) else os.path.dirname(start) or ".")
    while True:
        # Found, not named by the user: a symlink here could point anywhere.
        candidate = os.path.join(folder, CONFIG_FILE)
        if safeio.regular_size(candidate) is not None:
            return candidate
        pyproject = os.path.join(folder, "pyproject.toml")
        if safeio.regular_size(pyproject) is not None and _has_tool_section(pyproject):
            return pyproject
        parent = os.path.dirname(folder)
        if os.path.exists(os.path.join(folder, ".git")) or parent == folder:
            return None
        folder = parent


def _has_tool_section(pyproject: str) -> bool:
    text = safeio.read_text(pyproject, _MAX_SIZE)
    try:
        return (text is not None
                and identity.PYPROJECT_TABLE in tomllib.loads(text).get("tool", {}))
    except (tomllib.TOMLDecodeError, RecursionError):
        return False


# ---------------------------------------------------------------- loading

def load_config(path: str) -> Config:
    text = safeio.read_text(path, _MAX_SIZE, follow=True)
    if text is None:
        if os.path.exists(path):
            raise ConfigError(f"{path}: not a regular file") from None
        raise ConfigError(f"config file not found: {path}") from None
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError) as error:
        raise ConfigError(f"{path}: not valid TOML ({error})") from None
    if os.path.basename(path).lower() == "pyproject.toml":
        data = data.get("tool", {}).get(identity.PYPROJECT_TABLE, {})
        where = f"[tool.{identity.PYPROJECT_TABLE}]"
    else:
        where = ""
    config = Config(path=path)
    _Parser(path, where, config).parse(data)
    return config


class _Parser:
    def __init__(self, path: str, where: str, config: Config) -> None:
        self.path, self.where, self.config = path, where, config

    def fail(self, message: str) -> None:
        location = f"{self.path} {self.where}".strip()
        raise ConfigError(f"{location}: {message}")

    def check_keys(self, table: Dict[str, Any], allowed: Set[str], context: str) -> None:
        for key in table:
            if key not in allowed:
                close = difflib.get_close_matches(key, sorted(allowed), n=1)
                hint = f" Did you mean '{close[0]}'?" if close else ""
                self.fail(f"unknown setting '{key}'{context}.{hint}")

    def expect(self, value: Any, kind: type, name: str) -> Any:
        if kind is int and isinstance(value, bool):  # bool is a subclass of int
            self.fail(f"'{name}' must be a whole number, not {value!r}")
        if not isinstance(value, kind):
            wanted = {str: "text", bool: "true or false", int: "a whole number",
                      list: "a list", dict: "a table"}[kind]
            self.fail(f"'{name}' must be {wanted}, not {value!r}")
        return value

    def severity(self, value: Any, name: str, allow_info: bool = True) -> str:
        allowed = SEVERITIES if allow_info else SEVERITIES[1:]
        if value not in allowed:
            self.fail(f"'{name}' must be one of {', '.join(allowed)}, not {value!r}")
        return value

    def relative(self, value: str) -> str:
        return os.path.normpath(os.path.join(self.config.folder or ".", value))

    def parse(self, data: Dict[str, Any]) -> None:
        c = self.config
        self.check_keys(data, _TOP_KEYS, "")
        if "min-severity" in data:
            c.min_severity = self.severity(data["min-severity"], "min-severity")
        if "fail-on" in data:
            c.fail_on = self.severity(data["fail-on"], "fail-on", allow_info=False)
        for key, attr in (("skip-dev", "skip_dev"), ("direct-only", "direct_only")):
            if key in data:
                setattr(c, attr, self.expect(data[key], bool, key))
        if "exclude" in data:
            if len(self.expect(data["exclude"], list, "exclude")) > 1000:
                self.fail("'exclude' has more than 1000 patterns")
            for item in self.expect(data["exclude"], list, "exclude"):
                c.exclude.append(self.expect(item, str, "exclude"))
        if "max-size" in data:
            c.max_size = self.expect(data["max-size"], int, "max-size")
            if c.max_size <= 0:
                self.fail("'max-size' must be greater than 0")
            if c.max_size > 100_000_000:  # files are read into memory whole
                self.fail("'max-size' can be at most 100000000 (100 MB) in a config file; "
                          "pass --max-size on the command line for more")
        if "baseline" in data:
            c.baseline = self.relative(self.expect(data["baseline"], str, "baseline"))
        if "policy" in data:
            policy = self.expect(data["policy"], str, "policy").lower()
            if policy not in POLICIES:
                self.fail(f"'policy' must be one of {', '.join(POLICIES)}, not {policy!r}")
            c.policy = policy
        if "comments" in data:
            mode = self.expect(data["comments"], str, "comments").lower()
            if mode not in COMMENT_MODES:
                self.fail(f"'comments' must be one of {', '.join(COMMENT_MODES)}, not {mode!r}")
            c.comments = mode
        if "rules" in data:
            self.parse_rules(self.expect(data["rules"], dict, "rules"))
        if "packages" in data:
            for entry in self.expect(data["packages"], list, "packages"):
                self.parse_package(self.expect(entry, dict, "packages"))

    def parse_rules(self, table: Dict[str, Any]) -> None:
        c = self.config
        self.check_keys(table, _RULES_KEYS, " in [rules]")
        for entry in self.expect(table.get("custom", []), list, "rules.custom"):
            rule = self.parse_custom(self.expect(entry, dict, "rules.custom"))
            c.custom_rules.append(self.check_not_empty_match(rule))
        known = set(RULES_BY_ID) | {r.id for r in c.custom_rules}
        for rule_id in self.expect(table.get("disable", []), list, "rules.disable"):
            rule_id = self.expect(rule_id, str, "rules.disable").upper()
            if rule_id not in known:
                self.fail(f"rules.disable: unknown rule '{rule_id}'")
            c.disable.add(rule_id)
        for rule_id, level in self.expect(table.get("severity", {}), dict, "rules.severity").items():
            rule_id = rule_id.upper()
            if rule_id not in known:
                self.fail(f"rules.severity: unknown rule '{rule_id}'")
            c.severity[rule_id] = self.severity(level, f"rules.severity.{rule_id}")

    def parse_custom(self, entry: Dict[str, Any]) -> Rule:
        self.check_keys(entry, _CUSTOM_KEYS, " in a [[rules.custom]] entry")
        for key in _CUSTOM_REQUIRED:
            if key not in entry:
                self.fail(f"a [[rules.custom]] entry needs '{key}'")
        rule_id = self.expect(entry["id"], str, "rules.custom.id").upper()
        if not _CUSTOM_ID.match(rule_id):
            self.fail(f"custom rule id '{rule_id}' must start with a letter and use only "
                      "letters, digits, '-' or '_' (2 to 24 characters)")
        if rule_id.startswith("PQ"):
            self.fail(f"custom rule id '{rule_id}': ids starting with PQ are reserved "
                      "for built-in rules")
        if rule_id in {r.id for r in self.config.custom_rules}:
            self.fail(f"custom rule id '{rule_id}' is used twice")
        category = entry["category"]
        if category not in CATEGORY_PLAIN:
            self.fail(f"rules.custom {rule_id}: 'category' must be one of "
                      f"{', '.join(CATEGORY_PLAIN)}, not {category!r}")
        exts = [self.expect(e, str, "extensions").lower().lstrip(".")
                for e in self.expect(entry.get("extensions", []), list, "extensions")]
        try:
            return rules.make_code_rule(
                rule_id,
                _shown(self.expect(entry["title"], str, "title")),
                self.severity(entry["severity"], f"rules.custom {rule_id} severity"),
                category,
                self.expect(entry["pattern"], str, "pattern"),
                _shown(self.expect(entry.get("why", "Flagged by a custom rule in your config."),
                                   str, "why")),
                _shown(self.expect(entry.get("fix", "See your team's guidance."), str, "fix")),
                exts=exts,
                whole_word=self.expect(entry.get("whole-word", True), bool, "whole-word"),
                case_sensitive=self.expect(entry.get("case-sensitive", False), bool,
                                           "case-sensitive"),
            )
        except re.error as error:
            self.fail(f"rules.custom {rule_id}: 'pattern' is not a valid regular "
                      f"expression ({error})")
        raise AssertionError("unreachable")

    def check_not_empty_match(self, rule: Rule) -> Rule:
        from .prefilter import nested_repetition
        if nested_repetition(rule.pattern.pattern, rule.pattern.flags):
            self.fail(f"rules.custom {rule.id}: 'pattern' {rule.match!r} repeats a "
                      "part that can match the same text in more than one way, like "
                      "(a+)+ or (a|ab)+. On some lines that takes the regex engine "
                      "practically forever. Make the inner part possessive or atomic, "
                      "which never backtracks: (a++)+, (?:\\w++\\.)+ or (?>a|ab)+.")
        if rule.pattern.search("") is not None or rule.pattern.search(" ") is not None:
            self.fail(f"rules.custom {rule.id}: 'pattern' {rule.match!r} also matches "
                      "empty text, so it would flag every line. Make it match at least "
                      "one character (for example 'a+' instead of 'a*').")
        return rule

    def parse_package(self, entry: Dict[str, Any]) -> None:
        self.check_keys(entry, _PACKAGE_KEYS, " in a [[packages]] entry")
        for key in ("ecosystem", "name", "rule"):
            if key not in entry:
                self.fail(f"a [[packages]] entry needs '{key}'")
        eco = self.expect(entry["ecosystem"], str, "packages.ecosystem").lower()
        if eco not in deps.ECOSYSTEMS:
            self.fail(f"packages: 'ecosystem' must be one of {', '.join(deps.ECOSYSTEMS)}, "
                      f"not {eco!r}")
        rule_id = self.expect(entry["rule"], str, "packages.rule").upper()
        if rule_id not in _DEP_RULE_IDS:
            self.fail(f"packages: 'rule' must be one of {', '.join(sorted(_DEP_RULE_IDS))}, "
                      f"not {rule_id!r}")
        name = self.expect(entry["name"], str, "packages.name")
        note = self.expect(entry.get("note", "listed in your config"), str, "packages.note")
        self.config.packages.append((eco, name, rule_id, note))


# ---------------------------------------------------------------- applying

@contextmanager
def applied(config: Config, policy: Optional[Policy] = None) -> Iterator[Config]:
    """The policy's verdicts, then the config's own severity overrides (they win),
    custom rules and extra packages, for one run."""
    severity = dict(policy.severities()) if policy else {}
    severity.update(config.severity)
    category = policy.categories() if policy else {}
    fixes = policy.fixes() if policy else {}
    with rules.customized(severity, config.custom_rules, category, fixes), \
            packages.extra_packages(config.packages):
        yield config
