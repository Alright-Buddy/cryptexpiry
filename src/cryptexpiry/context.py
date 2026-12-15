"""Where on a line a match sits: in code, in a comment, or in documentation.

"RSA" in `key = RSA.generate(2048)` is crypto. "RSA" in `# TODO: move off RSA` is a
mention, and so is every hit in a README. Reports keep mentions apart so that the
code findings stand out (see the `comments` setting: lower, skip or keep).

How: one regular expression per language family finds comments *and* strings in a
single left-to-right pass. Strings are matched only so that their contents are
skipped: the "//" inside "https://example.com" isn't a comment. Python and
GDScript docstrings (a triple-quoted string that starts its own line) count as
comments. This is a tokenizer, not a parser, so it can be fooled in rare cases;
when it is unsure (an unterminated string, say) it errs towards "code", so a
finding is never hidden by mistake.
"""

from __future__ import annotations

import bisect
import os
import re
from typing import List, Optional, Tuple

CODE, COMMENT, DOCS = "code", "comment", "docs"

# Prose files: every match in them is a mention.
DOCS_EXTS = {"md", "markdown", "mdx", "rst", "txt", "adoc", "asciidoc", "org", "rtf"}

_DQ = r'"(?:\\.|[^"\\\n])*"?'          # "string" (stops at the end of the line)
_SQ = r"'(?:\\.|[^'\\\n])*'?"          # 'string'
_BT = r"`(?:\\.|[^`\\])*`?"            # `template` or Go raw string (may span lines)
_TRIPLE = r'(?:"""[\s\S]*?(?:"""|\Z)|\'\'\'[\s\S]*?(?:\'\'\'|\Z))'
_DOCSTRING = r'(?m:^[ \t]*[rRuUbBfF]{0,2})' + _TRIPLE  # starts its own line
_HASH = r"(?<![$\{\w/&])#[^\n]*"        # not ${#x}, $#, a#b, or a URL fragment
# Not after a backslash: in a JavaScript regex like /\/*$/ the "/*" isn't a comment.
_SLASHES = r"(?<!\\)//[^\n]*"
_BLOCK = r"(?<!\\)/\*[\s\S]*?(?:\*/|\Z)"


def _family(*alternatives: Tuple[str, bool]) -> "re.Pattern[str]":
    """Alternatives as (regex, is a comment). Named groups tell them apart."""
    parts = [f"(?P<{'c' if comment else 's'}{i}>{body})"
             for i, (body, comment) in enumerate(alternatives)]
    return re.compile("|".join(parts))


_C_LIKE = _family((_SLASHES, True), (_BLOCK, True), (_DQ, False), (_SQ, False), (_BT, False))
_HASH_LANG = _family((_DOCSTRING, True), (_TRIPLE, False), (_HASH, True),
                     (_DQ, False), (_SQ, False))
_POWERSHELL = _family((r"<#[\s\S]*?(?:#>|\Z)", True), (_HASH, True), (_DQ, False), (_SQ, False))
_DASHES = _family((r"--\[(?P<eq>=*)\[[\s\S]*?(?:\](?P=eq)\]|\Z)", True),  # Lua --[[ ]]
                  (r"\{-[\s\S]*?(?:-\}|\Z)", True),            # Haskell {- -}
                  (r"--[^\n]*", True), (_BLOCK, True), (_DQ, False), (_SQ, False))
_MARKUP = _family((r"<!--[\s\S]*?(?:-->|\Z)", True),)
_BLOCK_ONLY = _family((_BLOCK, True), (_DQ, False), (_SQ, False))
_INI = _family((r"(?m:^[ \t]*[;#!][^\n]*)", True),)
_BATCH = _family((r"(?im:^[ \t@]*(?:rem\b|::)[^\n]*)", True),)

_BY_EXT = {}
for _exts, _pattern in (
    ("c h cc cpp cxx c++ hpp hh hxx ino cs java kt kts scala sc go rs js jsx mjs cjs ts "
     "tsx mts cts swift dart groovy gradle proto zig sol v json jsonc json5 m mm d", _C_LIKE),
    ("php", _family((_SLASHES, True), (_BLOCK, True), (_HASH, True), (_DQ, False),
                    (_SQ, False))),
    ("py pyw pyi gd rb sh bash zsh fish ksh yaml yml toml pl pm r tf tfvars hcl cmake mk "
     "ex exs nim jl coffee cfg conf env dockerfile makefile containerfile nix "
     "gitignore editorconfig", _HASH_LANG),
    ("ps1 psm1 psd1", _POWERSHELL),
    ("sql lua hs lhs elm ada adb ads", _DASHES),
    ("xml html htm xhtml svg plist csproj vbproj fsproj props targets pom xsd wsdl vue "
     "svelte", _MARKUP),
    ("css scss less", _BLOCK_ONLY),
    ("ini properties tscn tres godot import", _INI),
    ("bat cmd", _BATCH),
):
    for _ext in _exts.split():
        _BY_EXT[_ext] = _pattern

# Files known by name rather than extension.
_BY_NAME = {"dockerfile": _HASH_LANG, "containerfile": _HASH_LANG, "makefile": _HASH_LANG,
            "gnumakefile": _HASH_LANG, "jenkinsfile": _C_LIKE, "vagrantfile": _HASH_LANG,
            "gemfile": _HASH_LANG, "rakefile": _HASH_LANG, "brewfile": _HASH_LANG,
            "procfile": _HASH_LANG, ".env": _HASH_LANG, "requirements.txt": _HASH_LANG,
            "authorized_keys": _HASH_LANG, "known_hosts": _HASH_LANG,
            "cmakelists.txt": _HASH_LANG}


def language_of(path: str) -> Optional["re.Pattern[str]"]:
    name = os.path.basename(path).lower()
    if name in _BY_NAME:
        return _BY_NAME[name]
    if name.startswith(("dockerfile.", "containerfile.")):
        return _HASH_LANG
    return _BY_EXT.get(name.rsplit(".", 1)[-1] if "." in name else "")


def is_docs(path: str) -> bool:
    name = os.path.basename(path).lower()
    if name in _BY_NAME:  # requirements.txt is a manifest, not prose
        return False
    return "." in name and name.rsplit(".", 1)[-1] in DOCS_EXTS


class Context:
    """Answers "is this position in a comment?" for one file. Built once per file,
    and only for files that have a match at all."""

    def __init__(self, text: str, path: str) -> None:
        self.docs = is_docs(path)
        self._starts: List[int] = []
        self._ends: List[int] = []
        self._line_offsets: List[int] = []
        if self.docs:
            return
        pattern = language_of(path)
        if pattern is None:
            return  # unknown format: everything counts as code
        for match in pattern.finditer(text):
            if match.lastgroup and match.lastgroup[0] == "c":
                self._starts.append(match.start())
                self._ends.append(match.end())
        offset = 0
        for line in text.split("\n"):
            self._line_offsets.append(offset)
            offset += len(line) + 1

    def at(self, line: int, column: int) -> str:
        """CODE, COMMENT or DOCS for a 1-based line and column."""
        if self.docs:
            return DOCS
        if not self._starts or line > len(self._line_offsets):
            return CODE
        position = self._line_offsets[line - 1] + column - 1
        index = bisect.bisect_right(self._starts, position) - 1
        if index >= 0 and position < self._ends[index]:
            return COMMENT
        return CODE
