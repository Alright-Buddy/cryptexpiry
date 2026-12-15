"""Skip rules that can't match a file, without running their regex.

Almost every rule needs some text to be present: PQ001 can't match a file that
contains none of "rsa", "rs256", "ps256" and so on. Checking for a few plain
substrings is far cheaper than running a regex over every character, so each
rule gets a set of "hints", worked out once from its pattern, and runs on a file
only if the lowercased file contains one of them.

The hints come from the regex's parse tree: literal text that every possible
match must contain. When the analysis can't prove anything (a pattern that may
match any text, or one it doesn't understand), the rule has no hints and always
runs. So the prefilter can make scanning faster, never less complete.
"""

from __future__ import annotations

from typing import FrozenSet, List, Optional, Set, Tuple

try:  # the regex parser is internal to the standard library; be careful with it
    from re import _constants as C  # type: ignore[attr-defined]
    from re import _parser as parser  # type: ignore[attr-defined]
except ImportError:  # pragma: no cover
    C = parser = None  # type: ignore[assignment]

_MAX_STRINGS = 64  # cross products of alternatives stop growing past this
_MIN_LENGTH = 2    # one-letter hints would match nearly every file

# Each node is described by (exact, strings, prefixes):
#   exact     every match is exactly one of `strings` (so it can be glued to its
#             neighbours to make longer, more selective strings)
#   strings   every match contains one of them (None: nothing can be said)
#   prefixes  every match starts with one of them (None: unknown)
_Info = Tuple[bool, Optional[Set[str]], Optional[Set[str]]]
_NOTHING: _Info = (False, None, None)
_MAX_CLASS = 8  # [-_] is two strings; [a-z] is not worth spelling out


def _exact(strings: Set[str]) -> _Info:
    return True, strings, strings


def _node(op, av) -> _Info:
    if op is C.LITERAL:
        return _exact({chr(av).lower()})
    if op is C.IN:  # a class of plain characters, like [-_] or [gG]
        if all(o is C.LITERAL for o, _ in av):
            chars = {chr(v).lower() for _, v in av}
            if len(chars) <= _MAX_CLASS:
                return _exact(chars)
        return _NOTHING
    if op in (C.ASSERT, C.ASSERT_NOT, C.AT):
        return _exact({""})  # zero width: adds nothing, but doesn't break a run
    if op is C.SUBPATTERN:
        return _sequence(av[-1])
    if op is getattr(C, "ATOMIC_GROUP", None):
        return _sequence(av)
    if op is C.BRANCH:
        exact, strings, prefixes = True, set(), set()
        for alternative in av[1]:
            alt_exact, alt_strings, alt_prefixes = _sequence(alternative)
            exact = exact and alt_exact
            if strings is not None:
                strings = strings | alt_strings if alt_strings is not None else None
            if prefixes is not None:
                prefixes = prefixes | alt_prefixes if alt_prefixes is not None else None
        return exact and strings is not None, strings, prefixes
    if op in (C.MAX_REPEAT, C.MIN_REPEAT, getattr(C, "POSSESSIVE_REPEAT", None)):
        low, high, item = av
        exact, strings, prefixes = _sequence(item)
        if low == 0:
            if high == 1 and exact and strings is not None:
                return _exact(strings | {""})  # optional: this, or nothing
            return _NOTHING
        if low == high == 1:
            return exact, strings, prefixes
        return False, strings, prefixes  # at least one copy is there
    return _NOTHING


def _best(candidates: List[Set[str]]) -> Optional[Set[str]]:
    useful = [c for c in candidates if c and min(len(s) for s in c) >= _MIN_LENGTH]
    if not useful:
        return None
    # The most selective: longest shortest string, then the fewest strings.
    return max(useful, key=lambda c: (min(len(s) for s in c), -len(c)))


def _glue(run: Set[str], more: Set[str]) -> Optional[Set[str]]:
    product = {a + b for a in run for b in more}
    return product if len(product) <= _MAX_STRINGS else None


def _sequence(items) -> _Info:
    candidates: List[Set[str]] = []
    run: Set[str] = {""}       # exact text built from consecutive exact nodes
    prefixes: Optional[Set[str]] = None
    started = False            # has the run been broken yet?
    for op, av in items:
        exact, strings, node_prefixes = _node(op, av)
        if exact and strings is not None:
            glued = _glue(run, strings)
            if glued is not None:
                run = glued
                continue
        # The run ends here. Text followed by the start of this node is still
        # text every match contains: "EC" then "Point..." gives "ecpoint".
        joined = _glue(run, node_prefixes) if node_prefixes else None
        if not started:
            prefixes = joined if joined is not None else (run if run != {""} else None)
        started = True
        for candidate in (run, joined, strings):
            if candidate and candidate != {""}:
                candidates.append(candidate)
        run = {""}
    if not started:
        return True, run, run
    if run != {""}:
        candidates.append(run)
    return False, _best(candidates), prefixes


def hints(pattern: str) -> Optional[FrozenSet[str]]:
    """Lowercase strings, one of which every match of `pattern` contains, or None."""
    if parser is None:
        return None
    try:
        exact, strings, _ = _sequence(parser.parse(pattern))
    except Exception:  # an unusual pattern, or a parser from another Python
        return None
    if exact and strings is not None:
        strings = _best([strings])
    if not strings or min(len(s) for s in strings) < _MIN_LENGTH:
        return None
    return frozenset(strings)


# The only non-ASCII letters that Python's regex engine matches to an ASCII letter
# when ignoring case, but that lower() doesn't turn into it.
_FOLD = str.maketrans({"\u0130": "i", "\u0131": "i", "\u017f": "s"})


def fold(text: str) -> str:
    """The text the hints are looked up in."""
    if not text.isascii():
        text = text.translate(_FOLD)
    return text.lower()


def _matches_newline(items) -> bool:
    """Could any part of this (parsed) pattern match a newline character?"""
    for op, av in items:
        if op is C.LITERAL and av == 10:
            return True
        if op is C.NOT_LITERAL and av != 10:
            return True
        if op is C.ANY:  # "." only matches a newline with DOTALL, handled by the caller
            continue
        if op is C.IN:
            negate = any(o is C.NEGATE for o, _ in av)
            members = [(o, v) for o, v in av if o is not C.NEGATE]
            has_newline = any(
                (o is C.LITERAL and v == 10)
                or (o is C.RANGE and v[0] <= 10 <= v[1])
                or (o is C.CATEGORY and v in (C.CATEGORY_SPACE, C.CATEGORY_NOT_DIGIT,
                                              C.CATEGORY_NOT_WORD, C.CATEGORY_UNI_SPACE,
                                              C.CATEGORY_UNI_NOT_DIGIT,
                                              C.CATEGORY_UNI_NOT_WORD, C.CATEGORY_LINEBREAK,
                                              C.CATEGORY_UNI_LINEBREAK))
                or (o is C.CATEGORY and v in (C.CATEGORY_NOT_SPACE, C.CATEGORY_UNI_NOT_SPACE,
                                              C.CATEGORY_NOT_LINEBREAK,
                                              C.CATEGORY_UNI_NOT_LINEBREAK) and negate)
                for o, v in members)
            if has_newline != negate:
                return True
            continue
        if op is C.SUBPATTERN:
            if _matches_newline(av[-1]):
                return True
        elif op is C.BRANCH:
            if any(_matches_newline(alt) for alt in av[1]):
                return True
        elif op in (C.MAX_REPEAT, C.MIN_REPEAT, getattr(C, "POSSESSIVE_REPEAT", None)):
            if _matches_newline(av[2]):
                return True
        elif op is getattr(C, "ATOMIC_GROUP", None):
            if _matches_newline(av):
                return True
        elif op in (C.ASSERT, C.ASSERT_NOT, C.AT):
            continue  # zero width: looks around, never consumes
        elif op not in (C.LITERAL, C.NOT_LITERAL, C.ANY):
            return True  # something unfamiliar: assume the worst
    return False


def stays_on_one_line(pattern: str, flags: int = 0) -> bool:
    """True if no match of `pattern` can contain a newline. Then a search over a
    whole file finds exactly what a line-by-line search would, and no single
    attempt can run on past the end of its line."""
    import re
    if parser is None or flags & re.DOTALL:
        return False
    try:
        return not _matches_newline(parser.parse(pattern, flags))
    except Exception:
        return False


def _first_literal(items, ignore_case: bool) -> Optional[str]:
    """The literal character every match of `items` starts with, or None."""
    for op, av in items:
        if op in (C.ASSERT, C.ASSERT_NOT, C.AT):
            continue
        if op is C.LITERAL:
            return chr(av).lower() if ignore_case else chr(av)
        if op is C.SUBPATTERN:
            return _first_literal(av[-1], ignore_case)
        if op in (C.MAX_REPEAT, C.MIN_REPEAT) and av[0] >= 1:
            return _first_literal(av[2], ignore_case)
        return None
    return None


def _ambiguous(items, ignore_case: bool) -> bool:
    """Can this part match the same text in more than one way? Then repeating it
    lets the regex engine try every way of splitting a line, which grows
    exponentially: (a+)+, (a?a)+, (a|ab)+, (\\w|\\d)+. Possessive repeats and
    atomic groups never backtrack, so whatever is inside them is fine."""
    for op, av in items:
        if op in (C.MAX_REPEAT, C.MIN_REPEAT):
            if av[0] != av[1] or _ambiguous(av[2], ignore_case):
                return True
        elif op is C.SUBPATTERN:
            if _ambiguous(av[-1], ignore_case):
                return True
        elif op is C.BRANCH:
            firsts = [_first_literal(alt, ignore_case) for alt in av[1]]
            if None in firsts or len(set(firsts)) < len(firsts):
                return True  # two ways in that start alike (or can't tell)
            if any(_ambiguous(alt, ignore_case) for alt in av[1]):
                return True
    return False


def nested_repetition(pattern: str, flags: int = 0) -> bool:
    """True for patterns that can take practically forever on some line: a
    repeated part that can match the same text in more than one way."""
    import re
    if parser is None:
        return False
    ignore_case = bool(flags & re.IGNORECASE)

    def walk(items) -> bool:
        for op, av in items:
            if op in (C.MAX_REPEAT, C.MIN_REPEAT):
                if av[1] > 1 and _ambiguous(av[2], ignore_case):
                    return True
                if walk(av[2]):
                    return True
            elif op is C.SUBPATTERN and walk(av[-1]):
                return True
            elif op is C.BRANCH and any(walk(alt) for alt in av[1]):
                return True
            elif op in (C.ASSERT, C.ASSERT_NOT) and walk(av[1]):
                return True
        return False

    try:
        return walk(parser.parse(pattern, flags))
    except Exception:
        return False
