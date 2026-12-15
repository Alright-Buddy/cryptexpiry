"""A small, safe XML reader for build files (pom.xml, *.csproj, packages.config).

Build files from a repository are untrusted input. XML has a few features that
turn a small file into a big problem: entity definitions that expand into
gigabytes (the "billion laughs"), and external entities that read other files.
Build files never need either, so a file that declares a DOCTYPE or an entity is
refused outright, before anything is expanded.

The result is a minimal tree with line numbers, which the standard ElementTree
doesn't keep.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional
from xml.parsers import expat

MAX_DEPTH = 200  # build files are shallow; deeper nesting is not a build file


class Refused(ValueError):
    """The file uses XML features cryptexpiry doesn't accept."""


@dataclass
class Element:
    tag: str                      # local name, without namespace prefix
    attrs: Dict[str, str]
    line: int                     # 1-based line of the start tag
    parent: Optional["Element"] = None
    children: List["Element"] = field(default_factory=list)
    _text: List[str] = field(default_factory=list)

    @property
    def text(self) -> str:
        return "".join(self._text).strip()

    def child(self, tag: str) -> Optional["Element"]:
        return next((c for c in self.children if c.tag.lower() == tag.lower()), None)

    def child_text(self, tag: str) -> str:
        found = self.child(tag)
        return found.text if found is not None else ""

    def attr(self, name: str) -> str:
        """Attribute by name, ignoring case (MSBuild doesn't care about case)."""
        for key, value in self.attrs.items():
            if key.split(":")[-1].lower() == name.lower():
                return value
        return ""

    def iter(self, tag: Optional[str] = None) -> Iterator["Element"]:
        stack = [self]
        while stack:
            node = stack.pop()
            if tag is None or node.tag.lower() == tag.lower():
                yield node
            stack.extend(reversed(node.children))

    def ancestors(self) -> List[str]:
        out, node = [], self.parent
        while node is not None:
            out.append(node.tag.lower())
            node = node.parent
        return out


def _refuse(*_args) -> None:
    raise Refused("DOCTYPE and entity declarations are not accepted")


def parse(text: str) -> Optional[Element]:
    """The root element, or None if the file isn't well-formed or is refused.
    Whatever was read before an error is kept: a build file broken near the end
    still yields the dependencies above the break."""
    parser = expat.ParserCreate()
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    parser.StartDoctypeDeclHandler = _refuse
    parser.EntityDeclHandler = _refuse
    parser.ExternalEntityRefHandler = lambda *args: 0
    parser.buffer_text = True
    root: List[Element] = []
    stack: List[Element] = []

    def start(name: str, attrs: Dict[str, str]) -> None:
        if len(stack) >= MAX_DEPTH:
            raise Refused("nested too deeply")
        node = Element(name.split(":")[-1], dict(attrs), parser.CurrentLineNumber,
                       stack[-1] if stack else None)
        if stack:
            stack[-1].children.append(node)
        else:
            root.append(node)
        stack.append(node)

    def end(_name: str) -> None:
        stack.pop()

    def chars(data: str) -> None:
        if stack:
            stack[-1]._text.append(data)

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = chars
    try:
        parser.Parse(text, True)
    except Refused:
        return None
    except expat.ExpatError:
        pass  # keep what was read before the error
    return root[0] if root else None
