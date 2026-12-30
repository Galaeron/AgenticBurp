"""The one small form all languages are read into, so that one reader of paths (flow.py) serves them all."""
from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field


@dataclass(slots=True)
class E:
    """An expression. By kind:
    const  text: the literal's text
    name   text: a dotted name (`request.args`)
    attr   text: an attribute of `base`, which is no plain name
    call   text: the dotted callee, `()` for a call in the chain; parts: the arguments; names: their keywords or ""; base: the receiver
    index  base, parts[0]: the key
    join   parts: everything that may be in the value; text "str" when it builds a string, "either" when it is one of them
    dict   parts: the values; names: the keys
    cond   a truth value; text: the operator; parts: its sides
    assign names: the targets; parts[0]: the value; text "+=" when it adds
    func   func: a function written in place
    """
    kind: str
    text: str = ""
    parts: list[E] = field(default_factory=list)
    names: list[str] = field(default_factory=list)
    base: E | None = None
    line: int = 0
    func: Function | None = None


@dataclass(slots=True)
class S:
    """A statement: expr | return | exit | if (value, body, orelse) | block (body)."""
    kind: str
    line: int = 0
    value: E | None = None
    body: list[S] = field(default_factory=list)
    orelse: list[S] = field(default_factory=list)


@dataclass(slots=True)
class Param:
    name: str
    type: str = ""
    notes: list[E] = field(default_factory=list)        # annotations, decorators
    default: E | None = None
    picks: list[str] = field(default_factory=list)      # names taken out of it: ({query, body}, res)


@dataclass(slots=True)
class Function:
    name: str
    file: str = ""
    line: int = 0
    params: list[Param] = field(default_factory=list)
    body: list[S] = field(default_factory=list)
    notes: list[E] = field(default_factory=list)
    owner: str = ""                                     # its class
    returns: str = ""


@dataclass(slots=True)
class Class:
    name: str
    line: int = 0
    bases: list[str] = field(default_factory=list)
    notes: list[E] = field(default_factory=list)
    body: list[S] = field(default_factory=list)         # what stands in it beside its functions
    functions: list[Function] = field(default_factory=list)


@dataclass(slots=True)
class FileTree:
    path: str
    language: str
    test: bool = False
    functions: list[Function] = field(default_factory=list)     # all of them, those of classes and in-place ones too
    classes: list[Class] = field(default_factory=list)
    main: Function = field(default_factory=lambda: Function("<file>"))
    imports: dict[str, str] = field(default_factory=dict)       # local name -> dotted origin
    skipped: int = 0                                            # statements that were not understood


def constant(text: str, line: int = 0) -> E:
    return E("const", text, line=line)


def literal(value: E | None) -> str | None:
    return value.text if value is not None and value.kind == "const" else None


def argument(call: E, place: int, *names: str) -> E | None:
    """The argument at a place or under one of the names."""
    for name, part in zip(call.names, call.parts):
        if name and name in names:
            return part
    plain = [part for name, part in zip(call.names, call.parts) if not name]
    return plain[place] if 0 <= place < len(plain) else None


def inside(value: E | None) -> Iterator[E]:
    """The expression and all in it; not the bodies of functions written in place."""
    waiting = [value] if value is not None else []
    while waiting:
        here = waiting.pop()
        yield here
        if here.base is not None:
            waiting.append(here.base)
        waiting.extend(reversed(here.parts))


def expressions(body: list[S]) -> Iterator[E]:
    """Every expression of the statements, in order; not the bodies of functions written in place."""
    waiting = list(reversed(body))
    while waiting:
        here = waiting.pop()
        yield from inside(here.value)
        waiting.extend(reversed(here.orelse))
        waiting.extend(reversed(here.body))


def calls(body: list[S]) -> Iterator[E]:
    return (e for e in expressions(body) if e.kind == "call")


__all__ = ["Class", "E", "FileTree", "Function", "Param", "S", "argument", "calls", "constant", "expressions", "inside", "literal"]
