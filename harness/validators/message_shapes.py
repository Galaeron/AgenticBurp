"""What a page's message handlers read, and the messages worth sending to them.

Pure text work for browser_messages: the source of each handler (and of the functions it
hands the message to, looked up in the page's scripts) is read for the fields it takes from
the message, the values it compares a field with, and whether it parses JSON. The messages
are built from that and nothing else: a handler that names no field gets its text form.

This is reading, not proof. A wrong reading costs a message that does nothing.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from harness import destructive_urls

MAX_MESSAGES = 12
_MAX_DEPTH = 4
_NAME = r"[A-Za-z_$][\w$]*"
_CHAIN = r"((?:\s*\??\.\s*[A-Za-z_$][\w$]*|\[\s*['\"][\w$-]+['\"]\s*\])*)"
_STEP = re.compile(r"\??\.\s*([A-Za-z_$][\w$]*)|\[\s*['\"]([\w$-]+)['\"]\s*\]")
_HEAD = re.compile(
    r"^\s*(?:async\s+)?(?:function\b\s*(?:%s)?\s*\(([^)]*)\)|\(([^)]*)\)\s*=>|(%s)\s*=>|(?:%s)\s*\(([^)]*)\)\s*\{)"
    % (_NAME, _NAME, _NAME))
# Members of the value itself, not fields of the message.
_VALUE_MEMBERS = frozenset(
    "length trim toString split replace replaceAll slice substring substr indexOf includes startsWith "
    "endsWith match test toLowerCase toUpperCase concat forEach map filter join push hasOwnProperty "
    "charAt charCodeAt valueOf".split())

HTML, ADDRESS, CODE = "html", "address", "code"
_SINKS = ((HTML, re.compile(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\.html\s*\(|srcdoc")),
          (ADDRESS, re.compile(r"location|\.href|window\.open|\.src\b|\.action\b")),
          (CODE, re.compile(r"\beval\s*\(|\bFunction\s*\(|setTimeout\s*\(|setInterval\s*\(|execScript")))

# An origin check that looks at the beginning: a scheme, startsWith, indexOf(...) === 0, /^.../.
_FROM_START = re.compile(r"startsWith|://|/\^|RegExp\(\s*['\"`]\^|indexOf\([^()]*(?:\([^()]*\))?[^()]*\)\s*={2,3}\s*0")
# What a call with the message may be without hiding what is read from it.
_TELLS_NOTHING = frozenset(
    "if switch while for return typeof catch log debug info warn error postMessage parse stringify String "
    "Number Boolean parseInt parseFloat encodeURIComponent createTextNode isArray keys test push".split())


@dataclass
class Reading:
    """What the handlers read. A path is a tuple of field names; () is the message itself."""
    fields: list[tuple[str, ...]] = field(default_factory=list)
    compared: dict[tuple[str, ...], list[str]] = field(default_factory=dict)
    prefixes: list[str] = field(default_factory=list)
    parses_json: bool = False
    sinks: list[str] = field(default_factory=list)
    origin_check: str = ""      # "" none seen, "starts" or "ends": the lookalike to try first
    unread: str = ""            # why nothing useful is known of a handler, "" when it was read


@dataclass(frozen=True)
class Shape:
    """One message to send; `kind` is the payload it carries, "" when it has no place for one."""
    constants: tuple[tuple[tuple[str, ...], str], ...]
    slots: tuple[tuple[str, ...], ...]
    kind: str
    as_json: bool = False
    prefix: str = ""

    def render(self, value: str) -> Any:
        """The message with `value` in every field the handler reads."""
        if not self.constants and self.slots == ((),):
            return self.prefix + value
        out: dict[str, Any] = {}
        for path, text in [*((p, value) for p in self.slots), *self.constants]:
            node = out
            for name in path[:-1]:
                inner = node.get(name)
                node[name] = node = inner if isinstance(inner, dict) else {}
            node[path[-1]] = text
        return json.dumps(out) if self.as_json else out

    def describe(self) -> str:
        fixed = ", ".join(f"{'.'.join(p)}={v!r}" for p, v in self.constants)
        slots = ", ".join(".".join(p) or "the message text" for p in self.slots)
        return "; ".join(x for x in (("JSON text" if self.as_json else ""), fixed,
                                     f"value in {slots}" if slots else "") if x)


def _steps(chain: str) -> tuple[str, ...]:
    out: list[str] = []
    for a, b in _STEP.findall(chain):
        if a in _VALUE_MEMBERS:
            break
        out.append(a or b)
    return tuple(out)


def _split_head(source: str) -> tuple[str, str]:
    """(first parameter, body) of a function's source; ("", source) when it is not readable."""
    m = _HEAD.match(source)
    if m is None:
        return "", source
    params = next((g for g in m.groups() if g is not None), "")
    if params.lstrip().startswith("{"):
        return params[: params.rfind("}") + 1].strip(), source[m.end():]
    return params.split(",")[0].split("=")[0].strip(), source[m.end():]


def _pattern_names(pattern: str) -> list[tuple[str, str]]:
    """[(field, local name)] of a destructuring pattern `{a, b: c, d = 1}`."""
    return [(m[1], m[2] or m[1]) for m in re.finditer(
        r"(?:^|[{,])\s*(%s)\s*(?::\s*(%s))?" % (_NAME, _NAME), pattern)]


class _Reader:
    def __init__(self, scripts: list[str]) -> None:
        self.scripts = scripts
        self.out = Reading()
        self._seen: set[tuple[str, tuple[str, ...]]] = set()
        self._lost: list[str] = []      # functions the whole message goes to, not found

    def handler(self, source: str) -> None:
        if not source.strip() or re.search(r"\{\s*\[native code\]\s*\}\s*$", source):
            self.out.unread = "a handler's source cannot be read"
            return
        param, body = _split_head(source)
        self._function(param, body, None, 0)

    def _function(self, param: str, body: str, path: tuple[str, ...] | None, depth: int) -> None:
        """Read one function whose first parameter is the event (`path` None) or the
        message's field `path`."""
        names: dict[str, tuple[str, ...]] = {}
        if param.startswith("{"):
            for name, local in _pattern_names(param):
                if path is not None:
                    names[local] = (*path, name)
                elif name == "data":
                    names[local] = ()
        elif path is None:
            param = param or "event"
            names[f"{param}.data"] = ()
            names.update({local: () for pattern in re.findall(
                r"(\{[^{}]*\})\s*=\s*%s\b(?!\s*\.)" % re.escape(param), body)
                for name, local in _pattern_names(pattern) if name == "data"})
        elif param:
            names[param] = path or ()
        self._follow_names(body, names)
        for name, at in names.items():
            self._uses(body, name, at)
            if path is not None and not re.search(r"\.", name):
                self._note(at)
        for kind, pattern in _SINKS:
            if pattern.search(body) and kind not in self.out.sinks:
                self.out.sinks.append(kind)
        if re.search(r"\borigin\b", body) and not self.out.origin_check:
            self.out.origin_check = "starts" if _FROM_START.search(body.replace("\\/", "/")) else "ends"
        if re.search(r"JSON\s*\.\s*parse", body):
            self.out.parses_json = True
        if depth < _MAX_DEPTH:
            self._calls(param, body, names, path, depth)

    def _follow_names(self, body: str, names: dict[str, tuple[str, ...]]) -> None:
        """Add the local names that hold the message or a field of it."""
        for _ in range(3):
            before = len(names)
            for name, at in list(names.items()):
                value = r"(?:JSON\s*\.\s*parse\s*\(\s*)?(?<![\w$.])%s\b%s" % (re.escape(name), _CHAIN)
                for m in re.finditer(r"(?<![\w$.])(%s)\s*=(?!=)\s*[^;,\n]{0,40}?%s\s*(?=[)\s;,|?]|$)"
                                     % (_NAME, value), body):
                    names.setdefault(m[1], (*at, *_steps(m[2])))
                for m in re.finditer(r"(\{[^{}]*\})\s*=(?!=)\s*%s" % value, body):
                    for one, local in _pattern_names(m[1]):
                        names.setdefault(local, (*at, *_steps(m[2]), one))
            if len(names) == before:
                return

    def _note(self, path: tuple[str, ...]) -> None:
        if path not in self.out.fields:
            self.out.fields.append(path)

    def _uses(self, body: str, name: str, at: tuple[str, ...]) -> None:
        """Every place the message or a field is used: which field, compared with what."""
        for m in re.finditer(r"(?<![\w$.])%s\b%s" % (re.escape(name), _CHAIN), body):
            path, after = (*at, *_steps(m[1])), body[m.end():m.end() + 200]
            self._note(path)
            if re.search(r"typeof\s*\(?\s*$", body[max(0, m.start() - 12):m.start()]):
                continue
            same = re.match(r"\s*[!=]==?\s*(['\"])([^'\"]{1,80})\1", after)
            back = re.search(r"(['\"])([^'\"]{1,80})\1\s*[!=]==?\s*$", body[max(0, m.start() - 100):m.start()])
            if same or back:
                self._compare(path, (same or back)[2])      # type: ignore[index]
            starts = re.match(r"\s*\(\s*(['\"])([^'\"]{1,80})\1", after)
            if starts and re.search(r"\.\s*startsWith\s*$", m[1]) and not path:
                self.out.prefixes.append(starts[2])
            if re.search(r"switch\s*\(\s*$", body[max(0, m.start() - 20):m.start()]):
                for _quote, case in re.findall(r"case\s*(['\"])([^'\"]{1,80})\1\s*:", body[m.end():]):
                    self._compare(path, case)

    def _compare(self, path: tuple[str, ...], value: str) -> None:
        values = self.out.compared.setdefault(path, [])
        if value not in values:
            values.append(value)

    def _calls(self, param: str, body: str, names: dict[str, tuple[str, ...]],
               path: tuple[str, ...] | None, depth: int) -> None:
        """Follow the message, a field or the event into the functions they are handed to."""
        targets: list[tuple[str, tuple[str, ...] | None]] = list(names.items())
        if path is None and param and not param.startswith("{"):
            targets.append((param, None))
        for name, at in targets:
            for m in re.finditer(r"(%s)\s*\(\s*%s\b%s\s*[,)]" % (_NAME, re.escape(name), _CHAIN), body):
                if at is None and m[2].strip():
                    continue
                into = None if at is None else (*at, *_steps(m[2]))
                key = (m[1], into if into is not None else ("(event)",))
                if key in self._seen:
                    continue
                self._seen.add(key)
                found = self._definition(m[1])
                if found is not None:
                    self._function(*found, into, depth + 1)
                elif not into and m[1] not in _TELLS_NOTHING:
                    self._lost.append(m[1])

    def _definition(self, name: str) -> tuple[str, str] | None:
        """(first parameter, body) of the function `name` in the page's scripts."""
        n = re.escape(name)
        for pattern in (r"function\s+%s\s*\(([^)]*)\)\s*\{" % n,
                        r"(?<![\w$])%s\s*[=:]\s*(?:async\s+)?function\b[^(]*\(([^)]*)\)\s*\{" % n,
                        r"(?<![\w$])%s\s*[=:]\s*(?:async\s+)?\(?([^()=]*)\)?\s*=>" % n,
                        r"(?<![\w$.])%s\s*\(([^)]*)\)\s*\{" % n):
            for text in self.scripts:
                m = re.search(pattern, text)
                if m is not None:
                    param = m[1].strip()
                    param = param if param.startswith("{") else param.split(",")[0].strip()
                    return param, _block(text[m.end():])
        return None


def _block(text: str) -> str:
    """The text up to the brace that closes the function, at most 4,000 characters."""
    depth = 0
    for i, c in enumerate(text[:4000]):
        depth += (c == "{") - (c == "}")
        if depth < 0:
            return text[:i]
    return text[:4000]


def read(handlers: list[str], scripts: list[str]) -> Reading:
    reader = _Reader(scripts)
    for source in handlers:
        reader.handler(source)
    if reader._lost and not reader.out.unread and not reader.out.sinks and not any(reader.out.fields):
        reader.out.unread = f"the message goes to {reader._lost[0]}(), whose source was not found"
    return reader.out


def _variants(reading: Reading) -> list[tuple[tuple[tuple[str, ...], str], ...]]:
    """The sets of fixed values to send: one per value of the field compared most often, the
    first value of every other. A value that reads as an act (delete, log out) is not sent."""
    kept = {path: [v for v in values if not destructive_urls.is_action_name(v)
                   and destructive_urls.state_change("/" + re.sub(r"[^\w-]", "-", v)) is None]
            for path, values in reading.compared.items() if path}
    kept = {path: values for path, values in kept.items() if values}
    if not kept:
        return [()]
    main = max(kept, key=lambda p: len(kept[p]))
    return [tuple((p, value if p == main else kept[p][0]) for p in kept) for value in kept[main]]


def build(reading: Reading, limit: int = MAX_MESSAGES) -> tuple[list[Shape], int]:
    """(the messages to send, how many more were left out)."""
    limit = min(limit, MAX_MESSAGES)
    paths = [p for p in reading.fields if p]
    leaves = [p for p in paths if not any(q != p and q[:len(p)] == p for q in paths)]
    kinds = reading.sinks + [k for k, _ in _SINKS if k not in reading.sinks]
    shapes: list[Shape] = []
    if not leaves:
        prefixes = reading.prefixes or [""]
        shapes = [Shape((), ((),), kind, prefix=p) for kind in kinds for p in prefixes]
    else:
        fixed = set(reading.compared)
        slots = tuple(p for p in leaves if p not in fixed)
        variants = _variants(reading)
        refused_all = any(p for p in fixed) and variants == [()]
        if slots:
            shapes = [] if refused_all else [Shape(v, slots, kind, reading.parses_json)
                                             for kind in kinds for v in variants]
        else:
            shapes = [Shape(v, (), "", reading.parses_json) for v in variants if v]
    return shapes[:limit], max(0, len(shapes) - limit)
