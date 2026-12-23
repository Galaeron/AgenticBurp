"""A small GraphQL executable-document parser and printer (graphql-authz-20261201).

What the GraphQL authorization leg and the safety gate's query-as-read exception need,
and no more: the operations of a document (type, name, variable definitions), each
operation's top-level fields with their aliases and arguments (literal or variable
values), fragments, and a printer that writes a parsed document back. No dependency:
`graphql-core` is not in harness/requirements.txt.

Parse, don't guess. `parse()` accepts executable documents only (operations and
fragments, per the GraphQL spec grammar); anything else -- a type-system definition,
an unterminated string, a stray token, a document over the size or nesting limits --
raises GraphQLSyntaxError. Callers treat an error as "not a GraphQL document": the leg
skips the capture with the reason, and the gate keeps the send MUTATING (fail closed).

`query_only_body()` is the gate's one question: does a POST body hold GraphQL that can
only read? True only when the body is a GraphQL request object (or a non-empty batched
array of them) whose document parses, holds only `query` operations (no `mutation`, no
`subscription` anywhere in it), names a query operation when it names one at all (and
names one when it holds several), carries no persisted-query reference, and has no key
that could select a stored document instead of the text sent. A raw
`application/graphql` body is the document itself.

Relay global ids: `decode_relay_id` reads base64 `Type:id` (standard or URL-safe
alphabet, padded or not) and `encode_relay_id` writes a swapped id back in the same
style.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlsplit

MAX_DOCUMENT_CHARS = 100_000
MAX_DEPTH = 48
MAX_TOKENS = 20_000
MAX_BATCH = 20
OPERATION_TYPES = ("query", "mutation", "subscription")
# Request keys a GraphQL server may read besides the document text. Any other key
# (documentId, queryId, id, doc_id ...) can select a stored document: not a read.
REQUEST_KEYS = frozenset({"query", "variables", "operationName", "extensions"})
# URL parameters that carry a GraphQL request on a GET (or that a server may merge
# into a POST): a POST naming any of them is never classified as a read.
URL_REQUEST_KEYS = frozenset({"query", "variables", "operationName", "extensions",
                              "documentId", "queryId", "doc_id", "persistedQuery"})


class GraphQLSyntaxError(ValueError):
    """The text is not an executable GraphQL document this parser accepts."""


# --- AST --------------------------------------------------------------------------

@dataclass
class Variable:
    name: str


@dataclass
class EnumValue:
    name: str


@dataclass
class ListValue:
    values: list


@dataclass
class ObjectValue:
    fields: list          # [(name, value)]


@dataclass
class TypeRef:
    name: str = ""        # named type, "" for a list
    of: "TypeRef | None" = None
    non_null: bool = False

    def base(self) -> str:
        return self.name if self.of is None else self.of.base()


@dataclass
class Directive:
    name: str
    arguments: list = field(default_factory=list)    # [(name, value)]


@dataclass
class Field:
    name: str
    alias: str | None = None
    arguments: list = field(default_factory=list)    # [(name, value)]
    directives: list = field(default_factory=list)
    selections: list | None = None

    @property
    def response_key(self) -> str:
        return self.alias or self.name


@dataclass
class FragmentSpread:
    name: str
    directives: list = field(default_factory=list)


@dataclass
class InlineFragment:
    type_condition: str | None
    directives: list = field(default_factory=list)
    selections: list = field(default_factory=list)


@dataclass
class VariableDefinition:
    name: str
    type: TypeRef
    default: object = None
    has_default: bool = False
    directives: list = field(default_factory=list)


@dataclass
class Operation:
    type: str                                       # query | mutation | subscription
    name: str | None = None
    variables: list = field(default_factory=list)   # [VariableDefinition]
    directives: list = field(default_factory=list)
    selections: list = field(default_factory=list)
    shorthand: bool = False

    def fields(self) -> list:
        """The operation's top-level fields (fragments are not expanded)."""
        return [s for s in self.selections if isinstance(s, Field)]

    def variable(self, name: str) -> "VariableDefinition | None":
        return next((v for v in self.variables if v.name == name), None)


@dataclass
class Fragment:
    name: str
    type_condition: str
    directives: list = field(default_factory=list)
    selections: list = field(default_factory=list)


@dataclass
class Document:
    operations: list = field(default_factory=list)
    fragments: list = field(default_factory=list)

    def operation(self, name: str | None) -> "Operation | None":
        """The operation a request selects: by name, or the only one."""
        if name:
            return next((o for o in self.operations if o.name == name), None)
        return self.operations[0] if len(self.operations) == 1 else None


# --- lexer ------------------------------------------------------------------------

_PUNCT = set("!$&():=@[]{}|")
_NAME = re.compile(r"[_A-Za-z][_0-9A-Za-z]*")
_NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?")
_ESCAPES = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r",
            "t": "\t"}


def _block_string_value(raw: str) -> str:
    lines = re.split(r"\r\n|\n|\r", raw.replace('\\"""', '"""'))
    indent = None
    for line in lines[1:]:
        stripped = line.lstrip(" \t")
        if stripped:
            n = len(line) - len(stripped)
            indent = n if indent is None else min(indent, n)
    if indent:
        lines = [lines[0]] + [ln[indent:] for ln in lines[1:]]
    while lines and not lines[0].strip(" \t"):
        lines.pop(0)
    while lines and not lines[-1].strip(" \t"):
        lines.pop()
    return "\n".join(lines)


def _tokens(text: str) -> list:
    """[(kind, value)] with kind one of punct, spread, name, int, float, string."""
    if not isinstance(text, str):
        raise GraphQLSyntaxError("the document is not text")
    if len(text) > MAX_DOCUMENT_CHARS:
        raise GraphQLSyntaxError("the document is over the size limit")
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c in " \t\r\n,﻿":
            i += 1
            continue
        if c == "#":
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        if c in _PUNCT:
            out.append(("punct", c))
            i += 1
        elif text.startswith("...", i):
            out.append(("spread", "..."))
            i += 3
        elif text.startswith('"""', i):
            end = i + 3
            while True:
                end = text.find('"""', end)
                if end < 0:
                    raise GraphQLSyntaxError("unterminated block string")
                if text[end - 1] == "\\":
                    end += 3
                    continue
                break
            out.append(("string", _block_string_value(text[i + 3:end])))
            i = end + 3
        elif c == '"':
            i += 1
            buf = []
            while True:
                if i >= n or text[i] in "\r\n":
                    raise GraphQLSyntaxError("unterminated string")
                ch = text[i]
                if ch == '"':
                    i += 1
                    break
                if ch == "\\":
                    esc = text[i + 1:i + 2]
                    if esc in _ESCAPES:
                        buf.append(_ESCAPES[esc])
                        i += 2
                    elif esc == "u" and re.fullmatch(r"[0-9A-Fa-f]{4}", text[i + 2:i + 6]):
                        buf.append(chr(int(text[i + 2:i + 6], 16)))
                        i += 6
                    else:
                        raise GraphQLSyntaxError("bad escape in a string")
                    continue
                if ord(ch) < 0x20 and ch != "\t":
                    raise GraphQLSyntaxError("control character in a string")
                buf.append(ch)
                i += 1
            out.append(("string", "".join(buf)))
        elif c == "-" or c.isdigit():
            m = _NUMBER.match(text, i)
            if not m:
                raise GraphQLSyntaxError("bad number")
            end = m.end()
            if end < n and (text[end] == "." or _NAME.match(text, end)):
                raise GraphQLSyntaxError("bad number")
            out.append(("float" if m.group(1) or m.group(2) else "int", m.group(0)))
            i = end
        else:
            m = _NAME.match(text, i)
            if not m:
                raise GraphQLSyntaxError(f"unexpected character {c!r}")
            out.append(("name", m.group(0)))
            i = m.end()
        if len(out) > MAX_TOKENS:
            raise GraphQLSyntaxError("the document has too many tokens")
    return out


# --- parser -----------------------------------------------------------------------

class _Parser:
    def __init__(self, text: str):
        self.toks = _tokens(text)
        self.i = 0
        self.depth = 0

    def peek(self, kind=None, value=None, offset=0):
        j = self.i + offset
        if j >= len(self.toks):
            return False
        k, v = self.toks[j]
        return (kind is None or k == kind) and (value is None or v == value)

    def take(self, kind, value=None):
        if not self.peek(kind, value):
            got = self.toks[self.i] if self.i < len(self.toks) else ("end", "")
            raise GraphQLSyntaxError(f"expected {value or kind}, got {got[1] or got[0]!r}")
        tok = self.toks[self.i]
        self.i += 1
        return tok[1]

    def name(self) -> str:
        return self.take("name")

    def nest(self):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise GraphQLSyntaxError("the document nests too deeply")

    def document(self) -> Document:
        doc = Document()
        if not self.toks:
            raise GraphQLSyntaxError("empty document")
        while self.i < len(self.toks):
            if self.peek("punct", "{"):
                doc.operations.append(Operation("query", selections=self.selection_set(),
                                                shorthand=True))
            elif self.peek("name", "fragment"):
                doc.fragments.append(self.fragment())
            elif self.peek("name") and self.toks[self.i][1] in OPERATION_TYPES:
                doc.operations.append(self.operation())
            else:
                raise GraphQLSyntaxError("not an executable definition (operation or fragment)")
        if not doc.operations:
            raise GraphQLSyntaxError("the document holds no operation")
        names = [o.name for o in doc.operations]
        if len(doc.operations) > 1 and (None in names or len(set(names)) != len(names)):
            raise GraphQLSyntaxError("several operations must each have a unique name")
        if len({f.name for f in doc.fragments}) != len(doc.fragments):
            raise GraphQLSyntaxError("duplicate fragment name")
        return doc

    def operation(self) -> Operation:
        op = Operation(self.name())
        if self.peek("name"):
            op.name = self.name()
        if self.peek("punct", "("):
            self.take("punct", "(")
            while not self.peek("punct", ")"):
                op.variables.append(self.variable_definition())
            self.take("punct", ")")
            if not op.variables:
                raise GraphQLSyntaxError("empty variable definitions")
        op.directives = self.directives(const=False)
        op.selections = self.selection_set()
        return op

    def variable_definition(self) -> VariableDefinition:
        self.take("punct", "$")
        vd = VariableDefinition(self.name(), TypeRef())
        self.take("punct", ":")
        vd.type = self.type_ref()
        if self.peek("punct", "="):
            self.take("punct", "=")
            vd.default, vd.has_default = self.value(const=True), True
        vd.directives = self.directives(const=True)
        return vd

    def type_ref(self) -> TypeRef:
        self.nest()
        if self.peek("punct", "["):
            self.take("punct", "[")
            ref = TypeRef(of=self.type_ref())
            self.take("punct", "]")
        else:
            ref = TypeRef(name=self.name())
        if self.peek("punct", "!"):
            self.take("punct", "!")
            ref.non_null = True
        self.depth -= 1
        return ref

    def directives(self, const: bool) -> list:
        out = []
        while self.peek("punct", "@"):
            self.take("punct", "@")
            out.append(Directive(self.name(), self.arguments(const)))
        return out

    def arguments(self, const: bool) -> list:
        if not self.peek("punct", "("):
            return []
        self.take("punct", "(")
        out = []
        while not self.peek("punct", ")"):
            name = self.name()
            self.take("punct", ":")
            out.append((name, self.value(const)))
        self.take("punct", ")")
        if not out:
            raise GraphQLSyntaxError("empty argument list")
        return out

    def selection_set(self) -> list:
        self.nest()
        self.take("punct", "{")
        out: list = []
        while not self.peek("punct", "}"):
            if self.peek("spread"):
                self.take("spread")
                if self.peek("name") and not self.peek("name", "on"):
                    out.append(FragmentSpread(self.name(), self.directives(const=False)))
                else:
                    cond = None
                    if self.peek("name", "on"):
                        self.take("name", "on")
                        cond = self.name()
                    dirs = self.directives(const=False)
                    out.append(InlineFragment(cond, dirs, self.selection_set()))
            else:
                out.append(self.field())
        self.take("punct", "}")
        if not out:
            raise GraphQLSyntaxError("empty selection set")
        self.depth -= 1
        return out

    def field(self) -> Field:
        first = self.name()
        f = Field(first)
        if self.peek("punct", ":"):
            self.take("punct", ":")
            f.alias, f.name = first, self.name()
        f.arguments = self.arguments(const=False)
        f.directives = self.directives(const=False)
        if self.peek("punct", "{"):
            f.selections = self.selection_set()
        return f

    def fragment(self) -> Fragment:
        self.take("name", "fragment")
        name = self.name()
        if name == "on":
            raise GraphQLSyntaxError("a fragment cannot be named 'on'")
        self.take("name", "on")
        cond = self.name()
        dirs = self.directives(const=False)
        return Fragment(name, cond, dirs, self.selection_set())

    def value(self, const: bool):
        self.nest()
        try:
            if self.peek("punct", "$"):
                if const:
                    raise GraphQLSyntaxError("a variable in a constant value")
                self.take("punct", "$")
                return Variable(self.name())
            if self.peek("int"):
                return int(self.take("int"))
            if self.peek("float"):
                return float(self.take("float"))
            if self.peek("string"):
                return self.take("string")
            if self.peek("punct", "["):
                self.take("punct", "[")
                items = []
                while not self.peek("punct", "]"):
                    items.append(self.value(const))
                self.take("punct", "]")
                return ListValue(items)
            if self.peek("punct", "{"):
                self.take("punct", "{")
                fields = []
                while not self.peek("punct", "}"):
                    name = self.name()
                    self.take("punct", ":")
                    fields.append((name, self.value(const)))
                self.take("punct", "}")
                return ObjectValue(fields)
            word = self.name()
            if word == "true":
                return True
            if word == "false":
                return False
            if word == "null":
                return None
            return EnumValue(word)
        finally:
            self.depth -= 1


def parse(text: str) -> Document:
    """Parse an executable GraphQL document; GraphQLSyntaxError when it is not one."""
    return _Parser(text).document()


# --- printer ----------------------------------------------------------------------

def print_value(value) -> str:
    if isinstance(value, Variable):
        return "$" + value.name
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, EnumValue):
        return value.name
    if isinstance(value, ListValue):
        return "[" + ", ".join(print_value(v) for v in value.values) + "]"
    if isinstance(value, ObjectValue):
        return "{" + ", ".join(f"{k}: {print_value(v)}" for k, v in value.fields) + "}"
    raise TypeError(f"not a GraphQL value: {type(value).__name__}")


def _print_type(ref: TypeRef) -> str:
    inner = f"[{_print_type(ref.of)}]" if ref.of is not None else ref.name
    return inner + ("!" if ref.non_null else "")


def _print_args(args) -> str:
    return "(" + ", ".join(f"{k}: {print_value(v)}" for k, v in args) + ")" if args else ""


def _print_directives(dirs) -> str:
    return "".join(f" @{d.name}{_print_args(d.arguments)}" for d in dirs)


def _print_selections(sels) -> str:
    parts = []
    for s in sels:
        if isinstance(s, Field):
            text = (f"{s.alias}: " if s.alias else "") + s.name + _print_args(s.arguments)
            text += _print_directives(s.directives)
            if s.selections:
                text += " " + _print_selections(s.selections)
        elif isinstance(s, FragmentSpread):
            text = "..." + s.name + _print_directives(s.directives)
        else:
            text = "..." + (f" on {s.type_condition}" if s.type_condition else "")
            text += _print_directives(s.directives) + " " + _print_selections(s.selections)
        parts.append(text)
    return "{ " + " ".join(parts) + " }"


def print_operation(op: Operation) -> str:
    head = op.type + (f" {op.name}" if op.name else "")
    if op.variables:
        defs = []
        for v in op.variables:
            d = f"${v.name}: {_print_type(v.type)}"
            if v.has_default:
                d += " = " + print_value(v.default)
            defs.append(d + _print_directives(v.directives))
        head += "(" + ", ".join(defs) + ")"
    return head + _print_directives(op.directives) + " " + _print_selections(op.selections)


def print_document(doc: Document) -> str:
    parts = [print_operation(o) for o in doc.operations]
    for f in doc.fragments:
        parts.append(f"fragment {f.name} on {f.type_condition}{_print_directives(f.directives)} "
                     + _print_selections(f.selections))
    return "\n".join(parts)


# --- the gate's question: may this POST body only read? ---------------------------

def document_is_query_only(text: str, operation_name=None) -> tuple[bool, str]:
    """(True, why) when `text` parses and every operation in it is a `query`, and the
    operation the request selects is a query; (False, why) otherwise."""
    try:
        doc = parse(text)
    except GraphQLSyntaxError as exc:
        return False, f"the document does not parse ({exc})"
    kinds = sorted({o.type for o in doc.operations} - {"query"})
    if kinds:
        return False, f"the document holds a {kinds[0]} operation"
    if operation_name is not None:
        if not isinstance(operation_name, str) or not operation_name:
            return False, "operationName is not a name"
        if doc.operation(operation_name) is None:
            return False, "operationName names no query operation in the document"
    elif len(doc.operations) != 1:
        return False, "several operations and no operationName"
    return True, "every operation is a query"


def _request_object_is_query_only(obj) -> tuple[bool, str]:
    if not isinstance(obj, dict):
        return False, "a batched entry is not a JSON object"
    extra = sorted(set(obj) - REQUEST_KEYS)
    if extra:
        return False, f"the request carries {extra[0]!r}, which may select a stored document"
    query = obj.get("query")
    if not isinstance(query, str) or not query.strip():
        return False, "the request carries no document text"
    ext = obj.get("extensions")
    if ext is not None and (not isinstance(ext, dict) or "persistedQuery" in ext):
        return False, "the request carries a persisted-query reference"
    variables = obj.get("variables")
    if variables is not None and not isinstance(variables, dict):
        return False, "variables is not a JSON object"
    return document_is_query_only(query, obj.get("operationName"))


def query_only_body(body, url: str = "") -> tuple[bool, str]:
    """(True, why) only when a POST `body` (and `url`) can carry nothing but GraphQL
    query operations; every other shape is (False, why). See the module docstring."""
    if not isinstance(body, str) or not body.strip():
        return False, "no body"
    named = sorted({k for k, _v in parse_qsl(urlsplit(url or "").query, keep_blank_values=True)}
                   & URL_REQUEST_KEYS)
    if named:
        return False, f"the URL carries the GraphQL parameter {named[0]!r}"
    try:
        doc = json.loads(body)
    except (TypeError, ValueError):
        # A raw application/graphql body is the document itself.
        return document_is_query_only(body)
    if isinstance(doc, list):
        if not doc or len(doc) > MAX_BATCH:
            return False, "an empty or oversized batched array"
        for entry in doc:
            ok, why = _request_object_is_query_only(entry)
            if not ok:
                return False, "a batched entry: " + why
        return True, f"every operation of {len(doc)} batched request(s) is a query"
    if isinstance(doc, dict):
        return _request_object_is_query_only(doc)
    return False, "the body is JSON but not a GraphQL request object"


# --- relay global ids -------------------------------------------------------------

_RELAY_TYPE = re.compile(r"^[A-Z][A-Za-z0-9_]{0,63}$")
_B64 = re.compile(r"^[A-Za-z0-9+/_-]{4,256}={0,2}$")


def decode_relay_id(value) -> tuple[str, str, str] | None:
    """(type, raw id, style) for a base64 `Type:id` relay node id, else None. `style`
    records the alphabet and padding so a swapped id is re-encoded the same way."""
    if not isinstance(value, str) or not _B64.match(value):
        return None
    urlsafe = "-" in value or "_" in value
    padded = value.endswith("=")
    raw = value + "=" * (-len(value) % 4)
    try:
        text = (base64.urlsafe_b64decode(raw) if urlsafe else base64.b64decode(raw, validate=True)
                ).decode("ascii")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    kind, sep, inner = text.partition(":")
    if not sep or not _RELAY_TYPE.match(kind) or not inner or not inner.isprintable():
        return None
    style = ("urlsafe" if urlsafe else "std") + ("" if padded or len(value) % 4 == 0
                                                  else "-nopad")
    return kind, inner, style


def encode_relay_id(kind: str, inner: str, style: str = "std") -> str:
    raw = f"{kind}:{inner}".encode("ascii")
    text = (base64.urlsafe_b64encode(raw) if style.startswith("urlsafe")
            else base64.b64encode(raw)).decode("ascii")
    return text.rstrip("=") if style.endswith("-nopad") else text


# --- captured requests ------------------------------------------------------------

@dataclass
class GraphQLRequest:
    """One captured GraphQL request: how it was sent and what it carries."""
    transport: str                    # "json" | "raw" | "get"
    query: str
    variables: dict
    operation_name: str | None
    document: Document

    def operation(self) -> "Operation | None":
        return self.document.operation(self.operation_name)


def parse_request(method: str, url: str, body, content_type: str = "") -> tuple:
    """(GraphQLRequest, "") for a captured single GraphQL request, else (None, why).
    POST JSON {query, variables, operationName}, POST application/graphql, or GET
    ?query=. A batched array or a persisted-query reference is not replayed."""
    method = (method or "GET").upper()
    if method == "GET":
        pairs = dict(parse_qsl(urlsplit(url or "").query, keep_blank_values=True))
        query = pairs.get("query")
        if not query:
            return None, "the GET carries no ?query= document"
        try:
            variables = json.loads(pairs["variables"]) if pairs.get("variables") else {}
        except ValueError:
            return None, "the GET's variables parameter is not JSON"
        if "extensions" in pairs and "persistedQuery" in pairs.get("extensions", ""):
            return None, "a persisted-query reference is not replayed"
        transport, opname = "get", pairs.get("operationName") or None
    elif method == "POST":
        if not isinstance(body, str) or not body.strip():
            return None, "the POST has no body"
        try:
            obj = json.loads(body)
        except ValueError:
            obj = None
        if obj is None and "json" in (content_type or "").lower():
            return None, "the JSON body does not parse"
        if isinstance(obj, list):
            return None, "a batched array capture is not replayed (one request at a time)"
        if isinstance(obj, dict):
            if set(obj) - REQUEST_KEYS:
                return None, "the request carries keys beyond query/variables/operationName"
            if isinstance(obj.get("extensions"), dict) and "persistedQuery" in obj["extensions"]:
                return None, "a persisted-query reference is not replayed"
            query, variables = obj.get("query"), obj.get("variables") or {}
            transport, opname = "json", obj.get("operationName") or None
        elif obj is None:
            query, variables, transport, opname = body, {}, "raw", None
        else:
            return None, "the body is JSON but not a GraphQL request object"
    else:
        return None, f"a {method} is not a GraphQL request this leg replays"
    if not isinstance(query, str) or not query.strip():
        return None, "the request carries no document text"
    if not isinstance(variables, dict):
        return None, "variables is not a JSON object"
    try:
        doc = parse(query)
    except GraphQLSyntaxError as exc:
        return None, f"the document does not parse ({exc})"
    req = GraphQLRequest(transport, query, variables, opname, doc)
    if req.operation() is None:
        return None, "the request selects no single operation"
    return req, ""
