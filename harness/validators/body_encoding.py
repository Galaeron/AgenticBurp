"""One encoder for a request body's field tree: JSON, urlencoded form and multipart.

A write check parses the captured body into a field tree (a dict of strings, numbers,
booleans, nulls, lists and dicts) and re-encodes it with tampered values. This module
turns such a tree into the body text and Content-Type of each of the three encodings
a web framework binds, and says when an encoding cannot carry the tree faithfully:

  json       always, for a tree that json.dumps accepts;
  form       bracket notation for nesting (``a[b]=1``) and for arrays of scalars
             (``a[]=1&a[]=2``); a null, a boolean (true, 1 or on?), an empty object or
             array, an array of objects or arrays and a key that holds brackets have
             no single form spelling, so a tree holding one is not sent as form;
  multipart  the same names and texts as form, one text part per pair, under a fresh
             random boundary that occurs in no part (no file parts).

A number is sent as its decimal text. Whether the server binds it back as the number
is what the encoding-parity control checks (encoding_parity.py), never assumed here.

`encode` never refuses (a lossy scalar is rendered with ``str``, as urlencode does, so
the checks that encode their own captured body keep their exact bytes); `fidelity`
names what would be lost, and `faithful` combines the two. Nothing here sends a request.
"""
from __future__ import annotations

import json
import math
import secrets
from dataclasses import dataclass
from urllib.parse import parse_qsl, quote_plus

JSON, FORM, MULTIPART = "json", "form", "multipart"
KINDS = (JSON, FORM, MULTIPART)
CONTENT_TYPES = {JSON: "application/json", FORM: "application/x-www-form-urlencoded",
                 MULTIPART: "multipart/form-data"}
LABELS = {JSON: "JSON", FORM: "form", MULTIPART: "multipart"}


@dataclass(frozen=True)
class Encoded:
    kind: str
    body: str
    content_type: str


def kind_of(content_type: str | None, body: str = "") -> str | None:
    """The encoding a Content-Type (or, without one, the body's shape) names."""
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    if ct == "multipart/form-data":
        return MULTIPART
    if ct == "application/x-www-form-urlencoded":
        return FORM
    if ct == "application/json" or ct.endswith("+json"):
        return JSON
    s = (body or "").lstrip()
    if s.startswith("{"):
        return JSON
    return FORM if "=" in s else None


def others(kind: str) -> tuple[str, ...]:
    """The encodings a body captured as `kind` may be retried in, in trial order."""
    return tuple(k for k in KINDS if k != kind)


def _text(value) -> str:
    return value if isinstance(value, str) else str(value)


def _pairs(tree: dict, prefix: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for key, value in tree.items():
        name = f"{prefix}[{key}]" if prefix else str(key)
        if isinstance(value, dict):
            out += _pairs(value, name)
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    out += _pairs(item, name + "[]")
                else:
                    out.append((name + "[]", _text(item)))
        else:
            out.append((name, _text(value)))
    return out


def pairs(tree: dict) -> list[tuple[str, str]]:
    """The (name, text) pairs a form or multipart body carries for `tree`."""
    return _pairs(tree)


def new_boundary(texts: list[str]) -> str:
    """A fresh random multipart boundary that occurs in none of `texts`."""
    while True:
        b = "----agbParity" + secrets.token_hex(12)
        if not any(b in t for t in texts):
            return b


def _quote_name(name: str) -> str:
    return name.replace("\\", "\\\\").replace('"', "%22").replace("\r", "%0D").replace("\n", "%0A")


def encode(tree: dict, kind: str, *, boundary: str | None = None) -> Encoded:
    """The body text and Content-Type of `tree` in `kind`. A flat dict of strings encodes
    as json.dumps / urlencode would; check `fidelity` before choosing a lossy kind."""
    if kind == JSON:
        return Encoded(JSON, json.dumps(tree), CONTENT_TYPES[JSON])
    items = pairs(tree)
    if kind == FORM:
        return Encoded(FORM, "&".join(f"{quote_plus(k)}={quote_plus(v)}" for k, v in items),
                       CONTENT_TYPES[FORM])
    if kind != MULTIPART:
        raise ValueError(f"unknown body encoding {kind!r}")
    b = boundary or new_boundary([t for kv in items for t in kv])
    parts = [f'--{b}\r\nContent-Disposition: form-data; name="{_quote_name(k)}"\r\n\r\n{v}\r\n'
             for k, v in items]
    return Encoded(MULTIPART, "".join(parts) + f"--{b}--\r\n",
                   f"{CONTENT_TYPES[MULTIPART]}; boundary={b}")


def _lost(value, where: str) -> str:
    if value is None:
        return f"{where} is null, which a form cannot spell"
    if isinstance(value, bool):
        return f"{where} is a boolean, which a form spells several ways (true, 1, on)"
    if isinstance(value, float) and not math.isfinite(value):
        return f"{where} is not a finite number"
    if isinstance(value, (int, float, str)):
        return ""
    if isinstance(value, dict):
        if not value:
            return f"{where} is an empty object, which a form cannot spell"
        for k, v in value.items():
            if not isinstance(k, str) or not k or "[" in k or "]" in k:
                return f"the key {k!r} under {where} cannot be told apart from bracket notation"
            why = _lost(v, f"{where}[{k}]")
            if why:
                return why
        return ""
    if isinstance(value, list):
        if not value:
            return f"{where} is an empty array, which a form cannot spell"
        for i, item in enumerate(value):
            if isinstance(item, (dict, list)):
                return f"{where} is an array of objects or arrays, which bracket notation spells ambiguously"
            why = _lost(item, f"{where}[{i}]")
            if why:
                return why
        return ""
    return f"{where} holds a {type(value).__name__}, which no body encoding carries"


def fidelity(tree, kind: str) -> str:
    """Why `tree` cannot be represented faithfully in `kind`, or "" when it can."""
    if not isinstance(tree, dict) or not tree:
        return "the body is not a non-empty object"
    if kind == JSON:
        try:
            json.dumps(tree, allow_nan=False)
        except (TypeError, ValueError) as exc:
            return f"the body is not JSON-serialisable ({type(exc).__name__})"
        return ""
    for k, v in tree.items():
        if not isinstance(k, str) or not k or "[" in k or "]" in k:
            return f"the key {k!r} cannot be told apart from bracket notation"
        why = _lost(v, k)
        if why:
            return why
    return ""


def faithful(tree, kind: str) -> tuple[Encoded | None, str]:
    """(the encoded body, "") when `tree` survives `kind`, else (None, why not)."""
    why = fidelity(tree, kind)
    return (None, why) if why else (encode(tree, kind), "")


def with_content_type(headers: dict, encoded: Encoded) -> dict:
    """`headers` with its Content-Type (any spelling) replaced by the encoding's."""
    out = {k: v for k, v in (headers or {}).items() if k.lower() not in ("content-type", "content-length")}
    out["Content-Type"] = encoded.content_type
    return out


# -- reading a form or multipart body back into a tree (the inverse, for tests and fixtures) --

def _unbracket(name: str) -> list[str]:
    head, _, rest = name.partition("[")
    keys = [head]
    while rest:
        inner, _, rest = rest.partition("]")
        keys.append(inner)
        rest = rest[1:] if rest.startswith("[") else ""
    return keys


def tree_of(items: list[tuple[str, str]]) -> dict:
    """The tree bracket-notation pairs name (``a[b]=1`` -> {"a": {"b": "1"}}, ``a[]=1`` -> a list)."""
    root: dict = {}
    for name, value in items:
        keys = _unbracket(name)
        node = root
        for i, key in enumerate(keys):
            last = i == len(keys) - 1
            nxt = keys[i + 1] if not last else None
            if key == "" and isinstance(node, list):
                if last:
                    node.append(value)
                else:
                    node.append({})
                    node = node[-1]
                continue
            if last:
                node[key] = value
            else:
                node = node.setdefault(key, [] if nxt == "" else {})
    return root


def parse_multipart(body: str, content_type: str) -> list[tuple[str, str]]:
    """The text parts of a multipart body as (name, value) pairs."""
    b = next((p.split("=", 1)[1].strip().strip('"') for p in (content_type or "").split(";")
              if p.strip().lower().startswith("boundary=")), "")
    if not b:
        return []
    out = []
    for chunk in body.split("--" + b)[1:]:
        if chunk.startswith("--"):
            break
        head, _, value = chunk.lstrip("\r\n").partition("\r\n\r\n")
        name = next((seg.split("=", 1)[1].strip().strip('"') for seg in head.split(";")
                     if seg.strip().startswith("name=")), None)
        if name is not None:
            out.append((name, value[:-2] if value.endswith("\r\n") else value))
    return out


def parse(body: str, content_type: str = "") -> tuple[str | None, dict | None]:
    """(kind, tree) of a JSON-object, form or multipart body, or (None, None)."""
    kind = kind_of(content_type, body)
    if kind == JSON:
        try:
            doc = json.loads(body or "")
        except ValueError:
            return None, None
        return (JSON, doc) if isinstance(doc, dict) else (None, None)
    if kind == MULTIPART:
        return MULTIPART, tree_of(parse_multipart(body or "", content_type))
    if kind == FORM:
        return FORM, tree_of(parse_qsl(body or "", keep_blank_values=True))
    return None, None
