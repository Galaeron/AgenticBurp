"""The request edits an iterative agent's mutate action makes beyond changing one
top-level param: swapping an id-like path segment, and setting a typed value at a
JSON path. Pure functions over URLs and bodies; they send nothing."""
from __future__ import annotations

import json
import re
from urllib.parse import urlsplit, urlunsplit

_VALUE_EXCERPT_CHARS = 60       # payload value shown per attempt line


def _excerpt(text: object, limit: int = _VALUE_EXCERPT_CHARS) -> str:
    """One-line, whitespace-collapsed excerpt of at most `limit` characters."""
    flat = re.sub(r"\s+", " ", str(text)).strip()
    return flat if len(flat) <= limit else flat[: limit - 3] + "..."


# A path segment that is an OBJECT IDENTIFIER an IDOR swaps: all-digits
# (/tickets/1) or a long hex/uuid (/tickets/a1b2c3d4-...). Mirrors the
# cross-identity gate's notion of an object id, so the agent can ENUMERATE a
# path id (the case a query/body mutation can never reach) -- the gap that made
# every path-based IDOR probe return "no mutable parameters".
_PATH_ID_SEG = re.compile(r'^(\d+|[0-9a-fA-F]{8,}|[0-9a-fA-F]{8}-[0-9a-fA-F-]{4,})$')


def _path_id_values(url: str) -> list[str]:
    """The id-like path segments of `url`, in order -- what the agent may swap."""
    segs = [s for s in urlsplit(url).path.split("/") if s]
    return [s for s in segs if _PATH_ID_SEG.match(s)]


def _mutate_path_segment(url: str, old_value: str, new_value: str) -> str | None:
    """Replace the first path segment equal to `old_value` with `new_value`.
    Returns the new URL, or None if no such segment (so the caller can tell the
    model its target id wasn't on the path)."""
    parts = urlsplit(url)
    segs = parts.path.split("/")
    for i, s in enumerate(segs):
        if s == old_value:
            segs[i] = new_value
            return urlunsplit((parts.scheme, parts.netloc, "/".join(segs), parts.query, parts.fragment))
    return None


def _mutate_path_at_captured(url: str, captured_url: str, old_value: str, new_value: str) -> str | None:
    """Mutations persist across steps, so after /tickets/1 -> /tickets/2 the
    captured id "1" is no longer on the current path. Swap it by its CAPTURED
    position instead, so a model that keeps naming the captured id keeps
    enumerating it. None when the captured path lacks it or its shape changed."""
    cur, cap = urlsplit(url), urlsplit(captured_url)
    cur_segs, cap_segs = cur.path.split("/"), cap.path.split("/")
    if len(cur_segs) != len(cap_segs) or old_value not in cap_segs:
        return None
    cur_segs[cap_segs.index(old_value)] = new_value
    return urlunsplit((cur.scheme, cur.netloc, "/".join(cur_segs), cur.query, cur.fragment))


# A mutate value: a string anywhere, or (JSON request bodies only) a JSON-typed
# value whose type is preserved when the body is serialised.
_JSON_TYPES = (str, int, float, bool, type(None), dict, list)


def _json_type(value: object) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    names: dict[type, str] = {str: "string", dict: "object", list: "array"}
    return names.get(type(value), type(value).__name__)


def _value_text(value: object) -> str:
    """A mutate value as text: a string as itself, a typed value as its JSON."""
    return value if isinstance(value, str) else json.dumps(value)


def _valid_json_value(value: object) -> bool:
    try:
        json.dumps(value, allow_nan=False)
    except (TypeError, ValueError):
        return False
    return isinstance(value, _JSON_TYPES)


def _set_json_path(body: str, path: str, value: object) -> tuple[str | None, str | None]:
    """Set `path` (dot-separated keys / list indexes, e.g. items.0.qty) in the
    JSON `body` to `value`, creating missing object keys. A list index may be
    at most the list's length (equal appends). Returns (new_body, None) or
    (None, reason)."""
    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        return None, "location 'json' requires a JSON request body"
    segs = path.split(".")
    if any(s == "" for s in segs):
        return None, f"json path {_excerpt(path)!r} has an empty segment"
    node = data
    for i, seg in enumerate(segs):
        last = i == len(segs) - 1
        where = ".".join(segs[:i]) or "<root>"
        if isinstance(node, dict):
            if last:
                node[seg] = value
            else:
                node = node.setdefault(seg, {})
        elif isinstance(node, list):
            if not seg.isdigit():
                return None, f"json path segment {seg!r} must be a list index at {where!r}"
            idx = int(seg)
            if idx > len(node):
                return None, (f"json path index {idx} out of range at {where!r} "
                              f"(array length {len(node)})")
            if idx == len(node):
                node.append(value if last else {})
            elif last:
                node[idx] = value
            if not last:
                node = node[idx]
        else:
            return None, f"json path cannot index into a {_json_type(node)} at {where!r}"
    return json.dumps(data), None
