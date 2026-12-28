"""Requests to hosted databases and file stores, and how to read what they answer. Pure.

Every request here is a GET or a HEAD. `read_rows` reduces an answer to `Rows`: what kind of
answer it is and at most two rows, held only while the caller judges them.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from urllib.parse import quote, unquote, urlsplit
from xml.etree import ElementTree

from harness.public_backend_settings import (
    AZURE, FIREBASE_STORAGE, FIRESTORE, GCS, REALTIME, S3, SUPABASE, Project, decoded_segments)

ROWS, EMPTY, REFUSED, ABSENT, QUOTA, UNREADABLE = "rows", "empty", "refused", "absent", "quota", "unreadable"
MAX_ROWS = 2
_MAX_BODY = 2_000_000
# What the providers say when an allowance is spent, whatever the status.
_QUOTA = re.compile(r"quota|rate limit|too many requests|RESOURCE_EXHAUSTED|SlowDown|ServerBusy|exceed_", re.I)


@dataclass
class Rows:
    kind: str
    # (id as the address or the row names it, {field: value}); never more than MAX_ROWS.
    rows: list[tuple[str, dict]] = field(default_factory=list)
    count: int = 0

    @property
    def names(self) -> list[str]:
        """Field names of the rows, sorted; a name that is itself data (an id, an address
        used as a key) is not one."""
        found = {str(k) for _, row in self.rows for k in row}
        return sorted(n for n in found if re.fullmatch(r"[A-Za-z_][A-Za-z_-]{0,40}\d{0,2}", n))[:40]


def is_quota(status, body: str) -> bool:
    """A 429, or another refusal that says the allowance is spent."""
    return status == 429 or (isinstance(status, int) and status in (402, 403, 503)
                             and _QUOTA.search((body or "")[:4000]) is not None)


def _refusal(status, body: str) -> str:
    """The kind of an answer that is no 2xx; "" for a 2xx."""
    if is_quota(status, body):
        return QUOTA
    if status in (400, 401, 403):
        return REFUSED
    if status == 404:
        return ABSENT
    return "" if isinstance(status, int) and 200 <= status < 300 else UNREADABLE


def _segment(text: str) -> str:
    return quote(text, safe="")


def note(kind: str, count: int = 0, names=(), marks=()) -> str:
    """The text evidence keeps instead of an answer."""
    return json.dumps({"answer": kind, "rows": count, "fields": list(names),
                       **({"own_value_hashes": list(marks)} if marks else {}),
                       "note": "the answer itself was not stored"}, sort_keys=True)


# -- databases -------------------------------------------------------------------------

def row_url(project: Project, name: str, row_id: str = "", id_field: str = "id") -> str:
    """Where one row is asked for: the run's own (`row_id`), or any one of the table."""
    if project.kind == SUPABASE:
        only = f"{_segment(id_field)}=eq.{_segment(row_id)}&" if row_id else ""
        return f"{project.origin}/rest/v1/{_segment(name)}?{only}select=*&limit=1"
    if project.kind == FIRESTORE:
        base = f"{project.origin}/{'/'.join(map(_segment, project.prefix))}/databases/(default)/documents/{_segment(name)}"
        return f"{base}/{_segment(row_id)}" if row_id else f"{base}?pageSize=1"
    if row_id:
        return f"{project.origin}/{quote(name, safe='/')}/{_segment(row_id)}.json"
    return f"{project.origin}/{quote(name, safe='/')}.json?orderBy=%22%24key%22&limitToFirst=1"


def shallow_url(project: Project, name: str, row_id: str = "") -> str:
    """Realtime Database: the names below a path, without their values."""
    path = quote(name, safe="/") + (f"/{_segment(row_id)}" if row_id else "")
    return f"{project.origin}/{path}.json?shallow=true"


def _firestore_value(value):
    """One typed Firestore value as a plain one."""
    if not isinstance(value, dict) or len(value) != 1:
        return None
    (kind, inner), = value.items()
    if kind == "mapValue":
        return {k: _firestore_value(v) for k, v in ((inner or {}).get("fields") or {}).items()}
    if kind == "arrayValue":
        return [_firestore_value(v) for v in ((inner or {}).get("values") or [])]
    return inner if kind in ("stringValue", "integerValue", "doubleValue", "booleanValue", "timestampValue") else None


def _firestore_row(document) -> tuple[str, dict] | None:
    if not isinstance(document, dict) or "/documents/" not in str(document.get("name", "")):
        return None
    fields = document.get("fields") or {}
    if not isinstance(fields, dict):
        return None
    return str(document["name"]).rsplit("/", 1)[-1], {k: _firestore_value(v) for k, v in fields.items()}


def _supabase_rows(doc, _row_id: str) -> list | None:
    if not isinstance(doc, list) or not all(isinstance(row, dict) for row in doc[:MAX_ROWS]):
        return None
    return [("", row) for row in doc[:MAX_ROWS]]


def _firestore_rows(doc, row_id: str) -> list | None:
    if not isinstance(doc, dict) or "error" in doc:
        return None
    if row_id:
        one = _firestore_row(doc)
        return [one] if one is not None else None
    listed = doc.get("documents", [])
    if not isinstance(listed, list) or set(doc) - {"documents", "nextPageToken"}:
        return None
    return [row for row in map(_firestore_row, listed[:MAX_ROWS]) if row is not None]


def _realtime_rows(doc, row_id: str) -> list | None:
    if doc is None:
        return []
    if isinstance(doc, dict) and set(doc) == {"error"}:
        return None
    if row_id:
        return [(row_id, doc)] if isinstance(doc, dict) else [(row_id, {"value": doc})]
    pairs = list(enumerate(doc)) if isinstance(doc, list) else list(doc.items()) if isinstance(doc, dict) else []
    return [(str(k), v if isinstance(v, dict) else {"value": v}) for k, v in pairs if v is not None][:MAX_ROWS]


_READERS = {SUPABASE: _supabase_rows, FIRESTORE: _firestore_rows, REALTIME: _realtime_rows}


def read_rows(project: Project, status, body: str, row_id: str = "") -> Rows:
    """What a database answered. A 2xx that is not the service's own form is UNREADABLE, so
    an error text with a 200 is never taken for a row."""
    if refused := _refusal(status, body):
        return Rows(refused)
    try:
        rows = _READERS[project.kind](json.loads((body or "")[:_MAX_BODY]), row_id)
    except (ValueError, RecursionError):
        rows = None
    if rows is None:
        return Rows(UNREADABLE)
    return Rows(ROWS, rows, len(rows)) if rows else Rows(EMPTY)


def read_names(status, body: str) -> Rows:
    """A shallow Realtime Database answer: how many names, and none of them (a name below a
    path is often somebody's user id)."""
    if refused := _refusal(status, body):
        return Rows(refused)
    try:
        doc = json.loads((body or "")[:_MAX_BODY])
    except (ValueError, RecursionError):
        return Rows(UNREADABLE)
    if doc is None:
        return Rows(EMPTY)
    if isinstance(doc, dict) and set(doc) == {"error"} and isinstance(doc["error"], str):
        return Rows(REFUSED)
    return Rows(ROWS, count=len(doc) if isinstance(doc, (dict, list)) else 1)


# -- file stores -----------------------------------------------------------------------

def object_url(project: Project, key: str) -> str:
    if project.kind == FIREBASE_STORAGE:
        return f"{project.origin}/{'/'.join(map(_segment, project.prefix))}/o/{_segment(key)}?alt=media"
    prefix = "".join(f"/{_segment(p)}" for p in project.prefix)
    return f"{project.origin}{prefix}/{quote(key, safe='/')}"


def listing_url(project: Project, key: str = "") -> str:
    """The smallest page of a bucket's listing, narrowed to one known name when given."""
    prefix = "".join(f"/{_segment(p)}" for p in project.prefix)
    if project.kind == FIREBASE_STORAGE:
        return f"{project.origin}{prefix}/o?maxResults=1" + (f"&prefix={_segment(key)}" if key else "")
    if project.kind == AZURE:
        return (f"{project.origin}{prefix}?restype=container&comp=list&maxresults=1"
                + (f"&prefix={_segment(key)}" if key else ""))
    return f"{project.origin}{prefix or ''}/?list-type=2&max-keys=1" + (f"&prefix={_segment(key)}" if key else "")


def object_key(project: Project, url: str) -> str:
    """The object an address inside a bucket names; "" for the bucket itself."""
    rest = (decoded_segments(urlsplit(url).path) or [])[len(project.prefix):]
    if project.kind == FIREBASE_STORAGE:
        rest = rest[1:] if rest[:1] == ["o"] else []
    return "/".join(rest)


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def read_listing(project: Project, status, body: str) -> tuple[str, list[dict]]:
    """(kind, the listed objects as {"key", "etag"}, at most MAX_ROWS)."""
    if refused := _refusal(status, body):
        return refused, []
    text = (body or "")[:_MAX_BODY]
    if project.kind == FIREBASE_STORAGE:
        try:
            doc = json.loads(text)
        except (ValueError, RecursionError):
            return UNREADABLE, []
        items = doc.get("items") if isinstance(doc, dict) and "error" not in doc else None
        if not isinstance(items, list):
            return UNREADABLE, []
        found = [{"key": str(i.get("name", "")), "etag": ""} for i in items[:MAX_ROWS] if isinstance(i, dict)]
        return (ROWS if found else EMPTY), found
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        return UNREADABLE, []
    try:
        root = ElementTree.fromstring(text.lstrip("\ufeff"))
    except (ElementTree.ParseError, ValueError):
        return UNREADABLE, []
    if _local(root.tag) not in ("ListBucketResult", "EnumerationResults"):
        return UNREADABLE, []
    found = []
    for node in root.iter():
        if _local(node.tag) in ("Contents", "Blob") and len(found) < MAX_ROWS:
            parts = {_local(n.tag).lower(): (n.text or "").strip() for n in node.iter()}
            found.append({"key": parts.get("key") or parts.get("name") or "", "etag": plain_etag(parts.get("etag", ""))})
    return (ROWS if found else EMPTY), found


def plain_etag(value: str) -> str:
    return unquote((value or "").strip()).removeprefix("W/").strip('"').lower()


__all__ = ["ABSENT", "EMPTY", "GCS", "QUOTA", "REFUSED", "ROWS", "Rows", "S3", "UNREADABLE", "is_quota",
           "listing_url", "note", "object_key", "object_url", "plain_etag", "read_listing", "read_names", "read_rows",
           "row_url", "shallow_url"]
