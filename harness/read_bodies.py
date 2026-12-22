"""A write body built from an object's observed read representation.

A mass-assignment plan with no captured JSON write body would otherwise be
skipped, and the role crawler's guessed body (`models.GENERIC_JSON_BODY`) stood in for the
real fields on every write it probed. When an update endpoint (PUT/PATCH of one
object) has no captured body, its own GET says which fields the object has.

Only settable fields are sent back. A field is read-only, and never sent, when it is:
- an identifier or reference (`id`, `uuid`, `*Id`, `*_id`);
- a timestamp or version (`createdAt`, `updated_at`, `version`, `etag`, `*Date`);
- server-computed or derived (a count, total, hash, digest, URL/link), or a
  nested object or list (an included association, not a column);
- a credential or secret (a password or its hash, a token, a TOTP seed): writing a
  hash back would set the password to the hash;
- null (no value to restore it to).
A read holding a masked value is not round-trippable: no body is built.

Also the read-shape rules the cross-identity and write-integrity legs share: which
keys are identifiers or server-rewritten (volatile), a response envelope's
single object, and masked values.
"""
from __future__ import annotations

import re

# A value a read MASKS rather than returns ("****", bullet runs, "[REDACTED]"). Sending
# it back in a full-object write would overwrite the real value with the mask, so
# a baseline holding one is not safely round-trippable.
_MASKED_VALUE = re.compile(
    r"\*{3,}|\u2022{3,}|\u25cf{3,}|^\s*[\[<({]?\s*(redacted|masked|hidden|filtered|"
    r"removed|omitted|withheld|censored|sensitive)\s*[\]>)}]?\s*$", re.IGNORECASE)
# Keys the server rewrites on every save (timestamps, versions, etags). Restore
# verification ignores them; every other key must match the baseline.
_VOLATILE_KEY = re.compile(
    r"^(?:(?:created|changed|deleted|last(?:login|seen|access(?:ed)?)?)"
    r"(?:at|on|date|time|timestamp|ts)|last(?:modified|updated|changed)\w*|modified\w*|"
    r"updated\w*|timestamp|ts|version|etag|rev|revision|lockversion|v)$")


def _masked_paths(obj, prefix: str = "") -> list[str]:
    """Paths of string values in `obj` that look masked or redacted."""
    if isinstance(obj, dict):
        return [p for k, v in obj.items() for p in _masked_paths(v, f"{prefix}{k}.")]
    if isinstance(obj, list):
        return [p for i, v in enumerate(obj) for p in _masked_paths(v, f"{prefix}{i}.")]
    return [prefix.rstrip(".")] if isinstance(obj, str) and _MASKED_VALUE.search(obj) else []


# The fixed denylist of fields the write leg never mutates, whatever their
# type: identifiers and foreign keys (`id`, `*Id`, `*_id`, `*ID`, uuids), owner /
# user references, privilege or role fields, and credentials or secrets. Changing
# any of them could move the object to another principal, change who may act on
# it, or lock its owner out -- none of which a restore can be trusted to undo.
_ID_FIELD = re.compile(r"(?:^(?:id|uid|uuid|guid)$|[_\-.](?:id|uid|uuid|guid)$|uuid$)",
                       re.IGNORECASE)
_CAMEL_ID_FIELD = re.compile(r"[a-z0-9](?:Id|ID|Uuid|UUID)$")
# Member names that conventionally WRAP a single returned object in a response
# envelope ({"status": "success", "data": {...}}). Only these are unwrapped, and
# only when every other member is a scalar (status, message, code): a real object
# that merely has one nested sub-object is never mistaken for an envelope.
_ENVELOPE_KEYS = frozenset({"data", "result", "item", "object", "record", "payload",
                            "resource", "entity", "body", "response", "value"})


def _unwrap_envelope(obj):
    """The single object `obj` wraps, else `obj` unchanged. Unwraps a one-member
    dict (the earlier rule) or a generic envelope: exactly one non-scalar member,
    under a conventional envelope key, holding a non-empty dict, with only scalar
    siblings. A list envelope ({"data": [...]}) returns None: a collection is not
    a single restorable object."""
    for _ in range(3):
        if not isinstance(obj, dict):
            break
        if len(obj) == 1 and isinstance(next(iter(obj.values())), dict):
            obj = next(iter(obj.values()))
            continue
        nested = [k for k, v in obj.items() if isinstance(v, (dict, list))]
        if len(nested) == 1 and str(nested[0]).lower() in _ENVELOPE_KEYS:
            inner = obj[nested[0]]
            if isinstance(inner, list):
                return None   # a collection envelope, not one object
            if inner:
                obj = inner
                continue
        break
    return obj


_TIMESTAMP_KEY = re.compile(
    r"(?:^|[_\-.])(?:at|on|date|time|timestamp|ts)$|(?:At|On|Date|Time|Timestamp)$")
# Matched as the END of the normalized key ("itemCount", "totalPrice" is not one,
# "accountType" is not a count).
_DERIVED_SUFFIXES = ("count", "total", "sum", "average", "avg", "checksum", "digest",
                     "hash", "salt", "url", "uri", "href", "link", "links", "etag")
_DERIVED_WORDS = ("computed", "derived", "calculated")
_SECRET_WORDS = ("password", "passwd", "passphrase", "secret", "token", "apikey",
                 "credential", "totp", "session", "cookie")


def _norm(key) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key or "").lower())


def read_only_field(key, value) -> bool:
    """True for a field a body built from a read never sends (module docstring)."""
    raw, norm = str(key or ""), _norm(key)
    if not norm or value is None or isinstance(value, (dict, list)):
        return True
    if _ID_FIELD.search(raw) or _CAMEL_ID_FIELD.search(raw):
        return True
    if _VOLATILE_KEY.match(norm) or _TIMESTAMP_KEY.search(raw):
        return True
    return (norm.endswith(_DERIVED_SUFFIXES) or norm in ("otp", "mfa", "pin")
            or any(w in norm for w in _DERIVED_WORDS + _SECRET_WORDS))


def read_object(doc):
    """The single object a read returns (an envelope unwrapped), else None: a
    listing is not one object."""
    obj = _unwrap_envelope(doc)
    if not isinstance(obj, dict) or not obj:
        return None
    if any(isinstance(v, list) and v and all(isinstance(i, dict) for i in v) for v in obj.values()) \
            and len(obj) <= 3:
        return None   # {"items": [...], "total": n}: a collection page
    return obj


def settable_fields(obj: dict) -> dict:
    """The top-level fields of `obj` a write may send back unchanged."""
    return {k: v for k, v in obj.items() if not read_only_field(k, v)}


def body_from_read(doc) -> tuple[dict | None, str]:
    """(settable fields, "") for a read `doc`, else (None, why no body is built)."""
    obj = read_object(doc)
    if obj is None:
        return None, "the read is not one JSON object"
    if _masked_paths(obj):
        return None, "the read holds a masked value (not round-trippable)"
    fields = settable_fields(obj)
    if not fields:
        return None, "the read has no settable field (only ids, timestamps or derived values)"
    return fields, ""
