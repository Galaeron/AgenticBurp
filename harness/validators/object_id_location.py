"""Where a captured request names its object: the id an IDOR check would swap."""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlsplit

from harness.models import HttpExchange

# Query keys that carry an object reference an IDOR would swap.
_ID_QUERY_KEYS = {"id", "user", "user_id", "userid", "uid", "order", "order_id",
                  "account", "account_id", "oid", "object", "resource", "doc",
                  "file", "customer", "customer_id", "profile", "pid", "num"}
# A path segment that looks like an object identifier (numeric / hex / uuid).
_ID_SEGMENT = re.compile(r"^(\d+|[0-9a-fA-F]{8,}|[0-9a-fA-F]{8}-[0-9a-fA-F-]{4,})$")


def _locate_id(exchange: HttpExchange):
    """Return (kind, key, value) for the object id in the request, or None.
    kind is 'query' (key is the param name) or 'path' (key is the segment index).

    In order: a query key from the conventional `_ID_QUERY_KEYS`, then a path
    segment that looks like an id, then any other query key NAMED as an identifier
    (`basketId`, `invoice_id`, `uuid`: volatile_params' identifier rule) whose
    value looks like an id (numeric, hex or UUID). The last step finds ids a fixed
    key list misses without moving the id an earlier step already found. Engine.IO
    framing on a polling request (`sid`) is transport state, never an object id."""
    from harness.volatile_params import _is_identifier_name, is_polling_transport
    parts = urlsplit(exchange.url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    for key, val in pairs:
        if key.lower() in _ID_QUERY_KEYS and val:
            return ("query", key, val)
    segs = [s for s in (parts.path or "").split("/")]
    for i, seg in enumerate(segs):
        if seg and _ID_SEGMENT.match(seg):
            return ("path", i, seg)
    polling = is_polling_transport(exchange.url)
    for key, val in pairs:
        if (val and _is_identifier_name(key) and _ID_SEGMENT.match(val.strip())
                and not (polling and key == "sid")):
            return ("query", key, val)
    return None
