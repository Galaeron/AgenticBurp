"""Endpoint path keys: the shared object-id segment rule and normalize_path.

No harness imports, so any module (role_crawl, protected_routes, the config
validation that uses protected_routes) can use them without an import cycle;
harness.engagement re-exports every name.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

# The ONE object-id path-segment rule, shared by role_crawl's matrix rows and
# the endpoint keys (normalize_path here, engagement.path_id_values). A whole
# segment is an object id when it is all digits, 12+ contiguous hex characters
# (a Mongo ObjectId, a hex digest), or a canonical hyphenated UUID.
# (allocation_prioritizer and store keep their own, separately-owned rules.)
_UUID_SEGMENT = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
_OBJECT_ID_SEGMENT = re.compile(rf"\d+|[0-9a-fA-F]{{12,}}|{_UUID_SEGMENT}")


def is_object_id_segment(segment: str) -> bool:
    """True when one path segment is an object id under the shared rule."""
    return bool(_OBJECT_ID_SEGMENT.fullmatch(segment or ""))


def template_object_ids(path: str) -> str:
    """Replace every object-id path segment with `{id}` (/orders/42 ->
    /orders/{id}, /vehicles/<uuid>/location -> /vehicles/{id}/location). Only a
    segment that follows a "/" is a candidate, and anything else (an existing
    `{id}`, a route word, a query glued to the last segment) is left as is."""
    segments = (path or "").split("/")
    return "/".join(seg if i == 0 or not is_object_id_segment(seg) else "{id}"
                    for i, seg in enumerate(segments))


def normalize_path(url_or_path: str) -> str:
    """A stable key that aligns a crawl's normalized path with a finding's
    concrete URL: strip scheme/host/query, collapse object-id segments (digits,
    long hex, UUIDs -- the shared rule above) to {id} (so /orders/42 and
    /orders/{id} map together)."""
    s = url_or_path or ""
    if "://" in s:
        parts = urlsplit(s)
        s = parts.path or "/"
    else:
        s = s.split("?", 1)[0].split("#", 1)[0]
    s = template_object_ids(s)
    if len(s) > 1 and s.endswith("/"):
        s = s[:-1]
    return s or "/"


# A last path segment that names the caller itself: a self-scoped read.
SELF_SEGMENT = re.compile(r"^(whoami|me|current[-_]?user|userinfo|self)$", re.IGNORECASE)
# A path segment that names a GraphQL endpoint.
GRAPHQL_PATH = re.compile(r"(?i)(?:^|/)(?:graphi?ql|gql|graph)(?:/|$)")


def is_self_read(url: str) -> bool:
    """Whether a URL's last path segment is a self-scoped read (/me, /whoami, ...)."""
    segments = [s for s in urlsplit(url or "").path.split("/") if s]
    return bool(segments) and bool(SELF_SEGMENT.match(segments[-1]))
