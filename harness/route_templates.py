"""Where a client-side route input lives, and the client route a coverage template carries.

The location names of a client-side route's inputs (a fragment-route parameter, a
page-query parameter, the captured URL's query, a declared `:name` segment), the
browser legs that can test them, and readers of the `client_route` block a
coverage template stores. Pure data and functions, so the coverage model reads
them without importing the route extractor (client_routes).
"""
from __future__ import annotations

import re

# Coverage case locations: a parameter of the fragment route, a parameter of the page query.
ROUTE, PAGE = "route", "page"
# A parameter of a captured URL's own query, which a page script may also read
# from location.search (dom_xss). It is the coverage model's own "query" input.
QUERY = "query"
# A `:name` segment of a route path the router config declares (`/item/:id`). The
# route's URL keeps the `:name` placeholder, and a payload replaces that segment.
SEGMENT = "segment"
CLIENT_ROUTE_LOCATIONS = frozenset({ROUTE, PAGE})
# The legs that load the page in a browser and so can test a client-side route input.
CLIENT_ROUTE_LEGS = frozenset({"browser_xss", "dom_xss"})

_PARAM_NAME = re.compile(r"^[A-Za-z_$][\w$.\-\[\]]{0,63}$")


def ok_param_name(name: str) -> bool:
    """True when `name` looks like a route or query parameter name."""
    return bool(_PARAM_NAME.match(name or ""))


def route_params_of_template(template: dict | None) -> tuple[str, list[str]]:
    """`(location, parameter names)` of the client route a coverage template carries,
    or ("", [])."""
    cr = (template or {}).get("client_route") if isinstance(template, dict) else None
    if not isinstance(cr, dict):
        return "", []
    location = cr.get("location") or ""
    if location not in CLIENT_ROUTE_LOCATIONS:
        return "", []
    return location, [p for p in (cr.get("params") or []) if isinstance(p, str) and p]


def route_segments_of_template(template: dict | None) -> list[str]:
    """The `:name` segment names of the client route a coverage template carries."""
    cr = (template or {}).get("client_route") if isinstance(template, dict) else None
    if not isinstance(cr, dict) or (cr.get("location") or "") not in CLIENT_ROUTE_LOCATIONS:
        return []
    return [s for s in (cr.get("segments") or []) if isinstance(s, str) and ok_param_name(s)]
