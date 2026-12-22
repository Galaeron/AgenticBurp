"""Shape predicates over one captured exchange: does it accept XML, carry a URL-valued,
injectable, file-shaped or redirect-shaped parameter. The confirmation routing
(orchestrator_helpers.shape_precondition_legs) and the attribution sanity check
(attribution.shape_consistent) read the same predicates, so the two never drift. Each
predicate reuses its leg's own detector, imported at call time.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from harness.models import HttpExchange


_URL_PARAM_RE = re.compile(r"https?://|%2f%2f", re.IGNORECASE)


def _accepts_xml(exchange: HttpExchange) -> bool:
    ctype = " ".join(v for k, v in (exchange.request_headers or {}).items()
                     if k.lower() == "content-type").lower()
    body = (exchange.request_body or "").lstrip()[:64].lower()
    return "xml" in ctype or body.startswith("<?xml") or body.startswith("<!doctype")


def _has_url_param(exchange: HttpExchange) -> bool:
    blob = (urlsplit(exchange.url).query or "") + " " + (exchange.request_body or "")
    return bool(_URL_PARAM_RE.search(blob))


def _has_injectable_param(exchange: HttpExchange) -> bool:
    """Any query/body parameter to inject a shell/template payload into."""
    from harness.validators.injection_targets import param_targets
    return bool(param_targets(exchange))


def _has_file_shape(exchange: HttpExchange) -> bool:
    """A file/path-shaped parameter, or a file-ish path segment (e.g. /uploads/<id>).
    Reuses the path-traversal validator's own detectors so the routing decision and
    the leg's own targeting never drift."""
    from harness.validators.path_traversal_validator import _file_shaped, _fileish_segment
    return bool(_file_shaped(exchange)) or _fileish_segment(exchange.url)


def _has_redirect_param(exchange: HttpExchange) -> bool:
    """A redirect-shaped parameter to point off-origin."""
    from harness.validators.open_redirect_validator import _redirect_params
    return bool(_redirect_params(exchange))
