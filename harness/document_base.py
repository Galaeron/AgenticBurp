"""The address a page's relative links are resolved against, as a browser does it: the first
`<base href>` of the document, itself relative to the address the page really came from (the
last hop of a redirect)."""
from __future__ import annotations

import re
from html import unescape
from urllib.parse import urljoin, urlsplit

_COMMENT = re.compile(r"<!--.*?-->", re.S)
_BASE = re.compile(r"<base\b[^<>]{0,2000}?\bhref\s*=\s*(?:\"([^\"<>]*)\"|'([^'<>]*)'|([^\s\"'<>]+))", re.I)
_SCAN = 200_000      # a base stands in the head


def document_base(body: str, page_url: str) -> str:
    """`page_url`, or the address `body`'s `<base href>` names. A base that is not an http(s)
    address is ignored."""
    head = (body or "")[:_SCAN]
    if "<base" not in head.lower():
        return page_url
    found = _BASE.search(_COMMENT.sub("", head))
    if found is None:
        return page_url
    base = urljoin(page_url, unescape(next(g for g in found.groups() if g is not None)).strip())
    return base if urlsplit(base).scheme in ("http", "https") else page_url
