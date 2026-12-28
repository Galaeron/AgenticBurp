"""The address a page's relative links are resolved against, as a browser does it: the first
`<base href>` of the document, itself relative to the address the page really came from (the
last hop of a redirect); and `resolve`, which reads one link that way."""
from __future__ import annotations

import re
from html import unescape
from urllib.parse import urljoin, urlsplit

_SCAN = 200_000      # a base stands in the head
# What can begin outside a tag: a comment, an element whose content is text (or, for a
# template, no part of the page), and the base itself.
_NEXT = re.compile(r"<!--|<(script|style|template|textarea|title|base)(?=[\s/>])", re.I)
_CLOSE = {name: re.compile(rf"</{name}(?=[\s/>])", re.I) for name in ("script", "style", "textarea", "title")}
_TEMPLATE = re.compile(r"<(/?)template(?=[\s/>])", re.I)
_NAME = re.compile(r"[\s/]*([^\s/>=]+)\s*(=?)\s*")
_BARE = re.compile(r"[^\s>]*")


def resolve(base: str, link: str) -> str:
    """`link` as an address, or "" when it is none: a browser ignores such a link, and so does
    everything here that reads a page's links one after the other."""
    try:
        found = urljoin(base, link)
        urlsplit(found)
    except ValueError:
        return ""
    return found


def _base_href(text: str, at: int) -> tuple[str | None, int]:
    """(the href of the <base> whose attributes begin at `at`, where its tag ends)."""
    href = None
    while found := _NAME.match(text, at):
        name, at = found[1].lower(), found.end()
        value = ""
        if found[2]:
            quote = text[at:at + 1]
            if quote in ('"', "'") and quote:
                end = text.find(quote, at + 1)
                if end < 0:
                    return None, len(text)      # the tag never ends
                value, at = text[at + 1:end], end + 1
            else:
                bare = _BARE.match(text, at)
                value, at = (bare[0], bare.end()) if bare else ("", at)
        if name == "href" and href is None:
            href = value
    end = text.find(">", at)
    return (href, end + 1) if end >= 0 else (None, len(text))


def _after_template(text: str, at: int) -> int:
    depth = 1
    while depth and (tag := _TEMPLATE.search(text, at)):
        depth += -1 if tag[1] else 1
        at = tag.end()
    return at if not depth else len(text)


def document_base(body: str, page_url: str) -> str:
    """`page_url`, or the address `body`'s `<base href>` names. A base that is no http(s)
    address is ignored. One pass: every step continues where the last one ended, and what is
    never closed runs to the end of the text."""
    text, at = (body or "")[:_SCAN], 0
    while found := _NEXT.search(text, at):
        at, name = found.end(), (found[1] or "").lower()
        if not name:
            end = text.find("-->", at)
            at = end + 3 if end >= 0 else len(text)
        elif name == "template":
            at = _after_template(text, at)
        elif name != "base":
            close = _CLOSE[name].search(text, at)
            at = close.end() if close else len(text)
        else:
            href, at = _base_href(text, at)
            if href is not None:
                base = resolve(page_url, unescape(href).strip())
                return base if base and urlsplit(base).scheme in ("http", "https") else page_url
    return page_url
