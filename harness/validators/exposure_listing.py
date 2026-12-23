"""Reading a captured directory listing: its entries, from an HTML index or a JSON answer.

Moved verbatim out of exposure_leads.py. Pure functions over one capture; nothing here sends.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import quote, unquote, urljoin, urlsplit, urlunsplit

from .content_exposure_validator import _LISTING


def _is_2xx(status) -> bool:
    return isinstance(status, int) and 200 <= status < 300


def _header(headers: dict | None, name: str) -> str:
    return next((str(v) for k, v in (headers or {}).items() if k.lower() == name), "")


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, "", "", ""))


def _is_get(exchange) -> bool:
    return (getattr(exchange, "method", "") or "GET").upper() == "GET"


@dataclass(frozen=True)
class ListedEntry:
    name: str             # decoded file name, as listed
    url: str              # absolute URL of the entry
    is_dir: bool = False
    size: int | None = None


class _Anchors(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            href = dict(attrs).get("href")
            if href:
                self.hrefs.append(href)


def _directory_url(url: str) -> str:
    """The listing URL as a directory (trailing slash), without query or fragment."""
    parts = urlsplit(url)
    path = parts.path or "/"
    if not path.endswith("/"):
        path += "/"
    return urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def _child_entry(directory: str, href: str, size: int | None = None, *,
                 page: str | None = None) -> ListedEntry | None:
    """The entry an href names when it is a direct child of `directory` on the same
    origin; None for the parent, the directory itself, sort links and other routes.
    `page` is the URL the href appeared on, resolved as a browser would. A listing
    served at `/dir` (no slash) links its files as `dir/name`."""
    href = (href or "").strip()
    if not href or href.startswith(("#", "?", "javascript:", "mailto:", "data:")):
        return None
    absolute = urljoin(page or directory, href)
    parts, base = urlsplit(absolute), urlsplit(directory)
    if (parts.scheme, parts.netloc) != (base.scheme, base.netloc):
        return None
    if parts.query or not parts.path.startswith(base.path):
        return None
    rest = parts.path[len(base.path):]
    is_dir = rest.endswith("/")
    rest = rest.rstrip("/")
    if not rest or "/" in rest or rest in (".", ".."):
        return None
    clean = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    return ListedEntry(unquote(rest), clean, is_dir, size)


_JSON_NAME_KEYS = ("name", "filename", "file", "path", "href", "url", "key")
_JSON_LIST_KEYS = ("files", "entries", "items", "children", "contents", "listing")
_FILE_NAME = re.compile(r"[^/\\\s<>\"']{1,200}/?")
_HAS_EXTENSION = re.compile(r"\.[A-Za-z0-9]{1,10}$|~$")


def _json_entries(doc, directory: str) -> list[ListedEntry]:
    if isinstance(doc, dict):
        lists = [doc[k] for k in _JSON_LIST_KEYS if isinstance(doc.get(k), list)]
        if len(lists) != 1:
            return []
        doc = lists[0]
    if not isinstance(doc, list) or not doc:
        return []
    entries: list[ListedEntry] = []
    file_like = 0
    for item in doc:
        size = None
        if isinstance(item, str):
            name, href = item, item
        elif isinstance(item, dict):
            name = next((str(item[k]) for k in _JSON_NAME_KEYS if isinstance(item.get(k), str)), "")
            href = next((str(item[k]) for k in ("href", "url", "path") if isinstance(item.get(k), str)), name)
            raw_size = item.get("size", item.get("length", item.get("bytes")))
            size = raw_size if isinstance(raw_size, int) and raw_size >= 0 else None
            kind = str(item.get("type", "")).lower()
            if size is not None or kind in ("file", "dir", "directory", "folder"):
                file_like += 1
            if kind in ("dir", "directory", "folder") and not href.endswith("/"):
                href += "/"
        else:
            return []
        leaf = name.rstrip("/").rsplit("/", 1)[-1]
        if not leaf or not _FILE_NAME.fullmatch(leaf):
            return []
        if _HAS_EXTENSION.search(leaf) or name.endswith("/"):
            file_like += 1
        if "/" not in href.rstrip("/"):
            href = quote(href.rstrip("/"), safe="~@!$&'()*+,;=:.-_") + ("/" if href.endswith("/") else "")
        entry = _child_entry(directory, href, size)
        if entry is None and isinstance(item, dict):
            entry = _child_entry(directory, quote(leaf), size)
        if entry is not None:
            entries.append(entry)
    # A JSON array of words is not a listing: most items must look like files.
    return entries if entries and file_like >= max(1, len(doc) // 2) else []


def parse_listing(exchange) -> list[ListedEntry]:
    """The entries of a directory listing capture (a 2xx GET), else []."""
    if exchange is None or not _is_get(exchange) or not _is_2xx(getattr(exchange, "response_status", None)):
        return []
    body = getattr(exchange, "response_body", "") or ""
    if not body.strip():
        return []
    directory = _directory_url(exchange.url)
    if _LISTING.search(body):
        parser = _Anchors()
        try:
            parser.feed(body)
        except Exception:  # boundary: HTMLParser on hostile markup; no leads, never a negative verdict
            return []
        # Resolve as the browser does. If no link then names a child, fall back to
        # the slash form, for a page whose links assume a trailing slash.
        for base in (exchange.url, None):
            seen, entries = set(), []
            for href in parser.hrefs:
                entry = _child_entry(directory, href, page=base)
                if entry is not None and entry.url not in seen:
                    seen.add(entry.url)
                    entries.append(entry)
            if entries:
                return entries
        return []
    ctype = _header(getattr(exchange, "response_headers", {}), "content-type").lower()
    if "json" in ctype or body.lstrip()[:1] in ("[", "{"):
        try:
            doc = json.loads(body)
        except (ValueError, TypeError):
            return []
        seen, entries = set(), []
        for entry in _json_entries(doc, directory):
            if entry.url not in seen:
                seen.add(entry.url)
                entries.append(entry)
        return entries
    return []
