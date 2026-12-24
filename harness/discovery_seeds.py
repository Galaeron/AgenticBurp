"""
Parsers for the standard discovery documents the crawler seeds from beyond
robots.txt: sitemap.xml (urlset and sitemapindex) and a Next.js app's build data
(the page's `__NEXT_DATA__` JSON and `/_next/static/<buildId>/_buildManifest.js`).

Pure text in, values out: nothing here sends a request or runs target code. The
crawler decides what to fetch, under its scope, depth and request budget.

A gzipped sitemap (`.xml.gz`) is decompressed with the same size cap as a plain
one, so a decompression bomb stops at the cap. The run transport hands the crawler
decoded text, not wire bytes: a gzip body is readable when its bytes survived that
decoding one-to-one (latin-1); one decoded lossily is skipped with the reason.

XML safety: no XML library hardened against entity expansion is in the lock, so a
document that declares a DOCTYPE or an ENTITY is refused before parsing; the
stdlib parser then never sees a DTD to expand.
"""
from __future__ import annotations

import json
import re
import zlib
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

# A sitemap larger than this is skipped (the protocol's own limit is 50 MB
# uncompressed; a crawl seed has no use for one that size).
MAX_SITEMAP_CHARS = 2_000_000
# How many sitemapindex levels below the first sitemap are followed.
MAX_SITEMAP_DEPTH = 2
MAX_NEXT_DATA_CHARS = 2_000_000
MAX_MANIFEST_CHARS = 2_000_000
MAX_MANIFEST_ROUTES = 200

_DTD = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)", re.IGNORECASE)
_ROBOTS_SITEMAP = re.compile(r"^\s*sitemap\s*:\s*(\S+)", re.IGNORECASE)
_NEXT_DATA = re.compile(
    r"""<script\b[^>]*\bid\s*=\s*["']__NEXT_DATA__["'][^>]*>(.*?)</script>""",
    re.IGNORECASE | re.DOTALL)
_BUILD_ID = re.compile(r"^[\w.\-]{1,128}$")
MANIFEST_PATH = re.compile(r"/_next/static/([\w.\-]{1,128})/_buildManifest\.js$")
# The array of string literals (a route's own brackets are inside the strings).
_SORTED_PAGES = re.compile(
    r"""\bsortedPages["']?\s*:\s*\[\s*((?:(?:"[^"\\]*"|'[^'\\]*')\s*(?:,\s*)?)*)\]""")
_MANIFEST_KEY = re.compile(r"""["'](/[^"'\s]{0,200})["']\s*:\s*\[""")
_STRING = re.compile(r""""([^"\\]*)"|'([^'\\]*)'""")
# Next's own pages, which are not application routes.
_NEXT_INTERNAL = frozenset({"/_app", "/_error", "/_document", "/404", "/500", "/_middleware"})
_STATIC_SEGMENT = re.compile(r"^[\w\-.~%]+$")
_DYNAMIC_SEGMENT = re.compile(r"^\[{1,2}(?:\.\.\.)?([A-Za-z_$][\w$]*)\]{1,2}$")


@dataclass
class Sitemap:
    """One parsed sitemap document: page URLs (urlset) or child sitemap URLs
    (sitemapindex), in document order. `skipped` is why it yielded nothing ("" when
    it parsed)."""
    page_urls: list[str] = field(default_factory=list)
    child_sitemaps: list[str] = field(default_factory=list)
    skipped: str = ""


def robots_sitemaps(body: str) -> list[str]:
    """The `Sitemap:` URLs a robots.txt lists, in order, without duplicates."""
    out: list[str] = []
    for line in (body or "").splitlines():
        m = _ROBOTS_SITEMAP.match(line)
        if m and m.group(1) not in out:
            out.append(m.group(1))
    return out


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def gunzip_sitemap(body: str, raw: bytes | None = None) -> tuple[str, str]:
    """`(text, skipped)`: a gzip body's decompressed text, or "" and why not.
    `raw` is the response's own bytes when the transport kept them; a raw
    application/gzip body is inflated from those. Without them the text must
    still hold the bytes (latin-1). A body that is not gzip is returned as it
    is. Decompression stops at MAX_SITEMAP_CHARS bytes; a body that would pass
    it, or a bad or truncated gzip stream, is skipped."""
    if raw is not None and raw.startswith(b"\x1f\x8b"):
        return _inflate(raw)
    if not (body or "").startswith("\x1f"):
        return body or "", ""
    try:
        latin = body.encode("latin-1")
    except UnicodeEncodeError:
        return "", "gzip body arrived decoded as text, its bytes are lost"
    if not latin.startswith(b"\x1f\x8b"):
        return body, ""
    return _inflate(latin)


def _inflate(raw: bytes) -> tuple[str, str]:
    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        out = inflater.decompress(raw, MAX_SITEMAP_CHARS + 1)
    except zlib.error:
        return "", "not a valid gzip stream"
    if len(out) > MAX_SITEMAP_CHARS or inflater.unconsumed_tail:
        return "", f"gzip decompresses past {MAX_SITEMAP_CHARS} bytes"
    if not inflater.eof:
        return "", "truncated gzip stream"
    return out.decode("utf-8", errors="replace"), ""


def parse_sitemap(body: str, raw: bytes | None = None) -> Sitemap:
    """A sitemap's `<loc>` values, from plain or gzipped XML (`raw`: the
    response's bytes, when kept). A document that is
    empty, too large (before or after decompression), a bad gzip stream, declares a
    DOCTYPE/ENTITY, is not well-formed XML, or whose root is neither `urlset` nor
    `sitemapindex` yields nothing, with the reason in `skipped`."""
    if len(body or "") > MAX_SITEMAP_CHARS:
        return Sitemap(skipped=f"larger than {MAX_SITEMAP_CHARS} characters")
    text, skipped = gunzip_sitemap(body, raw)
    if skipped:
        return Sitemap(skipped=skipped)
    text = text.strip()
    if not text:
        return Sitemap(skipped="empty")
    if len(text) > MAX_SITEMAP_CHARS:
        return Sitemap(skipped=f"larger than {MAX_SITEMAP_CHARS} characters")
    if _DTD.search(text):
        return Sitemap(skipped="declares a DOCTYPE or ENTITY (refused)")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        return Sitemap(skipped=f"not well-formed XML ({exc.__class__.__name__})")
    kind = _local(root.tag)
    if kind not in ("urlset", "sitemapindex"):
        return Sitemap(skipped=f"not a sitemap (root element {kind[:40]!r})")
    entry = "url" if kind == "urlset" else "sitemap"
    locs: list[str] = []
    for child in root:
        if _local(child.tag) != entry:
            continue
        for leaf in child:
            if _local(leaf.tag) == "loc" and leaf.text and leaf.text.strip():
                locs.append(leaf.text.strip())
                break
    if kind == "urlset":
        return Sitemap(page_urls=locs)
    return Sitemap(child_sitemaps=locs)


@dataclass(frozen=True)
class NextData:
    """What a page's `__NEXT_DATA__` names: the build id, the page's route
    pattern, and the asset prefix when it is a same-origin path ("" otherwise)."""
    build_id: str
    page: str
    asset_prefix: str


def next_data(html: str) -> NextData | None:
    """The `__NEXT_DATA__` of a Next.js page, or None when the page has none or it
    does not parse or carries no usable build id."""
    m = _NEXT_DATA.search((html or "")[:5_000_000])
    if not m or len(m.group(1)) > MAX_NEXT_DATA_CHARS:
        return None
    try:
        data = json.loads(m.group(1))
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    build_id = data.get("buildId")
    if not isinstance(build_id, str) or not _BUILD_ID.match(build_id):
        return None
    raw_page, raw_prefix = data.get("page"), data.get("assetPrefix")
    page = raw_page if isinstance(raw_page, str) else ""
    prefix = raw_prefix if isinstance(raw_prefix, str) else ""
    prefix = prefix.rstrip("/") if prefix.startswith("/") and not prefix.startswith("//") else ""
    if prefix and not all(_STATIC_SEGMENT.match(s) for s in prefix.strip("/").split("/")):
        prefix = ""
    return NextData(build_id=build_id, page=page, asset_prefix=prefix)


def manifest_path(data: NextData) -> str:
    """The same-origin path of the build manifest `data` names."""
    return f"{data.asset_prefix}/_next/static/{data.build_id}/_buildManifest.js"


def manifest_routes(body: str) -> list[str]:
    """The page routes a `_buildManifest.js` lists, as written (`/posts/[id]`), in
    order: the `sortedPages` array, or else the manifest object's route keys. The
    JavaScript is read as text, never run. Next's own pages are left out."""
    text = (body or "")[:MAX_MANIFEST_CHARS]
    m = _SORTED_PAGES.search(text)
    raw = ([a or b for a, b in _STRING.findall(m.group(1))] if m
           else [k.group(1) for k in _MANIFEST_KEY.finditer(text)])
    out: list[str] = []
    for route in raw:
        if (route.startswith("/") and route not in _NEXT_INTERNAL and route not in out
                and len(route) <= 200):
            out.append(route)
        if len(out) >= MAX_MANIFEST_ROUTES:
            break
    return out


def route_template(route: str) -> tuple[str, bool] | None:
    """A Next.js page route as a router path: `(path, dynamic)`. Each `[name]`,
    `[...name]` or `[[...name]]` segment becomes `:name` and makes it dynamic.
    None for a route with any other kind of segment."""
    out = []
    dynamic = False
    for seg in [s for s in route.split("/") if s]:
        d = _DYNAMIC_SEGMENT.match(seg)
        if d:
            out.append(":" + d.group(1))
            dynamic = True
        elif _STATIC_SEGMENT.match(seg):
            out.append(seg)
        else:
            return None
    return "/" + "/".join(out), dynamic


# --------------------------------------------------------------------------- #
# .well-known metadata documents (BN-5)
# --------------------------------------------------------------------------- #

# The two published-metadata documents whose links are followed. Not every .well-known
# document: an OpenID configuration lists sign-out and revocation endpoints.
WELL_KNOWN_DOCUMENTS = ("/.well-known/security.txt", "/.well-known/csaf/provider-metadata.json")
_MAX_WELL_KNOWN_LINKS = 20


def well_known_links(body: str, url: str) -> list[str]:
    """The absolute URLs a .well-known metadata document lists (a security.txt field's
    value, any string of a JSON document that is an http(s) URL), in order, without
    `url` itself. An HTML page, a single-page app's answer to every path, lists none.
    Origin and scope are the caller's to check."""
    text = (body or "").strip()[:MAX_SITEMAP_CHARS]
    found: list[str] = []
    if text.startswith(("{", "[")):
        try:
            stack = [json.loads(text)]
        except (ValueError, RecursionError):
            return []
        while stack:
            value = stack.pop(0)
            if isinstance(value, str):
                found.append(value)
            elif isinstance(value, (dict, list)):
                stack[:0] = list(value.values()) if isinstance(value, dict) else value
    elif not text.startswith("<"):
        found = re.findall(r"(?m)^[ \t]*[A-Za-z-]+[ \t]*:[ \t]*(\S+)[ \t]*\r?$", text)
    links = [v for v in found if re.fullmatch(r"https?://[^\s<>\"']{1,500}", v) and v != url]
    return list(dict.fromkeys(links))[:_MAX_WELL_KNOWN_LINKS]
