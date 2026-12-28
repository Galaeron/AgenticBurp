"""
Burp sitemap import -- seed the engagement surface from a human's browsing.

The Burp reader of the recorded-session importer (`session_import.py`), which applies the
scope, the limits and the header rules a capture needs before a run may use it.

The recurring frontier gap (sessions 11/13/15): route/vocabulary guessing
provably cannot reach an app's real agent-role feature surface. A ticket created
by driving a form, an integration call the app makes for you, a template rendered
after a workflow, a pickle carried in a session cookie -- none of these is a
GET route a wordlist can "find". They only exist as REQUESTS a real session
produced. Burp already holds exactly those requests when a human browses the app
through it, so this module ingests Burp's "Save selected items" / site-map XML
export and turns every captured request/response into an analyzable
`HttpExchange` -- with its real headers, cookies, and body intact.

That is the point: an exchange imported here CARRIES the authenticated session
(the pickle cookie for V26, the XML body for XXE, the URL param for SSRF), so the
existing shape-driven confirmation legs bite on it even though no crawler could
have discovered the endpoint. This is the deterministic, human-in-the-loop
counterpart to the stateful feature crawl (`feature_workflow.py`).

Pure parsing: no network, no LLM. The XML is untrusted input, so parsing is
defensive (a malformed item is skipped, never fatal) and hardened against XXE:
Burp puts a small DTD in front of its export that only declares elements and
attributes. `_without_dtd` takes exactly that form out and refuses every other DTD,
so the parser never sees one: no external entity, no entity expansion ("billion
laughs"). Scope-gating to allowed_hosts is applied on request.
"""
from __future__ import annotations

from harness import scope_lock

import base64
import binascii
import logging
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET

from harness.models import HttpExchange

log = logging.getLogger("harness.burp_sitemap")

# Prefer defusedxml (forbids DTDs/entities/entity-expansion bombs) when installed;
# otherwise the DTD/ENTITY reject-guard below is the dependency-free equivalent.
try:  # pragma: no cover - exercised whichever way the host is provisioned
    import defusedxml.ElementTree as _DEFUSED_ET
except ImportError:
    _DEFUSED_ET = None

# What may stand before the root element: a byte-order mark, white space, the XML
# declaration and comments. A DTD is legal only there; later in the file "<!DOCTYPE" is
# text of a captured page (inside CDATA) or a syntax error the parser reports.
_PROLOG = re.compile(r"\ufeff?(?:\s++|<\?.*?\?>|<!--.*?-->)*+", re.S)
_DTD = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.I)
# The DTD of Burp's own export: <!DOCTYPE items [ ... ]> with element and attribute
# declarations. No entity, no parameter entity (%), no external id.
_BURP_DTD = re.compile(r"<!DOCTYPE\s+items\s*\[(?:\s*+<!(?:ELEMENT|ATTLIST)\s[^<>\[\]%&]*+>)*+\s*+\]\s*>")


def _without_dtd(xml_text: str) -> str:
    """`xml_text` without the DTD Burp itself writes; ValueError for any other."""
    prolog = _PROLOG.match(xml_text)
    at = prolog.end() if prolog else 0
    if _DTD.match(xml_text, at):
        known = _BURP_DTD.match(xml_text, at)
        if known is None:
            raise ValueError("refusing to parse a Burp export containing a DTD/ENTITY "
                             "declaration (XXE / entity-expansion guard)")
        xml_text = xml_text[:at] + xml_text[known.end():]
        if _DTD.match(xml_text, _PROLOG.match(xml_text).end()):  # type: ignore[union-attr]
            raise ValueError("refusing to parse a Burp export with a second DTD/ENTITY declaration")
    return xml_text


def _safe_fromstring(xml_text: str):
    """Parse XML with external-entity / entity-expansion attacks disabled. The
    Burp export is operator-supplied but still treated as untrusted input."""
    if isinstance(xml_text, bytes):
        xml_text = xml_text.decode("utf-8", "replace")
    xml_text = _without_dtd(xml_text or "")
    if _DEFUSED_ET is not None:
        return _DEFUSED_ET.fromstring(xml_text)
    return ET.fromstring(xml_text)


@dataclass
class BurpItem:
    """One <item> from a Burp site-map export, decoded to its parts."""
    url: str
    method: str
    path: str
    host: str
    port: int | None
    protocol: str
    status: int | None
    mimetype: str = ""
    request_headers: dict = field(default_factory=dict)
    request_body: str = ""
    response_headers: dict = field(default_factory=dict)
    response_body: str = ""
    comment: str = ""
    # As recorded, for the importer: every header line in order (a dict merges repeats), the
    # answer's body before decoding, and Burp's own time text.
    request_lines: list[tuple[str, str]] = field(default_factory=list)
    response_lines: list[tuple[str, str]] = field(default_factory=list)
    response_bytes: bytes = b""
    sent: bool = True          # False: a site-map entry Burp never requested
    time: str = ""


def _text(elem, tag: str) -> str:
    child = elem.find(tag)
    if child is None or child.text is None:
        return ""
    return child.text


def _maybe_b64(elem, tag: str) -> bytes:
    """The (decoded) bytes of a Burp request/response element. Burp marks
    base64 payloads with base64="true"; a plaintext export has no attribute. A
    decode failure falls back to the raw text so a mangled item still parses as
    much as possible rather than being lost."""
    child = elem.find(tag)
    if child is None or child.text is None:
        return b""
    raw = child.text
    if (child.get("base64") or "").lower() == "true":
        try:
            return base64.b64decode(raw)
        except (binascii.Error, ValueError):
            pass
    return raw.encode("utf-8", "replace")


_HEAD_END = re.compile(rb"\r?\n\r?\n")


def _split_bytes(raw: bytes) -> tuple[str, list[tuple[str, str]], bytes]:
    """(start line, header lines in order, body) of a raw HTTP message, with CRLF or bare-LF
    line ends. The body is what follows the first blank line, unchanged. A folded line (one
    that starts with white space) stays joined to its header by the line break it had."""
    end = _HEAD_END.search(raw)
    head = (raw if end is None else raw[:end.start()]).decode("utf-8", "replace")
    lines = head.replace("\r\n", "\n").split("\n")
    pairs: list[tuple[str, list[str]]] = []
    for line in lines[1:]:
        if line[:1] in (" ", "\t") and pairs:
            pairs[-1][1].append(line)
        elif ":" in line:
            name, _, value = line.partition(":")
            pairs.append((name.strip(), [value.strip(" \t")]))
    return lines[0], [(n, "\n".join(v)) for n, v in pairs], b"" if end is None else raw[end.end():]


def _merged(lines: list[tuple[str, str]]) -> dict[str, str]:
    """Header lines as a dict. Repeated headers are PRESERVED (weakness #9): Set-Cookie keeps
    each cookie separate (newline-joined, since commas occur inside Expires dates) so a
    multi-cookie session isn't silently reduced to one; other repeated headers are
    combined per RFC 7230 (comma-joined)."""
    seen: dict[str, list[str]] = {}
    for name, value in lines:
        seen.setdefault(name, []).append(value)
    return {n: ("\n" if n.lower() == "set-cookie" else ", ").join(v) for n, v in seen.items()}


def _split_message(raw: str) -> tuple[str, dict, str]:
    """_split_bytes for text, with the headers as a dict."""
    if not raw:
        return "", {}, ""
    start, lines, body = _split_bytes(raw.encode("utf-8", "replace"))
    return start, _merged(lines), body.decode("utf-8", "replace")


def _status_of(text: str) -> int | None:
    try:
        return int(text)
    except ValueError:
        return None


def _build_url(protocol: str, host: str, port: int | None, path: str) -> str:
    """Reconstruct the absolute URL, omitting a default port."""
    proto = (protocol or "http").lower()
    netloc = host or ""
    if port and not ((proto == "http" and port == 80) or (proto == "https" and port == 443)):
        netloc = f"{host}:{port}"
    if not path.startswith("/"):
        path = "/" + path
    return f"{proto}://{netloc}{path}"


def read_items(xml_text: str, max_items: int | None = None) -> tuple[list[BurpItem], int, int]:
    """(items, malformed items skipped, items past `max_items`) of a Burp export's XML text.
    ValueError when the text is not one."""
    try:
        root = _safe_fromstring(xml_text)
    except ET.ParseError as e:
        raise ValueError(f"not a parseable Burp XML export: {e}") from e
    found = list(root.iter("item"))
    kept = found if max_items is None else found[:max_items]
    items: list[BurpItem] = []
    for elem in kept:
        try:
            items.append(_item_from_elem(elem))
        except Exception as e:  # boundary: one bad item must not sink the import
            log.debug("burp_sitemap: skipped a malformed <item> (%s)", type(e).__name__)
    return items, len(kept) - len(items), len(found) - len(kept)


def parse_sitemap(source: str) -> list[BurpItem]:
    """Parse a Burp site-map XML export into decoded `BurpItem`s.

    `source` is the XML text itself, or a path to a `.xml` file. Malformed items
    are skipped with a debug log; a completely unparseable document raises
    ValueError so the caller knows the input was not a Burp export."""
    return read_items(_read_source(source))[0]


def _read_source(source: str) -> str:
    """Accept either raw XML or a filesystem path to an .xml export."""
    s = source or ""
    stripped = s.lstrip()
    if stripped.startswith("<"):
        return s
    # Treat as a path; read as bytes and decode leniently (Burp exports are UTF-8
    # but may carry stray bytes in CDATA). `s` is an OPERATOR-supplied export path
    # (the tester points the harness at their own saved Burp file), not attacker-
    # controlled input, so this open is trusted by the harness's threat model.
    try:
        with open(s, "rb") as fh:  # nosec B108 - operator-supplied export path, not user input
            return fh.read().decode("utf-8", "replace")
    except OSError as e:
        raise ValueError(f"burp_sitemap source is neither XML nor a readable file: {e}") from e


def _item_from_elem(elem) -> BurpItem:
    method_x = _text(elem, "method").strip().upper()
    protocol = _text(elem, "protocol").strip() or "http"
    host = _text(elem, "host").strip()
    path = _text(elem, "path").strip() or "/"
    port_raw = _text(elem, "port").strip()
    try:
        port: int | None = int(port_raw) if port_raw else None
    except ValueError:
        port = None
    status = _status_of(_text(elem, "status").strip())

    req_raw = _maybe_b64(elem, "request")
    req_start, req_lines, req_body = _split_bytes(req_raw)
    resp_start, resp_lines, resp_body = _split_bytes(_maybe_b64(elem, "response"))
    parts = req_start.split(" ")
    r_method, r_target = parts[0].upper(), parts[1] if len(parts) > 1 else "/"
    resp_parts = resp_start.split(" ")
    r_status = _status_of(resp_parts[1]) if len(resp_parts) > 1 else None
    req_headers = _merged(req_lines)

    method = method_x or r_method or "GET"
    if r_target and r_target != "/" and (r_target.startswith("/") or "://" in r_target):
        # Prefer the request line's target -- it carries the query string, which
        # the <path> element strips (and query params are where SSRF/redirect
        # /SQLi injection points live).
        if "://" in r_target:
            path = urlsplit(r_target).path + (
                "?" + urlsplit(r_target).query if urlsplit(r_target).query else "")
        else:
            path = r_target
    # Host from a request Host header if the <host> element is empty.
    if not host:
        host = (req_headers.get("Host") or req_headers.get("host") or "").split(":")[0]

    url_elem = _text(elem, "url").strip()
    url = url_elem or _build_url(protocol, host, port, path)

    if status is None:
        status = r_status

    return BurpItem(
        url=url, method=method, path=path, host=host, port=port, protocol=protocol,
        status=status, mimetype=_text(elem, "mimetype").strip(),
        request_headers=req_headers, request_body=req_body.decode("utf-8", "replace"),
        response_headers=_merged(resp_lines), response_body=resp_body.decode("utf-8", "replace"),
        comment=_text(elem, "comment").strip(),
        request_lines=req_lines, response_lines=resp_lines, response_bytes=resp_body,
        sent=bool(req_raw.strip()), time=_text(elem, "time").strip(),
    )


def item_to_exchange(item: BurpItem) -> HttpExchange:
    """Project a decoded BurpItem to an analyzable HttpExchange."""
    return HttpExchange(
        url=item.url, method=item.method,
        request_headers=dict(item.request_headers or {}),
        request_body=item.request_body or "",
        response_status=item.status,
        response_headers=dict(item.response_headers or {}),
        response_body=item.response_body or "",
        analyst_note=(f"imported from Burp site-map (HTTP {item.status})"
                      + (f" -- {item.comment}" if item.comment else "")),
    )


def _host_allowed(url: str, allowed_hosts: list[str] | None) -> bool:
    # A read-only IMPORT filter: this module parses an operator-supplied Burp export and
    # sends nothing (test_empty_scope_fail_closed asserts it has no sender), so an unset
    # scope keeps the passive admission -- the import is the operator's own traffic. Any
    # later send of an imported exchange is scoped by its run's transport, which fails
    # closed on an empty scope. A path that SENDS must not copy this default.
    if not allowed_hosts:
        return True
    return scope_lock.host_in_scope(url, allowed_hosts)


def load_exchanges(source: str, *, allowed_hosts: list[str] | None = None,
                   max_items: int = 2000, include_out_of_scope: bool = False) -> list[HttpExchange]:
    """The main entry: a Burp XML export -> analyzable `HttpExchange` list.

    Scope-gated to `allowed_hosts` (an out-of-scope item is dropped unless
    `include_out_of_scope`) so an imported browsing session can't smuggle a
    third-party host into the run. Bounded by `max_items`."""
    items = parse_sitemap(source)
    out: list[HttpExchange] = []
    dropped = 0
    for item in items[:max_items]:
        if not include_out_of_scope and not _host_allowed(item.url, allowed_hosts):
            dropped += 1
            continue
        out.append(item_to_exchange(item))
    log.info("burp_sitemap: imported %d exchange(s) from %d item(s) (%d out-of-scope dropped)",
             len(out), len(items), dropped)
    return out


