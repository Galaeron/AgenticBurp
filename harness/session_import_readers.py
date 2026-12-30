"""Reading a recorded session: HAR 1.1/1.2 and Burp's XML export here, Postman collections in
session_import_postman, each into the same `Entry` records.

A recording is untrusted: the file, its structure and every body have a limit, nothing here follows a link, resolves an
entity, runs a script or sends a request, and no error quotes the file. A reader reports what
an entry says; whether a run may use it (scope, header rules, limits) is decided once for all
formats in session_import.py.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from itertools import chain, islice
from typing import Any
from urllib.parse import urlencode, urlsplit

from harness import burp_sitemap, socket_messages

MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_ENTRIES = 20_000
MAX_SOCKET_MESSAGES = 5_000     # of one WebSocket
MAX_BODY = 262_144              # characters kept of one body, as the browser driver keeps of a page
MAX_BODIES = 100_000_000        # characters kept of all answers of an import together
# Objects, lists, elements and list separators a file may hold. Each costs many times its
# length in memory; a recording's bodies stay far below this.
MAX_STRUCTURE = 4_000_000

HAR, POSTMAN, BURP = "har", "postman", "burp"
UNREADABLE = "unreadable"

_TEXT_TYPE = re.compile(r"^$|^text/|json|xml|javascript|ecmascript|x-www-form-urlencoded|graphql|yaml|csv|grpc-web-text", re.I)


class ImportRefused(ValueError):
    """The file cannot be imported. The message is ours and quotes nothing of the file."""


@dataclass
class Entry:
    """One recorded request, as the file states it."""
    url: str = ""
    method: str = "GET"
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: str = ""
    body_known: bool = True             # False: the file says there was a body and does not hold it
    status: int | None = None           # None: the file holds no answer
    answer_headers: list[tuple[str, str]] = field(default_factory=list)
    answer_type: str = ""
    # Decodes the answer's body on demand: (text, completeness), at most `room` characters.
    answer_body: Callable[[int], tuple[str, str]] = lambda room: ("", "unknown")
    at: float | None = None             # epoch seconds, when the file states it with a time zone
    order: float | None = None          # sorts the entries of one file by time
    missing: tuple[str, ...] = ()       # variables without a value
    refused: str = ""                   # why the reader could not make a request of it
    detail: str = ""                    # e.g. the kind of authentication it could not write


@dataclass
class Reading:
    """What one file holds."""
    format: str
    entries: Iterator[Entry]
    over: int = 0                       # entries past MAX_ENTRIES, not looked at
    scripts: int = 0                    # scripts in the file; never run
    notes: list[str] = field(default_factory=list)


def as_dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def as_list(value: Any) -> list:
    return value if isinstance(value, list) else []


def as_text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def status_of(value: Any) -> int | None:
    """An HTTP status, or None: browsers write 0 for a request that got no answer."""
    ok = isinstance(value, int) and not isinstance(value, bool) and 100 <= value <= 599
    return value if ok else None


# --- the file ----------------------------------------------------------------

def decode_file(data: bytes) -> str:
    if len(data) > MAX_FILE_BYTES:
        raise ImportRefused(f"the file is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB")
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    return data.decode("utf-8-sig", "replace")


def parse_json(text: str) -> dict:
    if text.count("{") + text.count("[") > MAX_STRUCTURE or text.count(",") > 2 * MAX_STRUCTURE:
        raise ImportRefused("the file has more structure than a recording can have")
    try:
        document = json.loads(text)
    except RecursionError:
        raise ImportRefused("the file is nested too deeply") from None
    except json.JSONDecodeError as exc:
        raise ImportRefused(f"the file is not valid JSON (line {exc.lineno}, column {exc.colno})") from None
    except ValueError:      # an integer with thousands of digits
        raise ImportRefused("the file is not valid JSON") from None
    if not isinstance(document, dict):
        raise ImportRefused("the file is JSON, but not a recording")
    return document


# --- bodies ------------------------------------------------------------------

def _unpacked(raw: bytes, room: int) -> bytes | None:
    """`raw` decompressed when it is gzip or zlib data, never past `room` bytes; None when
    it is neither."""
    for window in (47, -15) if raw[:2] == b"\x1f\x8b" or raw[:1] == b"\x78" else (-15,):
        try:
            return zlib.decompressobj(window).decompress(raw, room)
        except zlib.error:
            continue
    return None


def body_reader(raw: bytes, content_type: str, encoding: str, *, cut: bool = False) -> Callable[[int], tuple[str, str]]:
    """Reads an answer's bytes as text: decompressed when still compressed, cut at the room
    there is. An answer that is no text is left out and marked. `cut`: `raw` itself is only
    the beginning of the body."""
    def text_of(room: int) -> tuple[str, str]:
        if not raw:
            return "", "complete"
        room = min(room, MAX_BODY)
        data, coded = raw, encoding.strip().lower()
        if raw[:2] == b"\x1f\x8b" or (coded in ("gzip", "x-gzip", "deflate") and _looks_binary(raw)):
            unpacked = _unpacked(raw, room + 1)
            if unpacked is None:
                return "", "binary_unsupported"
            data = unpacked
        elif not _TEXT_TYPE.search(content_type) or (coded not in ("", "identity") and _looks_binary(raw)):
            return "", "binary_unsupported"
        # UTF-8 needs at most four bytes a character: nothing past that can be kept.
        text = data[:4 * room + 4].decode("utf-8", "replace")
        whole = len(text) <= room and len(data) <= 4 * room + 4 and not cut
        return text[:room], "complete" if whole else "truncated"
    return text_of


def _looks_binary(raw: bytes) -> bool:
    """Whether bytes are not UTF-8 text (a proxy may have decoded a body and kept its header)."""
    try:
        raw[:1024].decode("utf-8")
    except UnicodeDecodeError as exc:
        return exc.start < min(len(raw), 1024) - 4
    return b"\x00" in raw[:1024]


def _base64_reader(text: str, content_type: str, encoding: str) -> Callable[[int], tuple[str, str]]:
    def text_of(room: int) -> tuple[str, str]:
        # Only as much as can be kept is decoded, with room for line breaks in the base64.
        wanted = 6 * min(room, MAX_BODY) + 1024
        part = "".join(text[:wanted].split())
        try:
            raw = base64.b64decode(part[:len(part) // 4 * 4])
        except (binascii.Error, ValueError):
            return "", "unknown"
        return body_reader(raw, content_type, encoding, cut=len(text) > wanted)(room)
    return text_of


def text_reader(text: str) -> Callable[[int], tuple[str, str]]:
    def text_of(room: int) -> tuple[str, str]:
        kept = text[:min(room, MAX_BODY)]
        return kept, "complete" if len(kept) == len(text) else "truncated"
    return text_of


def header(headers: list[tuple[str, str]], name: str) -> str:
    return next((v for n, v in headers if n.lower() == name), "")


# --- HAR ---------------------------------------------------------------------

def _pairs(value: Any) -> list[tuple[str, str]] | None:
    """[(name, value)] of a list of {"name", "value"}; None when it holds anything else."""
    found = []
    for item in as_list(value):
        item = as_dict(item)
        if not isinstance(item.get("name"), str) or not isinstance(item.get("value"), str):
            return None
        found.append((item["name"], item["value"]))
    return found


def _when(text: Any) -> tuple[float | None, float | None]:
    """(epoch seconds or None, sort key or None) of an ISO 8601 time."""
    try:
        when = datetime.fromisoformat(as_text(text)[:64])
        stamp = when.timestamp()
    except (ValueError, OverflowError, OSError):
        return None, None
    return (stamp if when.tzinfo is not None and stamp >= 0 else None), stamp


def _har_body(request: dict, entry: Entry) -> None:
    posted = as_dict(request.get("postData"))
    kind = as_text(posted.get("mimeType"))
    entry.body = as_text(posted.get("text"))
    if not entry.body and posted.get("params"):
        fields = _pairs(posted.get("params"))
        if fields is not None and (not kind or "urlencoded" in kind.lower()):
            entry.body = urlencode(fields)
    if kind and entry.body and not header(entry.headers, "content-type"):
        entry.headers.append(("Content-Type", kind))
    size = request.get("bodySize")
    entry.body_known = bool(entry.body) or not (
        posted.get("params") or (isinstance(size, int) and size > 0)
        or header(entry.headers, "content-length").strip().strip("0"))


def _har_entry(raw: Any) -> Entry:
    raw = as_dict(raw)
    request, response = as_dict(raw.get("request")), as_dict(raw.get("response"))
    url, method, headers = request.get("url"), request.get("method"), _pairs(request.get("headers"))
    if not isinstance(url, str) or not isinstance(method, str) or headers is None:
        return Entry(refused=UNREADABLE)
    entry = Entry(url=url, method=method, headers=headers, status=status_of(response.get("status")))
    entry.at, entry.order = _when(raw.get("startedDateTime"))
    if not header(headers, "cookie"):       # some exporters list the cookies only here
        cookies = _pairs(request.get("cookies"))
        if cookies is None:
            return Entry(refused=UNREADABLE)
        if cookies:
            headers.append(("Cookie", "; ".join(f"{n}={v}" for n, v in cookies)))
    _har_body(request, entry)
    if entry.status is None:
        return entry
    answer_headers, content = _pairs(response.get("headers")), as_dict(response.get("content"))
    if answer_headers is None:
        return Entry(refused=UNREADABLE)
    entry.answer_headers = []
    for name, value in answer_headers:
        # Chromium writes several cookies of one answer as one value with line breaks.
        lines = value.split("\n") if name.lower() == "set-cookie" else [value]
        entry.answer_headers += [(name, line) for line in lines]
    entry.answer_type = as_text(content.get("mimeType")) or header(entry.answer_headers, "content-type")
    text = as_text(content.get("text"))
    if as_text(content.get("encoding")).lower() == "base64":
        entry.answer_body = _base64_reader(text, entry.answer_type, header(entry.answer_headers, "content-encoding"))
    elif text or not content.get("size"):
        entry.answer_body = text_reader(text)
    return entry


def _socket_entries(raw: Any) -> Iterator[Entry]:
    """The messages sent over the WebSocket of an entry, each as the request that stands for it (socket_messages)."""
    rows = as_list(as_dict(raw).get("_webSocketMessages"))
    socket = _har_entry(raw) if rows else Entry(refused=UNREADABLE)
    scheme, _, rest = socket.url.partition("://")
    scheme = {"ws": "http", "wss": "https"}.get(scheme.lower(), scheme)
    if socket.refused or scheme not in ("http", "https") or not host_named(f"{scheme}://{rest}"):
        return
    sent = [as_dict(m) for m in rows[:MAX_SOCKET_MESSAGES]]
    messages = [(as_text(m.get("type")), as_text(m.get("data"))) for m in sent if m.get("opcode") == 1]
    url = f"{scheme}://{rest}".partition("#")[0]
    for ex, answered in socket_messages.from_recording(url, socket.headers, messages):
        yield Entry(url=ex.url, method=ex.method, headers=list(ex.request_headers.items()), body=ex.request_body,
                    status=200 if answered else None, answer_headers=list(ex.response_headers.items()),
                    answer_type=ex.response_headers.get("Content-Type", ""), answer_body=text_reader(ex.response_body),
                    at=socket.at, order=socket.order)


def read_har(log: dict, room: int, *, sockets: bool = False) -> Reading:
    entries = log["entries"]
    taken = entries[:room]
    found = (_har_entry(e) for e in taken)
    messages = (m for e in taken for m in _socket_entries(e)) if sockets else iter(())
    return Reading(HAR, chain(found, islice(messages, max(0, room - len(taken)))), over=max(0, len(entries) - room))


# --- Burp --------------------------------------------------------------------

_MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
_BURP_TIME = re.compile(r"[A-Z][a-z]{2} ([A-Z][a-z]{2}) (\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (\S{1,40}) (\d{4})")


def _burp_when(text: str) -> tuple[float | None, float | None]:
    """The same for Burp's "Thu Dec 25 08:22:00 GMT 2026". The zone is a name that can mean
    several offsets: unless it is GMT or UTC the time only sorts."""
    found = _BURP_TIME.fullmatch(text)
    if found is None or found[1] not in _MONTHS:
        return None, None
    iso = f"{found[7]}-{_MONTHS[found[1]]:02d}-{int(found[2]):02d}T{found[3]}:{found[4]}:{found[5]}+00:00"
    _, stamp = _when(iso)
    return (stamp if found[6] in ("GMT", "UTC") else None), stamp


def _burp_entry(item: burp_sitemap.BurpItem) -> Entry:
    if not item.sent:       # a link Burp saw and nobody requested
        return Entry(refused=UNREADABLE)
    url = item.url
    if "?" not in url and "?" in item.path:
        url += "?" + item.path.partition("?")[2]
    entry = Entry(url=url, method=item.method, headers=list(item.request_lines), body=item.request_body)
    entry.at, entry.order = _burp_when(item.time)
    if item.response_lines or item.response_bytes:
        entry.status = status_of(item.status)
    if entry.status is not None:
        entry.answer_headers = list(item.response_lines)
        entry.answer_type = header(entry.answer_headers, "content-type")
        entry.answer_body = body_reader(item.response_bytes, entry.answer_type,
                                        header(entry.answer_headers, "content-encoding"))
    return entry


def read_burp(text: str, room: int) -> Reading:
    if text.count("<") > MAX_STRUCTURE:
        raise ImportRefused("the file has more structure than a recording can have")
    try:
        items, malformed, over = burp_sitemap.read_items(text, room)
    except (ValueError, RecursionError) as exc:
        dtd = "DTD" in str(exc)
        raise ImportRefused("the file declares a DTD or entities of its own, which is refused" if dtd
                            else "the file is not a Burp XML export") from None
    if not items and not malformed:
        raise ImportRefused("the file is XML, but not a Burp XML export with items")

    def entries() -> Iterator[Entry]:
        for item in items:
            yield _burp_entry(item)
        for _ in range(malformed):
            yield Entry(refused=UNREADABLE)
    return Reading(BURP, entries(), over=over)


def host_named(url: str) -> str:
    """The host a URL names, for a list of what was left out; "" when it names none."""
    try:
        return (urlsplit(url).hostname or "")[:253]
    except ValueError:
        return ""
