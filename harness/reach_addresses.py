"""Which addresses the checks of what an SSRF reaches (validators.ssrf, P24) may put into a value.

One fixed list, read by the checks that build an address and by the sender that lets it out
(run_context_send.admit_hop), so no check can go past it:

  a cloud's metadata service   one named, harmless field each (FIELDS), the token step of AWS, and a made-up path
                               as a control. Any other path of it is refused, whichever check asks.
  the target's own loopback,   the ports and paths of SERVICES and BANNERS. The front page of the target's own port.
  engagement_terms.internal_addresses
  file:                        the two files of FILES, and a made-up name as a control
  dict:, gopher:, ftp:         a greeting: no command. ftp: (which logs in by itself) only to our own listener

Our listener redirects only to what `redirect_refusal` lets pass: never to a metadata service.

A metadata address is known in every spelling a URL parser may take for it: as one number, octal, hexadecimal or inside an IPv6
address, in full-width digits and dots, without slashes or a scheme, in percent, JSON and XML escapes, and inside a name that
carries it (169.254.169.254.example.org, a9fea9fe.example.org). What cannot be known here: a foreign name that merely resolves
to such an address, a page elsewhere that redirects to one, a bare number that the application itself makes an address of, and a
value it decodes in a way of its own (base64, a cipher). Nothing is resolved or decoded for that.

`refusal` reads every request of every check, so each step takes time in proportion to the length of the request.
"""
from __future__ import annotations

import ipaddress
import json
import re
import secrets
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

METADATA, SERVICES_LEG, PROTOCOLS, FILTER = "reach_metadata", "reach_services", "reach_protocols", "reach_filter"
LEGS = frozenset({METADATA, SERVICES_LEG, PROTOCOLS, FILTER})
CLOSED = "http://127.0.0.1:1/"          # nothing answers here

_LINK_LOCAL = "169.254.169.254"
_ALIBABA = "100.100.100.200"
# 169.254.170.2 and .23 hand out the credentials of a container, 168.63.129.16 is Azure's wire server.
_METADATA_IPS = frozenset({_LINK_LOCAL, _ALIBABA, "169.254.170.2", "169.254.170.23", "168.63.129.16", "192.0.0.192",
                           "fd00:ec2::254", "fd00:ec2::23", "fd20:ce::254"})
_METADATA_NAMES = frozenset({"metadata.google.internal", "metadata.goog", "metadata", "instance-data", "instance-data.ec2.internal"})


@dataclass(frozen=True)
class Field:
    """One harmless field of a metadata service: where it is and what form it has."""
    cloud: str
    what: str
    url: str
    form: str
    headers: dict[str, str] = field(default_factory=dict)
    token: bool = False         # behind the token step


FIELDS: tuple[Field, ...] = (
    Field("AWS", "region", f"http://{_LINK_LOCAL}/latest/meta-data/placement/region", r"[a-z]{2}(?:-[a-z]+){1,2}-\d"),
    Field("AWS", "region", f"http://{_LINK_LOCAL}/latest/meta-data/placement/region", r"[a-z]{2}(?:-[a-z]+){1,2}-\d", token=True),
    Field("Google Cloud", "zone", "http://metadata.google.internal/computeMetadata/v1/instance/zone",
          r"projects/\d+/zones/[a-z]+-[a-z]+\d+-[a-z]", {"Metadata-Flavor": "Google"}),
    Field("Azure", "instance type", f"http://{_LINK_LOCAL}/metadata/instance/compute/vmSize?api-version=2021-02-01&format=text",
          r"(?:Standard|Basic)_[A-Z]+\d+[A-Za-z0-9_-]*", {"Metadata": "true"}),
    Field("Oracle Cloud", "instance type", f"http://{_LINK_LOCAL}/opc/v1/instance/shape", r"(?:VM|BM)\.[A-Za-z][A-Za-z0-9.]+"),
    Field("Oracle Cloud", "instance type", f"http://{_LINK_LOCAL}/opc/v2/instance/shape", r"(?:VM|BM)\.[A-Za-z][A-Za-z0-9.]+",
          {"Authorization": "Bearer Oracle"}),
    Field("Alibaba Cloud", "region", f"http://{_ALIBABA}/latest/meta-data/region-id", r"(?:cn|ap|us|eu|me|na)-[a-z]+(?:-\d+|-[a-z]+)?"),
    Field("DigitalOcean", "region", f"http://{_LINK_LOCAL}/metadata/v1/region", r"(?:nyc|ams|sfo|sgp|lon|fra|tor|blr|syd|atl|ric)\d"),
)
TOKEN_STEP = f"http://{_LINK_LOCAL}/latest/api/token"
TOKEN_SECONDS = {"X-aws-ec2-metadata-token-ttl-seconds": "30"}
TOKEN_HEADER = "X-aws-ec2-metadata-token"


@dataclass(frozen=True)
class Service:
    name: str
    port: int
    path: str
    known_by: str       # a pattern of its page or its greeting


SERVICES: tuple[Service, ...] = (
    Service("Elasticsearch", 9200, "/", r"You Know, for Search"),
    Service("OpenSearch", 9200, "/", r"The OpenSearch Project: https://opensearch\.org"),
    Service("CouchDB", 5984, "/", r"\\?\"couchdb\\?\"\s*:\s*\\?\"Welcome"),
    Service("Docker", 2375, "/version", r"\\?\"MinAPIVersion\\?\"\s*:"),
    Service("Consul", 8500, "/ui/", r"Consul by HashiCorp"),
    Service("RabbitMQ", 15672, "/", r"<title>RabbitMQ Management"),
    Service("Prometheus", 9090, "/", r"<title>Prometheus Time Series"),
    Service("nginx", 80, "/", r"<title>Welcome to nginx!"),
    Service("Apache", 80, "/", r"<title>Apache2 [A-Za-z ]*Default Page"),
    Service("Tomcat", 8080, "/", r"<title>Apache Tomcat/\d"),
)
BANNERS: tuple[Service, ...] = (
    Service("SSH", 22, "/_", r"SSH-2\.0-[\x21-\x7e]+"),
    Service("SMTP", 25, "/_", r"220[ -][^\r\n]{0,200}SMTP"),
    Service("FTP", 21, "/_", r"220[ -][^\r\n]{0,200}FTP"),
)
_PAGES = frozenset((s.port, s.path) for s in SERVICES)
_GREETERS = frozenset(s.port for s in BANNERS)

FILES = {"file:///etc/hostname": "the name of the machine", "file:///c:/windows/win.ini": "a settings file every Windows has"}
_NO_FILE = re.compile(r"file:///no-such-file-[0-9a-f]{16}\Z")
_NO_PAGE = re.compile(r"/no-such-page-[0-9a-f]{16}\Z")

_END = r"\s\"'<>`{}|^"      # what ends an address inside a text
# The schemes that many parsers read with one slash or none ("http:host/path").
_SPECIAL = re.compile(r"(?:https?|wss?|ftps?|gopher|dict)\Z", re.I)
# The lookbehind gives a scheme one place to start, so a long run of letters is read once.
_SCHEME = re.compile(r"(?<![a-z0-9+.-])[a-z0-9+.-]+:", re.I)
_REST = re.compile(f"[^{_END}]*")
_MAX_READ = 4_000_000       # characters read for the addresses of one text, which may stand inside each other
_WORDS = re.compile(f"[^{_END}]+")
_MARKED = re.compile(r"[./\\:]")       # a word without any of these holds no address
_PARTS = re.compile(r"([^/\\?#]*)([/\\]+|[?#]|\Z)")
_PIECES = re.compile(r"([@:=&,;()\[\]])")
_NUMBERS = re.compile(r"(?:0x[0-9a-f]*|[0-9]+)(?:\.(?:0x[0-9a-f]*|[0-9]+)){0,3}\Z")
_V6 = re.compile(r"(?<![0-9a-f:.])[0-9a-f:.]{3,}", re.I)
_V6_HINT = re.compile(r"a9fe|6464|ec2:|ce:|a83f|c000|[0-9]\.[0-9]")     # what every IPv6 spelling of _METADATA_IPS has
_LONGEST_V6 = 45
_VALUES_END = "\x1f"        # stands between two values of a request: it ends an address and is no part of a text
_FETCHED, _OPENED = ("ssrf", "fetched"), ("ssrf", "opened")


def no_file() -> str:
    return f"file:///no-such-file-{secrets.token_hex(8)}"


def no_page() -> str:
    return f"/no-such-page-{secrets.token_hex(8)}"


# -- what the run knows --------------------------------------------------------------
def _input(method: str, url: str, loc: str, name: str) -> tuple[str, str, str, str]:
    return (method or "GET").upper(), url.partition("?")[0], loc, name


def note_fetched(run: Any, exchange: Any, loc: str, name: str) -> None:
    """The ssrf check saw this input fetch our listener."""
    if run is not None:
        run.probed_inputs.setdefault(_FETCHED, set()).add(_input(exchange.method, exchange.url, loc, name))


def fetched(run: Any, exchange: Any, loc: str, name: str) -> bool:
    return _input(exchange.method, exchange.url, loc, name) in run.probed_inputs.get(_FETCHED, ())


def open_address(run: Any, host: str, port: int) -> None:
    """A listener of this run's own may be named in a value."""
    run.probed_inputs.setdefault(_OPENED, set()).add((canonical(host), int(port)))


def _opened(run: Any, host: str, port: int) -> bool:
    return (canonical(host), port) in (getattr(run, "probed_inputs", None) or {}).get(_OPENED, ())


def internal_addresses() -> tuple[str, ...]:
    """The addresses the engagement terms list for this."""
    from harness import engagement_terms
    return engagement_terms.current().internal_addresses


# -- one spelling of a host ------------------------------------------------------------
def _number(part: str) -> int | None:
    try:
        if part[:2].lower() == "0x":
            return int(part[2:] or "0", 16)
        return int(part, 8) if len(part) > 1 and part[0] == "0" else int(part, 10)
    except ValueError:
        return None


def _joined(numbers: list[int | None], run_over: bool = False) -> int | None:
    """The IPv4 address of one to four numbers, the last of which fills what is left. Some parsers let a number that is too
    large run over."""
    *head, last = (n for n in numbers if n is not None)
    if len(head) + 1 != len(numbers):
        return None
    room = 256 ** (4 - len(head))
    if run_over:
        head, last = [n % 256 for n in head], last % room
    if any(n > 255 for n in head) or last >= room:
        return None
    return last + sum(n << (24 - 8 * i) for i, n in enumerate(head))


def canonical(host: str) -> str:
    """`host` in one spelling: numbers as a dotted address, an IPv4 address inside an IPv6 one as itself."""
    host = host.strip().strip("[]").rstrip(".").lower().partition("%")[0]
    if _NUMBERS.match(host):
        numbers = [_number(p) for p in host.split(".")]
        value = None if None in numbers else _joined(numbers)
        return host if value is None else str(ipaddress.IPv4Address(value))
    if ":" not in host or len(host) > _LONGEST_V6:
        return host
    try:
        address = ipaddress.IPv6Address(host)
    except ValueError:
        return host
    inside = address.ipv4_mapped or address.sixtofour
    if inside is None and address.packed[:12] in (bytes(12), b"\x00\x64\xff\x9b" + bytes(8)) and int(address) > 1:
        inside = ipaddress.IPv4Address(address.packed[12:])
    return str(inside) if inside else str(address)


def is_loopback(host: str) -> bool:
    name = canonical(host)
    if name in ("localhost", "ip6-localhost", "ip6-loopback") or name.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(name)
    except ValueError:
        return False
    return address.is_loopback or address.is_unspecified


_METADATA_NUMBERS = {int(ipaddress.IPv4Address(ip)) for ip in _METADATA_IPS if ":" not in ip}
_CARRIED = re.compile("(?<![0-9])(?:{})(?![0-9])|(?:^|[.-])(?:0x)?(?:{})(?:[.-]|$)".format(
    "|".join(ip.replace(".", "[.-]") for ip in sorted(_METADATA_IPS) if ":" not in ip),
    "|".join(f"{n:08x}" for n in sorted(_METADATA_NUMBERS))))


def _is_metadata(host: str) -> bool:
    host = host.strip("[]").rstrip(".").lower().partition("%")[0]
    if _NUMBERS.match(host):
        parts = host.split(".")
        # Some parsers read a number with a leading zero as decimal.
        decimal = [p if p[:2] == "0x" else p.lstrip("0") or "0" for p in parts]
        ways = ([_number(p) for p in way] for way in (parts, decimal))
        return any(None not in way and _joined(way, run_over=True) in _METADATA_NUMBERS for way in ways)
    if host in _METADATA_NAMES or canonical(host) in _METADATA_IPS:
        return True
    # a name that carries the address: 169-254-169-254.example.org, a9fea9fe.example.org, fd00-ec2--254.example.org
    return "." in host and (bool(_CARRIED.search(host)) or ("-" in host and any(
        canonical(label.replace("-", ":")) in _METADATA_IPS for label in host.split(".") if "--" in label or label.count("-") == 7)))


# -- the rule ----------------------------------------------------------------------------
_UNSEEN = frozenset("\0\u00ad\u034f\u180e\u200b\u200c\u200d\u2060\ufeff") | {chr(c) for c in range(0xFE00, 0xFE10)}
_DOTS = frozenset("\u3002\uff0e\uff61")
_WIDE_ESCAPE = re.compile(r"[\\%]u([0-9a-f]{4})", re.I)
_XML_ESCAPE = re.compile(r"&#(?:x0*([0-9a-f]{1,4})|0*([0-9]{1,5}));?", re.I)


def _folded(text: str) -> str:
    """`text` as a URL parser reads its characters: full-width and circled digits as digits (NFKC), unseen ones left out. One
    character at a time, as normalising a whole text can take the square of its length."""
    if text.isascii():
        return text.replace("\0", "")
    table: dict[int, str] = {}
    for char in set(text):
        if char in _UNSEEN:
            table[ord(char)] = ""
        elif char in _DOTS:
            table[ord(char)] = "."
        elif not char.isascii() and (plain := unicodedata.normalize("NFKC", char)).isascii():
            table[ord(char)] = plain
    return text.translate(table)


_PERCENT = re.compile(r"(?:%[0-9a-f]{2})+", re.I)


def _unquoted(text: str) -> str:
    """urllib's unquote, which takes seconds for a long text that is not ASCII: it cuts it at every such character."""
    return _PERCENT.sub(lambda m: bytes.fromhex(m[0].replace("%", "")).decode("utf-8", "replace"), text)


_BREAKS = re.compile(r"[\t\r\n]+")


def _spellings(text: str, joined: bool = False) -> list[str]:
    """`text`, and what is left after undoing the escapes it may be wrapped in. `joined`: without its tabs and line breaks, which
    a URL parser drops before it reads an escape; so they go before each undoing."""
    now = _BREAKS.sub("", text) if joined else text
    found = [now]
    for _ in range(4):
        now = _WIDE_ESCAPE.sub(lambda m: chr(int(m[1], 16)), _unquoted(now)).replace("\\/", "/")
        now = _folded(_XML_ESCAPE.sub(lambda m: chr(int(m[1], 16) if m[1] else int(m[2])), now))
        now = _BREAKS.sub("", now) if joined else now
        if now in found:
            break
        found.append(now)
    return found


def _split(address: str) -> tuple[str, str, int | None, str] | None:
    """(scheme, host, port, path with query) of an absolute address; None when it cannot be read."""
    try:
        scheme, _, rest = address.replace("\\", "/").partition(":")
        parts = urlsplit(f"{scheme}://{rest.lstrip('/')}" if _SPECIAL.match(scheme) else f"{scheme}:{rest}")
        return parts.scheme.lower(), parts.hostname or "", parts.port, (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    except ValueError:
        return None


_METADATA_PATHS = {canonical(urlsplit(f.url).hostname or ""): set[str]() for f in FIELDS}
for _f in FIELDS:
    _METADATA_PATHS[canonical(urlsplit(_f.url).hostname or "")].add(urlsplit(_f.url)._replace(scheme="", netloc="").geturl())
_METADATA_PATHS[_LINK_LOCAL].add(urlsplit(TOKEN_STEP).path)


_NOT_A_FIELD = "an address of a cloud's metadata service that is not one of the harmless fields the metadata check reads"
_A_FIELD = re.compile(rf"(?<![A-Za-z0-9+.-])http://({'|'.join(map(re.escape, sorted(_METADATA_PATHS)))})(?::80)?(/[^{_END}]*)")


def _without_fields(text: str) -> str:
    """`text` without the addresses that the metadata check may read."""
    return _A_FIELD.sub(lambda m: " " if m[2] in _METADATA_PATHS[m[1]] or _NO_PAGE.match(m[2]) else m[0], text)


def _names_metadata(text: str, names: bool = True) -> bool:
    """Whether `text` holds an address of a metadata service. A name or a number without a dot counts only where a parser
    looks for a host: `metadata: foo` is a text. `names`: whether such a name counts everywhere there, or only as the whole host
    after two slashes."""
    if any(_is_metadata_v6(run.lower().rstrip(".")) for run in set(_V6.findall(text)) if run.count(":") > 1):
        return True
    seen: set[tuple[str, bool, bool]] = set()
    for token in filter(_MARKED.search, _WORDS.findall(text)):
        before, sep = "", ""
        for part, after in _PARTS.findall(token):
            host, to_path = _host_follows(before, sep), after[:1] in _SLASHES and sep[:1] not in _SLASHES
            if host or "." in part or ":" in part or (to_path and part[-1:].isalnum()):
                for found in _hosts(part, host, to_path, len(sep) > 1):
                    if found not in seen and (names or found[2]) and _is_metadata(found[0]):
                        return True
                    seen.add(found)
            before, sep = part, after
    return False


_SLASHES = ("/", "\\")


def _is_metadata_v6(run: str) -> bool:
    """Whether a run of hexadecimal digits, colons and dots is such an address, with or without a port behind it."""
    if not _V6_HINT.search(run):
        return False
    run = run[1:] if run[0] == ":" != run[1] else run
    return canonical(run) in _METADATA_IPS or canonical(run.rpartition(":")[0]) in _METADATA_IPS


def _host_follows(before: str, sep: str) -> bool:
    """Whether a parser looks for a host behind `sep`, which stands behind `before`."""
    if sep[:1] not in _SLASHES:
        return False
    if before[-1:] == ":":      # behind a scheme; one letter is a drive (C:\\)
        return bool(_SPECIAL.search(before[-7:-1])) or (len(sep) == 2 and len(before) > 2)
    return len(sep) > 1 and (not before or before[-1] in "=,;(&[")


def _hosts(part: str, host: bool, to_path: bool, two: bool) -> Iterator[tuple[str, bool, bool]]:
    """What in `part`, a text between slashes, may be a host: (it, whether a parser looks for one there, whether it is one
    without doubt: a number, a name with a dot, or the whole host after two slashes). `to_path`: a path follows, and none came
    before. `two`: two slashes stand before `part`."""
    pieces = _PIECES.split(part)
    for i in range(0, len(pieces), 2):
        piece, more = pieces[i], pieces[i + 1:i + 2]
        if piece and (host or "." in piece or (to_path and not more and piece[0].isdigit())):
            whole = two and (not more or (more == [":"] and pieces[i + 2].isdigit()))
            yield piece, host, whole or "." in piece or piece[0].isdigit()
        host = host or (more == [":"] and bool(_SPECIAL.search(piece[-6:])))


def _reach_refusal(run: Any, own: tuple[str, int], address: str) -> str:
    """Why a check of LEGS may not name `address`, or "". `own`: host and port of the target itself."""
    if address in FILES or _NO_FILE.match(address):
        return ""
    parts = _split(address)
    if parts is None or parts[0] == "file":
        return "a file or an address that is not on the fixed list of harmless ones"
    scheme, host, port, path = parts
    if port is not None and _opened(run, host, port):
        return ""
    inside = is_loopback(host) or canonical(host) in {canonical(a) for a in internal_addresses()}
    if scheme in ("http", "https"):
        port = port or (443 if scheme == "https" else 80)
        if (canonical(host), port) == own:
            return ""
        if not inside:
            return "" if _public(host) else "an internal address that engagement_terms.internal_addresses does not list"
        if port == 1 or (port, path) in _PAGES or (is_loopback(host) and port == own[1] and path == "/"):
            return ""
        return "a port or a path of an internal address that is not on the fixed list"
    if scheme == "gopher" and inside and port in _GREETERS and path == "/_":
        return ""
    return f"a {scheme}: address that is not one of the harmless greetings"


def _public(host: str) -> bool:
    try:
        return ipaddress.ip_address(canonical(host)).is_global
    except ValueError:
        return True         # a name of the captured request; the checks themselves name none


def _strings(value: Any) -> Iterator[str]:
    left = [value]
    while left:
        value = left.pop()
        if isinstance(value, str):
            yield value
        elif isinstance(value, (list, tuple)):
            left.extend(value)


def _values(url: str, body: str) -> Iterator[str]:
    """Every value of a request on its own, so that an address in one ends where the value does."""
    parts = urlsplit(url)
    yield "/" + unquote(parts.path).lstrip("/")
    for pair in parse_qsl(parts.query, keep_blank_values=True):
        yield from pair
    if not body:
        return
    try:
        # pairs and not a dict: of two members with one name, a dict would show the last only
        yield from _strings(json.loads(body, object_pairs_hook=list))
        return
    except (ValueError, RecursionError):
        pass
    if re.match(r"[^\s<>=&]+=", body) and "\n" not in body.strip():
        for pair in parse_qsl(body, keep_blank_values=True):
            yield from pair
    else:
        yield body


def refusal(run: Any, capability: str, url: str, headers: dict[str, str] | None, body: Any) -> str:
    """Why this request is not sent because of an address inside it, or ""."""
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body or "")
    try:
        at = urlsplit(url)
        own = canonical(at.hostname or ""), at.port or (443 if at.scheme == "https" else 80)
        values = list(_values(url, text))
    except ValueError:
        own, values = ("", 0), [url, text]
    for joined, leg in ((_VALUES_END.join(values), capability), (_VALUES_END.join(str(v) for v in (headers or {}).values()), "")):
        read: set[str] = set()
        for spelled in _spellings(joined) if joined else ():
            if why := _text_refusal(run, leg, own, spelled):
                return why
            if not _BREAKS.search(spelled):
                continue
            for whole in _spellings(_without_fields(spelled) if leg == METADATA else spelled, joined=True):
                if whole in read:
                    break       # the rest of this row was read with it
                read.add(whole)
                if _names_metadata(_without_fields(whole) if leg == METADATA else whole, names=False):
                    return _NOT_A_FIELD
    return ""


def _text_refusal(run: Any, capability: str, own: tuple[str, int], text: str) -> str:
    if capability == METADATA:
        text = _without_fields(text)
    if _names_metadata(text):
        return _NOT_A_FIELD
    if capability not in LEGS:
        return ""
    read = end = 0
    for match in _SCHEME.finditer(text):
        scheme = match[0][:-1].lstrip("0123456789+.-")
        # Judged before the rest is read: a text may hold very many colons.
        if match.start() < end or not scheme or not (text[match.end():match.end() + 1] in ("/", "\\") or _SPECIAL.match(scheme)):
            continue
        rest = _REST.match(text, match.end())
        if not rest or not rest[0]:
            continue
        read += len(rest[0])
        if read > _MAX_READ:
            return "more addresses in one request than can be looked at"
        address = f"{scheme}:{rest[0]}"
        if why := _reach_refusal(run, own, address):
            return why
        if address in FILES:        # c:/windows inside it is none of its own
            end = rest.end()
    return ""


def redirect_refusal(run: Any, own_port: int, location: str) -> str:
    """Why our listener does not send a client on to `location`, or ""."""
    parts = _split(location)
    if parts is None or parts[0] != "http" or _is_metadata(parts[1]) or not is_loopback(parts[1]):
        return "our listener redirects to a page of the target's own loopback only"
    return _reach_refusal(run, ("", own_port), location)


__all__ = ["BANNERS", "CLOSED", "FIELDS", "FILES", "FILTER", "Field", "LEGS", "METADATA", "PROTOCOLS", "SERVICES", "SERVICES_LEG",
           "Service", "TOKEN_HEADER", "TOKEN_SECONDS", "TOKEN_STEP", "canonical", "fetched", "internal_addresses", "is_loopback",
           "no_file", "no_page", "note_fetched", "open_address", "redirect_refusal", "refusal"]
