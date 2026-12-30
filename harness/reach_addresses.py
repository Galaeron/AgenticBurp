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
"""
from __future__ import annotations

import ipaddress
import json
import re
import secrets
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

_ADDRESS = re.compile(r"([a-z][a-z0-9+.-]*):(?=[/\\]{1,3})([^\s\"'<>`{}|^]*)", re.I)
# "//host/path" and "host/path" without a scheme count for a metadata host as well.
_BARE = re.compile(r"[^\s\"'<>`{}|^=&,;()]+")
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


def canonical(host: str) -> str:
    """`host` in one spelling: numbers as a dotted address, an IPv4 address inside an IPv6 one as itself."""
    host = host.strip().strip("[]").rstrip(".").lower().partition("%")[0]
    parts = [_number(p) for p in host.split(".")]
    if 1 <= len(parts) <= 4 and all(p is not None for p in parts):
        numbers = [p for p in parts if p is not None]
        *head, last = numbers
        if all(0 <= n < 256 for n in head) and 0 <= last < 256 ** (5 - len(numbers)):
            value = last + sum(n << (24 - 8 * i) for i, n in enumerate(head))
            return str(ipaddress.IPv4Address(value))
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host
    if isinstance(address, ipaddress.IPv6Address):
        inside = address.ipv4_mapped or address.sixtofour
        if inside is None and address.packed[:12] in (bytes(12), b"\x00\x64\xff\x9b" + bytes(8)) and int(address) > 1:
            inside = ipaddress.IPv4Address(address.packed[12:])
        return str(inside) if inside else str(address)
    return str(address)


def is_loopback(host: str) -> bool:
    name = canonical(host)
    if name in ("localhost", "ip6-localhost", "ip6-loopback") or name.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(name)
    except ValueError:
        return False
    return address.is_loopback or address.is_unspecified


def _is_metadata(host: str) -> bool:
    name = canonical(host)
    # a name that carries the address (169.254.169.254.example.org, 169-254-169-254.example.org)
    return name in _METADATA_IPS or name in _METADATA_NAMES or any(
        ip in name or ip.replace(".", "-") in name for ip in (_LINK_LOCAL, _ALIBABA, "169.254.170.2"))


# -- the rule ----------------------------------------------------------------------------
def _spellings(text: str) -> set[str]:
    """`text`, and what is left after undoing the escapes it may be wrapped in."""
    found, now = {text}, text
    for _ in range(4):
        now = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m[1], 16)), unquote(now)).replace("\\/", "/")
        if now in found:
            break
        found.add(now)
    return found


def _split(address: str) -> tuple[str, str, int | None, str] | None:
    """(scheme, host, port, path with query) of an absolute address; None when it cannot be read."""
    try:
        parts = urlsplit(address.replace("\\", "/"))
        return parts.scheme.lower(), parts.hostname or "", parts.port, (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    except ValueError:
        return None


_METADATA_PATHS = {canonical(urlsplit(f.url).hostname or ""): set[str]() for f in FIELDS}
for _f in FIELDS:
    _METADATA_PATHS[canonical(urlsplit(_f.url).hostname or "")].add(urlsplit(_f.url)._replace(scheme="", netloc="").geturl())
_METADATA_PATHS[_LINK_LOCAL].add(urlsplit(TOKEN_STEP).path)


def _metadata_refusal(capability: str, scheme: str, host: str, port: int | None, path: str) -> str:
    allowed = _METADATA_PATHS.get(canonical(host), ())
    if capability == METADATA and scheme == "http" and port in (None, 80) and (path in allowed or _NO_PAGE.match(path)):
        return ""
    return "an address of a cloud's metadata service that is not one of the harmless fields the metadata check reads"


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
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, inner in value.items():
            yield str(key)
            yield from _strings(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from _strings(inner)


def _values(url: str, body: str) -> Iterator[str]:
    """Every value of a request on its own, so that an address in one ends where the value does."""
    parts = urlsplit(url)
    yield unquote(parts.path)
    for pair in parse_qsl(parts.query, keep_blank_values=True):
        yield from pair
    if not body:
        return
    try:
        yield from _strings(json.loads(body))
        return
    except ValueError:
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
    for value, leg in [*((v, capability) for v in values), *((str(v), "") for v in (headers or {}).values())]:
        for spelled in _spellings(value) if value else ():
            if why := _text_refusal(run, leg, own, spelled):
                return why
    return ""


def _text_refusal(run: Any, capability: str, own: tuple[str, int], text: str) -> str:
    start = 0
    while match := _ADDRESS.search(text, start):
        # An address may stand inside another one's query; a listed one is read as a whole.
        start = match.end() if match[0] in FILES else match.end(1) + 1
        parts = _split(match[0])
        if parts is not None and _is_metadata(parts[1]):
            if why := _metadata_refusal(capability, *parts):
                return why
        elif capability in LEGS and (why := _reach_refusal(run, own, match[0])):
            return why
    for word in _BARE.findall(_ADDRESS.sub(" ", text)):
        parts = _split("http://" + word.lstrip("/\\"))
        if parts is not None and ("." in parts[1] or ":" in parts[1]) and _is_metadata(parts[1]):
            return _metadata_refusal("", *parts)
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
