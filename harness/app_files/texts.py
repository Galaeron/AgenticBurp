"""Routes, secrets and versions in the texts of a file, in time that grows with its size.

Each search starts at a fixed word and reads a bounded number of characters from there; a long text is taken in windows, and the
clock is asked between them. What a value is, and its masked form, come from confidential_info_detector.
"""
from __future__ import annotations

import base64
import binascii
import re
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import dataclass
from urllib.parse import urlsplit

from harness import confidential_info_detector as detector, random_strings
from harness.js_endpoint_extractor import _OPEN_CALL, _VERB_CALL, _looks_like_endpoint
from harness.placeholder_values import is_placeholder

from .box import Box
from .report import LEAD, LOOKS_LIKE, SHOWN, Report, Route, Secret, masked

_WINDOW, _OVERLAP = 1 << 20, 20_000
_TOKEN = re.compile(
    r"""(?:(?<![A-Za-z0-9])(?:AKIA|AIza|xox[baprs]-|gh[pousr]_|github_pat_|glpat-|npm_|[sr]k_live_|GOCSPX-|SG\.|sk-(?:ant|proj|svcacct|admin)-|eyJ)"""
    r"""|https://hooks\.slack\.com/|\$2[abxy]?\$|\$argon2|\$[156]\$|pbkdf2_sha|scrypt:)[^\s"'<>`\\\x00]{1,1000}""")
_TOKEN_STARTS = ("AKIA", "AIza", "xox", "gh", "glpat-", "npm_", "k_live_", "GOCSPX-", "SG.", "sk-", "eyJ", "hooks.slack", "$", "pbkdf2_sha", "scrypt:")
_LOGIN = re.compile(r"""(?i)\b(mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqps?|https?|ftp|mqtts?)://"""
                    r"""([^\s:/@"'<>\\]{1,100}):([^\s/@"'<>\\]{1,200})@([^\s/"'<>\\]{1,200})""")
_NAMED = re.compile(r"""(?i)(aws_?secret_?(?:access_?)?key|passw(?:or)?d|passphrase|secret|api[_-]?key|auth[_-]?token|access[_-]?token|private[_-]?key)"""
                    r"""([\w\-]{0,20})["']?\s{0,4}(?:=>|:=|[:=]|["'],)\s{0,4}["']([^"'\s\x00]{6,200})["']""")
_SETTING = re.compile(r"""(?m)^[ \t]{0,20}(?:export[ \t]+|set[ \t]+)?([\w.\-]{0,40}(?i:passw(?:or)?d|passphrase|secret|token|api_?key|private_?key|psk)\w{0,20})[ \t]?=[ \t]?"""
                      r"""([^\s"'\x00#;]{6,200})[ \t]*$""")
_CODE = re.compile(r"\.(?:[cm]?jsx?|tsx?|html?|css|py|rb|java|kt|swift|[ch](?:pp)?|cc|go|rs|php|lua|sol|map|md)$")      # there it is an assignment
# The digests of an empty text: many files hold them, and they stand for nothing.
_OF_NOTHING = frozenset({"d41d8cd98f00b204e9800998ecf8427e", "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"})
_NO_PASSWORD = re.compile(r"(?i)^(?:pass(?:w(?:or)?d)?|pwd?|secret|token|user(?:name)?|key|foo|bar)$")
_BEGIN = "-----BEGIN "
_PEM_KIND = re.compile(r"(?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY")
_URL = re.compile(r"""(?i)(https?|wss?|ftp|mqtts?)://([^\s"'<>`\\\x00-\x1f|^()\[\],;*]{3,400})""")
_QUOTED = re.compile(r"""["'`](\.?/(?!/)[A-Za-z0-9_\-./~%${}:]{1,200}(?:\?[A-Za-z0-9_\-.~%=&:/+${}]{0,200})?)["'`]""")
_API_WORD = re.compile(r"""["'`]((?:api|rest|graphql|v\d{1,2})/[A-Za-z0-9_\-./~%${}:]{1,200})["'`]""")
_LINE = re.compile(r"(?m)^(/?(?:[A-Za-z0-9_\-.{}]{1,60}/){1,12}[A-Za-z0-9_\-.{}]{0,60}|/[A-Za-z0-9_\-]{3,60})(\?[^\s]{0,200})?$")
# Folders of an operating system, which are no routes.
_SYSTEM = re.compile(r"^/(?:system|proc|sys|dev|data|etc|usr|lib\d*|bin|sbin|tmp|var|opt|storage|sdcard|mnt|vendor|apex|product|private|Library|"
                     r"Applications|Users|Volumes|home|root|run|build|src|external|out|b|acct|sdk_ext)(?:/|$)")
# Names of an XML space or a schema: nothing is served to the application there.
_SPACES = re.compile(r"(?i)^(?:schemas\.android\.com|schemas\.xmlsoap\.org|schemas\.microsoft\.com|www\.w3\.org|ns\.adobe\.com|xmlpull\.org|"
                     r"json-schema\.org|xml\.org|java\.sun\.com|xmlns\.jcp\.org|xml\.apache\.org|purl\.org|www\.apple\.com)$")
_LIBRARY = re.compile(r"(?:^|/)(?:node_modules|bower_components|site-packages|vendor|third[_-]?party|webpack)(?:/|$)")
_EXAMPLE_PLACE = re.compile(r"(?i)(?:^|/)(?:tests?|__tests__|specs?|examples?|samples?|docs?|fixtures?|testdata|mocks?|harness(?:es)?|licen[cs]es?)(?:/|\.|$)")
_EXAMPLE_VALUE = re.compile(r"(?i)example|sample|dummy|changeme|change_me|placeholder|your[_-]|insert[_-]|xxxx|1234567|abcdef|test[_-]?key|foobar")
_HOST = re.compile(r"(?i)^(?:[a-z0-9_](?:[a-z0-9_\-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9\-]{1,30}$|^\d{1,3}(?:\.\d{1,3}){3}$|^localhost$")
_JS_PIECES = re.compile(
    r"""(?P<note>//[^\n]*|/\*(?:.*?\*/|.*+))|"(?:[^"\\\n]|\\.)*+"?|'(?:[^'\\\n]|\\.)*+'?|`(?:[^`\\]|\\.)*+`?"""
    r"""|(?<=[(,=:\[!&|?{};\n])\s{0,20}/(?![/*])(?:[^/\\\n\[]|\\.|\[(?:[^\]\\\n]|\\.){0,200}+\]){1,2000}+/""", re.S)


def of_library(path: str) -> bool:
    return bool(_LIBRARY.search(path))


def printable(data: bytes) -> str:
    """The bytes as text of the same length: what is no printable character is a line break, so a place is an offset."""
    return data.translate(_TABLE).decode("latin-1")


_TABLE = bytes(b if 32 <= b < 127 or b == 9 else 10 for b in range(256))
_WIDE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")


def wide(data: bytes) -> str:
    """The texts of two bytes a character, one a line (Windows programs keep theirs so)."""
    return "\n".join(m[0][::2].decode("latin-1") for m in _WIDE.finditer(data))


def without_comments(text: str) -> str:
    """JavaScript, Solidity and their like with blanks for comments: same length, same lines."""
    def blank(m: re.Match[str]) -> str:
        note = m["note"]
        return m[0] if note is None else re.sub(r"[^\n]", " ", note)
    return _JS_PIECES.sub(blank, text)


@dataclass
class Text:
    """One text of the file, and how a place in it is named."""
    path: str
    text: str
    by_line: bool = True        # else by offset
    each_line: bool = False     # every line is a text of its own, so a whole line may be a route
    any_path: bool = True       # else such a line has to begin like an interface: a program's tables are full of paths

    def __post_init__(self) -> None:
        self._breaks: list[int] | None = None

    def place(self, at: int) -> str:
        if not self.by_line:
            return "" if self.each_line else f"byte {at:#x}"
        if self._breaks is None:
            self._breaks = [m.start() for m in re.finditer("\n", self.text)]
        return f"line {bisect_right(self._breaks, at - 1) + 1}"

    def windows(self, box: Box) -> Iterator[tuple[int, int, str]]:
        """(offset, from where on a match belongs to the next window, the window)."""
        for start in range(0, max(len(self.text), 1), _WINDOW):
            box.tick()
            yield start, _WINDOW, self.text[start:start + _WINDOW + _OVERLAP]


def scan(source: Text, report: Report, box: Box, *, secrets: bool = True, routes: bool = True) -> None:
    library = of_library(source.path)
    for start, own, window in source.windows(box):
        if secrets:
            _secrets(source, start, own, window, report)
        if routes and not library:
            _routes(source, start, own, window, report)


# -- secrets

def _state(path: str, value: str, else_: str) -> tuple[str, str]:
    if _EXAMPLE_VALUE.search(value):
        return LOOKS_LIKE, "the value reads like an example"
    if of_library(path) or _EXAMPLE_PLACE.search(path):
        return LOOKS_LIKE, "it stands in a library, a test or a document"
    return else_, ""


def _secrets(source: Text, start: int, own: int, window: str, report: Report) -> None:
    def add(kind: str, value: str, at: int, severity: str, state: str, note: str = "") -> None:
        state, why = _state(source.path, value, state)
        report.secret(Secret(kind, masked(value), source.path, source.place(start + at), "info" if state == LOOKS_LIKE else severity,
                             state, why or note), value)
    for m in _TOKEN.finditer(window) if any(word in window for word in _TOKEN_STARTS) else ():
        if m.start() >= own:
            break
        for match in detector.scan_text(m[0], "", categories=("secret",))[:1]:
            value = m[0].rstrip(".,;)")
            public = match.pattern in ("Google API key", "JWT", "Password hash")
            add(match.pattern, value, m.start(), "low" if public else match.severity, LEAD if public else SHOWN,
                {"Google API key": "often meant to be public: what counts is what its owner allows it to do",
                 "JWT": "whether it still opens anything only the server knows"}.get(match.pattern, "whether it still works was not tried"))
    for m in _LOGIN.finditer(window) if "://" in window else ():
        if m.start() >= own:
            break
        if not _filled_in_later(m[3]) and not _NO_PASSWORD.match(m[3]):
            add(f"Login in a {m[1].lower()} address", m[3], m.start(), "high", SHOWN, "whether it still works was not tried")
    # In a program's own bytes a name and the text behind it are neighbours by chance.
    for m in _NAMED.finditer(window) if source.by_line or source.each_line else ():
        if m.start() >= own:
            break
        name, value = m[1] + m[2], m[3]
        if not _filled_in_later(value) and not is_placeholder(name, value) and _made_up(value):
            add(f"Value named {name}", value, m.start(), "medium", LEAD, "by its name and its form only")
    for m in _SETTING.finditer(window) if source.by_line and not _CODE.search(source.path) else ():
        if m.start() >= own:
            break
        if not _filled_in_later(m[2]) and not is_placeholder(m[1], m[2]) and _made_up(m[2]):
            add(f"Value named {m[1]}", m[2], m.start(), "medium", LEAD, "by its name and its form only")
    _private_keys(source, start, own, window, report, add)


def _filled_in_later(value: str) -> bool:
    return bool(re.search(r"[${}%<>*()]|\+", value)) and not re.search(r"[A-Za-z0-9+/]{32}", value)


def _made_up(value: str) -> bool:
    """A generated value or a password with a digit or a sign in it: no word, name, path or sentence."""
    if value.lower() in _OF_NOTHING or ";" in value or "/" in value and not re.fullmatch(r"[A-Za-z0-9+/=]{32,}", value) or re.fullmatch(r"[A-Za-z_.\-]+|[\d.\-]{1,31}", value):
        return False
    if re.match(r"[A-Za-z_][\w.]*[(\[]", value):        # a call or a place in a list, of code
        return False
    return bool(detector._secret_shaped(value) or random_strings.spans(value) or (len(value) >= 8 and re.search(r"\d", value)
                and re.search(r"[A-Za-z]", value) and re.search(r"[^\w\-.]", value)))


def _private_keys(source: Text, start: int, own: int, window: str, report: Report, add: object) -> None:
    at = window.find(_BEGIN)
    while 0 <= at < own:
        after = at + len(_BEGIN)
        kind = _PEM_KIND.match(window, after)
        close = window.find("-----", after + 40, after + 16_500) if kind else -1
        if kind and close > 0:
            # A script may hold the lines as texts it adds up.
            body = re.sub(r"[\"']\s{0,20}\+\s{0,20}[\"']", "", window[kind.end() + 5:close])
            what = _key_in(kind[0], body)
            if what:
                value = re.sub(r"\\[nr]|[\s\\\"',]", "", body)
                state, why = _state(source.path, "", SHOWN)
                report.secret(Secret(what, f"({len(value)} chars)", source.path, source.place(start + at),
                                     "info" if state == LOOKS_LIKE else "high", state, why), value)
        at = window.find(_BEGIN, after)


def _key_in(kind: str, body: str) -> str:
    """What the text between the marks is; "" when it is no key (a library writes the marks alone)."""
    body = body.replace("\\r", "").replace("\\n", "\n")
    locked = kind.startswith("ENCRYPTED") or "ENCRYPTED" in body
    lines = [line for line in re.split(r"[\s\"',\\]+", body.partition("\n\n")[2] if ":" in body else body) if line]
    try:
        raw = base64.b64decode("".join(lines), validate=True)
    except (binascii.Error, ValueError):
        return ""
    if raw.startswith(b"openssh-key-v1\0"):
        locked = locked or not raw[15:].startswith(b"\0\0\0\x04none")
    elif len(raw) < 40 or raw[0] != 0x30 or not _der_fits(raw) and not locked:
        return ""
    return "Private key, locked by a password" if locked else "Private key"


def _der_fits(raw: bytes) -> bool:
    if raw[1] < 0x80:
        return raw[1] + 2 == len(raw)
    size = raw[1] & 0x7F
    return size <= 3 and int.from_bytes(raw[2:2 + size], "big") + 2 + size == len(raw)


# -- routes

def _routes(source: Text, start: int, own: int, window: str, report: Report) -> None:
    def add(address: str, at: int, method: str = "GET") -> None:
        if (clean := route_of(address, report)):
            report.route(Route(clean, method, source.path, source.place(start + at)))
    for rx in (_VERB_CALL, _OPEN_CALL):
        for m in rx.finditer(window):
            if m.start() < own:
                add(m[2], m.start(), m[1].upper())
    for rx in (_URL, _QUOTED, _API_WORD) + ((_LINE,) if source.each_line else ()):
        for m in rx.finditer(window) if rx is not _URL or "://" in window else ():
            if m.start() >= own:
                break
            if rx is _URL:
                add(m[0], m.start())
            elif rx is _API_WORD:
                add("/" + m[1], m.start())
            elif rx is _QUOTED:
                add(m[1].lstrip("."), m.start())
            elif source.any_path and (m[1][0] == "/" or "{" in m[1]) or re.match(r"/?(?:api|rest|graphql|v\d{1,2})/", m[1]):
                add("/" + m[0].lstrip("/"), m.start())


def route_of(address: str, report: Report) -> str:
    """A path or a URL without its login and without the values of its query; "" for what is no route."""
    if "://" in address:
        try:
            parts = urlsplit(address.rstrip(".,:'"))
            host, port = (parts.hostname or "").rstrip("."), parts.port
        except ValueError:
            return ""
        if not _HOST.match(host) or _SPACES.match(host) or host.endswith((".html", ".js", ".json", ".png")):
            return ""
        front = f"{parts.scheme}://{host}" + (f":{port}" if port else "")
        return front + _named_only(parts.path or "/", parts.query)
    path, _, query = address.partition("?")
    if _SYSTEM.match(path) or not _looks_like_endpoint(path) or not re.search(r"[A-Za-z]{2}", re.sub(r"\$?\{[^}]*\}|\.\.", "", path)) or path.endswith(
            (".so", ".dll", ".xml", ".java", ".kt", ".sol", ".ts", ".tsx", ".proto", ".cc", ".cpp", ".h", ".md", ".txt")):
        return ""
    return _named_only(path, query)


def _named_only(path: str, query: str) -> str:
    names = [name for pair in query.split("&")[:20] if re.fullmatch(r"[\w.\-\[\]]{1,60}", name := pair.partition("=")[0])]
    steps = [("{value}" if len(s) > 64 or (len(s) >= 20 and random_strings.spans(s)) else s) for s in path.split("/")]
    return "/".join(steps) + ("?" + "&".join(f"{n}=" for n in names) if names else "")


__all__ = ["Text", "of_library", "printable", "route_of", "scan", "wide", "without_comments"]
