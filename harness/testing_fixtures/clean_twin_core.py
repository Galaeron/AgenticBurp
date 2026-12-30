"""The server and the page registry of the clean twin (see clean_twin.py)."""
from __future__ import annotations

import json
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

HOST = "127.0.0.1"
# The two accounts. A page that needs a login reads `Request.user`.
USERS = ("alice", "bob")
TOKENS = {"alice": "tok-alice-5b1f0c", "bob": "tok-bob-9d27ae"}
JSON = "application/json"
HTML = "text/html; charset=utf-8"
TEXT = "text/plain; charset=utf-8"
FORM = "application/x-www-form-urlencoded"
# What a well-kept site sends with every page. A page about a header overrides it.
SAFE_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; object-src 'none'; "
                               "base-uri 'none'; frame-ancestors 'none'",
    "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer", "Permissions-Policy": "geolocation=()",
    "Cache-Control": "no-store",
}


@dataclass
class Request:
    method: str
    path: str                       # decoded, without the query
    raw_path: str                   # as sent, with the query
    headers: dict[str, str]         # lower-cased names
    body: str
    raw_body: bytes = b""
    sock: Any = None

    @property
    def query(self) -> dict[str, str]:
        return dict(parse_qsl(urlsplit(self.raw_path).query, keep_blank_values=True))

    @property
    def form(self) -> dict[str, str]:
        return dict(parse_qsl(self.body, keep_blank_values=True))

    @property
    def data(self) -> dict[str, Any]:
        """The body's fields, JSON object or form."""
        try:
            doc = json.loads(self.body)
        except ValueError:
            return dict(self.form)
        return doc if isinstance(doc, dict) else {}

    @property
    def cookies(self) -> dict[str, str]:
        return {k: m.value for k, m in SimpleCookie(self.headers.get("cookie", "")).items()}

    @property
    def bearer(self) -> str:
        kind, _, token = self.headers.get("authorization", "").partition(" ")
        return token.strip() if kind.lower() == "bearer" else ""

    @property
    def user(self) -> str:
        """The account whose bearer token came with the request, or ""."""
        return next((u for u, t in TOKENS.items() if t == self.bearer), "")


@dataclass
class Reply:
    body: str | bytes | dict[str, Any] | list[Any] = ""
    status: int = 200
    type: str = HTML
    headers: dict[str, Any] = field(default_factory=dict)   # None drops a safe header; a list repeats
    raw_head: str = ""              # extra header text, written as is
    reason: str = "Answer"

    def encoded(self) -> tuple[bytes, str]:
        if isinstance(self.body, (dict, list)):
            return json.dumps(self.body).encode(), JSON
        return (self.body if isinstance(self.body, bytes) else self.body.encode()), self.type


@dataclass(frozen=True)
class Capture:
    """One request the operator is supposed to have captured on the page."""
    path: str
    method: str = "GET"
    user: str = ""                  # sends that account's bearer token
    body: str = ""
    type: str = ""
    headers: tuple[tuple[str, str], ...] = ()
    said: tuple[tuple[str, str], ...] = ()      # a WebSocket: ("send" or "receive", text), the last sent one is the capture


Handler = Callable[["Twin", Request, bool], Reply]
# One capture, several in order, or a function of "is the page in its vulnerable form".
Captures = Capture | tuple[Capture, ...] | Callable[[bool], tuple[Capture, ...]]


@dataclass(frozen=True)
class Page:
    name: str
    legs: tuple[str, ...]           # factory.SPECS names that must stay quiet on it
    proves: tuple[str, ...]         # canonical classes its vulnerable form may confirm
    captures: Callable[[bool], tuple[Capture, ...]]     # given: is the page in its vulnerable form
    handler: Handler
    roots: tuple[str, ...]          # path prefixes it serves
    group: str
    passive: bool                   # its vulnerable form confirms with nothing sent
    login: dict[str, Any] | None              # alice's declared login, for a leg that must sign in itself
    restore: tuple[str, ...]        # validators.write_integrity.restore_routes the page needs
    owners: dict[str, str]          # authz.owners: path -> the account it belongs to
    looks: str                      # why it looks vulnerable, and why it is not


PAGES: dict[str, Page] = {}


def _captures_of(captures: Captures) -> Callable[[bool], tuple[Capture, ...]]:
    if callable(captures):
        return captures
    fixed = (captures,) if isinstance(captures, Capture) else captures
    return lambda vulnerable: fixed


def page(name: str, *, legs: str, proves: str, captures: Captures, group: str, looks: str,
         roots: Iterable[str] = (), passive: bool = False, login: dict[str, Any] | None = None,
         restore: Iterable[str] = (), owners: dict[str, str] | None = None) -> Callable[[Handler], Handler]:
    """Register the decorated `handler(twin, request, vulnerable) -> Reply` as a page."""
    def register(handler: Handler) -> Handler:
        assert name not in PAGES, name
        PAGES[name] = Page(
            name, tuple(legs.split()), tuple(proves.split()),
            _captures_of(captures),
            handler, tuple(roots) or (f"/{name}",), group, passive, login, tuple(restore),
            dict(owners or {}), looks)
        return handler
    return register


# The front page of the application itself; one line of it is long enough to know it by.
FRONT = "<html><body><h1>Shop</h1><p>Seeds and garden tools since 1987</p></body></html>"


class Twin:
    """The app on an ephemeral loopback port. `vulnerable` names the pages served in
    their vulnerable form; every other page is safe. Each instance has its own state."""

    def __init__(self, vulnerable: Iterable[str] = ()):
        self.vulnerable = frozenset(vulnerable)
        unknown = self.vulnerable - PAGES.keys()
        if unknown:
            raise ValueError(f"no such page: {sorted(unknown)}")
        self.state: dict[str, Any] = {}
        self.lock = threading.RLock()
        self.sent: list[tuple[str, str]] = []
        self.faults: list[str] = []     # exceptions in a page: always a bug of the twin
        self._roots = sorted(((root, p) for p in PAGES.values() for root in p.roots),
                             key=lambda item: -len(item[0]))
        twin = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _serve(self) -> None:
                twin._serve(self)

            def __getattr__(self, name: str) -> Any:
                if name.startswith("do_"):      # any method, as a real server answers one
                    return self._serve
                raise AttributeError(name)

            def log_message(self, *args: object) -> None:
                pass
        self.server = type("Server", (ThreadingHTTPServer,), {"request_queue_size": 64})((HOST, 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.base = f"http://{HOST}:{self.port}"
        self._thread = threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True)

    def of(self, name: str, make: Callable[[], Any]) -> Any:
        """The page's own state, built on first use."""
        with self.lock:
            if name not in self.state:
                self.state[name] = make()
            return self.state[name]

    def forget(self) -> None:
        """Every page back in its first state: the captures are from an earlier day."""
        with self.lock:
            self.state.clear()

    def _serve(self, h: BaseHTTPRequestHandler) -> None:
        length = int(h.headers.get("Content-Length") or 0)
        raw = h.rfile.read(length) if length else b""
        path = unquote(h.path.split("?", 1)[0])
        request = Request(h.command, path, h.path, {k.lower(): v for k, v in h.headers.items()},
                          raw.decode("utf-8", "replace"), raw, h.connection)
        self.sent.append((h.command, h.path))
        try:
            reply = self._route(request)
        except Exception as exc:    # boundary: a fault of the twin itself; the tests fail on it
            self.faults.append(f"{h.command} {h.path}: {type(exc).__name__}: {exc}")
            reply = Reply("<html><body><p>Try again later.</p></body></html>", 500)
        data, ctype = reply.encoded()
        headers = {**SAFE_HEADERS, "Content-Type": ctype, **reply.headers}
        lines = [f"HTTP/1.1 {reply.status} {reply.reason}"]
        for name, value in headers.items():
            lines += [f"{name}: {v}" for v in (value if isinstance(value, list) else [value])
                      if v is not None]
        lines += (["Connection: Upgrade"] if reply.status == 101 else
                  [f"Content-Length: {len(data)}", "Connection: close"])
        h.close_connection = True
        head = "\r\n".join(lines) + "\r\n" + reply.raw_head + "\r\n"
        try:
            h.wfile.write(head.encode("latin-1", "replace") + (b"" if h.command == "HEAD" else data))
        except OSError:     # the client went away
            pass

    def _route(self, request: Request) -> Reply:
        for root, p in self._roots:
            if request.path == root or request.path.startswith(root.rstrip("/") + "/"):
                return p.handler(self, request, p.name in self.vulnerable)
        if request.path == "/":
            return Reply(FRONT)
        if request.path == "/login":
            return Reply("<html><body><form method='post'><input name='username'>"
                         "<input name='password' type='password'></form></body></html>")
        return Reply("<html><body><p>No such page.</p></body></html>", 404)

    def __enter__(self) -> "Twin":
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=5)
