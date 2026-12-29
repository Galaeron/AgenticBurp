"""A small shop for browser_storage: each flaw, and what looks like it and is safe.

Used by test_browser_storage (served on 127.0.0.1) and by the clean twin. `Shop.answer` is a function of the
request and of the sessions the shop gave out. A path is `/<part>/<kind>`; FLAWS and SAFE name them.
"""
from __future__ import annotations

import itertools
import json
import secrets
from typing import NamedTuple
from urllib.parse import parse_qsl, urlsplit

NAME, MAIL = "Alice Archer", "alice.archer@shop.example"
USER, PASSWORD = "alice", "fixture-only-pass"
HTML, JS, JSON = "text/html; charset=utf-8", "text/javascript", "application/json"
PUBLIC_KEY = "pk1_4f9a8b7c6d5e4f3a2b1c0d9e"

FLAWS = {
    "stored": ("local", "nested", "database", "cache"),
    "logout": ("left", "client_only", "both"),
    "cached": ("plain", "max_age"),
    "policy": ("wildcard", "nonce", "base", "jsonp", "loader"),
    "worker": ("link", "import", "jsonp"),
}
SAFE = {
    "stored": ("nothing", "public_key", "csrf", "refused", "encrypted", "bound", "cleared", "echo"),
    "logout": ("emptied", "ended", "tab"),
    "cached": ("no_store", "alive", "cleared", "no_account_text", "clock"),
    "policy": ("strict", "nonce", "base", "jsonp", "loader", "unsafe_inline", "none"),
    "worker": ("fixed", "fixed_value", "checked", "jsonp", "none"),
}


class Answer(NamedTuple):
    body: str
    kind: str = HTML
    status: int = 200
    headers: tuple[tuple[str, str], ...] = ()


def _put(key: str, value: str) -> str:
    return f"localStorage.setItem({json.dumps(key)}, {json.dumps(value)});"


class Shop:
    """`flawed` decides which of two pages of the same name is served; `root` is the path the shop stands under."""

    def __init__(self, flawed: bool = True, *, root: str = "") -> None:
        self.flawed, self.root = flawed, root
        self.sessions: set[str] = set()
        self.given: set[str] = set()        # every token it ever gave out
        self.logins = self.logouts = self.wide = 0      # wide: logouts of every session at once
        self.count = itertools.count(1)

    def new_session(self) -> str:
        token = "tk" + secrets.token_hex(16)
        self.sessions.add(token)
        self.given.add(token)
        return token

    # -- one request -------------------------------------------------------------------

    def answer(self, method: str, target: str, headers: dict[str, str], body: str = "") -> Answer:
        split = urlsplit(target.removeprefix(self.root))
        query = dict(parse_qsl(split.query, keep_blank_values=True))
        token = self._token(headers)
        if split.path == "/login" and method == "POST":
            return self._login(body)
        if split.path == "/logout-all":
            self.wide += 1
            self.sessions.clear()
            return Answer("", status=303, headers=(("Location", f"{self.root}/bye/now"),))
        if split.path == "/logout":
            return self._logout(token, headers.get("referer", ""))
        if method != "GET":
            return Answer("no", status=405)
        part, _, kind = split.path.strip("/").partition("/")
        page = getattr(self, f"_{part}", None)
        if page is None or not kind:
            return Answer("not here", "text/plain", 404)
        answer: Answer = page(kind, query, token, headers)
        return answer

    @staticmethod
    def _token(headers: dict[str, str]) -> str:
        bearer = headers.get("authorization", "")
        if bearer.startswith("Bearer "):
            return bearer[7:]
        pairs = (p.strip().partition("=") for p in headers.get("cookie", "").split(";"))
        return next((v for n, _, v in pairs if n == "sid"), "")

    def _knows(self, token: str) -> bool:
        return token in self.sessions

    def _login(self, body: str) -> Answer:
        given = json.loads(body or "{}")
        if (given.get("username"), given.get("password")) != (USER, PASSWORD):
            return Answer("{}", JSON, 401)
        self.logins += 1
        return Answer('{"ok":true}', JSON, headers=(("Set-Cookie", f"sid={self.new_session()}; Path=/; HttpOnly; SameSite=Lax"),))

    def _logout(self, token: str, came_from: str) -> Answer:
        self.logouts += 1
        if came_from.endswith("/signed/ends_all"):
            self.sessions.clear()
        if not came_from.endswith(("/signed/left", "/signed/both", "/cached/alive")):
            self.sessions.discard(token)
        more = (("Clear-Site-Data", '"cache"'),) if came_from.endswith("/cached/cleared") else ()
        return Answer("", status=303, headers=(("Location", f"{self.root}/bye/now"), *more))

    @staticmethod
    def _bye(kind: str, query: dict[str, str], token: str, headers: dict[str, str]) -> Answer:
        return Answer("<!doctype html><title>Bye</title><p>You are signed out.")

    def _page(self, token: str, inner: str = "", script: str = "", *, headers: tuple[tuple[str, str], ...] = (), out: str = "") -> Answer:
        out = out or f"<form method=post action={self.root}/logout><button>Log out</button></form>"
        shown = f"<h1>Hello {NAME}</h1><p>{MAIL}</p>{inner}{out}" if self._knows(token) else "<p>Please sign in"
        return Answer(f"<!doctype html><title>Shop</title><body>{shown}<script>{script}</script>", headers=headers)

    # -- the parts ---------------------------------------------------------------------

    def _stored(self, kind: str, query: dict[str, str], token: str, headers: dict[str, str]) -> Answer:
        if not self._knows(token):      # one page prints what it was sent, login or not
            return Answer(f"<!doctype html><title>Shop</title><body><p>Not known: {token}") if kind == "echo" else self._page(token)
        return self._page(token, "", {
            "local": _put("access_token", token),
            "nested": _put("state", json.dumps({"user": {"name": NAME, "auth": json.dumps({"jwt": token})}})),
            "database": "const r = indexedDB.open('app', 1); r.onupgradeneeded = () => r.result.createObjectStore('session');"
                        f"r.onsuccess = () => r.result.transaction('session', 'readwrite').objectStore('session').put({{token: '{token}'}}, 'me');",
            "cache": f"caches.open('api').then(c => c.put('/api/session', new Response(JSON.stringify({{token: '{token}'}}))));",
            "session": f"sessionStorage.setItem('access_token', '{token}');",
            "public_key": _put("apiToken", PUBLIC_KEY),
            "csrf": _put("csrf_token", secrets.token_hex(16)),
            "refused": _put("access_token", "tk" + secrets.token_hex(16)),
            "encrypted": _put("session", secrets.token_urlsafe(180) + "0a"),
            "bound": _put("refresh_token", "rt1." + secrets.token_hex(24)),
            "cleared": _put("access_token", token) + "addEventListener('pagehide', () => localStorage.clear());",
            "echo": _put("note_token", "zz11a2b3c4d5e6f708192a3b"),
        }.get(kind, ""))

    def _logout_page(self, kind: str, token: str) -> Answer:
        fresh = (("Cache-Control", "no-store"),)
        put = f"localStorage.setItem('access_token', '{token}');"
        if kind == "client_only":       # the page forgets who it shows, and asks the server for nothing
            return self._page(token, script=put, headers=fresh, out="<button id=logout onclick=\"document.querySelector('h1').remove();"
                                                     "document.querySelector('p').remove()\">Leave</button>")
        if kind == "tab":               # nothing outlives the tab, and the logout takes it away before that
            put = put.replace("localStorage", "sessionStorage")
        wide = f"<form method=post action={self.root}/logout-all><button>Log out of all devices</button></form>"
        if kind == "only_wide":
            return self._page(token, headers=fresh, out=wide)
        wipe = " onsubmit=\"localStorage.clear();sessionStorage.clear()\"" if kind in ("emptied", "tab") else ""
        return self._page(token, script=put, headers=fresh, out=(wide if kind == "both" else "")
                          + f"<form method=post action={self.root}/logout{wipe}><button>Log out</button></form>")

    def _signed(self, kind: str, query: dict[str, str], token: str, headers: dict[str, str]) -> Answer:
        return self._logout_page(kind, token) if self._knows(token) else self._page(token)

    def _cached(self, kind: str, query: dict[str, str], token: str, headers: dict[str, str]) -> Answer:
        rule = {"max_age": "private, max-age=600", "no_store": "no-store", "alive": "no-store", "clock": "max-age=600", "cleared": "max-age=600"}.get(kind)
        said = (("Cache-Control", rule),) if rule else ()
        if kind in ("no_account_text", "clock"):
            text = f"It is tick {next(self.count)}" if kind == "clock" else "Our offers"
            return Answer(f"<!doctype html><title>Shop</title><body><p>{text}<form method=post action={self.root}/logout><button>Log out"
                          f"</button></form>", headers=said)
        return self._page(token, headers=said)

    def _policy(self, kind: str, query: dict[str, str], token: str, headers: dict[str, str]) -> Answer:
        flawed, fresh = self.flawed, secrets.token_hex(8)
        nonce = "f1xedf1xedf1xed0" if flawed and kind == "nonce" else fresh
        rule = {
            "strict": f"script-src 'nonce-{nonce}'; base-uri 'none'",
            "wildcard": "script-src * 'self'", "unsafe_inline": "script-src 'self' 'unsafe-inline'",
            "nonce": f"script-src 'nonce-{nonce}'; base-uri 'none'",
            "base": f"script-src 'nonce-{nonce}'" + ("" if flawed else "; base-uri 'none'"),
            "jsonp": "script-src 'self'; base-uri 'none'",
            "loader": f"script-src 'nonce-{nonce}' 'strict-dynamic'; base-uri 'none'"}.get(kind, "")
        loader = {"loader": "const at = document.querySelector('[data-main]'); if (at) { const s = document.createElement('script');"
                            f"s.src = {'at.dataset.main' if flawed else repr(self.root + '/assets/app.js?m=') + ' + encodeURIComponent(at.dataset.main)'};"
                            "document.head.append(s); }"}.get(kind, "")
        found = query.get("q", "")
        return Answer(f"<!doctype html><title>Search</title><body><p>Results for {found}</p>"
                      f"<script nonce=\"{nonce}\" src=\"{self.root}/assets/app.js\"></script><script nonce=\"{nonce}\">{loader}</script>",
                      headers=(("Content-Security-Policy", rule),) if rule else ())

    @staticmethod
    def _assets(kind: str, query: dict[str, str], token: str, headers: dict[str, str]) -> Answer:
        return Answer("self.app = 1;", JS)

    def _api(self, kind: str, query: dict[str, str], token: str, headers: dict[str, str]) -> Answer:
        """JSONP: any text as the callback, or a plain name only."""
        name = query.get("callback", "show")
        if not self.flawed and not name.replace("_", "").replace(".", "").isalnum():
            return Answer("bad callback", "text/plain", 400)
        return Answer(f'{name}({{"items":[1,2]}})', JS, headers=(("Service-Worker-Allowed", "/"),))

    def _worker(self, kind: str, query: dict[str, str], token: str, headers: dict[str, str]) -> Answer:
        app = f"{self.root}/assets/app.js"
        register = {
            "link": f"'{self.root}/sw/import?lib=' + encodeURIComponent(new URL(location).searchParams.get('lib') || '{app}')",
            "import": f"'{self.root}/sw/import?lib={app}'", "fixed_value": f"'{self.root}/sw/fixed?v=12'",
            "checked": f"'{self.root}/sw/checked?lib={app}'", "none": ""}.get(kind, f"'{self.root}/sw/fixed'")
        script = f"navigator.serviceWorker.register({register});" if register else ""
        return Answer(f"<!doctype html><title>App</title><body><p>An app<script>{script}</script>")

    @staticmethod
    def _sw(kind: str, query: dict[str, str], token: str, headers: dict[str, str]) -> Answer:
        base = "self.addEventListener('install', () => self.skipWaiting());"
        load = "importScripts(new URL(location).searchParams.get('lib'));"
        return Answer(base + {"import": load, "checked": "const lib = new URL(location).searchParams.get('lib');"
                                                         "if (/^\\/[a-z]/.test(lib)) importScripts(lib);"}.get(kind, ""), JS)


# The page of the "logout" part stands under a path that does not itself read as a logout.
PATHS = {"stored": "/stored/", "logout": "/signed/", "cached": "/cached/", "policy": "/policy/", "worker": "/worker/"}
QUERY = {"policy": "?q=lamp", "worker": "?lib=/assets/app.js"}


def address(part: str, kind: str) -> str:
    return PATHS[part] + kind + QUERY.get(part, "")
