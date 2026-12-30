"""A small application with accounts for the checks of validators.session_identity: safe as built,
with one word for each flaw and each odd but safe habit. In memory; served by LoopbackApp."""
from __future__ import annotations

import asyncio
import json
import random
from collections.abc import Callable, Iterable
from http.cookies import SimpleCookie
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from harness.models import Finding, HttpExchange
from harness.run_context import RunContext

from .loopback_app import LoopbackApp
from .oauth_runs import InProcess

PASSWORDS = {"alice": "al1ce-Pass-7731", "bob": "b0b-Pass-9152"}
FORM = "application/x-www-form-urlencoded"
Answer = tuple[int, dict[str, str], str]


class SessionApp:
    """`words`: flaws and habits. Every random value comes from `seed`."""

    def __init__(self, *words: str, seed: int = 7) -> None:
        self.words, self.rng, self.base = set(words), random.Random(seed), ""
        self.origin = ""            # when it differs from `base`
        self.api_tokens: dict[str, str] = {}
        self.sessions: dict[str, dict[str, Any]] = {}
        self.passwords = dict(PASSWORDS)
        self.log: list[tuple[str, str]] = []
        self.notes: dict[str, tuple[str, str]] = {}         # id -> (owner, text)
        self.number = 1000
        self.decided = 0            # writes that were let through or not, see `lucky`
        self.used_captchas: set[str] = set()
        self.keys: dict[str, dict[str, Any]] = {}           # passkeys by credential id

    def has(self, word: str) -> bool:
        return word in self.words

    def token(self) -> str:
        return f"s3ss-{self.rng.getrandbits(96):024x}"

    def lucky(self, kind: str) -> bool:
        """`<kind>_chance`, `<kind>_send_2`, `<kind>_request_3` ...: whether this write is let through, whatever it holds."""
        self.decided += 1
        if self.has(f"{kind}_chance"):
            return self.rng.random() < 0.5
        return any(self.has(f"{kind}_{by}_{n}") and count % n == 0
                   for by, count in (("send", self.decided), ("request", len(self.log))) for n in (2, 3))

    def __call__(self, method: str, target: str, headers: dict[str, str], body: str) -> Answer:
        parts = urlsplit(target)
        path = parts.path
        self.log.append((method, path))
        cookies = {k: m.value for k, m in SimpleCookie(headers.get("cookie", "")).items()}
        session = self.sessions.get(cookies.get("sid", ""))
        user = self.api_tokens.get(headers.get("authorization", "").removeprefix("Bearer "), "")
        if user:
            session = {"user": user}
        out: dict[str, str] = {}
        if session is None:
            sid, session = self.token(), {}
            self.sessions[sid] = session
            out["Set-Cookie"] = f"sid={sid}; Path=/; HttpOnly"
        try:
            data = json.loads(body) if body.startswith("{") else dict(parse_qsl(body, keep_blank_values=True))
            found = self.route(method, path, data, session, out)
        except (ValueError, KeyError, TypeError, AttributeError):       # a body that is no request of this application
            found = 400, {}, "bad request"
        status, extra, text = found if found is not None else (404, {}, "not found")
        return status, {**out, **extra}, text

    def route(self, method: str, path: str, data: dict[str, Any], session: dict[str, Any], out: dict[str, str]) -> Answer | None:
        if (method, path) == ("POST", "/login"):
            name = self.one_form(str(data.get("username", "")))
            if self.captcha_wrong(data, "login"):
                return 200, {}, "<p>captcha wrong</p>"
            if self.passwords.get(name) != data.get("password"):
                return 401, {}, "wrong name or password"
            sid = self.token()
            if self.has("one_session"):
                self.sessions = {k: v for k, v in self.sessions.items() if v.get("user") != name}
            self.sessions[sid] = {"user": name}
            out["Set-Cookie"] = f"sid={sid}; Path=/; HttpOnly"
            return 200, {}, "<p>signed in</p>"
        if path == "/forgot":
            if method == "GET":
                return 200, {}, '<form method="post"><input name="username"><input type="hidden" name="csrf" value="c1"></form>'
            session["reset_for"] = data.get("username", "")
            if self.has("shared_variable"):
                session["user"] = data.get("username", "")
            if self.lucky("step"):
                session["user"] = "alice"
            if self.has("locks_out"):
                return 200, {}, "Your account has been locked"
            return 200, {}, "we sent a mail"
        if (method, path) == ("GET", "/account"):
            user = str(session.get("user", ""))
            if self.has("by_chance") and not user and self.rng.random() < 0.5:
                user = "alice"
            if user in self.passwords:
                user = self.one_form(user, self.has("shows_one_form"))
                return 200, {}, f"<h1>{user}</h1><p>Phone 0171-{len(user)}{sum(map(ord, user))}</p><a href='/logout'>Log out</a>"
            return 302, {"Location": "/login"}, ""
        if (method, path) == ("GET", "/news"):
            return 200, {}, "<p>News for everybody</p>"
        if (method, path) == ("GET", "/welcome"):
            shown = session.get("user") or (session.get("reset_for") if self.has("greets_typed_name") else "")
            return (200, {}, f"<p>Welcome {shown}</p>") if shown else (302, {"Location": "/login"}, "")
        if path == "/register" and method == "POST":
            name = self.one_form(str(data.get("username", "")))
            if name in self.passwords or self.has("ascii_names") and (not name.isascii() or name != name.strip() or "I" in name):
                return 409, {}, "this name is taken or not allowed"
            self.passwords[name] = str(data.get("password", ""))
            return 201, {"Content-Type": "application/json"}, '{"status": "created"}'
        if path == "/account" and method == "DELETE" and session.get("user"):
            self.passwords.pop(session.pop("user"), None)
            return 204, {}, ""
        if path == "/notes" or path.startswith("/notes/"):
            return self.note(method, path, data, session.get("user", ""))
        if path.startswith("/passkeys"):
            from .passkey_server import passkeys
            return passkeys(self, method, path, data, session, out)
        return None

    def one_form(self, name: str, always: bool = False) -> str:
        """`normalises`: the application keeps one form of every name; `shows_one_form`: it only shows one."""
        if not always and not self.has("normalises"):
            return name
        plain = "".join(c for c in name if c != "\u200b").strip().replace("I", "l")
        return plain.translate(str.maketrans("\u0430\u0435\u043e\u0440\u0441", "aeopc"))

    def captcha_wrong(self, data: dict[str, Any], where: str) -> bool:
        """The captcha this form asks for. Real answers begin with "real-" and count once."""
        if not self.has(f"captcha_{where}"):
            return False
        answer = data.get("captcha")
        if any(w.startswith("luck_") for w in self.words):
            return not self.lucky("luck")
        if self.has("captcha_after_failures"):
            return False
        if self.has("captcha_any_answer"):
            return not answer
        if self.has("captcha_reusable"):
            return not str(answer or "").startswith("real-")
        fresh = str(answer or "").startswith("real-") and answer not in self.used_captchas
        self.used_captchas.add(str(answer))
        return not fresh

    def new_id(self) -> str:
        if self.has("random_ids"):
            return f"{self.rng.getrandbits(128):032x}"
        self.number += 40 if self.has("wide_ids") else 1
        if self.has("object_ids"):
            return f"{1798500000 + self.number // 2:08x}5f0c1d2e3a{self.number:06x}"
        return str(self.number)

    def note(self, method: str, path: str, data: dict[str, Any], user: str) -> Answer:
        kind = {"Content-Type": "application/json"}
        if not user and not self.has("public_notes"):
            return 401, kind, '{"error": "log in"}'
        if path == "/notes" and method == "POST":
            if self.captcha_wrong(data, "note"):
                return 200, kind, '{"error": "captcha wrong"}'
            oid = self.new_id()
            self.notes[oid] = (user, str(data.get("text", "")))
            if self.has("strangers"):       # somebody else is busy here too
                self.notes[self.new_id()] = ("carol", "carols own words")
            return 201, kind, json.dumps({"id": oid})
        if path == "/notes":
            shown = {k: v[1] for k, v in self.notes.items() if v[0] == user or self.has("shared_list")}
            return 200, kind, json.dumps(shown)
        owner, text = self.notes.get(path.rpartition("/")[2], ("", ""))
        if not owner:
            return 404, kind, '{"error": "no such note"}'
        if owner != user and not self.has("any_reader"):
            return 403, kind, '{"error": "not yours"}'
        if method == "DELETE":
            del self.notes[path.rpartition("/")[2]]
            return 204, {}, ""
        return 200, kind, json.dumps({"text": text})


def capture(app: SessionApp, path: str, method: str = "GET", *, user: str = "", body: str = "", kind: str = FORM,
            status: int = 200, answer: str = "", answered: dict[str, str] | None = None) -> HttpExchange:
    headers = {"Accept": "text/html"}
    if user:
        headers["Cookie"] = f"sid=stored-{user}"
        app.sessions[f"stored-{user}"] = {"user": user}
    if body:
        headers["Content-Type"] = kind
    return HttpExchange(url=app.base + path, method=method, request_headers=headers, request_body=body, response_status=status,
                        response_headers=answered or {"Content-Type": "text/html"}, response_body=answer)


def finding(label: str, ref: str = "f-1") -> Finding:
    return Finding(vulnerability_class=label, confidence=0.5, severity="medium", summary=label, evidence="",
                   suggested_test="", basis="derived", finding_id=ref)


def run_leg(app: Any, leg: Any, held: Callable[[Any], list[HttpExchange]], *, gate: dict[str, Any] | None = None,
            logins: Iterable[str] = ("alice", "bob"), extra: dict[str, Any] | None = None, prepare: Any = None,
            settings: Any = None, in_process: bool = False) -> Any:
    """The result of `leg` on the first capture of `held`, in a real run against `app` on 127.0.0.1."""
    async def go() -> Any:
        exchanges = held(app)
        run = RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=3000, gate_config={
            "active_enabled": True, "allow_mutating_replay": True, "mutating_ceiling_by_check": {leg.name: 20}, **(gate or {})})
        for user in PASSWORDS:
            ref = f"identity:{user}"
            app.sessions[f"stored-{user}"] = {"user": user}
            run.sessions.register(ref, user, {"Cookie": f"sid=stored-{user}"}, allowed_origins=[app.base], name=user)
            if user in logins:
                run.sessions.set_login(ref, {"method": "POST", "path": "/login", "content_type": FORM, "cookie": "sid",
                                             "body": {"username": user, "password": PASSWORDS[user], **(extra or {})}}, app.base)
        run.experiment_context = {"captured": list(exchanges)}
        async with run:
            if prepare:
                prepare(run)
            if in_process:
                stand_in: Any = InProcess(app, run)
                run.target_transport = lambda: stand_in     # type: ignore[method-assign]
            check = leg(allowed_hosts=["127.0.0.1"], run_context=run, **({"settings": settings} if settings else {}))
            result = await check.validate(finding(leg.finding_class), exchanges[0])
        return result
    if in_process:
        app.base = "http://127.0.0.1:9"
        return asyncio.run(go())
    with LoopbackApp(app) as server:
        app.base = server.base
        return asyncio.run(go())
