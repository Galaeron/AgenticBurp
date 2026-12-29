"""A made-up application with accounts, a password reset by mail and an account page, for tests on
127.0.0.1 or without a network. Each flaw and each look-alike is one word in `flaws`; without any it
is correct: a token of 32 characters works once, for its own account, ends when a newer one is asked
for or the password changes, and the mailed link always points to the application.
"""
from __future__ import annotations

import http.server
import json
import random
import smtplib
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import httpx

from harness import mail_sink
from harness.models import HttpExchange

OWN = "http://127.0.0.1"
JSON = {"Content-Type": "application/json"}


class Memory:
    """A mailbox without a port: what is stored is there."""

    def __init__(self) -> None:
        self.kept: list[mail_sink.Mail] = []

    def start(self) -> None:
        """Nothing to open."""

    def stop(self) -> None:
        """Nothing to close."""

    def store(self, message: EmailMessage, address: str) -> None:
        import time
        mail = mail_sink.parse(message.as_bytes(), address, time.time(), f"m{len(self.kept)}")
        assert mail is not None
        self.kept.append(mail)

    async def mails(self, address: str, since: float) -> list[mail_sink.Mail]:
        return [m for m in self.kept if m.address == address and m.received_at >= since]


@dataclass
class User:
    name: str
    address: str
    password: str
    number: str
    tokens: list[str] = field(default_factory=list)
    used: list[str] = field(default_factory=list)


class ResetApp:
    def __init__(self, *flaws: str, deliver: Callable[[EmailMessage, str], None] | None = None, origin: str = OWN,
                 path_token: bool = False, code: bool = False, seed: int = 1):
        self.flaws, self.origin, self.path_token, self.code = set(flaws), origin, path_token, code
        self.box = Memory()
        self.deliver = deliver or self.box.store
        self.rng = random.Random(seed)
        self.users = [User("alice", "alice@shop.example", "Alice-first-1", "11"), User("bob", "bob@shop.example", "Bob-first-1", "12")]
        self.sessions: dict[str, User | None] = {}
        self.requests: list[tuple[str, str, dict[str, str]]] = []     # (method, path, headers) of every request
        self.logins = self.turn = 0

    # -- the pages -----------------------------------------------------------------------------
    def respond(self, method: str, url: str, headers: dict[str, str], body: str) -> tuple[int, str]:
        parts = urlsplit(url)
        head = {k.lower(): v for k, v in headers.items()}
        self.requests.append((method, parts.path, head))
        self.turn += 1
        fields = json.loads(body) if body.startswith("{") else dict(parse_qsl(body))
        if parts.path == "/login":
            return self.login(fields)
        if parts.path == "/me":
            user = self.sessions.get(head.get("authorization", "").removeprefix("Bearer "), "none")
            if user == "none":
                return 401, '{"error": "sign in"}'
            return 200, json.dumps({"username": user.name if isinstance(user, User) else "guest"})
        if parts.path == "/forgot":
            return self.forgot(fields, head)
        if parts.path.startswith("/reset"):
            last = parts.path.rsplit("/", 1)[-1] if self.path_token else None
            return self.reset(fields, last)
        if parts.path == "/account/password":
            return self.change(fields, head)
        return 404, '{"error": "not found"}'

    def handler(self, request: httpx.Request) -> httpx.Response:
        status, text = self.respond(request.method, str(request.url), dict(request.headers), request.content.decode())
        return httpx.Response(status, text=text, headers=JSON)

    def _session(self, user: User | None) -> tuple[int, str]:
        token = f"s{self.rng.getrandbits(64):016x}"
        self.sessions[token] = user
        return 200, json.dumps({"token": token})

    def login(self, fields: dict[str, Any]) -> tuple[int, str]:
        self.logins += 1
        user = next((u for u in self.users if u.name == fields.get("username")), None)
        right = user is not None and fields.get("password") == user.password
        if "locks" in self.flaws and self.logins > 3:
            return 200, '{"error": "Too many attempts, try again later"}'
        if "login by chance" in self.flaws:
            return self._session(user) if self.rng.random() < 0.5 else (401, '{"error": "wrong password"}')
        if "login by turns" in self.flaws:
            return self._session(user) if self.logins % 2 else (401, '{"error": "wrong password"}')
        if right or "any login" in self.flaws:
            return self._session(user)
        if "guest" in self.flaws:
            return self._session(None)
        return 401, '{"error": "wrong password"}'

    # -- the mail --------------------------------------------------------------------------------
    def forgot(self, fields: dict[str, Any], head: dict[str, str]) -> tuple[int, str]:
        user = next((u for u in self.users if u.address == str(fields.get("email", "")).lower()), None)
        said = 200, '{"message": "If the address is known, a mail is on its way."}'
        if user is None or "no mail" in self.flaws:
            return said
        if "captcha" in self.flaws:
            return 422, '{"error": "captcha required"}'
        if "same token" in self.flaws and user.tokens:
            token = user.tokens[-1]
        else:
            token = str(self.rng.randrange(100000, 1000000)) if self.code else f"{self.rng.getrandbits(128):032x}"
            if "older token works" not in self.flaws:
                user.tokens.clear()
            user.tokens.append(token)
        base, seen = self.origin, self.named_host(head)
        if "names by chance" in self.flaws:
            base = self.rng.choice((self.origin, "http://app.shop.example", "http://www.shop.example"))
        if seen and ("poison" in self.flaws or ("poison by chance" in self.flaws and self.rng.random() < 0.5)
                     or ("poison by turns" in self.flaws and self.turn % 2)):
            base = f"http://{seen}"
        self.deliver(self.letter(user, token, base, seen), user.address)
        if "mail for the other" in self.flaws:
            self.deliver(self.letter(self.users[1], token, base, seen), self.users[1].address)
        return said

    def named_host(self, head: dict[str, str]) -> str:
        """The host this application believes the request was for, where it is not its own."""
        for name in self.flaws & {"x-forwarded-host", "x-host", "x-forwarded-server"}:
            if name in head:
                return head[name]
        if "forwarded" in self.flaws and "forwarded" in head:
            return head["forwarded"].partition("host=")[2]
        if "host" in self.flaws and head.get("host", "") not in ("", urlsplit(self.origin).netloc):
            return head["host"]
        return ""

    def letter(self, user: User, token: str, base: str, seen: str) -> EmailMessage:
        link = f"{base}/reset/{token}" if self.path_token else f"{base}/reset?token={token}"
        if "tracker" in self.flaws:
            from urllib.parse import quote
            link = f"http://click.tracker.example/c/{self.rng.getrandbits(40):010x}?to={quote(link, safe='')}"
        text = f"Your code is {token}. It expires in 30 minutes.\n" if self.code else f"Open {link}\nIt expires in 30 minutes.\n"
        if "lives a second" in self.flaws:
            text = text.replace("30 minutes", "1 second")
        if "quotes the host" in self.flaws and seen:
            text += f"The request came to {seen} (http://{seen}/help).\n"
        message = EmailMessage()
        message["From"], message["To"], message["Subject"] = "shop@shop.example", user.address, "Reset your password"
        message.set_content(text)
        if not self.code:
            picture = seen if "picture only" in self.flaws and seen else urlsplit(self.origin).netloc
            message.add_alternative(f'<p>Hello {user.name},</p><a href="{link}">New password</a>'
                                    f'<img src="http://{picture}/logo.png">', subtype="html")
        return message

    # -- the new password --------------------------------------------------------------------------
    def reset(self, fields: dict[str, Any], last: str | None) -> tuple[int, str]:
        done, bad = (200, '{"message": "Your password was changed."}'), (400, '{"error": "invalid token"}')
        token = last if last is not None else fields.get("token")
        named = next((u for u in self.users if fields.get("email") in (u.address, u.name) or str(fields.get("id")) == u.number), None)
        if ((token is None and "no token" in self.flaws) or (token == "" and "empty token" in self.flaws)) and named:
            named.password = fields["password"]
            return done
        user = next((u for u in self.users if token and token in u.tokens), None)
        spent = next((u for u in self.users if token and token in u.used), None)
        if user is None and spent is not None:
            if "used token works" in self.flaws:
                user = spent
            elif "says done" in self.flaws:
                return done
        if user is None and "any token" in self.flaws and token:
            user = named
        if user is None:
            return bad
        target = user
        if named is not None and named is not user:
            if "swap" in self.flaws:
                target = named
            elif "ignores the name" not in self.flaws:
                return bad
        user.tokens = [t for t in user.tokens if t != token]
        user.used.append(str(token))
        if "takes the token only" in self.flaws:
            return done
        if "refuses the old password" in self.flaws and fields["password"] in ("Alice-first-1", "Bob-first-1"):
            return 400, '{"error": "used before"}'
        target.password = fields["password"]
        return done

    def change(self, fields: dict[str, Any], head: dict[str, str]) -> tuple[int, str]:
        user = self.sessions.get(head.get("authorization", "").removeprefix("Bearer "))
        if user is None or fields.get("current_password") != user.password or "page is broken" in self.flaws:
            return 400, '{"error": "no"}'
        user.password = fields["new_password"]
        if "token outlives a change" not in self.flaws:
            user.tokens.clear()
        return 200, '{"message": "ok"}'

    # -- what a run captured of it --------------------------------------------------------------------
    def ask(self) -> HttpExchange:
        return HttpExchange(url=f"{self.origin}/forgot", method="POST", request_headers=JSON,
                            request_body='{"email": "someone@shop.example"}', response_status=200, response_body="{}")

    def set(self, account: dict[str, Any] | None = None) -> HttpExchange:
        old = "123456" if self.code else "0123456789abcdef" * 2
        body = {"password": "x", **({} if self.path_token else {"token": old}), **({"email": "someone@shop.example"} if account is None else account)}
        return HttpExchange(url=f"{self.origin}/reset" + (f"/{old}" if self.path_token else ""), method="POST",
                            request_headers=JSON, request_body=json.dumps(body), response_status=200, response_body="{}")

    def page(self) -> HttpExchange:
        return HttpExchange(url=f"{self.origin}/account/password", method="POST", request_headers=JSON,
                            request_body='{"current_password": "a", "new_password": "b"}', response_status=200, response_body="{}")

    def me(self) -> list[HttpExchange]:
        return [HttpExchange(url=f"{self.origin}/me", method="GET", request_headers={"Authorization": f"Bearer declared-{user.name}"},
                             response_status=200, response_body=json.dumps({"username": user.name})) for user in self.users]

    def register(self, run: Any) -> None:
        """The run's identities, with their declared logins, and the captures it holds."""
        for user in self.users:
            run.sessions.register(user.name, user.name, {"Authorization": f"Bearer declared-{user.name}"},
                                  allowed_origins=[self.origin], name=user.name)
            run.sessions.set_login(user.name, {"method": "POST", "path": "/login", "token_pointer": "/token",
                                               "body": {"username": user.name, "password": user.password}}, self.origin)
            self.sessions[f"declared-{user.name}"] = user


def serve(test: Any, app: ResetApp) -> None:
    """`app` on a port of 127.0.0.1 for the test's lifetime; its origin becomes that address."""
    class Handler(http.server.BaseHTTPRequestHandler):
        def _answer(self) -> None:
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
            status, text = app.respond(self.command, self.path, dict(self.headers), body)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(text.encode())))
            self.end_headers()
            self.wfile.write(text.encode())

        do_GET = do_POST = _answer

        def log_message(self, *args: Any) -> None:
            """Quiet."""
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    test.addCleanup(server.server_close)
    test.addCleanup(server.shutdown)
    app.origin = f"http://127.0.0.1:{server.server_port}"


def by_smtp(port: int) -> Callable[[EmailMessage, str], None]:
    """A sender that hands its mail to the receiver on this port of 127.0.0.1."""
    def deliver(message: EmailMessage, address: str) -> None:
        with smtplib.SMTP("127.0.0.1", port, timeout=5) as client:
            client.sendmail("shop@shop.example", [address], message.as_bytes())
    return deliver
