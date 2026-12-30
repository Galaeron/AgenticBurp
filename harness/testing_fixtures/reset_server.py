"""An application with a password-reset flow that mails its tokens (P20), for tests on 127.0.0.1.

`World(words)` answers requests as LoopbackApp hands them over; each word switches on one flaw or one habit that
only looks like one. Its mails go to `deliver(address, raw)`: an SMTP sender, a folder, or a list in a test.
"""
from __future__ import annotations

import base64
import json
import random
import secrets
import smtplib
import threading
from collections.abc import Callable
from email.message import EmailMessage
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from harness.models import HttpExchange

USERS = {"alice": "alice@shop.test", "bob": "bob@shop.test"}
PASSWORDS = {"alice": "Orig-Alice-7731", "bob": "Orig-Bob-5512"}
TOKENS = {"alice": "standing-alice-5e1c77", "bob": "standing-bob-90ab12"}     # the sessions the run was given
CASE_WORDS = {
    "reset_link_poisoning": "host:Host", "reset_token_reuse": "used_twice", "reset_account_swap": "swap",
    "reset_without_token": "no_token", "reset_token_outlives_change": "outlives"}


def smtp_to(port: int) -> Callable[[str, bytes], None]:
    def deliver(address: str, raw: bytes) -> None:
        with smtplib.SMTP("127.0.0.1", port, timeout=5) as server:
            try:
                server.sendmail("shop@shop.test", [address], raw)
            except smtplib.SMTPRecipientsRefused:
                pass
    return deliver


def folder_to(folder: Path) -> Callable[[str, bytes], None]:
    def deliver(_address: str, raw: bytes) -> None:
        name = secrets.token_hex(8)
        (folder / f"{name}.part").write_bytes(raw)
        (folder / f"{name}.part").rename(folder / f"{name}.eml")
    return deliver


class World:
    def __init__(self, words: str = "", deliver: Callable[[str, bytes], None] = lambda _a, _r: None,
                 base: str = "http://127.0.0.1", prefix: str = "", seed: int = 0):
        self.words, self.deliver, self.base, self.prefix = set(words.split()), deliver, base, prefix
        self.passwords = dict(PASSWORDS)
        self.open: dict[str, str] = {}              # token -> user
        self.used: dict[str, str] = {}
        self.sessions: dict[str, str] = {token: user for user, token in TOKENS.items()}
        self.seen: list[tuple[str, str]] = []
        self.secrets: set[str] = set(PASSWORDS.values())
        self.mails = 0
        self.chance = random.Random(seed)
        self.turns = seed
        self.wrong: dict[str, int] = {}             # "locks": wrong logins in a row, three lock the account
        self.most_wrong = 0
        self.tried: set[str] = set()                # every password a reset request carried
        self.lock = threading.RLock()

    def _on(self, word: str) -> bool:
        return word in self.words

    def _open_turn(self) -> bool:
        """Servers that take turns, one of which lets anybody in: by login or by request, two or three of them."""
        return any(self._on(f"turns{n}:{by}") and self.turns % n == 0 for n in (2, 3) for by in ("login", "request"))

    def _host(self, headers: dict[str, str]) -> str:
        own = urlsplit(self.base).netloc
        for word in self.words:
            if word.startswith("host:"):
                name = word[5:]
                got = headers.get(name.lower(), "")
                if name == "Forwarded":
                    got = got.partition("host=")[2]
                if got:
                    return got
        return own

    def __call__(self, method: str, path: str, headers: dict[str, str], body: str) -> tuple[int, dict[str, str], str]:
        with self.lock:
            self.seen.append((method, path))
            by_login = any(word.endswith(":login") for word in self.words)
            self.turns += int(not by_login or path.endswith("/login"))
            status, doc = self._answer(method, urlsplit(path), headers, body)
        return status, {"Content-Type": "application/json"}, json.dumps(doc)

    def _answer(self, method: str, parts: Any, headers: dict[str, str], body: str) -> tuple[int, dict[str, Any]]:
        try:
            data = json.loads(body or "{}")
        except ValueError:
            data = {k: v[0] for k, v in parse_qs(body, keep_blank_values=True).items()}
        route = parts.path.removeprefix(self.prefix)
        if route == "/api/me":
            user = self.sessions.get(headers.get("authorization", "").removeprefix("Bearer "), "")
            return (200, {"user": user, "email": USERS[user]}) if user else (401, {"error": "sign in"})
        if method != "POST":
            return 404, {"error": "no such page"}
        if route == "/login":
            return self._login(data)
        if route == "/forgot":
            return self._forgot(data, headers)
        if route.startswith("/reset/") and self._on("token_in_path"):
            return self._reset({**data, "token": route.removeprefix("/reset/")})
        if route == "/reset":
            return self._reset(data)
        if route == "/account/password":
            user = self.sessions.get(headers.get("authorization", "").removeprefix("Bearer "), "")
            if not user or data.get("current_password") != self.passwords[user]:
                return 400, {"error": "wrong"}
            if self._on("change_does_nothing"):
                return 200, {"message": "saved"}
            self._set(user, str(data.get("new_password")))
            if not self._on("outlives"):
                self.open = {t: u for t, u in self.open.items() if u != user}
            return 200, {"message": "saved"}
        return 404, {"error": "no such page"}

    def _set(self, user: str, password: str) -> None:
        self.passwords[user] = password
        self.secrets.add(password)

    def _login(self, data: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        user = str(data.get("username"))
        right = user in USERS and data.get("password") == self.passwords[user]
        if user in USERS and (self._on("any_login") or self._on("chance_login") and self.chance.random() < 0.5
                              or self._open_turn()
                              or self._on("both_logins") and data.get("password") == PASSWORDS[user]):
            right = True
        elif self._on("chance_login"):
            right = False
        count = 0 if right else self.wrong.get(user, 0) + 1
        if self._on("locks") and self.wrong.get(user, 0) >= 3:
            right, count = False, 3
        self.wrong[user], self.most_wrong = count, max(self.most_wrong, count)
        if not right and (self._on("guest_login") or self._on("guest_for_tried") and data.get("password") in self.tried):
            token = "guest-" + secrets.token_hex(12)
            return 200, {"token": token}
        if not right:
            return 401, {"error": "wrong name or password"}
        token = secrets.token_hex(16)
        if self._on("jwt"):         # the session names its account: no read is needed to tell whose it is
            claims = base64.urlsafe_b64encode(json.dumps({"sub": user, "jti": token}).encode()).decode().rstrip("=")
            token = f"eyJhbGciOiJIUzI1NiJ9.{claims}.{token}"
        self.sessions[token] = user
        self.secrets.add(token)
        return 200, {"token": token}

    def _forgot(self, data: dict[str, Any], headers: dict[str, str]) -> tuple[int, dict[str, Any]]:
        user = next((u for u, a in USERS.items() if a == str(data.get("email", "")).lower()), "")
        if self._on("too_many"):
            return 200, {"error": "too many requests for this address"}
        if user and not self._on("no_mail"):
            held = next((t for t, u in self.open.items() if u == user), "")
            token = held if held and self._on("same_token") else secrets.token_hex(16)
            if not self._on("older_valid") and not self._on("outlives"):
                self.open = {t: u for t, u in self.open.items() if u != user}
            self.open[token] = user
            self.secrets.add(token)
            self._mail("bob" if self._on("mail_other") else user, token, headers)
        return 200, {"message": "If the address is known, a mail is on its way."}

    def _mail(self, user: str, token: str, headers: dict[str, str]) -> None:
        self.mails += 1
        host = self._host(headers)
        foreign = headers.get("x-forwarded-host") or headers.get("host") or ""
        link = f"http://{host}{self.prefix}/reset?token={token}"
        if self._on("token_in_path"):
            link = f"http://{host}{self.prefix}/reset/{token}"
        if self._on("tracker"):
            link = f"http://click.tracker.test/c?u={foreign}&token={token}"
        message = EmailMessage()
        message["From"], message["To"], message["Subject"] = "shop@shop.test", USERS[user], "Your password"
        quoted = f"\nThe request came through {foreign}." if self._on("host_in_text") else ""
        message.set_content(f"Set a new password: {link}\nThe link expires in 30 minutes.{quoted}\n", cte="quoted-printable")
        image = f'<img src="http://{foreign}/logo.png">' if self._on("host_in_image") else ""
        message.add_alternative(f'<p><a href="{link}">Set a new password</a></p>{image}<a href="{self.base}/help">Help</a>',
                                subtype="html")
        self.deliver(USERS[user], message.as_bytes())

    def _reset(self, data: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        token, password = data.get("token"), str(data.get("password", ""))
        self.tried.add(password)
        named = next((u for u, a in USERS.items() if a == str(data.get("email", "")).lower()), "")
        user = self.open.get(str(token), "")
        if not user and self._on("used_twice"):
            user = self.used.get(str(token), "")
        if not user and (self._on("no_token") and token is None or self._on("empty_token") and token == ""
                         or self._on("any_token") and token):
            user = named
        if user and named and named != user:
            user = named if self._on("swap") else ""
        if not user:
            return (200, {"message": "Your password was changed."}) if self._on("says_ok") else (400, {"error": "invalid token"})
        if token in self.open:
            self.used[str(token)] = self.open.pop(str(token))
        if not self._on("keeps_old_password"):
            self._set(user, password)
        return 200, {"message": "Your password was changed."}

    # -- what the operator gives a run ------------------------------------------------------------------

    def captures(self) -> list[HttpExchange]:
        def post(path: str, doc: dict[str, str], **headers: str) -> HttpExchange:
            return HttpExchange(url=self.base + self.prefix + path, method="POST",
                                request_headers={"Content-Type": "application/json", **headers},
                                request_body=json.dumps(doc), response_status=200, response_headers={}, response_body="{}")
        old = "0" * 31 + "a"
        in_path = self._on("token_in_path")
        return [post("/forgot", {"email": "someone@shop.test"}),
                post(f"/reset/{old}" if in_path else "/reset", {
                    **({} if in_path else {"token": old}), "email": "someone@shop.test", "password": "x", "password_confirm": "x"}),
                post("/account/password", {"current_password": "a", "new_password": "b"}),
                *(HttpExchange(url=self.base + self.prefix + "/api/me", method="GET",
                               request_headers={"Authorization": f"Bearer {TOKENS[user]}"}, request_body="",
                               response_status=200, response_headers={}, response_body=json.dumps({"user": user}))
                  for user in USERS)]

    def login(self, user: str) -> dict[str, Any]:
        return {"path": self.prefix + "/login", "method": "POST", "content_type": "application/json", "token_pointer": "/token",
                "body": {"username": user, "password": PASSWORDS[user]}}


__all__ = ["CASE_WORDS", "PASSWORDS", "TOKENS", "USERS", "World", "folder_to", "smtp_to"]
