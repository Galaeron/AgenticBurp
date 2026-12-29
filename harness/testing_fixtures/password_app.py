"""A login on 127.0.0.1 for validators.password_checks: each word is a flaw or a habit. In memory."""
from __future__ import annotations

import random
import time
from http.cookies import SimpleCookie
from typing import Any
from urllib.parse import parse_qsl

from harness.models import HttpExchange

from .session_app import FORM

OWN = ("tester", "t3ster-Pass-5531")
Answer = tuple[int, dict[str, str], str]


class PasswordApp:
    """`admin` has the password `password`. Words: lock_3, lock_5, address_3, soft_2, captcha_2, second_factor,
    any_password, guest, counts, by_chance, turns_2, turns_3, request_2, request_3, page_by_chance,
    no_logout, other_words_1 (another wrong answer after one), forgets (the page names the account three times only), names_all."""

    def __init__(self, *words: str, password: str = "admin", seed: int = 7, own: tuple[str, str] = OWN,
                 name: str = "admin") -> None:
        self.words, self.rng, self.base = set(words), random.Random(seed), ""
        self.passwords = {name: password, "root": "r00t-Pass-8812", own[0]: own[1]}
        self.own, self.api_tokens = own[0], dict[str, str]()
        self.sessions: dict[str, str] = {}
        self.log: list[tuple[str, str]] = []
        self.tried: list[tuple[str, str]] = []
        self.wrong: dict[str, int] = {}
        self.shown = 0

    def number(self, word: str) -> int:
        return next((int(w.rpartition("_")[2]) for w in self.words if w.startswith(word + "_")), 10**9)

    def __call__(self, method: str, target: str, headers: dict[str, str], body: str) -> Answer:
        path = target.partition("?")[0]
        self.log.append((method, path))
        cookies = {k: m.value for k, m in SimpleCookie(headers.get("cookie", "")).items()}
        user = self.sessions.get(cookies.get("sid", ""), "")
        user = self.api_tokens.get(headers.get("authorization", "").removeprefix("Bearer "), user)
        if (method, path) == ("POST", "/login"):
            data = dict(parse_qsl(body, keep_blank_values=True))
            return self.login(data.get("username", ""), data.get("password", ""))
        if path == "/profile":
            if "page_by_chance" in self.words and self.rng.random() < 0.5:
                user = "admin"
            if "names_all" in self.words:
                return 200, {}, "<h1>Members</h1>" + ", ".join(self.passwords)
            self.shown += bool(user) and user != self.own
            if not user or "forgets" in self.words and user != self.own and self.shown > 3:
                return 302, {"Location": "/login"}, ""
            out = "" if "no_logout" in self.words else "<a href='/logout'>Log out</a>"
            return 200, {}, f"<h1>Profile of {user}</h1>{out}"
        if path == "/logout":
            self.sessions.pop(cookies.get("sid", ""), None)
            return 302, {"Location": "/"}, ""
        return (200, {}, "<title>Grafana</title>") if path == "/" else (404, {}, "not found")

    def session(self, user: str) -> Answer:
        sid = f"s3ss-{self.rng.getrandbits(96):024x}"
        self.sessions[sid] = user
        return 200, {"Set-Cookie": f"sid={sid}; Path=/"}, "<p>welcome</p>"

    def login(self, user: str, password: str) -> Answer:
        self.tried.append((user, password))
        good, wrong = self.passwords.get(user) == password, self.wrong.get(user, 0)
        everybody = sum(self.wrong.values())
        if wrong >= self.number("lock"):
            return 403, {}, "This account has been locked"
        if everybody >= self.number("address"):
            return 403, {}, "not now"
        if wrong >= self.number("soft"):
            time.sleep(1.2)
            return 401, {}, "wrong name or password"
        if wrong >= self.number("captcha"):
            return 200, {}, '<form><div class="g-recaptcha"></div></form>'
        if user != self.own:
            if "any_password" in self.words:
                return self.session(user)
            if "guest" in self.words:
                return self.session("guest")
            if "by_chance" in self.words and self.rng.random() < 0.5 or len(self.tried) % self.number("turns") == 0 \
                    or len(self.log) % self.number("request") == 0:
                return self.session(user)
        if good:
            if "second_factor" in self.words and user != self.own:
                return 200, {}, "Enter the code of your authenticator"
            return self.session(user)
        self.wrong[user] = wrong + 1
        if wrong >= self.number("other_words"):
            return 401, {}, "please call the service desk"
        return 401, {}, "wrong name or password" + (f", {9 - wrong} attempts left" if "counts" in self.words else "")


def held(app: Any) -> list[HttpExchange]:
    """The captured login, a page about whoever is signed in, and the start page."""
    app.sessions["stored-tester"] = OWN[0]

    def of(path: str, method: str, body: str, answer: str, cookie: str = "") -> HttpExchange:
        headers = {**({"Content-Type": FORM} if body else {}), **({"Cookie": cookie} if cookie else {})}
        return HttpExchange(url=app.base + path, method=method, request_headers=headers, request_body=body,
                            response_status=200, response_headers={"Content-Type": "text/html"}, response_body=answer)
    return [of("/login", "POST", "username=carol&password=x", "<p>welcome</p>"),
            of("/profile", "GET", "", f"<h1>Profile of {OWN[0]}</h1>", "sid=stored-tester"),
            of("/", "GET", "", "<title>Grafana</title>")]
