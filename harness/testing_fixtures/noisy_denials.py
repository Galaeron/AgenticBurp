"""A loopback application that never refuses with a status: every denial is a 200
with a fresh request id and timestamp, as JSON or as a page in the site's layout.

`NoisyDenials(vulnerable=False)` enforces every rule; `vulnerable=True` drops them,
so each check has its safe look-alike and its real defect on the same routes. Used
through LoopbackApp: `with NoisyDenials() as app: app.base`.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import itertools
import json
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qsl, urlsplit

from harness.testing_fixtures.loopback_app import LoopbackApp

USERS = {"alice-token": ("alice", "user"), "bob-token": ("bob", "user"), "carol-token": ("carol", "user"),
         "root-token": ("root", "admin")}
_Answer = tuple[int, dict[str, str], str]
JWT_KEY = b"noisy-denials-fixture-key-not-guessable-91c2"
_NAV = "".join(f"<li><a href='/section/{i}'>Section {name}</a></li>" for i, name in enumerate(
    ("Overview", "Deliveries", "Returns", "Catalogue", "Suppliers", "Warehouse", "Statistics", "Support",
     "Preferences", "Newsletter", "Partners", "Careers", "Showrooms", "Financing", "Gift cards", "Repairs",
     "Recycling", "Press releases", "Sustainability", "Accessibility", "Terms of sale", "Privacy notice")))


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def sign(claims: dict[str, object], key: bytes = JWT_KEY) -> str:
    head = _b64(b'{"alg":"HS256","typ":"JWT"}') + "." + _b64(json.dumps(claims).encode())
    return head + "." + _b64(hmac.new(key, head.encode(), hashlib.sha256).digest())


class NoisyDenials(LoopbackApp):
    def __init__(self, *, vulnerable: bool = False, wording: str = "You are not allowed to see this"):
        self.vulnerable, self.wording = vulnerable, wording
        self.accounts = {"alice": "alice-Pw-7731"}
        self._ids = itertools.count(1)
        super().__init__(self._handle)

    # -- answers ---------------------------------------------------------------
    def _noise(self) -> dict[str, str]:
        n = next(self._ids)
        at = datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=n)
        return {"requestId": f"r-{hashlib.md5(str(n).encode()).hexdigest()[:12]}", "timestamp": at.isoformat()}

    def _json(self, doc: dict[str, object]) -> _Answer:
        return 200, {"Content-Type": "application/json"}, json.dumps({**doc, **self._noise()})

    def _deny(self, message: str | None = None) -> _Answer:
        return self._json({"success": False, "message": message or self.wording})

    def _page(self, who: str, main: str) -> _Answer:
        return 200, {}, (f"<html><head><title>Shop</title></head><body><ul>{_NAV}</ul><p>Signed in as {who}</p>"
                         f"<main>{main}</main><footer>Shop Ltd. ref {self._noise()['requestId']}</footer></body></html>")

    # -- routes ----------------------------------------------------------------
    def _handle(self, method: str, path: str, headers: dict[str, str], body: str) -> _Answer:
        route = urlsplit(path).path
        token = headers.get("authorization", "").removeprefix("Bearer ")
        who, role = USERS.get(token, ("", ""))
        fields = dict(parse_qsl(body)) if "=" in body and not body.startswith("{") else json.loads(body or "{}")
        if route.startswith("/api/orders/"):
            return self._order_json(route, who)
        if route.startswith("/orders/"):
            return self._order_page(route, who)
        if route == "/admin/users":
            if role == "admin" or (self.vulnerable and who):
                return self._page(who, "<table><tr><td>alice@shop.test</td><td>bob@shop.test</td>"
                                       "<td>carol@shop.test</td></tr></table>")
            return self._page(who, f"<p>{self.wording}</p>") if who else self._deny("Please log in")
        if route == "/api/account":
            return self._account(token)
        if route == "/login":
            return self._login(fields)
        if route == "/register":
            return self._register(fields)
        return self._page(who, "<p>No such page</p>") if who else self._deny("Not found")

    def _order_json(self, route: str, who: str) -> _Answer:
        if not who:
            return self._deny("Please log in")
        if route != "/api/orders/7":
            return self._deny("No such order")
        if who == "alice" or self.vulnerable:
            return self._json({"success": True, "order": {"id": 7, "owner": "alice", "total": 912.4,
                                                          "address": "12 Orchard Lane", "items": ["lamp", "desk"]}})
        return self._deny()

    def _order_page(self, route: str, who: str) -> _Answer:
        if not who:
            return self._deny("Please log in")
        if route == "/orders/7" and (who == "alice" or self.vulnerable):
            return self._page(who, "<h2>Order 7</h2><p>12 Orchard Lane, lamp and desk, total 912.40</p>")
        return self._page(who, f"<p>{self.wording if route == '/orders/7' else 'No such order'}</p>")

    def _account(self, token: str) -> _Answer:
        parts = token.split(".")
        if len(parts) != 3:
            return self._deny("Please log in")
        try:
            claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
        except ValueError:
            return self._deny("Unreadable credentials")
        if not self.vulnerable and sign(claims) != token:
            return self._deny(self.wording)
        return self._json({"success": True, "account": {"name": "alice", "iban": "DE44 5001", "balance": 311}})

    def _login(self, fields: dict[str, object]) -> _Answer:
        user, password = str(fields.get("username", "")), str(fields.get("password", ""))
        if user in self.accounts and self.accounts[user] == password:
            return self._json({"success": True, "token": f"session-{user}", "user": user})
        if self.vulnerable and user in self.accounts:
            return self._deny("Wrong password")
        return self._deny("The name or the password is wrong")

    def _register(self, fields: dict[str, object]) -> _Answer:
        user, password = str(fields.get("username", "")), str(fields.get("password", ""))
        if not self.vulnerable and len(password) < 10:
            return self._deny(self.wording)
        self.accounts[user] = password
        return self._json({"success": True, "user": user})
