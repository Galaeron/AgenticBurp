"""A small authorization server, a client and its API on 127.0.0.1, written for the tests (P19).

Safe as built. Each flaw and each odd but safe habit is one word in `World(...)`:

  redirect address  any_address, address_prefix, host_prefix, user_info, checks_first, checks_last, origin_only
  code verifier     verifier_ignored, verifier_optional, challenge_optional, plain_allowed
  code              code_twice, code_by_any_client, code_for_any_address
  scope             scope_from_token_request
  client            unbound (no state, nonce or challenge; its callback links whoever's code it gets)
  safe habits       burns (a refused redemption ends the code), same_token_again, second_revokes_first, errors_as_200,
                    error_to_client, error_names_address, asks_every_time, fragment, login_by_json, useless_token,
                    useless_second, wrong_tires (a wrong verifier gives a working token once, then useless ones),
                    ordinary_tires (tokens without a scope of their own work once),
                    public_api (its reads answer anybody), extra_scope_on_page, no_revocation, no_document, plain_in_document, steals_unlink
  ends an account   captcha, second_factor, locked, wrong_password_always

Behaviour from RFC 6749, 7636, 7009, 8252 and 9700, from memory.
"""
from __future__ import annotations

import base64
import hashlib
import html
import json
import secrets

from http.cookies import SimpleCookie
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit

from harness.models import HttpExchange

Reply = tuple[int, dict[str, str], str]
FORM = "application/x-www-form-urlencoded"
PASSWORDS = {"alice": "alice-pass-71c2e0", "bob": "bob-pass-5d90fa"}
API_TOKENS = {"alice": "app-alice-3be1907c55", "bob": "app-bob-c04f7721aa"}      # the client's own sessions
SECRETS = {"shop": "", "partner": "partner-secret-88d1c3"}
SCOPE = "openid profile"
REDIRECT = "/app/callback"


def query(url: str) -> dict[str, str]:
    return dict(parse_qsl(urlsplit(url).query, keep_blank_values=True))


class World:
    """All state of one server. `base` is the address it answers under, an origin or a path of one;
    `api_tokens` are the client's own sessions, an account each."""

    def __init__(self, *words: str, base: str = "", api_tokens: dict[str, str] | None = None) -> None:
        self.words, self.base = set(words), base
        self.api_tokens = API_TOKENS if api_tokens is None else api_tokens
        self.logins: dict[str, str] = {}            # cookie -> user
        self.codes: dict[str, dict[str, Any]] = {}
        self.tokens: dict[str, dict[str, Any]] = {}
        self.given: list[str] = []                  # every token it issued
        self.refresh: dict[str, str] = {}           # refresh token -> access token
        self.tickets: dict[str, dict[str, str]] = {}
        self.links: dict[str, set[str]] = {"alice": set(), "bob": set()}
        self.secrets: set[str] = set(PASSWORDS.values()) | set(API_TOKENS.values()) | {SECRETS["partner"]}
        self.login_posts = self.consents = self.issued = self.wrong = self.ordinary = 0
        self.seen: list[tuple[str, str]] = []

    # -- wiring -----------------------------------------------------------------------------------

    def __call__(self, method: str, path: str, headers: dict[str, str], body: str) -> Reply:
        self.seen.append((method, path))
        at = urlsplit(path).path.removeprefix(self.under)
        routes: dict[str, Any] = {
            "/authorize": self.authorize, "/login": self.login, "/consent": self.consent, "/token": self.token,
            "/revoke": self.revoke, "/.well-known/openid-configuration": self.document, "/api/me": self.me,
            "/api/reports": self.reports, REDIRECT: self.callback, "/app/account": self.account,
            "/app/account/unlink": self.unlink}
        handler = routes.get(at)
        answer: Reply = handler(method, path, headers, body) if handler else (404, {}, "<p>No such page.</p>")
        return answer

    @property
    def under(self) -> str:
        return urlsplit(self.base).path

    def _secret(self, size: int = 24) -> str:
        value = secrets.token_urlsafe(size)
        self.secrets.add(value)
        return value

    def _user(self, headers: dict[str, str]) -> str:
        jar = SimpleCookie(headers.get("cookie", ""))
        return self.logins.get(jar["idp"].value, "") if "idp" in jar else ""

    # -- the authorization request ------------------------------------------------------------------

    def _address(self, path: str) -> str:
        """The address the answer goes to, or "" when it is not the client's."""
        sent = [v for k, v in parse_qsl(urlsplit(path).query, keep_blank_values=True) if k == "redirect_uri"]
        own = self.base + REDIRECT
        checked, used = sent[0], sent[-1]
        if len(sent) > 1 and not {"checks_first", "checks_last"} & self.words:
            return ""
        if "checks_last" in self.words:
            checked, used = used, checked
        parts, mine = urlsplit(checked), urlsplit(own)
        good = (checked == own
                or "any_address" in self.words
                or "address_prefix" in self.words and checked.startswith(own)
                or "host_prefix" in self.words and (parts.hostname or "").startswith(mine.hostname or "")
                or "user_info" in self.words and checked.startswith(f"{mine.scheme}://{mine.netloc}")
                and "@" in parts.netloc
                or "origin_only" in self.words and checked.startswith(self.base + "/")
                or "any_port" in self.words and (parts.hostname, parts.path) == (mine.hostname, mine.path))
        return used if good else ""

    def authorize(self, method: str, path: str, headers: dict[str, str], body: str) -> Reply:
        asked = query(path)
        to = self._address(path)
        if asked.get("client_id") not in SECRETS or not to:
            wrong = html.escape(asked.get("redirect_uri", ""))
            if "error_to_client" in self.words:
                return 302, {"Location": f"{self.base}{REDIRECT}?error=invalid_request&state={asked.get('state', '')}"}, ""
            status = 200 if "error_names_address" in self.words else 400
            named = f"<p>{wrong}?code=example is not registered.</p>" if "error_names_address" in self.words else ""
            return status, {}, f"<html><body><p>Unknown redirect address.</p>{named}</body></html>"
        if asked.get("code_challenge_method") == "plain" and "plain_allowed" not in self.words:
            return self._back(to, asked, {"error": "invalid_request"})
        if not asked.get("code_challenge") and not {"challenge_optional", "unbound"} & self.words:
            return self._back(to, asked, {"error": "invalid_request"})
        user = self._user(headers)
        if not user:
            if "login_by_json" in self.words:
                return 401, {"Content-Type": "application/json"}, '{"error": "login_required"}'
            ticket = self._secret()
            self.tickets[ticket] = {"path": path}
            return 302, {"Location": f"{self.under}/login?ticket={ticket}"}, ""
        if self.consents and "asks_every_time" not in self.words:
            return self._give(user, to, asked)
        ticket = self._secret()
        self.tickets[ticket] = {"path": path}
        scope = asked.get("scope", "") + (" payments" if "extra_scope_on_page" in self.words else "")
        boxes = "".join(f"<input type='checkbox' name='scope' value='{html.escape(s)}'>{html.escape(s)}"
                        for s in scope.split())
        return 200, {}, ("<html><body><p>The shop wants to use your account.</p>"
                         f"<form method='post' action='{self.under}/consent'>"
                         f"<input type='hidden' name='ticket' value='{ticket}'>{boxes}"
                         "<button name='decision' value='deny'>Cancel</button>"
                         "<button name='decision' value='allow'>Allow</button></form></body></html>")

    def _back(self, to: str, asked: dict[str, str], said: dict[str, str]) -> Reply:
        if asked.get("state"):
            said["state"] = asked["state"]
        mark = "#" if "fragment" in self.words else "&" if "?" in to else "?"
        return 302, {"Location": f"{to}{mark}{urlencode(said)}"}, ""

    def _give(self, user: str, to: str, asked: dict[str, str]) -> Reply:
        code = self._secret()
        self.codes[code] = {"user": user, "client": asked["client_id"], "to": to, "scope": asked.get("scope", ""),
                            "challenge": asked.get("code_challenge", ""), "how": asked.get("code_challenge_method", "plain"),
                            "used": "", "dead": False}
        return self._back(to, asked, {"code": code})

    def login(self, method: str, path: str, headers: dict[str, str], body: str) -> Reply:
        if method != "POST":
            ticket = html.escape(query(path).get("ticket", ""))
            captcha = "<div class='g-recaptcha'></div>" if "captcha" in self.words else ""
            return 200, {}, (f"<html><body><form method='post' action='{self.under}/login'><input type='hidden' name='ticket' value='{ticket}'>"
                             f"<input name='username'><input name='password' type='password'>{captcha}"
                             "<button>Sign in</button></form></body></html>")
        self.login_posts += 1
        by_json = body.lstrip().startswith("{")
        sent = json.loads(body) if by_json else dict(parse_qsl(body))
        user = str(sent.get("username", ""))
        if "locked" in self.words:
            return 200, {}, "<html><body><p>Your account has been locked.</p></body></html>"
        if PASSWORDS.get(user) != sent.get("password") or "wrong_password_always" in self.words:
            if by_json:
                return 401, {"Content-Type": "application/json"}, '{"error": "wrong password"}'
            return self.login("GET", f"/login?ticket={sent.get('ticket', '')}", headers, "")
        if "second_factor" in self.words:
            return 200, {}, "<html><body><form method='post' action='/otp'><input name='otp_code'></form></body></html>"
        cookie = self._secret()
        self.logins[cookie] = user
        kept = {"Set-Cookie": f"idp={cookie}; Path=/; HttpOnly"}
        if by_json:
            return 200, {**kept, "Content-Type": "application/json"}, '{"ok": true}'
        return 302, {**kept, "Location": self.tickets.pop(str(sent.get("ticket")), {}).get("path", "/")}, ""

    def consent(self, method: str, path: str, headers: dict[str, str], body: str) -> Reply:
        sent, user = dict(parse_qsl(body)), self._user(headers)
        ticket = self.tickets.pop(sent.get("ticket", ""), None)
        if not user or ticket is None:
            return 400, {}, "<p>Start again.</p>"
        asked, to = query(ticket["path"]), self._address(ticket["path"])
        if sent.get("decision") != "allow":
            return self._back(to, asked, {"error": "access_denied"})
        self.consents += 1
        return self._give(user, to, asked)

    # -- the token address ------------------------------------------------------------------------------

    def _client(self, sent: dict[str, str], headers: dict[str, str]) -> str:
        name, secret = sent.get("client_id", ""), sent.get("client_secret", "")
        value = headers.get("authorization", "")
        if value.startswith("Basic "):
            name, _, secret = base64.b64decode(value[6:]).decode().partition(":")
        name, secret = unquote(name), unquote(secret)
        return name if name in SECRETS and SECRETS[name] == secret else ""

    def _refuse(self, error: str) -> Reply:
        status = 200 if "errors_as_200" in self.words else 401 if error == "invalid_client" else 400
        return status, {"Content-Type": "application/json"}, json.dumps({"error": error})

    def token(self, method: str, path: str, headers: dict[str, str], body: str) -> Reply:
        sent = json.loads(body) if body.lstrip().startswith("{") else dict(parse_qsl(body, keep_blank_values=True))
        client = self._client(sent, headers)
        if not client:
            return self._refuse("invalid_client")
        code = self.codes.get(sent.get("code", ""))
        if sent.get("grant_type") != "authorization_code" or code is None or code["dead"]:
            return self._refuse("invalid_grant")
        if code["used"] and "code_twice" not in self.words:
            first = code["used"]
            if "same_token_again" in self.words:
                return self._token_answer(first, "")
            if "second_revokes_first" in self.words:
                self.tokens.pop(first, None)
            return self._refuse("invalid_grant")
        if why := self._mismatch(code, client, sent):
            code["dead"] = "burns" in self.words
            return self._refuse(why)
        scope = code["scope"]
        if sent.get("scope") and "scope_from_token_request" in self.words:
            scope = sent["scope"]
        self.ordinary += not sent.get("scope")
        useless = self.wrong > 1 or "ordinary_tires" in self.words and not sent.get("scope") and self.ordinary > 1 or "useless_token" in self.words or "useless_second" in self.words and bool(code["used"])
        access, refresh = self._secret(32), self._secret(32)
        self.tokens[access] = {"user": code["user"], "scope": "" if useless else scope, "useless": useless}
        self.refresh[refresh] = access
        self.given += [access, refresh]
        self.wrong = min(self.wrong, 1)
        code["used"] = access
        self.issued += 1
        return self._token_answer(access, refresh)

    def _token_answer(self, access: str, refresh: str) -> Reply:
        return 200, {"Content-Type": "application/json"}, json.dumps(
            {"access_token": access, "token_type": "Bearer", "expires_in": 900,
             **({"refresh_token": refresh} if refresh else {})})

    def _mismatch(self, code: dict[str, Any], client: str, sent: dict[str, str]) -> str:
        if client != code["client"] and "code_by_any_client" not in self.words:
            return "invalid_grant"
        if sent.get("redirect_uri") != code["to"] and "code_for_any_address" not in self.words:
            return "invalid_grant"
        verifier = sent.get("code_verifier", "")
        if not code["challenge"]:
            return "invalid_grant" if verifier and "challenge_optional" not in self.words else ""
        made = verifier if code["how"] == "plain" else base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        if made == code["challenge"]:
            return ""
        if "verifier_ignored" in self.words or not verifier and "verifier_optional" in self.words:
            self.wrong += "wrong_tires" in self.words
            return ""
        return "invalid_grant"

    def revoke(self, method: str, path: str, headers: dict[str, str], body: str) -> Reply:
        sent = dict(parse_qsl(body))
        if not self._client(sent, headers):
            return self._refuse("invalid_client")
        token = sent.get("token", "")
        self.tokens.pop(self.refresh.pop(token, token), None)
        return 200, {}, ""

    def document(self, method: str, path: str, headers: dict[str, str], body: str) -> Reply:
        if "no_document" in self.words:
            return 404, {}, "<p>No such page.</p>"
        doc = {"issuer": self.base, "authorization_endpoint": self.base + "/authorize", "token_endpoint": self.base + "/token",
               "scopes_supported": ["openid", "profile", "reports", "offline_access"],
               "code_challenge_methods_supported": ["S256", "plain"] if "plain_in_document" in self.words else ["S256"]}
        if "no_revocation" not in self.words:
            doc["revocation_endpoint"] = self.base + "/revoke"
        if "old_grants" in self.words:
            doc |= {"grant_types_supported": ["authorization_code", "implicit", "password"],
                    "registration_endpoint": self.base + "/register"}
        return 200, {"Content-Type": "application/json"}, json.dumps(doc)

    # -- the API and the client ---------------------------------------------------------------------------------

    def _bearer(self, headers: dict[str, str]) -> dict[str, Any]:
        value = headers.get("authorization", "")[7:]
        user = next((u for u, t in self.api_tokens.items() if t == value), "")
        return {"user": user, "scope": "openid profile", "useless": False} if user else self.tokens.get(value, {})

    def _api(self, headers: dict[str, str], scope: str, data: dict[str, Any]) -> Reply:
        token, kind = self._bearer(headers), {"Content-Type": "application/json"}
        if "public_api" in self.words:
            return 200, kind, json.dumps(data)
        if not token or token["useless"]:
            return 401, kind, '{"error": "unauthorized"}'
        if scope not in token["scope"].split():
            return 403, kind, '{"error": "insufficient_scope"}'
        return 200, kind, json.dumps({"user": token["user"], **data})

    def me(self, method: str, path: str, headers: dict[str, str], body: str) -> Reply:
        return self._api(headers, "profile", {"plan": "basic"})

    def reports(self, method: str, path: str, headers: dict[str, str], body: str) -> Reply:
        return self._api(headers, "reports", {"total": 48213})

    def callback(self, method: str, path: str, headers: dict[str, str], body: str) -> Reply:
        """The client's callback: links the login behind the code to the caller's account."""
        code, caller = self.codes.get(query(path).get("code", "")), self._bearer(headers)
        if not caller:
            return 401, {}, "<p>Sign in first.</p>"
        if code is None or code["used"]:
            return 400, {}, "<p>That did not work.</p>"
        code["used"] = "callback"
        if "unbound" in self.words:
            self.links[caller["user"]].add(code["user"])
        return 302, {"Location": f"{self.under}/app/account"}, ""

    def account(self, method: str, path: str, headers: dict[str, str], body: str) -> Reply:
        caller = self._bearer(headers)
        if not caller:
            return 401, {}, "<p>Sign in first.</p>"
        linked = "".join(f"<li>{u}</li>" for u in sorted(self.links[caller["user"]]))
        return 200, {}, f"<html><body><h1>Account of {caller['user']}</h1><ul>{linked}</ul></body></html>"

    def unlink(self, method: str, path: str, headers: dict[str, str], body: str) -> Reply:
        caller = self._bearer(headers)
        if caller and "steals_unlink" not in self.words:
            self.links[caller["user"]].clear()
        return (200 if caller else 401), {}, "<p>Done.</p>"


# -- what the operator captured ------------------------------------------------------------------------------------

def exchange(world: World, method: str, path: str, *, user: str = "", body: str = "", kind: str = FORM,
             headers: dict[str, str] | None = None, status: int | None = None, answer: str | None = None) -> HttpExchange:
    """A captured request with the world's own answer, or with `status` and `answer`."""
    sent = dict(headers or {})
    if user:
        sent["Authorization"] = f"Bearer {API_TOKENS[user]}"
    if body:
        sent["Content-Type"] = kind
    got: Reply = (status, {}, answer or "") if status is not None else world(
        method, path, {k.lower(): v for k, v in sent.items()}, body)
    return HttpExchange(url=world.base + path, method=method, request_headers=sent, request_body=body,
                        response_status=got[0], response_headers=got[1], response_body=got[2])


def authorization(world: World, client: str = "shop", **changed: str | None) -> HttpExchange:
    asked: dict[str, str | None] = {
        "response_type": "code", "client_id": client, "redirect_uri": world.base + REDIRECT, "scope": SCOPE,
        "state": "st-" + "4" * 20, "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        "code_challenge_method": "S256"}
    if "unbound" in world.words:
        asked |= {"state": None, "code_challenge": None, "code_challenge_method": None}
    asked |= changed
    return exchange(world, "GET", "/authorize?" + urlencode({k: v for k, v in asked.items() if v is not None}),
                    status=302, answer="")


def redemption(world: World, client: str = "shop", **changed: str) -> HttpExchange:
    fields = {"grant_type": "authorization_code", "code": "spent-" + "7" * 20, "redirect_uri": world.base + REDIRECT,
              "code_verifier": "v" * 43}
    headers = {}
    if SECRETS[client]:
        headers["Authorization"] = "Basic " + base64.b64encode(f"{client}:{SECRETS[client]}".encode()).decode()
    else:
        fields["client_id"] = client
    if "unbound" in world.words:
        del fields["code_verifier"]
    return exchange(world, "POST", "/token", body=urlencode(fields | changed), headers=headers, status=200,
                    answer=json.dumps({"access_token": "old", "token_type": "Bearer"}))


def captures(world: World, *, partner: bool = True, reads: bool = True) -> list[HttpExchange]:
    """Both clients' flows, two reads of the API, bob's account page and the way to unlink a login."""
    found = [authorization(world), redemption(world)]
    if partner:
        found += [authorization(world, "partner"), redemption(world, "partner")]
    if reads:
        found += [exchange(world, "GET", "/api/me", user="alice"), exchange(world, "GET", "/api/reports", user="alice")]
    if "unbound" in world.words:
        found.append(exchange(world, "GET", "/app/account", user="bob"))
        found.append(exchange(world, "POST", "/app/account/unlink", user="bob", body="provider=idp", status=200))
    world.seen.clear()
    return found


def login(user: str = "alice", *, by_json: bool = False) -> dict[str, Any]:
    """The login the operator declared for an identity (role.login)."""
    return {"path": "/login", "method": "POST", "content_type": "application/json" if by_json else FORM,
            "body": {"username": user, "password": PASSWORDS[user]}, "cookie": "idp"}


__all__ = ["API_TOKENS", "PASSWORDS", "REDIRECT", "World", "authorization", "captures", "exchange", "login", "redemption"]
