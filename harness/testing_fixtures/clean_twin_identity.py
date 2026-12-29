"""Clean-twin pages about sessions, names and identifiers (P21): session_app.SessionApp under one path each.

Each page has a habit that looks like a flaw and is none; its vulnerable form has the flaw instead.
"""
from __future__ import annotations

import json

from .clean_twin_core import FORM, JSON, TOKENS, Capture, Reply, Request, Twin, page
from .session_app import PASSWORDS, SessionApp

_G = "identity"
_MADE = '{"text": "hello"}'


def _passkey_captures(name: str) -> tuple[Capture, ...]:
    def body(*fields: str) -> str:
        return json.dumps({"id": "a2V5", "rawId": "a2V5", "type": "public-key", "response": dict.fromkeys(fields, "e30")})
    return (Capture(f"/{name}/passkeys/login/options", "POST", body='{"username": "alice"}', type=JSON),
            Capture(f"/{name}/passkeys/login", "POST", body=body("clientDataJSON", "authenticatorData", "signature"), type=JSON),
            Capture(f"/{name}/passkeys/register/options", "POST", "alice", "{}", JSON),
            Capture(f"/{name}/passkeys/register", "POST", "alice", body("clientDataJSON", "attestationObject"), JSON),
            Capture(f"/{name}/account", user="alice"))


def _page(name: str, leg: str, proves: str, flaw: str, habits: str, looks: str, captures: tuple[Capture, ...],
          extra: dict[str, str] | None = None, group: str = _G) -> None:
    def handler(twin: Twin, req: Request, vulnerable: bool) -> Reply:
        def build() -> SessionApp:
            app = SessionApp(*(flaw if vulnerable and flaw else habits).split())
            app.base, app.origin, app.api_tokens = f"{twin.base}/{name}", twin.base, {t: u for u, t in TOKENS.items()}
            app.used_captchas.add("real-1")
            return app
        app: SessionApp = twin.of(name, build)
        with twin.lock:
            status, headers, text = app(req.method, req.raw_path.removeprefix(f"/{name}"), req.headers, req.body)
        kind = headers.get("Content-Type", "text/html; charset=utf-8")
        return Reply(text, status, kind, {k: v for k, v in headers.items() if k != "Content-Type"})
    page(name, legs=leg, proves=proves, group=group, captures=captures, looks=looks,
         login={"path": f"/{name}/login", "method": "POST", "content_type": FORM, "cookie": "sid",
                "body": {"username": "alice", "password": PASSWORDS["alice"], **(extra or {})}})(handler)


_page("who-step", "session_puzzling", "session_puzzling", "shared_variable", "greets_typed_name",
      "greets a visitor with the name typed in the reset form", (
          Capture("/who-step/forgot", "POST", body="username=alice", type=FORM), Capture("/who-step/account", user="alice"),
          Capture("/who-step/welcome", user="alice")))
_page("who-twice", "parallel_sessions", "parallel_sessions", "plain", "one_session", "signs an account in again and ends its first session", (
      Capture("/who-twice/login", "POST", body="username=alice&password=x", type=FORM), Capture("/who-twice/account", user="alice")), group="one_session")      # the terms hold for a whole group
_page("who-number", "computable_ids", "computable_identifier", "any_reader", "",
      "numbers its notes one by one, and refuses each to all but its owner", (
          Capture("/who-number/notes", "POST", "alice", _MADE, JSON), Capture("/who-number/notes/1001", user="alice")))
_page("who-name", "lookalike_name", "lookalike_account", "plain", "normalises", "brings every name to one form", (
      Capture("/who-name/register", "POST", body="username=newbie&password=Xy1!abcd", type=FORM),
      Capture("/who-name/account", user="alice")))
_page("who-captcha", "captcha_bypass", "captcha_bypass", "captcha_login captcha_any_answer", "captcha_login captcha_after_failures",
      "sends a captcha field that counts only after failures", (
          Capture("/who-captcha/login", "POST", body="username=alice&password=x&captcha=real-1", type=FORM),
          Capture("/who-captcha/account", user="alice")), {"captcha": "real-1"})
_page("who-says-wrong", "captcha_bypass", "", "", "captcha_login", 'answers 200 with "captcha wrong"', (
      Capture("/who-says-wrong/login", "POST", body="username=alice&password=x&captcha=real-1", type=FORM),
      Capture("/who-says-wrong/account", user="alice")), {"captcha": "real-1"})
_page("who-passkey", "passkey", "passkey_bypass", "ignores_origin", "ignores_counter prefers_verification",
      "takes any signature counter, and only prefers user verification", _passkey_captures("who-passkey"))
