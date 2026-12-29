"""Applications with a login form, for browser_storage's `login_form`: what each keeps in the browser, and the forms
the check must leave alone. Served by test_browser_storage.Target, as storage_pages.Shop is."""
from __future__ import annotations

import json
from urllib.parse import parse_qsl, urlsplit

from .storage_pages import HTML, JSON, PASSWORD, USER, Answer, Shop

FIELDS = "<input name=username><input name=password type=password>"
KEEP = "localStorage.setItem('access_token', a.token)"
# The page's script: what is sent where, and what is done with the answer.
SEND = """async function go(e) { if (e) e.preventDefault(); const f = document.querySelector('form') || document;
  const u = f.querySelector('[name=username]').value, p = f.querySelector('[name=password]').value;
  const r = await fetch(%(to)s, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: %(body)s});
  const a = await r.json().catch(() => ({})); if (r.ok && !a.error) { %(keep)s; document.body.innerHTML = '<h1>Welcome</h1>'; }
  else { document.getElementById('say').textContent = a.error || 'no'; %(refused)s } }"""
BODY = "JSON.stringify({username: u, password: p})"

FOUND = ("token", "drawn_late", "no_form_tag", "native", "twice", "ends_operator")
SAFE = ("ended", "cookie", "cleared", "any_token")
UNTESTED = {"captcha": "captcha", "elsewhere": "another address than the declared login", "three_fields": "2 other field(s)",
            "code_field": "second factor", "two_forms": "2 forms", "in_address": "into an address", "hashed": "may send it changed",
            "locked_page": "locked account", "email_first": "no password field"}
REFUSED = {"refuses": "HTTP 401", "refuses_softly": "still asks for the password", "locks": "locked account",
           "asks_code": "second factor", "refuses_twice": "HTTP 401"}


class LoginShop(Shop):
    """`posts` holds (path, body) of every write that arrived."""

    def __init__(self, kind: str) -> None:
        super().__init__()
        self.kind = kind
        self.posts: list[tuple[str, str]] = []

    def answer(self, method: str, target: str, headers: dict[str, str], body: str = "") -> Answer:
        path = urlsplit(target).path
        if method != "GET":
            self.posts.append((path, body))
            return self._signs_in(body) if path == "/login" else Answer("{}", JSON)
        if path == "/signin":
            return self._form()
        if path == "/account":
            token = self._token(headers)
            if self.kind == "any_token" and token:       # any text at all opens it: what is stored proves nothing
                token = self.new_session()
            return self._page(token)
        if path == "/home":         # after a native form post: the page's script keeps the token of its cookie
            token = self._token(headers)
            return self._page(token, script=f"localStorage.setItem('access_token', '{token}')")
        return Answer("not here", "text/plain", 404)

    def _signs_in(self, body: str) -> Answer:
        given = json.loads(body) if body.startswith("{") else dict(parse_qsl(body))
        if self.kind in ("refuses", "refuses_twice", "locks") or (given.get("username"), given.get("password")) != (USER, PASSWORD):
            said = "Your account is locked" if self.kind == "locks" else "Wrong name or password"
            return Answer(json.dumps({"error": said}), JSON, 401)
        if self.kind == "refuses_softly":
            return Answer('{"error": "Wrong name or password"}', JSON)
        if self.kind == "ends_operator":
            self.sessions.clear()
        self.logins += 1
        token = self.new_session()
        cookie = (("Set-Cookie", f"sid={token}; Path=/; HttpOnly; SameSite=Lax"),)
        if self.kind == "native":
            return Answer("", HTML, 303, (("Location", "/home"), *cookie))
        shown = token
        if self.kind == "ended":        # what the page keeps is a session the server ended as it gave it out
            shown = self.new_session()
            self.sessions.discard(shown)
        return Answer(json.dumps({"token": shown}), JSON, headers=cookie)

    def _form(self) -> Answer:
        kind = self.kind
        keep = {"cookie": "", "cleared": KEEP + "; addEventListener('pagehide', () => localStorage.clear())",
                "token": KEEP + "; fetch('/api/seen', {method: 'POST', body: 'x'})",      # a write of its own: held
                "password": "localStorage.setItem('remember', p)",
                "asks_code": "document.body.innerHTML = '<input name=otp_code autocomplete=one-time-code>'; return",
                }.get(kind, KEEP)
        body = {"hashed": "JSON.stringify({username: u, password: 'h' + p.length})"}.get(kind, BODY)
        script = SEND % {"to": "'/collect'" if kind == "elsewhere" else "'/login'", "body": body, "keep": keep,
                         "refused": "if (!window.once) { window.once = 1; go(); }" if kind == "refuses_twice" else ""}
        fields = {"three_fields": FIELDS + "<input name=company>", "code_field": FIELDS + "<input name=otp>",
                  "email_first": "<input name=username>",
                  "captcha": FIELDS + "<div class=g-recaptcha data-sitekey=x></div>"}.get(kind, FIELDS)
        press = "go(event); go(event)" if kind == "twice" else "go(event)"
        form = {"native": f"<form method=post action=/login>{fields}<button>Sign in</button></form>",
                "in_address": f"<form action=/login>{fields}<button>Sign in</button></form>",
                "no_form_tag": f"<div><p>{fields}</p><button type=button>Show</button><button onclick='go()'>Log in</button></div>",
                }.get(kind, f"<form onsubmit='{press}'>{fields}<input type=checkbox name=stay><button>Sign in</button></form>")
        if kind == "two_forms":
            form += f"<form>{FIELDS}<button>Sign up</button></form>"
        if kind == "locked_page":
            form = "<p>Your account is locked for 10 minutes.</p>" + form
        if kind == "drawn_late":
            form = f"<div id=app></div><script>setTimeout(() => {{ app.innerHTML = {json.dumps(form)}; }}, 400)</script>"
        return Answer(f"<!doctype html><title>Sign in</title><body><p id=say></p>{form}<script>{script}</script>")


__all__ = ["FOUND", "REFUSED", "SAFE", "UNTESTED", "LoginShop"]
