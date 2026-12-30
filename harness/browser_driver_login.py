"""One sign-in through a page's own login form, for browser_storage's `login_form` part.

Part of the browser driver, used by browser_driver_storage. `FormLogin` looks at the open page, types the login the
operator declared, once, and presses the form's button. Asked by the TunnelSeat for every request from then on, it lets
exactly one through: the one that goes to the declared login's address with the declared name and password, as a write
of the check. Any other request that carries the password is held, a second login too.

The password is typed only into a field that hides it, checked right before. It stands in no message, log or
result: an error of the browser is reported by its type, because Playwright's own text quotes what was typed.
No Playwright import; never imports the browser_driver facade.
"""
from __future__ import annotations

import asyncio
import base64
import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, unquote, unquote_plus, urlsplit

from harness.browser_driver_router import _IdentityRouter
from harness.run_context_scope import ScopePolicy

_ANSWER_SECONDS = 6.0
_FIELD_SECONDS = 4.0
CAPTCHA = re.compile(r"captcha|turnstile|data-sitekey|geetest|arkoselabs|friendly-?challenge", re.I)
LOCKED = re.compile(r"(?:account|user|login|konto|zugang)[^.<]{0,40}(?:locked|disabled|suspended|blocked|gesperrt)|"
                    r"too many[^.<]{0,30}(?:attempt|login|request|tr(?:y|ies))|zu viele[^.<]{0,30}(?:versuch|anmeld)", re.I)
CODE = re.compile(r"one-?time|\botp|totp|\b2fa|\bmfa|two-?factor|second factor|verification.?code|authenticator", re.I)
_BUTTON = re.compile(r"log[-_ ]?[io]n|sign[-_ ]?in|anmelden|einloggen|continue|submit|weiter|enter", re.I)
_OTHER_BUTTON = re.compile(r"sign[-_ ]?up|regist|forgot|reset|show|google|github|microsoft|apple|facebook|passkey|\bsso\b|saml", re.I)
_WAY_BACK = re.compile(r"next|return_?(?:url|to)|redirect(?:_?(?:uri|url|to))?|continue|from|callback_?url", re.I)

# The forms a person sees that ask for a password: a <form>, or without one the smallest part of the page that holds the
# password field, another field and a button. Their fields and buttons stay in the page under our key.
_FORMS_JS = """key => {
  const seen = el => { const r = el.getBoundingClientRect(), s = getComputedStyle(el);
    return r.width > 3 && r.height > 3 && s.visibility !== 'hidden' && s.opacity !== '0' && !el.readOnly; };
  const quiet = ['hidden', 'checkbox', 'radio', 'submit', 'button', 'image', 'reset', 'file'];
  const fields = at => Array.from(at.querySelectorAll('input, textarea, select')).filter(el => !quiet.includes(el.type) && seen(el));
  const buttons = at => Array.from(at.querySelectorAll('button, input[type=submit], input[type=image], [role=button]')).filter(seen);
  const said = el => [el.type, el.name, el.id, el.autocomplete, el.placeholder, el.getAttribute('aria-label')].join(' ');
  const scopes = new Set();
  for (const el of fields(document)) {
    if (el.type !== 'password') continue;
    let at = el.form || el.parentElement;
    while (!el.form && at !== document.body && !(fields(at).length > 1 && buttons(at).length)) at = at.parentElement;
    scopes.add(at);
  }
  window[key].login = Array.from(scopes).map(at => ({fields: fields(at), buttons: buttons(at)}));
  return window[key].login.map(one => ({fields: one.fields.map(el => [el.tagName.toLowerCase(), el.type, said(el)]),
    buttons: one.buttons.map(el => [el.type === 'submit' || el.type === 'image',
      [el.innerText || el.value || '', el.getAttribute('aria-label') || '', el.id, el.name].join(' ')])}));
}"""
_PART_JS = "([key, form, kind, i]) => window[key].login[form][kind][i]"
# What stands on the page after the button: [a password field, what the other fields are called, the text].
_AFTER_JS = """() => { const seen = el => el.getClientRects().length > 0 && getComputedStyle(el).visibility !== 'hidden';
  const all = Array.from(document.querySelectorAll('input')).filter(seen);
  return [all.some(el => el.type === 'password'), all.map(el => [el.name, el.id, el.autocomplete, el.placeholder].join(' ')).join(' '),
          (document.body ? document.body.innerText : '').slice(0, 20000)]; }"""
_IS_PASSWORD_JS = "el => el.isConnected && el.type === 'password'"


class _NotUsed(Exception):
    """The form is not one this check fills in; the text says why."""


@dataclass
class FormLogin:
    """The one login, and what became of it."""
    url: str                                    # the declared login request
    method: str
    user: str = field(repr=False)
    password: str = field(repr=False)
    capability: str = ""
    case_ref: str = ""
    why: str = ""                               # why nothing was sent
    sent: bool = False
    status: int = 0
    body: str = field(default="", repr=False)
    headers: dict[str, str] = field(default_factory=dict, repr=False)
    again: int = 0                              # further logins the page tried; held
    form_left: bool = False                     # the page still asks for the password
    code_asked: bool = False                    # it asks for a code instead
    locked: bool = False
    typing: bool = field(default=False, repr=False)
    done: asyncio.Event = field(default_factory=asyncio.Event, repr=False)

    # -- what leaves -------------------------------------------------------------------

    async def decide(self, seat, route, request) -> bool:
        """Whether this request was dealt with here. False: it carries no password and the usual rules hold."""
        if not self.typing:
            return False
        body = (request.post_data_buffer or b"").decode("utf-8", "replace")
        address = [request.url, *(str(v) for v in dict(request.headers).values())]
        in_address, in_body = self._holds(self.password, *address), self._holds(self.password, body)
        if not in_address and not in_body:
            return False
        where = f"{request.method} {self._shown(request.url)}"
        refused = ""
        if in_address:
            refused = "the form puts the password into an address or a header"
        elif not self._is_declared(request.method, request.url):
            refused = f"the form sends the password to another address than the declared login ({where})"
        elif self.sent:
            self.again += 1
            refused = "the page tried to sign in a second time"
        elif not self._holds(self.user, body):
            refused = "the form sends another name than the declared one"
        if refused:
            self.why = self.why or ("" if self.sent else f"{refused}; it was held")
            seat.obs.blocked_requests.append(f"{refused}; held")
            await _IdentityRouter._drop_held(route, request)
            return True
        self.sent = True
        response = await seat.send_own(route, request, "login", self.capability, self.case_ref, own_login=True)
        if isinstance(response, str):
            # Not answered: it may have arrived, so it counts as the one attempt.
            self.sent, self.why = "not answered" in response, response
        else:
            self.status, self.body = response.status_code, response.content.decode("utf-8", "replace")
            for name, value in response.headers.multi_items():
                name = name.lower()
                self.headers[name] = f"{self.headers[name]}\n{value}" if name in self.headers else value
        self.done.set()
        return True

    def _is_declared(self, method: str, url: str) -> bool:
        ours, theirs = urlsplit(self.url), urlsplit(url)

        def rest(query: str) -> list[tuple[str, str]]:
            return sorted((k, v) for k, v in parse_qsl(query, keep_blank_values=True) if not _WAY_BACK.fullmatch(k))
        return (method == self.method and ScopePolicy.origin_of(url) == ScopePolicy.origin_of(self.url)
                and (ours.path.rstrip("/") or "/") == (theirs.path.rstrip("/") or "/") and rest(ours.query) == rest(theirs.query))

    @staticmethod
    def _holds(value: str, *texts: str) -> bool:
        """Whether a text carries `value`: plainly, as a form, an address, JSON or base64 write it."""
        raw = value.encode()
        forms = {value, json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1]}
        if len(raw) >= 6:       # the middle of it, at each of the three places it can start in a longer text
            forms |= {base64.b64encode(b"\0" * i + raw).decode().rstrip("=")[4 if i else 0:-1] for i in range(3)}
        return any(form in read for text in texts for read in (text, unquote(text), unquote_plus(text)) for form in forms)

    def _shown(self, url: str) -> str:
        path = urlsplit(url).path or "/"
        return f"{ScopePolicy.origin_of(url)}{path if not self._holds(self.password, path) else '/(not shown)'}"

    def without_password(self, stored: list) -> tuple[list, list]:
        """(the texts of browser_driver_storage.Stored, those that hold the typed password itself). The latter are never named by a digest."""
        plain = [one for one in stored if not self._holds(self.password, one.value, one.key)]
        return plain, [one for one in stored if one not in plain]

    # -- the page ----------------------------------------------------------------------

    async def fill_in(self, page, key: str, settle) -> None:
        """Look at the form of the open page, type the login and press its button; then see what the page shows."""
        try:
            await page.wait_for_selector("input[type=password]", state="visible", timeout=_FIELD_SECONDS * 1000)
        except Exception:  # boundary: no such field in time; the look at the page says so
            pass
        try:
            await self._use(page, key)
        except _NotUsed as no:
            self.why = str(no)
        except Exception as e:  # boundary: recorded by its type; Playwright's text quotes what was typed
            self.why = self.why or f"the login form could not be used ({type(e).__name__})"
        if not self.typing:
            return
        try:
            await asyncio.wait_for(self.done.wait(), _ANSWER_SECONDS)
        except TimeoutError:
            self.why = self.why or ("the page sent no request with the declared password after its button was pressed (it may send it "
                                    "changed, for example hashed); what it tried to write was held")
        await settle(page)
        if self.sent:
            await self._look(page, settle)

    async def _use(self, page, key: str) -> None:
        if ScopePolicy.origin_of(page.url) != ScopePolicy.origin_of(self.url):
            raise _NotUsed("the page of the login form leads to another origin")
        if CAPTCHA.search(await page.content()):
            raise _NotUsed("the page of the login form carries a captcha")
        if LOCKED.search((await page.evaluate(_AFTER_JS))[2]):
            raise _NotUsed("the page speaks of a locked account or too many attempts")
        forms = await page.evaluate(_FORMS_JS, key)
        at, user, secret, button = pick(forms)

        async def part(kind: str, i: int) -> Any:
            return (await page.evaluate_handle(_PART_JS, [key, at, kind, i])).as_element()
        await (await part("fields", user)).fill(self.user, timeout=3000)
        field_ = await part("fields", secret)
        if not await field_.evaluate(_IS_PASSWORD_JS):
            raise _NotUsed("the password field of the form changed while it was filled in")
        self.typing = True
        await field_.fill(self.password, timeout=3000)
        if self.done.is_set():
            return
        if button is None:
            await field_.press("Enter", timeout=3000, no_wait_after=True)
            return
        pressed = await part("buttons", button)
        try:
            await pressed.click(timeout=2000, no_wait_after=True)
        except Exception:  # boundary: covered by a banner; the button itself is activated instead
            if not self.done.is_set() and not self.sent:
                await pressed.evaluate("el => el.click()")

    async def _look(self, page, settle) -> None:
        for _ in range(2):
            try:
                self.form_left, names, text = await page.evaluate(_AFTER_JS)
            except Exception:  # boundary: the page was just being replaced; looked at once more
                await settle(page)
                continue
            self.code_asked = bool(CODE.search(names))
            self.locked = (self.form_left or self.status >= 400) and bool(LOCKED.search(f"{text}\n{self.body[:20000]}"))
            return
        self.form_left = True       # unknown counts as not signed in


def pick(forms: list[dict]) -> tuple[int, int, int, int | None]:
    """(form, user field, password field, button or None for the Enter key) of the one form that is a plain login."""
    if not forms:
        raise _NotUsed("the page shows no password field")
    fits, why = [], ""
    for at, form in enumerate(forms):
        secrets = [i for i, (_tag, kind, _said) in enumerate(form["fields"]) if kind == "password"]
        others = [i for i in range(len(form["fields"])) if i not in secrets]
        if any(CODE.search(form["fields"][i][2]) for i in others):
            why = "the form asks for a second factor the declared login does not hold"
        elif len(secrets) != 1 or len(others) != 1 or form["fields"][others[0]][:2] not in (
                ["input", "text"], ["input", "email"], ["input", "tel"]):
            why = f"the form has {len(others)} other field(s) and {len(secrets)} password field(s), not one user field and one password field"
        else:
            fits.append((at, others[0], secrets[0], form["buttons"]))
    if len(fits) != 1:
        raise _NotUsed(why if not fits else f"the page shows {len(fits)} forms with a user field and a password field")
    at, user, secret, buttons = fits[0]
    named = [i for i, (_submits, said) in enumerate(buttons) if _BUTTON.search(said) and not _OTHER_BUTTON.search(said)]
    submits = [i for i, (is_submit, said) in enumerate(buttons) if is_submit and not _OTHER_BUTTON.search(said)]
    chosen = submits if len(submits) == 1 else [i for i in named if i in submits] or named
    if len(chosen) > 1:
        raise _NotUsed("the form has several buttons that may send it")
    return at, user, secret, chosen[0] if chosen else None


__all__ = ["CAPTCHA", "CODE", "LOCKED", "FormLogin", "pick"]
