"""What a page keeps in the browser, and whether its script policy holds, shown in a real browser
(validators.browser_storage, off by default; each part has a switch of its own, off too).

The browser's own network works here: its cache, its stores and its service workers. Its only way out
is a port of the harness, where the identity router decides every request (browser_driver_tunnel).

- `stored_credentials` (WSTG-CLNT-12): a credential in a store any script of the origin reads, still there
  after the browser was closed and started again, that works: alone, without the rest of the
  login, it reads a captured page of the account, and with a few characters changed it does not;
- `login_form` (the same row): the same after the page's own login form was filled in once with the declared login
  (browser_login_form), for an application that stores its token only then;
- `logout` (AV-CLNT-LOGOUT-01): such a credential is still in the browser, and still good, after the page's own
  logout;
- `cached_pages` (WSTG-ATHN-06): after the logout the account's text is shown again without a request to the target;
- `script_policy` (AV-CLNT-CSP-01) and `service_worker` (AV-CLNT-SW-01): browser_policy_parts.

Proof: attack and control, READ_REPEATS each, in secret random order; the first misfit ends it.
`logout` and `cached_pages` sign in with the login an identity of the run declares and end only
that session, never the operator's: each login and each logout is a write under
`mutating_ceiling_by_check.browser_storage`. Everything else reads. A stored value is used for that
one question and kept nowhere: results name the store, the key and a digest.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import urlsplit

from harness import destructive_urls, guardrails, scope_lock
from harness.browser_driver_isolation import CookieRule, cookie_rules
from harness.browser_driver_router import _cookie_pair
from harness.browser_driver_storage import StorageObservation
from harness.categories import finding_class
from harness.models import Finding, HttpExchange
from harness.run_context import ScopePolicy, TypedRequest
from harness.run_context_requests import split_set_cookie
from harness.security import is_credential_header, is_identity_credential_header
from harness.session_freshness import route_key

from . import browser_login_form as login_form
from . import browser_policy_parts as policy_parts
from . import effects as fx
from . import storage_reading as reading
from .base import ValidationResult, Validator, artifact_id_of, class_key
from .browser_proof import name_page_proof
from .injection_targets import replay_headers
from .owned_login import OwnedLogin, owned_logins
from .page_loads import Attempt, NotLoaded, OutOfPages, RunPages, checked, origin_text, run_pages
from .probe_inputs import captured, write_refusal
from .probe_leg import Sender, Stopped
from .random_order import READ_REPEATS, follows
from .readiness import Refusal

STORED, LOGOUT, CACHED = "stored_credential", "credential_kept_after_logout", "cached_account_page"
POLICY, WORKER = policy_parts.POLICY, policy_parts.WORKER
ENDED = login_form.ENDED
FORM = "login_form"                     # a part of STORED with a switch of its own
MAX_PAGES = 100
PAGE_SECONDS = 15.0
LOGOUT_WRITES = 4                       # two logins, two logouts
CACHE_WRITES = 2 * (1 + READ_REPEATS)   # a login and a logout to look, and for each repeat
_SWITCH = {STORED: "stored_credentials", LOGOUT: "logout", CACHED: "cached_pages", POLICY: "script_policy",
           WORKER: "service_worker"}
_WHAT = {STORED: "credentials in the browser's stores", LOGOUT: "what a logout leaves in the browser",
         CACHED: "account pages in the browser's cache", POLICY: "the script policy", WORKER: "the service worker"}


def _note(status: int, body: str) -> str:
    """What evidence keeps of an answer that may print the credential in question."""
    return f"HTTP {status}, {len(body or '')} characters, compared by the words that came with the login only"


@dataclass
class Visits(Attempt):
    """One part on one address."""
    sender_: Any = None                 # probe_leg.Sender: the requests that need no browser
    case_ref: str = ""
    last: dict[bool, Any] = field(default_factory=dict)
    # The operator's captured session: (a page it opens, its headers), None when the run has none that does.
    captured: "tuple[AccountPage, dict] | None" = field(default=None, repr=False)

    async def take(self, load) -> StorageObservation:
        """`load` is the un-awaited visit; it is made only while there are page loads left."""
        try:
            await self._take()
        except BaseException:
            load.close()
            raise
        return checked(await load)

    async def take_any(self, load) -> tuple[StorageObservation, str]:
        """(a visit whether it loaded or not, why it did not): for a visit that may have written."""
        await self._take()
        obs = await load
        return obs, "" if obs.loaded else obs.load_error or "the page was not requested"

    async def ask(self, url: str, headers: dict) -> Any:
        """One read with exactly these headers, as a session of its own when they carry a credential."""
        credential = {k: v for k, v in headers.items() if is_identity_credential_header(k)}
        plain = {k: v for k, v in headers.items() if k not in credential}
        ref = f"{self.sender_.leg}-{secrets.token_hex(4)}" if credential else None
        if ref:
            self.run.sessions.register(ref, ref, headers=credential, allowed_origins=[url], ephemeral=True)
        try:
            return await self.sender_.request(TypedRequest("GET", url, headers=plain, answer_note=_note), ref, counted=False)
        finally:
            if ref:
                await self.run.sessions.unregister(ref)

    def room_for(self, needed: int) -> str:
        """Why the proof cannot start, or ""."""
        if self.pages.left < needed:
            return f"the proof takes {needed} page loads and this run has {self.pages.left} left"
        self.left = max(self.left, needed)
        return ""


class SessionsEnded(Exception):
    """A logout of the check ended the operator's session too."""


class NotOurs(Exception):
    """No logout may be used here; the text says why."""


@dataclass(frozen=True)
class SignedIn:
    """A session the check made: what a browser holds of it."""
    headers: dict = field(repr=False)
    rules: dict[str, CookieRule] = field(repr=False)


@dataclass(frozen=True)
class AccountPage:
    """A captured page and the words of it that came with the login only."""
    url: str
    words: frozenset[str] = field(repr=False)
    baseline: Any = field(repr=False)


class BrowserStorageValidator(Validator):
    name = "browser_storage"
    mechanism_class = STORED
    finding_classes = {
        STORED, "stored credential", "credential in browser storage", "token in local storage", "token in localstorage",
        LOGOUT, "credential kept after logout",
        CACHED, "cached account page", "browser cache weakness", "browser cache weaknesses",
        POLICY, "script policy gap", "script policy bypass",
        WORKER, "service worker script", "service worker takeover"}
    active = True       # drives a real browser
    effects = frozenset({fx.READS, fx.USES_CREDENTIALS, fx.BROWSER, fx.WRITES})

    def __init__(self, *, allowed_hosts: list[str] | None = None, parts: frozenset[str] = frozenset(), max_pages: int = 60,
                 page_seconds: float = PAGE_SECONDS, wait_ms: int = 800, cdp_endpoint: str | None = None, driver=None):
        self.allowed_hosts, self.parts = allowed_hosts or [], frozenset(parts)
        self.max_pages, self.page_seconds, self.wait_ms = max_pages, page_seconds, wait_ms
        self.cdp_endpoint, self._driver = cdp_endpoint or None, driver

    # -- what it applies to ------------------------------------------------------------

    @staticmethod
    def part_for(label: str) -> str:
        cls = finding_class(label or "") or class_key(label or "")
        return cls if cls in _WHAT else STORED

    @staticmethod
    def unsuitable(exchange: HttpExchange, part: str) -> str:
        """Why the captured request is not one this check may open, or ""."""
        if (exchange.method or "GET").upper() != "GET":
            return "only an address read with GET is opened"
        if urlsplit(exchange.url).scheme not in ("http", "https"):
            return "unsupported address scheme"
        if destructive_urls.state_change(exchange.url) is not None:
            return "the address looks as if opening it changes something"
        if (exchange.response_status or 200) >= 400:
            return "the captured answer is an error"
        kind = next((v for k, v in (exchange.response_headers or {}).items() if k.lower() == "content-type"), "")
        if kind and "html" not in kind.lower():
            return "the captured answer is not a page"
        if part == STORED and not any(v and is_identity_credential_header(k) for k, v in (exchange.request_headers or {}).items()):
            return "the capture carries no login of a run identity"
        return ""

    @classmethod
    def readiness(cls, q):
        if why := cls.unsuitable(q.exchange, cls.part_for(q.finding_class or q.mechanism or "")):
            return Refusal("unsupported", "unsupported_boundary", why)
        return None

    # -- the check ---------------------------------------------------------------------

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        part = self.part_for(finding.vulnerability_class or "")
        form_on = part == STORED and FORM in self.parts
        if part not in self.parts and not form_on:
            return self._skipped(part, f"validators.browser_storage.{_SWITCH[part]} is off")
        if why := self.unsuitable(exchange, part):
            return self._skipped(part, why)
        if self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            return self._skipped(part, "target out of scope", guardrail=guardrails.make(
                "scope", reason="target out of scope").to_dict())
        run = self.run_context
        if run is None:
            return self._skipped(part, "no run to open pages in")
        if not run.gate.config.active_enabled:
            why = "active validation is off (validators.active_enabled)"
            return self._skipped(part, why, guardrail=guardrails.make("active_disabled", reason=why).to_dict())
        login = None
        if part in (LOGOUT, CACHED):
            login = next((x for x in owned_logins(run) if ScopePolicy.origin_of(x.url) == ScopePolicy.origin_of(exchange.url)), None)
            if login is None:
                return self._skipped(part, "no identity of this run declares its login for this site, and a captured "
                                           "session is never signed out")
            why, held = write_refusal(run, "POST", self.name, finding.finding_id or "",
                                      LOGOUT_WRITES if part == LOGOUT else CACHE_WRITES)
            if why:
                return self._skipped(part, why, guardrail=held.to_dict() if held else None)
        from harness import browser_driver
        driver = self._driver or browser_driver.default_driver(cdp_endpoint=self.cdp_endpoint)
        if driver is None or not hasattr(driver, "storage_probe"):
            return self._skipped(part, "no headless browser: " + browser_driver.available(self.cdp_endpoint)[1])
        loads, split = run_pages(run, self.name, self.max_pages), urlsplit(exchange.url)
        key = (part, split.netloc, route_key("GET", exchange.url)[1])
        async with loads.lock:      # one page at a time in the whole run
            if login is not None and (ended := loads.kept.get((ENDED, split.netloc))):
                return self._skipped(part, ended)
            if key in loads.tried:
                return self._skipped(part, "an address of this form was already tested in this run")
            if loads.left < 1:
                return self._skipped(part, f"the {self.max_pages} page loads of this run are used up")
            loads.tried.add(key)
            form = login_form.plan(self, exchange, loads, finding.finding_id or "") if form_on else None
            if form is not None and form.why and part not in self.parts:
                return self._skipped(part, f"the login form: {form.why}")
            return await self._attempt(driver, part, exchange, loads, login, finding.finding_id or "", form)

    async def _attempt(self, driver, part: str, exchange: HttpExchange, loads: RunPages, login: OwnedLogin | None,
                       case_ref: str, form: "login_form.Plan | None" = None) -> ValidationResult:
        from harness import browser_driver
        run = self.run_context
        try:
            async with driver.storage_probe(
                    exchange.url, headers=exchange.request_headers, scope=run.scope, cancel=run.cancel, gate=run.gate,
                    budget=run.budget, run_context=run, page_seconds=self.page_seconds, wait_ms=self.wait_ms) as probe:
                s = Visits(probe, exchange, loads, run, origin_text(urlsplit(exchange.url)), left=12,
                           sender_=Sender(run, self.name, exchange, case_ref), case_ref=case_ref)
                try:
                    if part == POLICY:
                        return await policy_parts.script_policy(self, s)
                    if part == WORKER:
                        return await policy_parts.service_worker(self, s)
                    if login is None:
                        before = await self._stored(s) if STORED in self.parts else None
                        return before if form is None and before else await login_form.after(self, s, form, before)
                    s.captured = await self._captured_session(s, login)
                    return await (self._logout(s, login) if part == LOGOUT else self._cached(s, login))
                except OutOfPages as stop:
                    return self._open(part, f"stopped before a decision: {stop} are used up")
                except NotLoaded as failed:
                    return self._open(part, f"a page load failed: {failed}")
                except SessionsEnded as why:
                    return self._open(part, str(why))
                except NotOurs as why:
                    return self._skipped(part, str(why))
                except Stopped as stop:
                    held = stop.guardrail.to_dict() if stop.guardrail else None
                    return self._open(part, stop.reason, guardrail=held)
        except browser_driver.BrowserNotUsed as refused:
            return self._skipped(part, str(refused))
        except Exception as e:  # boundary: a browser that does not start is recorded on the result
            return self._result(part, "error", f"the browser check failed: {type(e).__name__}", str(e)[:300])

    # -- results -----------------------------------------------------------------------

    def _result(self, cls: str, status: str, summary: str, evidence: str = "", **extra) -> ValidationResult:
        proven = status == "confirmed"
        return ValidationResult(
            validator=self.name, status=status, finding_class=cls, summary=summary, evidence=evidence,
            confidence=0.95 if proven else 0.5 if status == "supported" else 0.0,
            mechanism_classes=(cls,) if proven else (), **extra)

    def _skipped(self, part: str, why: str, **extra) -> ValidationResult:
        return self._result(part, "skipped", f"Not tested ({_WHAT[part]}): {why}", why, control_outcome="not_run", **extra)

    def _open(self, part: str, why: str, evidence: str = "", **extra) -> ValidationResult:
        return self._result(part, "inconclusive", f"Not decided ({_WHAT[part]}): {why}", evidence, **extra)

    def _lead(self, part: str, why: str, evidence: str = "") -> ValidationResult:
        return self._result(part, "supported", f"Observation, not confirmed ({_WHAT[part]}): {why}", evidence)

    def _nothing(self, part: str, why: str, evidence: str = "", **extra) -> ValidationResult:
        return self._result(part, "not_confirmed", why, evidence, **extra)

    def _proven_by_pages(self, s: Visits, result: ValidationResult, *, baseline, attack, controls) -> ValidationResult:
        return name_page_proof(result, validator=self, run_context=s.run, headers=s.headers,
                               baseline=baseline, attack=attack, controls=controls)

    # -- a credential, alone -----------------------------------------------------------

    async def _account_page(self, s: Visits, headers: dict) -> AccountPage | None:
        """A captured page of this site whose answer has words of the account: they come with `headers`
        twice and are not there without a login."""
        nobody = {k: v for k, v in headers.items() if not is_credential_header(k)}
        urls = [s.exchange.url, *(c.url for c in captured(s.run) if (c.method or "GET").upper() == "GET")]
        same = [u for u in dict.fromkeys(urls) if ScopePolicy.origin_of(u) == ScopePolicy.origin_of(s.exchange.url)
                and destructive_urls.state_change(u) is None]
        for url in same[:4]:
            first = await s.ask(url, headers)
            if not 200 <= first.status < 300:
                continue
            without, again = await s.ask(url, nobody), await s.ask(url, headers)
            own = (reading.words(first.body) & reading.words(again.body)) - reading.words(without.body)
            own = reading.without_echo(own, *(str(v) for k, v in headers.items() if is_credential_header(k)))
            if own:
                return AccountPage(url, frozenset(own), first)
        return None

    async def _works(self, s: Visits, page: AccountPage, token: str, send) -> bool:
        """One request with the token alone, and one with the token changed."""
        own = reading.without_echo(set(page.words), token)
        good = s.last[True] = await s.ask(page.url, send(token))
        if not (200 <= good.status < 300 and own & reading.words(good.body)):
            return False
        bad = s.last[False] = await s.ask(page.url, send(reading.altered(token)))
        return not own & reading.words(bad.body)

    async def _follows(self, s: Visits, page: AccountPage, token: str, send) -> bool:
        left = reading.without_echo(set(page.words), token)

        async def alone() -> bool:
            out = s.last[True] = await s.ask(page.url, send(token))
            left.intersection_update(reading.words(out.body))
            return bool(left) and 200 <= out.status < 300

        async def changed() -> bool:
            out = s.last[False] = await s.ask(page.url, send(reading.altered(token)))
            left.difference_update(reading.words(out.body))
            return bool(left)
        return await follows(alone, changed) is True

    def _by_requests(self, s: Visits, page: AccountPage, result: ValidationResult) -> ValidationResult:
        return result.with_artifacts(baseline=artifact_id_of(page.baseline), attack=artifact_id_of(s.last[True]),
                                     controls=(artifact_id_of(s.last[False]),))

    # -- 1. credentials in the stores --------------------------------------------------

    async def _stored(self, s: Visits) -> ValidationResult:
        headers = replay_headers(s.exchange)
        obs = await s.take(s.probe.kept(s.exchange.url, headers))
        return await self._judged(s, obs, headers, f"After {urlsplit(s.exchange.url).path} was opened")

    async def _judged(self, s: Visits, obs: StorageObservation, headers: dict, opened: str,
                      page: "AccountPage | None" = None) -> ValidationResult:
        """Whether a text the browser kept opens the account by itself."""
        found = reading.candidates(obs.stored)
        if not found:
            return self._nothing(STORED, "the page keeps nothing shaped like a credential in the browser's stores")
        known = s.pages.kept.setdefault((STORED, s.origin), set())
        found = [one for one in found if one.digest not in known]
        if not found:
            return self._nothing(STORED, "what the page keeps was already judged on another page of this run")
        page = page or await self._account_page(s, headers)
        named = "; ".join(f"{one.place} ({reading.kind_of(one.value)}, sha256:{one.digest})" for one in found)
        if page is None:
            return self._lead(STORED, "the page keeps what may be a credential where script reads it; no captured page of the "
                                      "account shows whether it works", named)
        for one in found:
            how, send = reading.alone(one.value, headers)
            known.add(one.digest)
            if not await self._works(s, page, one.value, send):
                continue
            if one.store == "sessionStorage":
                return self._lead(STORED, f"a working credential lies in {one.place}, where script reads it until the tab is "
                                          f"closed", f"sha256:{one.digest}, sent {how}.")
            if not await self._follows(s, page, one.value, send):
                return self._lead(STORED, f"a text in {one.place} opened the account once, and not each time", named)
            path = urlsplit(page.url).path
            return self._by_requests(s, page, self._result(
                STORED, "confirmed",
                f"A working credential is kept in {one.place}: any script of {s.origin} can read it, and it stays after the "
                f"browser is closed",
                f"{opened}, the browser was closed and started again on the same "
                f"profile; {one.place} still held {reading.kind_of(one.value)} (sha256:{one.digest}; the value is kept "
                f"nowhere). Sent {how} and with nothing else of the login, it read the account's text on {path} in "
                f"{READ_REPEATS} of {READ_REPEATS} requests; with four of its characters changed, in none of {READ_REPEATS}, "
                f"in random order.", severity="medium"))
        return self._nothing(STORED, "nothing the page keeps opens the account by itself", named, control_outcome="control_held")

    # -- a session of our own ----------------------------------------------------------

    async def _sign_in(self, s: Visits, login: OwnedLogin) -> SignedIn:
        out = await s.sender_.request(replace(login.request(), answer_note=_note), None)
        mine = self._session_of(s, login, out.status, out.body, out.headers)
        if mine is None:
            raise Stopped(f"the declared login of {login.label} gave no session (HTTP {out.status})")
        return mine

    @staticmethod
    def _session_of(s: Visits, login: OwnedLogin, status: int, body: str, headers: dict | None) -> SignedIn | None:
        """What the answer to a login gave, or None."""
        given = login.credential_headers(status, body, headers) or {}
        lines = [x for k, v in (headers or {}).items() if k.lower() == "set-cookie"
                 for part in str(v).split("\n") for x in split_set_cookie(part)]
        pairs = [(n, v) for n, v, deletes in map(_cookie_pair, lines) if n and not deletes]
        if pairs:
            given = {**given, "Cookie": "; ".join(f"{n}={v}" for n, v in pairs)}
        plain = {k: v for k, v in replay_headers(s.exchange).items() if not is_credential_header(k)}
        return SignedIn({**plain, **given}, cookie_rules(lines)) if given else None

    async def _signed_out(self, s: Visits, login: OwnedLogin, *, look_again: bool) -> tuple[SignedIn, StorageObservation]:
        """Sign in, open the page, press its logout, and see what is left."""
        mine = await self._sign_in(s, login)
        context = await s.probe.context(mine.headers, set_cookies=mine.rules)
        return mine, await self._leave(s, context, look_again=look_again)

    async def _leave(self, s: Visits, context, *, look_again: bool) -> StorageObservation:
        """The page's own logout in `context`; afterwards the operator's session has to work as before."""
        obs = await s.take(context.after_logout(s.exchange.url, self.name, s.case_ref, look_again=look_again))
        if obs.only_wide and not obs.signed_out:
            raise NotOurs("the only logout this page offers ends every session of the account, the operator's too, so it "
                          "was not used; the session the check made stays signed in")
        if not obs.signed_out:
            raise NotLoaded("the page's own logout did not go through ("
                            + ("; ".join(obs.blocked_requests[-2:]) or "nothing changed") + ")")
        if await self._operator_out(s):
            where = urlsplit(s.exchange.url).netloc
            why = (f"on {where} an ordinary logout of the check's own session ({obs.signed_out}) also ended the operator's captured "
                   f"session: it worked before and no longer does. Sign in again; no further logout is made in this run")
            s.pages.kept[(ENDED, where)] = why
            raise SessionsEnded(why)
        return obs

    async def _captured_session(self, s: Visits, login: OwnedLogin) -> tuple[AccountPage, dict] | None:
        """The operator's session on this site and a page it opens, to look at again after each logout."""
        own = [dict(x.request_headers or {}) for x in (s.exchange, *captured(s.run))
               if ScopePolicy.origin_of(x.url) == ScopePolicy.origin_of(s.exchange.url)]
        for headers in (*own, dict(getattr(login.session, "headers", None) or {})):
            if any(v and is_identity_credential_header(k) for k, v in headers.items()):
                headers = {k: v for k, v in headers.items() if k.lower() not in ("host", "content-length")}
                page = await self._account_page(s, headers)
                return (page, headers) if page is not None else None
        return None

    async def _operator_out(self, s: Visits) -> bool:
        return s.captured is not None and not await self._still_in(s) and not await self._still_in(s)

    async def _still_in(self, s: Visits) -> bool:
        assert s.captured is not None
        page, headers = s.captured
        out = await s.ask(page.url, headers)
        return 200 <= out.status < 300 and bool(page.words & reading.words(out.body))

    # -- 2. after the logout -----------------------------------------------------------

    async def _logout(self, s: Visits, login: OwnedLogin) -> ValidationResult:
        first = await self._sign_in(s, login)
        page = await self._account_page(s, first.headers)
        if page is None:
            return self._open(LOGOUT, "no captured page of this site shows text of the account the check signed in to")
        context = await s.probe.context(first.headers, set_cookies=first.rules)
        left = await self._leave(s, context, look_again=False)
        found = reading.candidates(left.stored)
        if not found:
            return self._nothing(LOGOUT, "after the logout nothing shaped like a credential is left in the browser's stores",
                                 left.signed_out, control_outcome="control_held")
        for one in found:
            how, send = reading.alone(one.value, first.headers)
            if not await self._works(s, page, one.value, send):
                continue
            if not await self._follows(s, page, one.value, send):
                return self._lead(LOGOUT, f"a text left in {one.place} opened the account once after the logout, not each time")
            mine, again = await self._signed_out(s, login, look_again=False)
            same = next((x for x in reading.candidates(again.stored) if x.place == one.place), None)
            if same is None or not await self._works(s, page, same.value, reading.alone(same.value, mine.headers)[1]):
                return self._lead(LOGOUT, f"after one of two logouts a working credential was left in {one.place}")
            return self._by_requests(s, page, self._result(
                LOGOUT, "confirmed",
                f"After the logout a working credential is still in the browser ({one.place}) at {s.origin}",
                f"The check signed in with the declared login of {login.label}, opened {urlsplit(s.exchange.url).path} and used "
                f"the page's own logout ({left.signed_out}). {one.place} then still held {reading.kind_of(one.value)} "
                f"(sha256:{one.digest}; the value is kept nowhere). Sent {how} and with nothing else, it read the account's "
                f"text on {urlsplit(page.url).path} in {READ_REPEATS} of {READ_REPEATS} requests, with four characters changed in "
                f"none of {READ_REPEATS}. A second login and logout left the same.", severity="medium"))
        return self._nothing(LOGOUT, "what the logout leaves in the browser no longer opens the account",
                             "; ".join(one.place for one in found), control_outcome="control_held")

    # -- 5. the browser's cache --------------------------------------------------------

    async def _cached(self, s: Visits, login: OwnedLogin) -> ValidationResult:
        url = s.exchange.url
        nobody = await s.take((await s.probe.context(None)).look_again(url))
        _mine, seen = await self._signed_out(s, login, look_again=True)
        if seen.asked_again:
            return self._nothing(CACHED, "after the logout the browser asks the target for the page again",
                                 control_outcome="control_held")
        text = seen.account - nobody.lines - nobody.account
        text &= seen.lines
        if not text:
            return self._nothing(CACHED, "the page the browser shows from its cache holds no text of the account")
        if why := s.room_for(2 * READ_REPEATS):
            return self._lead(CACHED, f"after the logout the browser showed the account's page from its cache once; {why}")
        last: dict[bool, Any] = {}

        async def signed_out() -> bool:
            _, obs = await self._signed_out(s, login, look_again=True)
            last[True] = obs
            text.intersection_update(obs.lines)
            return bool(text) and not obs.asked_again

        async def stranger() -> bool:
            obs = last[False] = await s.take((await s.probe.context(None)).look_again(url))
            text.difference_update(obs.lines)
            return bool(text)
        if not await follows(signed_out, stranger):
            return self._lead(CACHED, "after the logout the browser showed the account's page from its cache, and not each time")
        split = urlsplit(url)
        return self._proven_by_pages(s, self._result(
            CACHED, "confirmed",
            f"After the logout the browser still shows the account's page {split.scheme}://{split.netloc}{split.path} "
            f"from its cache ({last[True].way})",
            f"The check signed in with the declared login of {login.label}, opened the page, used its own logout "
            f"({last[True].signed_out}) and opened the page again by the {last[True].way}. The browser showed the account's "
            f"text and sent no request for it: {READ_REPEATS} of {READ_REPEATS} times, each with a login of its own in a "
            f"fresh context; a visitor who never signed in saw none of it, {READ_REPEATS} times, in random order.",
            severity="low"), baseline=seen, attack=last[True], controls=(last[False],))
