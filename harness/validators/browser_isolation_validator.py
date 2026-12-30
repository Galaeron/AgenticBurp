"""What another website can read or trigger, shown in a real browser (validators.browser_isolation,
off by default).

Header checks say what is missing. This check opens the captured address from a page of another
site, with the login as a browser would really send it, and looks. Three parts, reads only:

- framing (AV-CLNT-FRAME-01): the page shows the signed-in state in a frame of the other site, and
  one of its buttons takes a click there and would write. The click is made and everything
  after it is held in the browser. A page without the login or such a button proves nothing;
- script inclusion (WSTG-CLNT-13): a script tag of the other site loads the address, and a value
  that belongs to the user can be read there;
- cross-site leaks (AV-CLNT-LEAK-01): a sign any page can see (number of frames, an error, a size, a
  cut window) follows whether the visitor is signed in, or whether an object is the visitor's.

Proof: attack and control, READ_REPEATS each, in secret random order and each in a fresh context;
the first misfit ends it. Before that the same address is opened on its own site: what fails
for everybody proves nothing. The headers that should prevent all this are not judged: the browser
decides (browser_driver_isolation says which of its rules the driver has to apply itself).

The login travels only when a Set-Cookie line for it was seen: in the capture, in any answer of this
run (a login among them) or in the page's own. Where none was seen, the operator may state how the cookie is set
(`stated_cookies`): what then follows the login is a lead, what does not is not decided. A login in a
header never does: no other site can make a browser send one.

Limits: 6 loads to examine an address, 16 to 18 more to prove one hit, `max_pages` in a run, one at
a time.
"""
from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from harness import destructive_urls, guardrails, scope_lock
from harness.browser_driver_router import _cookie_pair
from harness.browser_driver_isolation import CookieRule, IsolationObservation, IsolationProbe, cookie_rules
from harness.categories import finding_class
from harness.models import Finding, HttpExchange
from harness.run_context_requests import split_set_cookie
from harness.security import is_identity_credential_header
from harness.session_freshness import route_key
from harness.stated_cookies import StatedCookie, attributes, stated_for

from . import address_parts as ap
from . import effects as fx
from . import isolation_reading as reading
from .base import ValidationResult, Validator, class_key
from .browser_proof import name_page_proof
from .foreign_records import Records
from .page_loads import Attempt, NotLoaded, OutOfPages, RunPages, checked, origin_text, run_pages
from .probe_inputs import captured
from .random_order import READ_REPEATS, follows, shuffled
from .readiness import Refusal
from .route_candidates import renders_script

FRAMING, INCLUSION, LEAK = "framed_action", "script_inclusion", "cross_site_leak"
QUIET_LOADS = 2         # framing: signed in and not clicked, so that a timer of the page is not taken for the click
MAX_PAGES = 100
PAGE_SECONDS = 15.0
_WHAT = {FRAMING: "framing by another site", INCLUSION: "reading by a script tag of another site",
         LEAK: "what another site can tell"}
_REACH = {"Strict": 0, "Lax": 1, "": 1, "None": 2}
_LOGIN_COOKIE = re.compile(r"sess|sid|token|auth|jwt|login|remember|credential|identity", re.I)
_SANDBOX = "allow-forms allow-scripts allow-same-origin"      # a frame that may not take the window


@dataclass
class _Attempt(Attempt):
    """One part on one address, with what is known of the login's cookies."""
    rules: dict[str, CookieRule] = field(default_factory=dict)
    lines: list[str] = field(default_factory=list, repr=False)          # the Set-Cookie lines seen for this host
    stated: dict[str, StatedCookie] = field(default_factory=dict)       # the operator's word for this origin
    by_word: set[str] = field(default_factory=set)          # the cookies whose rule is that word only

    @property
    def url(self) -> str:
        return self.exchange.url

    @property
    def cookie_names(self) -> set[str]:
        return _cookie_names(self.headers)

    @property
    def unknown(self) -> list[str]:
        """The cookies that may be the login and are not sent, because nobody saw how they were set."""
        names = {n for n in self.cookie_names if n not in self.rules or not self.rules[n].kept}
        if any(_LOGIN_COOKIE.search(n) for n in self.cookie_names - names):
            names = {n for n in names if _LOGIN_COOKIE.search(n)}
        return sorted(names)

    def how_sent(self) -> str:
        known = sorted((n, self.rules[n]) for n in self.cookie_names & set(self.rules))
        return ", ".join(f"{n} (SameSite={r.same_site or 'not set, so Lax'})" for n, r in known)[:300]

    async def take(self, load: Callable[[], Awaitable[IsolationObservation]]) -> IsolationObservation:
        await self._take()
        return checked(await load())

    async def own(self, url: str = "") -> IsolationObservation:
        """The address on its own site, as the captured identity."""
        context = await self.probe.own_context(self.headers)
        obs = await self.take(lambda: context.own(url or self.url))
        for name, rule in cookie_rules(obs.set_cookies).items():
            if name in self.cookie_names:
                self.rules.setdefault(name, rule)
        self.lines += obs.set_cookies
        return obs

    def use_stated(self) -> None:
        """Take the operator's word for a cookie that may be the login and that nobody saw being set."""
        for name in [n for n in self.unknown if n not in self.rules and n in self.stated]:
            self.rules.update(cookie_rules([self.stated[name].line(name)]))
            self.by_word.add(name)

    def compared(self) -> tuple[set[str], dict[str, str]]:
        """(the stated cookies the site was seen setting, {name: where it was seen setting it another way})."""
        seen: dict[str, set[str]] = {}
        for line in self.lines:
            name, _value, deletes = _cookie_pair(line)
            if name in self.stated and name in self.cookie_names and not deletes:
                seen.setdefault(name, set()).add(str(attributes(line)))
        return set(seen), {
            name: f"for the cookie {name} the operator states {self.stated[name]}, and the site was seen setting it with "
                  f"{' / '.join(sorted(how))}" for name, how in sorted(seen.items()) if how != {str(self.stated[name])}}

    async def visit(self, signed_in: bool, load: Callable[[Any], Awaitable[IsolationObservation]]) -> IsolationObservation:
        """One load from the other site, in a fresh context."""
        context = await self.probe.visitor(self.headers, self.rules if signed_in else None)
        obs = await self.take(lambda: load(context))
        self.lines += obs.set_cookies
        return obs


def _cookie_names(headers: dict) -> set[str]:
    named = next((v for k, v in headers.items() if k.lower() == "cookie"), "") or ""
    return {part.partition("=")[0].strip() for part in named.split(";") if "=" in part}


class BrowserIsolationValidator(Validator):
    name = "browser_isolation"
    mechanism_class = FRAMING
    finding_classes = {
        FRAMING, "framed action", "clickjacked action",
        INCLUSION, "script inclusion", "cross site script inclusion", "cross-site script inclusion", "xssi",
        "json hijacking", "jsonp data leak",
        LEAK, "cross site leak", "cross-site leak", "xs-leak", "xs leak", "xsleak", "xs-leaks"}
    active = True       # drives a real browser
    takes_ownership = True
    effects = frozenset({fx.READS, fx.USES_CREDENTIALS, fx.BROWSER})

    def __init__(self, *, allowed_hosts: list[str] | None = None, max_pages: int = 40,
                 page_seconds: float = PAGE_SECONDS, wait_ms: int = 800, cdp_endpoint: str | None = None,
                 driver=None, ownership=None, stated_cookies=None):
        self.allowed_hosts = allowed_hosts or []
        self.max_pages, self.page_seconds, self.wait_ms = max_pages, page_seconds, wait_ms
        self.cdp_endpoint = cdp_endpoint or None
        self.ownership = ownership
        self.stated_cookies = stated_cookies or {}
        self._driver = driver

    # -- what it applies to ------------------------------------------------------------

    @staticmethod
    def part_for(label: str) -> str:
        cls = finding_class(label or "") or class_key(label or "")
        return cls if cls in _WHAT else FRAMING

    @staticmethod
    def unsuitable(exchange: HttpExchange, part: str) -> str:
        """Why the captured request is not one this check may open from another site, or ""."""
        if (exchange.method or "GET").upper() != "GET":
            return "only an address read with GET is opened"
        if urlsplit(exchange.url).scheme not in ("http", "https"):
            return "unsupported address scheme"
        if destructive_urls.state_change(exchange.url) is not None:
            return "the address looks as if opening it changes something"
        if (exchange.response_status or 200) >= 400:
            return "the captured answer is an error"
        if part == FRAMING and renders_script(exchange) is False:
            return "the captured answer is not a page"
        return reading.not_a_script(exchange) if part == INCLUSION else ""

    @staticmethod
    def no_login(exchange: HttpExchange) -> str:
        """Why the capture has no login another site could make a browser send, or ""."""
        headers = exchange.request_headers or {}
        if _cookie_names(headers):
            return ""
        names = sorted(k for k, v in headers.items() if v and is_identity_credential_header(k) and k.lower() != "cookie")
        if names:
            return f"the login is in a header ({', '.join(names)}), which another site cannot make a browser send"
        return "the capture carries no login of a run identity"

    @classmethod
    def readiness(cls, q):
        part = cls.part_for(q.finding_class or q.mechanism or "")
        if why := cls.unsuitable(q.exchange, part):
            return Refusal("unsupported", "unsupported_boundary", why)
        if why := cls.no_login(q.exchange):
            return Refusal("needs_prerequisite", "identity_required", why)
        return None

    # -- the check ---------------------------------------------------------------------

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        part = self.part_for(finding.vulnerability_class or "")
        if why := self.unsuitable(exchange, part) or self.no_login(exchange):
            return self._skipped(part, why)
        if self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            return self._skipped(part, "target out of scope", guardrail=guardrails.make(
                "scope", reason="target out of scope").to_dict())
        from harness import browser_driver
        driver = self._driver or browser_driver.default_driver(cdp_endpoint=self.cdp_endpoint)
        if driver is None or not hasattr(driver, "page_probe"):
            return self._skipped(part, "no headless browser: " + browser_driver.available(self.cdp_endpoint)[1])
        run = self.run_context
        if run is None:
            return self._skipped(part, "no run to open pages in")
        loads, split = run_pages(run, self.name, self.max_pages), urlsplit(exchange.url)
        owned = self._owned_part(exchange) if part == LEAK else None
        names = tuple(sorted({k for k, _ in parse_qsl(split.query, keep_blank_values=True)}))
        key = (part, split.netloc, route_key("GET", exchange.url)[1], names, owned is not None)
        async with loads.lock:      # one page at a time in the whole run
            if key in loads.tried:
                return self._skipped(part, "an address of this form was already tested in this run")
            if loads.left < 1:
                return self._skipped(part, f"the {self.max_pages} page loads of this run are used up")
            loads.tried.add(key)
            return await self._attempt(driver, part, exchange, loads, owned)

    async def _attempt(self, driver, part: str, exchange: HttpExchange, loads: RunPages,
                       owned: ap.Part | None) -> ValidationResult:
        from harness import browser_driver
        run = self.run_context
        try:
            async with driver.page_probe(
                    exchange.url, headers=exchange.request_headers, scope=run.scope, cancel=run.cancel,
                    gate=run.gate, budget=run.budget, run_context=run, page_seconds=self.page_seconds,
                    wait_ms=self.wait_ms, probe_type=IsolationProbe) as probe:
                s = _Attempt(probe, exchange, loads, run, origin_text(urlsplit(exchange.url)),
                             rules=self._known_rules(exchange), lines=self._seen_lines(exchange),
                             stated=stated_for(self.stated_cookies, exchange.url))
                try:
                    return self._weighed(part, s, await self._examine(part, s, owned))
                except OutOfPages as stop:
                    return self._open(part, f"stopped before a decision: {stop} are used up")
                except NotLoaded as failed:
                    return self._open(part, f"a page load failed: {failed}")
        except browser_driver.BrowserNotUsed as refused:
            return self._skipped(part, str(refused))
        except Exception as e:  # boundary: a browser that does not start is recorded on the result
            return self._result(part, "error", f"the browser check failed: {type(e).__name__}", str(e)[:300])

    async def _examine(self, part: str, s: _Attempt, owned: ap.Part | None) -> ValidationResult:
        own = await s.own()
        status, before = own.navigation_status or 0, s.exchange.response_status
        if not 200 <= status < 300 or (before and before != status):
            return self._open(part, f"on its own site the address now answers {status or 'nothing'}, the capture "
                                    f"had {before or 'no status'}")
        s.use_stated()
        if not any(n in s.rules and s.rules[n].kept for n in s.cookie_names):
            return self._skipped(part, f"how the login cookie ({', '.join(sorted(s.cookie_names))[:200]}) was set is not "
                                       f"known: no Set-Cookie for it was seen, so whether a browser sends it from "
                                       f"another site cannot be told; the operator can state it "
                                       f"(validators.browser_isolation.stated_cookies)")
        if part == FRAMING:
            return await self._framing(s, own)
        if part == INCLUSION:
            return await self._inclusion(s, own)
        return await self._leak(s, own, owned)

    def _weighed(self, part: str, s: _Attempt, result: ValidationResult) -> ValidationResult:
        """The result, no stronger than what it rests on: a rule the operator stated and nobody saw proves nothing."""
        s.lines += self._seen_lines(s.exchange)         # an answer of these loads may have set the cookie
        seen, differs = s.compared()
        if late := [differs[n] for n in sorted(s.by_word) if n in differs]:
            return self._open(part, f"the pages were opened as the operator states the login cookie is set, and that is not so: "
                                    f"{'; '.join(late)}", result.evidence)
        if left := sorted(s.by_word - seen):
            word = "; ".join(f"{n}: {s.stated[n]}" for n in left)
            rests = f"this rests on how the operator states the login cookie is set ({word}), which this run did not see"
            if result.status == "confirmed":
                return self._lead(part, f"{rests}. {result.summary.replace(' confirmed:', ':', 1)}", result.evidence)
            if result.status == "not_confirmed":
                return self._open(part, f"{result.summary}; but {rests}", result.evidence)
            return replace(result, summary=f"{result.summary}; {rests}")
        if differs:
            return replace(result, summary=f"{result.summary}. The operator's statement was not used: {'; '.join(differs.values())}")
        return result

    def _seen_lines(self, exchange: HttpExchange) -> list[str]:
        """The Set-Cookie lines for this host, from this run's answers and its captures."""
        host = (urlsplit(exchange.url).hostname or "").lower()
        notes = getattr(self.run_context, "cookie_attributes", {})
        lines = [line for (where, _name), seen in notes.items() if where == host for line in sorted(seen)]
        for one in (*captured(self.run_context), exchange):
            if (urlsplit(one.url).hostname or "").lower() == host:
                for name, value in (one.response_headers or {}).items():
                    if name.lower() == "set-cookie":
                        lines += [x for part in str(value).split("\n") for x in split_set_cookie(part)]
        return lines

    def _known_rules(self, exchange: HttpExchange) -> dict[str, CookieRule]:
        """How the target set the capture's cookies. Where lines differ, the rule that takes the cookie to the fewest places."""
        names = _cookie_names(dict(exchange.request_headers or {}))
        rules: dict[str, CookieRule] = {}
        for line in self._seen_lines(exchange):
            for name, rule in cookie_rules([line]).items():
                if name in names and (name not in rules or _REACH[rule.same_site] < _REACH[rules[name].same_site]):
                    rules[name] = rule
        return rules

    def _owned_part(self, exchange: HttpExchange) -> ap.Part | None:
        """The part of the address that names an object known to be the run identity's own."""
        for part in reading.id_parts(exchange.url):
            before = urlsplit(exchange.url).path.split("/")[:int(part.name)] if part.kind == ap.SEGMENT else []
            name = part.name if part.kind == ap.QUERY else (before[-1] if before else "id")
            if Records(self.run_context, self.ownership, exchange, name, part.value).owned_by_caller(part.value):
                return part
        return None

    # -- results -----------------------------------------------------------------------

    def _result(self, cls: str, status: str, summary: str, evidence: str = "", **extra) -> ValidationResult:
        proven = status == "confirmed"
        return ValidationResult(
            validator=self.name, status=status, finding_class=cls, summary=summary, evidence=evidence,
            confidence=0.95 if proven else 0.5 if status == "supported" else 0.0,
            mechanism_classes=(cls,) if proven else (), **extra)

    def _skipped(self, part: str, why: str, **extra) -> ValidationResult:
        return self._result(part, "skipped", f"Not tested ({_WHAT[part]}): {why}", why, control_outcome="not_run", **extra)

    def _open(self, part: str, why: str, evidence: str = "") -> ValidationResult:
        return self._result(part, "inconclusive", f"Not decided ({_WHAT[part]}): {why}", evidence)

    def _lead(self, part: str, why: str, evidence: str = "") -> ValidationResult:
        return self._result(part, "supported", f"Lead, not confirmed ({_WHAT[part]}): {why}", evidence)

    def _nothing(self, s: _Attempt, part: str, why: str, **extra) -> ValidationResult:
        """A negative, unless a cookie that may be the login was left out."""
        if s.unknown:
            return self._open(part, f"{why}; but the cookie(s) {', '.join(s.unknown)[:200]} were not sent, because how "
                                    f"they were set is not known")
        return self._result(part, "not_confirmed", why, f"Cookies: {s.how_sent()}.", **extra)

    def _proven(self, s: _Attempt, result: ValidationResult, *, baseline, attack, controls) -> ValidationResult:
        return name_page_proof(result, validator=self, run_context=s.run, headers=s.headers,
                               baseline=baseline, attack=attack, controls=controls)

    def _too_few(self, s: _Attempt, needed: int) -> str:
        """Why the proof cannot start, or "". The one step that may go over the loads of an address."""
        if s.pages.left < needed:
            return f"the proof takes {needed} page loads and this run has {s.pages.left} left"
        s.left = needed
        return ""

    # -- 1. framing --------------------------------------------------------------------

    async def _framing(self, s: _Attempt, own: IsolationObservation) -> ValidationResult:
        for sandbox in ("", _SANDBOX):
            inside = await s.visit(True, lambda c: c.framed(s.url, sandbox=sandbox, click=""))
            if not inside.framed:
                if inside.took_the_window and not sandbox:
                    continue
                return self._nothing(s, FRAMING, "the browser does not show the page in a frame of another site",
                                     control_outcome="control_held")
            nobody = await s.visit(False, lambda c: c.framed(s.url, sandbox=sandbox))
            state = (inside.lines & own.lines) - nobody.lines
            if state and inside.act and inside.clicked not in nobody.controls:
                return await self._framed(s, own, inside, state, sandbox)
            if not (inside.took_the_window and not sandbox):
                break
        if not state:
            return self._nothing(s, FRAMING, "the page in a frame of another site does not show the signed-in state")
        if not inside.act:
            return self._nothing(s, FRAMING, "the framed page shows the signed-in state, and none of its buttons that take "
                                             "a click writes something")
        return self._lead(FRAMING, f"the framed page shows the signed-in state, but the button that sends {inside.act} is "
                                   f"there without the login too")

    async def _framed(self, s: _Attempt, own, inside, state: set[str], sandbox: str) -> ValidationResult:
        act, button = inside.act, inside.clicked
        if why := self._too_few(s, 2 * READ_REPEATS + QUIET_LOADS):
            return self._lead(FRAMING, f"a framed page takes a click that would send {act}; {why}")
        last: dict[bool, Any] = {}

        async def signed_in() -> bool:
            obs = last[True] = await s.visit(True, lambda c: c.framed(s.url, sandbox=sandbox, click=button))
            state.intersection_update(obs.lines)
            return bool(state) and _same_act(obs.act, act)

        async def nobody() -> bool:
            obs = last[False] = await s.visit(False, lambda c: c.framed(s.url, sandbox=sandbox))
            state.difference_update(obs.lines)
            return bool(state) and button not in obs.controls
        if not await follows(signed_in, nobody):
            return self._lead(FRAMING, "a framed page took a click that would write once, and it did not follow the login")
        for _ in range(QUIET_LOADS):
            quiet = await s.visit(True, lambda c: c.framed(s.url, sandbox=sandbox, quiet=True))
            if any(_same_act(w, act) for w in quiet.writes):
                return self._lead(FRAMING, f"the framed page sends {act} by itself, without a click")
        split = urlsplit(s.url)
        result = self._result(
            FRAMING, "confirmed",
            f"Clickjacking confirmed: {split.scheme}://{split.netloc}{split.path} works in a frame of another site; one "
            f"click there sends {act} as the signed-in user",
            f"A page of another site showed the address in {'a sandboxed' if sandbox else 'a'} frame. The browser sent the "
            f"login: {s.how_sent()}. The page showed the signed-in state, and a click on a visible button made it send "
            f"{act}. The click was held in the browser and nothing was sent. In random order, each time in a fresh "
            f"context: {READ_REPEATS} of {READ_REPEATS} loads with the login and none of {READ_REPEATS} without it; "
            f"{QUIET_LOADS} loads with the login and no click sent nothing.", severity="medium")
        return self._proven(s, result, baseline=own, attack=last[True], controls=(last[False], quiet))

    # -- 2. script inclusion -----------------------------------------------------------

    async def _inclusion(self, s: _Attempt, own: IsolationObservation) -> ValidationResult:
        plan = reading.script_plan(s.exchange)

        async def load(signed_in: bool) -> IsolationObservation:
            return await s.visit(signed_in, lambda c: c.script(s.url, plan))
        inside = await load(True)
        if not inside.answers:
            why = "the browser keeps the answer from a script tag of another site" if inside.signs.get("script") == "refused" \
                else "a script tag of another site can load the address and read no value from it"
            return self._nothing(s, INCLUSION, why)
        nobody = await load(False)
        left = {name: (values & own.literals) for name, values in inside.answers.items()}
        _drop(left, nobody)
        if not any(left.values()):
            return self._nothing(s, INCLUSION, "what another site can read there is the same without the login")
        names = ", ".join(sorted(n for n, v in left.items() if v))[:300]
        if why := self._too_few(s, 2 * READ_REPEATS):
            return self._lead(INCLUSION, f"another site can read values that came with the login only; {why}",
                              f"Fields: {names}.")
        last: dict[bool, Any] = {}

        async def signed_in() -> bool:
            obs = last[True] = await load(True)
            for name in list(left):
                left[name] &= obs.answers.get(name, set())
            return any(left.values())

        async def without() -> bool:
            last[False] = await load(False)
            _drop(left, last[False])
            return any(left.values())
        if not await follows(signed_in, without):
            return self._lead(INCLUSION, "another site can read values there, and none of them follows the login",
                              f"Fields: {names}.")
        fields, split = ", ".join(sorted(n for n, v in left.items() if v))[:300], urlsplit(s.url)
        result = self._result(
            INCLUSION, "confirmed",
            f"Cross-site script inclusion: any website can read the signed-in user's data from "
            f"{split.scheme}://{split.netloc}{split.path}",
            f"A page of another site loaded the address by a script tag and read these fields: {fields}. The browser sent "
            f"the login: {s.how_sent()}. In random order, each time in a fresh context, the same values came in "
            f"{READ_REPEATS} of {READ_REPEATS} loads with the login and in none of {READ_REPEATS} without it, and the "
            f"address holds them on its own site too. Only the field names are kept.", severity="medium")
        return self._proven(s, result, baseline=own, attack=last[True], controls=(last[False],))

    # -- 3. cross-site leaks -----------------------------------------------------------

    async def _leak(self, s: _Attempt, own: IsolationObservation, owned: ap.Part | None) -> ValidationResult:
        def missing() -> str:
            return ap.with_values(s.url, {owned: reading.missing_id(owned.value)}) if owned else s.url
        if owned:
            gone = await s.own(missing())
            if gone.navigation_status == own.navigation_status and not own.lines - gone.lines:
                return self._nothing(s, LEAK, f"on its own site the address answers the same for {owned.describe()} of an "
                                              f"object that does not exist")
        ways: dict[str, Callable[[bool, str], Awaitable[IsolationObservation]]] = {
            "embedded": lambda signed_in, url: s.visit(signed_in, lambda c: c.embedded(url)),
            "window": lambda signed_in, url: s.visit(signed_in, lambda c: c.window(url))}
        for way, load in ways.items():
            mine = await load(True, s.url)
            other = await load(bool(owned), missing())
            signs = {k: v for k, v in mine.signs.items() if other.signs.get(k) != v}
            if signs:
                return await self._told(s, own, load, signs, owned, missing)
        return self._nothing(s, LEAK, "another site sees no difference between " + (
            "the user's object and one that does not exist" if owned else "a visitor who is signed in and one who is not"))

    async def _told(self, s: _Attempt, own, load, signs: dict[str, Any], owned: ap.Part | None,
                    missing: Callable[[], str]) -> ValidationResult:
        seen = ", ".join(sorted(signs))
        if why := self._too_few(s, 2 * READ_REPEATS):
            return self._lead(LEAK, f"another site saw a difference once ({seen}); {why}")
        last: dict[bool, Any] = {}
        turns = iter(shuffled(READ_REPEATS))

        async def attack() -> bool:
            obs = last[True] = await load(True, s.url)
            for name in [n for n, v in signs.items() if obs.signs.get(n) != v]:
                del signs[name]
            return bool(signs)

        async def control() -> bool:
            # For an object, half of the controls ask for the same object without the login: a sign that
            # stays then says that the object exists, not whose it is.
            stranger = not owned or next(turns) % 2 == 0
            obs = last[False] = await load(not stranger, s.url if stranger else missing())
            for name in [n for n, v in signs.items() if obs.signs.get(n) == v]:
                del signs[name]
            return bool(signs)
        if not await follows(attack, control):
            return self._lead(LEAK, f"another site saw a difference once ({seen}), and it does not follow " + (
                "whose object it is" if owned else "the login"))
        split = urlsplit(s.url)
        where = f"{split.scheme}://{split.netloc}{split.path}"
        question = (f"does this visitor own the object in {owned.describe()} ({owned.value}) of {where}" if owned
                    else f"is this visitor signed in at {split.scheme}://{split.netloc}")
        told = "; ".join(f"{name}: {signs[name]!r}, else {last[False].signs.get(name)!r}" for name in sorted(signs))
        severity = "low" if owned else "info"
        against = ("an object that does not exist and the same object without the login" if owned else "no login")
        result = self._result(
            LEAK, "confirmed",
            f"Cross-site leak ({'low severity' if owned else 'informational'}): any website can find out: {question}",
            f"A page of another site opened {where} and saw a sign that any page can see: {told}. The browser sent the login: "
            f"{s.how_sent()}. In random order, each time in a fresh context, it was so in {READ_REPEATS} of "
            f"{READ_REPEATS} loads, and in none of {READ_REPEATS} with {against}. No time was measured.",
            severity=severity, severity_cap=severity)
        return self._proven(s, result, baseline=own, attack=last[True], controls=(last[False],))


def _drop(left: dict[str, set[str]], obs: IsolationObservation) -> None:
    """Takes away every value that also came without the login, under whatever name."""
    known = {d for values in obs.answers.values() for d in values}
    for name in left:
        left[name] = left[name] - known


def _same_act(seen: str, act: str) -> bool:
    def form(text: str) -> tuple[str, str]:
        method, _, path = text.partition(" ")
        return route_key(method, path)
    return bool(seen) and form(seen) == form(act)
