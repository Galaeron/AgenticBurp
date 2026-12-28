"""Flaws that exist only inside the browser (validators.browser_messages, off by default).

dom_xss follows the address into the page. This check follows three other ways in, each on a
captured GET of a page and with nothing but reads:

- messages (WSTG-CLNT-11): what the page's message handlers read is taken from their source;
  then a page of ours at another origin sends messages of that shape. Proof: a marker only an
  evaluation can yield runs in the target's own origin. A page that answers such a stranger
  with the user's data is reported too, at low severity, by the names of the fields: the
  values must follow the login through loads with and without it in random order;
- the path of the page's own requests (client-side path traversal): a random word in an address
  part shows up in a request's path; with a step up the same request goes to another path. A
  lead, and a finding only when the request is a write that carries the user's credentials;
- navigation by script (WSTG-CLNT-04): the page's own script takes the top window to a random
  host from an address part. When a javascript: address runs our marker instead, that is DOM
  XSS and only that is reported.

Every proof is repeated in a second, fresh browser context, and in both contexts the same
steps with a harmless value must not show it. The driver (browser_driver_probe) drops every
request that is not a read and stops the navigation, so neither leaves the browser.

Limits: 6 loads of the page per part (12 more to prove whose data an answer is), 20 in a run, one
page at a time, 15 s each, 12 messages per load. What was left out is said in the result.
"""
from __future__ import annotations

import asyncio
import re
import secrets
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from harness import destructive_urls, global_throttle, guardrails, scope_lock
from harness.categories import finding_class
from harness.models import Finding, HttpExchange
from harness.security import is_identity_credential_header

from . import address_parts as ap
from . import effects as fx
from . import message_shapes as ms
from .base import ValidationResult, Validator, class_key
from .browser_proof import name_page_proof
from .dom_xss_validator import _challenge, _dialog_messages
from .random_order import follows
from .readiness import Refusal
from .route_candidates import renders_script

MESSAGING, REQUEST_PATH, REDIRECT, DOM_XSS = (
    "web_messaging", "client_request_path", "open_redirect", "dom_xss")
LOADS_PER_PART = 6
# Loads with and as many without the login behind "this is the user's data": a value that does not
# depend on the login passes at most once in C(12, 6) = 924 tries.
ANSWER_REPEATS = 6
MAX_PAGES = 20
PAGE_SECONDS = 15.0
_READS = frozenset({"GET", "HEAD", "OPTIONS"})
_WHAT = {MESSAGING: "message handlers", REQUEST_PATH: "address parts in the page's own requests",
         REDIRECT: "navigation by the page's script"}


class _OutOfPages(Exception):
    """A limit on page loads is reached."""


@dataclass
class _RunPages:
    """The page loads of one run, shared by every dispatch in it."""
    left: int
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    tried: set[tuple] = field(default_factory=set)


def _run_pages(run, limit: int) -> _RunPages:
    pages = getattr(run, "_browser_messages_pages", None)
    if pages is None:
        pages = run._browser_messages_pages = _RunPages(limit)
    return pages


def _script(a: int, b: int) -> str:
    """Shows the product and the origin it ran in, twice; carries the operands only."""
    shown = f"String([{a}*{b},self.origin])"
    return f"console.log({shown});alert({shown})"


def _payload(kind: str, a: int, b: int) -> str:
    js = _script(a, b)
    return {ms.HTML: f"'\"><img src=x onerror={js}>", ms.ADDRESS: f"javascript:{js}"}.get(kind, js)


@dataclass(frozen=True)
class _Marker:
    a: int
    b: int
    product: str

    @classmethod
    def new(cls) -> "_Marker":
        return cls(*_challenge())

    def ran(self, obs, origin: str) -> bool:
        """Whether the page showed the product and the target's origin: exactly that text."""
        expected = f"{self.product},{origin}"
        return expected in [m.strip() for m in obs.console] or expected in _dialog_messages(obs)


def _word() -> str:
    return "agb" + secrets.token_hex(6)


@dataclass
class _Attempt:
    """One part on one page: the browser, the loads left, and what was seen."""
    probe: Any
    exchange: HttpExchange
    pages: _RunPages
    run: Any
    origin: str
    left: int = LOADS_PER_PART
    sender: str = ""        # the address our page sends from; "" is the loopback port's
    notes: list[str] = field(default_factory=list)

    @property
    def headers(self) -> dict:
        return dict(self.exchange.request_headers or {})

    async def _take(self) -> None:
        if self.left < 1:
            raise _OutOfPages(f"{LOADS_PER_PART} page loads per part")
        if self.pages.left < 1:
            raise _OutOfPages("the page loads of this run")
        self.left -= 1
        self.pages.left -= 1
        await global_throttle.acquire(self.run)

    async def load(self, context, url: str, **kw):
        await self._take()
        return _checked(await context.load(url, **kw))

    async def message(self, context, messages: list):
        await self._take()
        return _checked(await context.message(self.exchange.url, messages, sender=self.sender))


class _NotLoaded(Exception):
    """The page did not load, so this step shows nothing either way."""


def _checked(obs):
    if not obs.loaded:
        raise _NotLoaded(obs.load_error or "; ".join(obs.blocked_requests[:2]) or "the page was not requested")
    return obs


class BrowserMessagesValidator(Validator):
    name = "browser_messages"
    mechanism_class = MESSAGING
    finding_classes = {
        MESSAGING, "web messaging", "postmessage", "post message", "cross-window messaging",
        "insecure postmessage", "postmessage origin validation", "missing postmessage origin check",
        REQUEST_PATH, "client-side path traversal", "client side path traversal", "cspt",
        REDIRECT, "open redirect", "client-side redirect", "client side redirect", "dom-based open redirect"}
    active = True       # drives a real browser
    effects = frozenset({fx.READS, fx.USES_CREDENTIALS, fx.BROWSER})

    def __init__(self, *, allowed_hosts: list[str] | None = None, max_pages: int = MAX_PAGES,
                 page_seconds: float = PAGE_SECONDS, wait_ms: int = 1200,
                 cdp_endpoint: str | None = None, driver=None):
        self.allowed_hosts = allowed_hosts or []
        self.max_pages, self.page_seconds, self.wait_ms = max_pages, page_seconds, wait_ms
        self.cdp_endpoint = cdp_endpoint or None
        self._driver = driver

    # -- what it applies to ------------------------------------------------------------

    @staticmethod
    def unsuitable(exchange: HttpExchange) -> str:
        """Why the captured request is no page this check may open, or ""."""
        if (exchange.method or "GET").upper() != "GET":
            return "only a page opened with GET is loaded in the browser"
        if urlsplit(exchange.url).scheme not in ("http", "https"):
            return "unsupported address scheme"
        if renders_script(exchange) is False:
            return "the captured answer is not a page a browser runs scripts in"
        if destructive_urls.state_change(exchange.url) is not None:
            return "the address looks as if opening it changes something"
        return ""

    @classmethod
    def readiness(cls, q):
        why = cls.unsuitable(q.exchange)
        return Refusal("unsupported", "unsupported_boundary", why) if why else None

    @staticmethod
    def part_for(finding: Finding) -> str:
        label = finding.vulnerability_class or ""
        cls = finding_class(label) or class_key(label)
        return cls if cls in _WHAT else MESSAGING

    # -- the check ---------------------------------------------------------------------

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        part = self.part_for(finding)
        why = self.unsuitable(exchange)
        if why:
            return self._skipped(part, why)
        if self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            return self._skipped(part, "target out of scope", guardrail=guardrails.make(
                "scope", reason="target out of scope").to_dict())
        from harness import browser_driver
        driver = self._driver or browser_driver.default_driver(cdp_endpoint=self.cdp_endpoint)
        if driver is None or not hasattr(driver, "page_probe"):
            return self._skipped(part, "no headless browser: " + browser_driver.available(self.cdp_endpoint)[1])
        run = self.run_context
        pages = _run_pages(run, self.max_pages)
        split = urlsplit(exchange.url)
        names = tuple((p.kind, p.name) for p in ap.parts_of(exchange.url) if p.kind != ap.SEGMENT)
        key = (part, split.netloc, split.path, names)
        async with pages.lock:      # one page at a time in the whole run
            if key in pages.tried:
                return self._skipped(part, "this page was already tested in this run")
            if pages.left < 1:
                return self._skipped(part, f"the {self.max_pages} page loads of this run are used up")
            pages.tried.add(key)
            return await self._attempt(driver, part, exchange, pages)

    async def _attempt(self, driver, part: str, exchange: HttpExchange, pages: _RunPages) -> ValidationResult:
        run = self.run_context
        opened: AbstractAsyncContextManager = driver.page_probe(
            exchange.url, headers=exchange.request_headers, scope=run.scope, cancel=run.cancel,
            gate=run.gate, budget=run.budget, run_context=run, page_seconds=self.page_seconds,
            wait_ms=self.wait_ms)
        steps = {MESSAGING: self._messages, REQUEST_PATH: self._request_path, REDIRECT: self._navigation}[part]
        try:
            async with opened as probe:
                split = urlsplit(exchange.url)
                attempt = _Attempt(probe, exchange, pages, run, _origin_text(split))
                try:
                    result = await steps(attempt)
                except _OutOfPages as stop:
                    result = self._open(part, f"stopped before a decision: {stop} are used up")
                except _NotLoaded as failed:
                    result = self._open(part, f"a page load failed: {failed}")
                if attempt.notes:
                    result.evidence = f"{result.evidence} Left out: {'; '.join(attempt.notes)}.".strip()
                return result
        except browser_driver_not_used() as refused:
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
        return self._result(part, "skipped", f"Not tested ({_WHAT[part]}): {why}", why,
                            control_outcome="not_run", **extra)

    def _open(self, part: str, why: str, evidence: str = "") -> ValidationResult:
        return self._result(part, "inconclusive", f"Not decided ({_WHAT[part]}): {why}", evidence)

    def _proven(self, s: _Attempt, result: ValidationResult, *, baseline, attack, controls):
        return name_page_proof(result, validator=self, run_context=s.run, headers=s.headers,
                               baseline=baseline, attack=attack, controls=controls)

    # -- 1. messages -------------------------------------------------------------------

    async def _messages(self, s: _Attempt) -> ValidationResult:
        first = await s.probe.context(s.headers)
        listened = await s.message(first, [])
        if not listened.handlers:
            if listened.answers:
                return await self._answered(s, [], listened)
            return self._result(MESSAGING, "not_confirmed", "The page registers no message handler")
        reading = ms.read(listened.handlers, listened.scripts)
        shapes, left_out = ms.build(reading)
        if left_out:
            s.notes.append(f"{left_out} more message(s) the handler's source suggests")
        if not shapes:
            return self._open(MESSAGING, "every message the handler names reads as an act; none was sent")
        for sender in _senders(s, reading.origin_check):
            s.sender = sender
            markers, attack = await self._send_markers(s, first, shapes)
            if attack.answers or not attack.messages_arrived or any(m.ran(attack, s.origin) for m in markers):
                break
        if not attack.messages_arrived:
            return self._open(MESSAGING, "no message of ours reached the page (it cuts the link to the "
                                         "window that opened it)")
        hit = next((i for i, m in enumerate(markers) if m.ran(attack, s.origin)), None)
        if hit is not None:
            return await self._message_ran(s, first, shapes[hit], markers, attack, listened)
        if listened.answers or attack.answers:
            return await self._answered(s, shapes, attack, listened)
        if reading.unread:
            return self._open(MESSAGING, f"nothing ran, but {reading.unread}, so no message was made for it")
        return self._result(
            MESSAGING, "not_confirmed", "The page's message handlers ran nothing sent from another origin",
            f"{len(listened.handlers)} handler(s); sent {attack.messages_sent} message(s) from "
            f"another origin: {'; '.join(dict.fromkeys(x.describe() for x in shapes))[:600]}.")

    @staticmethod
    async def _send_markers(s: _Attempt, context, shapes: list[ms.Shape]):
        markers = [_Marker.new() for _ in shapes]
        return markers, await s.message(context, [shape.render(_payload(shape.kind, m.a, m.b))
                                                  for shape, m in zip(shapes, markers)])

    async def _message_ran(self, s: _Attempt, first, shape: ms.Shape, markers: list[_Marker], attack,
                           listened) -> ValidationResult:
        """The marker ran: the harmless message in the same context, then both in a fresh one."""
        control = await s.message(first, [shape.render(_word())])
        fresh = await s.probe.context(s.headers)
        again = _Marker.new()
        repeat = await s.message(fresh, [shape.render(_payload(shape.kind, again.a, again.b))])
        last = await s.message(fresh, [shape.render(_word())])
        if any(m.ran(obs, s.origin) for m in (*markers, again) for obs in (control, last)):
            return self._open(MESSAGING, "the marker also showed after a harmless message")
        if not again.ran(repeat, s.origin):
            return self._open(MESSAGING, "the marker ran once and not again in a fresh browser context")
        result = self._result(
            MESSAGING, "confirmed",
            f"Web message from another origin ran script in {s.origin}{urlsplit(s.exchange.url).path}",
            f"A page at another origin opened the target and sent it a message ({shape.describe()}). The "
            f"page logged {again.product}, the product of {again.a}*{again.b}, which the message computes "
            f"but does not contain, and its own origin {s.origin}. {_who_sent(s)} Seen "
            f"in two browser contexts; the same message with a harmless value showed nothing in either.")
        return self._proven(s, result, baseline=listened, attack=repeat, controls=(control, last))

    async def _answered(self, s: _Attempt, shapes: list[ms.Shape], *seen) -> ValidationResult:
        """The page answered our page. The values seen so far are fixed first; then the page is
        opened with and without the login, equally often and in a secret random order, each time in
        a fresh context. A field counts when its value came every time with the login and never without."""
        left: dict[str, set[str]] = {}
        for obs in seen:
            for name, values in obs.answers.items():
                left.setdefault(name, set()).update(values)
        names = ", ".join(sorted(left))[:300]

        def lead(why: str) -> ValidationResult:
            return self._result(
                MESSAGING, "supported", f"Lead, not confirmed: the page answers a window of any origin; {why}",
                f"Field names received: {names}.")
        if not any(is_identity_credential_header(h) for h in s.headers):
            return lead("the capture carries no login, so nothing shows whose data it is")
        if s.pages.left < 2 * ANSWER_REPEATS:
            return lead(f"proving that it is the user's data takes {2 * ANSWER_REPEATS} page loads and this "
                        f"run has {s.pages.left} left")
        s.left = 2 * ANSWER_REPEATS     # the one proof that may go over the loads of a part
        asked, last = [shape.render(_word()) for shape in shapes], {}

        async def signed_in() -> bool:
            obs = last[True] = await s.message(await s.probe.context(s.headers), asked)
            for name in list(left):
                left[name] &= obs.answers.get(name, set())
            return any(left.values())

        async def nobody() -> bool:
            obs = last[False] = await s.message(await s.probe.context(None), asked)
            known = {d for values in obs.answers.values() for d in values}
            for name in list(left):
                left[name] -= known
            return any(left.values())
        if not await follows(signed_in, nobody, ANSWER_REPEATS):
            return lead("nothing in the answer follows the user's login")
        fields = ", ".join(sorted(name for name, values in left.items() if values))[:300]
        result = self._result(
            MESSAGING, "confirmed",
            f"Low severity: {s.origin}{urlsplit(s.exchange.url).path} sends the user's data to a window of "
            f"any origin",
            f"A page at another origin opened the target and received these fields: {fields}. In random order, "
            f"each time in a fresh browser context, the same values came in {ANSWER_REPEATS} of "
            f"{ANSWER_REPEATS} loads with the user's login and in none of {ANSWER_REPEATS} without it. Only the "
            f"field names are kept.", severity="low", severity_cap="low")
        return self._proven(s, result, baseline=seen[-1], attack=last[True], controls=(last[False],))

    # -- 2. the path of the page's own requests ----------------------------------------

    async def _request_path(self, s: _Attempt) -> ValidationResult:
        url = s.exchange.url
        parts = [p for p in ap.parts_of(url) if p.value]
        fixed = ap.route_words(parts)       # `items` of /items/5: another word there is another page
        parts = [p for p in parts if p not in fixed]
        if fixed:
            s.notes.append(", ".join(p.describe() for p in fixed) + " (names the page)")
        if not parts:
            return self._result(REQUEST_PATH, "not_confirmed", "The address has no part to change; nothing was sent")
        first = await s.probe.context(s.headers)
        base = await s.load(first, url)
        shown = [p for p in parts if any(_in_path(p.value, r) for r in _own(base, s))]
        if not shown:
            return self._result(REQUEST_PATH, "not_confirmed",
                                "No address part shows up in the path of a request the page sends",
                                f"The page sent {len(_own(base, s))} request(s) of its own.")
        words = {p: _word() for p in shown}
        plain = await s.load(first, ap.with_values(url, words))
        routes = [(p, r, words[p]) for p in shown for r in _own(plain, s) if _in_path(words[p], r)]
        routes.sort(key=lambda found: (found[1].method in _READS, not _carries_login(found[1], s)))
        if not routes:
            return self._result(REQUEST_PATH, "not_confirmed",
                                "No request of the page follows a value put in its address")
        followed = {p: _Built(r, word) for p, r, word in reversed(routes)}
        steps = {p: _word() for p in followed}
        up = await s.load(first, ap.with_values(url, {p: b.step(steps[p]) for p, b in followed.items()}))
        hit = next((p for p, _r, _w in routes if followed[p].moved(_own(up, s), steps[p])), None)
        if hit is None:
            held = any(word in r.url for word in steps.values() for r in _own(up, s))
            return self._result(REQUEST_PATH, "not_confirmed",
                                "A step up in the address does not move the page's own request",
                                control_outcome="control_held" if held else "")
        return await self._path_moved(s, hit, followed[hit], plain, up)

    async def _path_moved(self, s: _Attempt, part: ap.Part, built: "_Built", plain, up) -> ValidationResult:
        url, fresh = s.exchange.url, await s.probe.context(s.headers)
        word, harmless = _word(), _word()
        again = await s.load(fresh, ap.with_values(url, {part: built.step(word)}))
        control = await s.load(fresh, ap.with_values(url, {part: harmless}))
        moved = built.moved(_own(again, s), word)
        if moved is None or built.moved(_own(control, s), harmless) is not None \
                or built.moved(_own(plain, s), built.word) is not None \
                or not any(_in_path(harmless, r) for r in _own(control, s)):
            return self._open(REQUEST_PATH, "the request moved once, but the repeat or its control did not agree")
        login = _carries_login(moved, s)
        told = (f"With {built.step(word)!r} in {part.describe()} the page's own {moved.method} request goes to "
                f"{urlsplit(moved.url).path} instead of below {built.prefix}. Seen in two browser contexts; a "
                f"plain value stayed below {built.prefix} in both.")
        if moved.method in _READS or not login:
            why = "the request only reads" if moved.method in _READS else "it carries no login of the user"
            return self._result(REQUEST_PATH, "supported",
                                f"Lead, not confirmed: {part.describe()} moves the page's own request to "
                                f"another path; {why}", told)
        result = self._result(
            REQUEST_PATH, "confirmed",
            f"Client-side path traversal: {part.describe()} of {s.origin}{urlsplit(url).path} sends the page's "
            f"own {moved.method} request to another path",
            f"{told} The request changes something and carries the user's {login}. It was held in the browser "
            f"and never sent.", severity="medium")
        return self._proven(s, result, baseline=plain, attack=again, controls=(control,))

    # -- 3. navigation by the page's script --------------------------------------------

    async def _navigation(self, s: _Attempt) -> ValidationResult:
        url, first = s.exchange.url, await s.probe.context(s.headers)
        every = [p for p in ap.parts_of(url) if p.kind != ap.SEGMENT]
        likely = [p for p in every if ap.looks_like_address(p)]
        parts = likely if any(p.kind != ap.FRAGMENT for p in likely) else every
        if len(parts) < len(every):
            s.notes.append(", ".join(p.describe() for p in every if p not in parts))
        alone = [p.kind for p in parts] == [ap.FRAGMENT]        # a page that takes no parameter
        for form in ("https://{}/", "//{}/")[:1 if alone else 2]:
            hosts = {p: f"{_word()}.example" for p in parts}
            seen = await s.load(first, ap.with_values(url, {p: form.format(h) for p, h in hosts.items()}),
                                watched=hosts.values())
            hit = next((p for p, h in hosts.items() if h in seen.stopped_navigations), None)
            if hit is not None:
                return await self._went(s, first, hit, form, hosts[hit])
        return self._result(REDIRECT, "not_confirmed", "The page's script goes to no address put in its own",
                            f"Tried {', '.join(p.describe() for p in parts)} with an absolute"
                            f"{'' if alone else ' and a scheme-relative'} address.")

    async def _went(self, s: _Attempt, first, part: ap.Part, form: str, host: str) -> ValidationResult:
        url = s.exchange.url
        if form.startswith("https"):
            marker = _Marker.new()
            ran = await s.load(first, ap.with_values(url, {part: _payload(ms.ADDRESS, marker.a, marker.b)}))
            if marker.ran(ran, s.origin):
                return await self._script_address(s, first, part, marker)
        control = await s.load(first, ap.with_values(url, {part: _word()}), watched=[host])
        fresh, again = await s.probe.context(s.headers), f"{_word()}.example"
        repeat = await s.load(fresh, ap.with_values(url, {part: form.format(again)}), watched=[again])
        last = await s.load(fresh, ap.with_values(url, {part: _word()}), watched=[again])
        if control.stopped_navigations or last.stopped_navigations:
            return self._open(REDIRECT, "the page also went there with a harmless value")
        if again not in repeat.stopped_navigations:
            return self._open(REDIRECT, "the page went there once and not again in a fresh browser context")
        result = self._result(
            REDIRECT, "confirmed",
            f"Open redirect confirmed in the page's script: {part.describe()} of {s.origin}"
            f"{urlsplit(url).path} takes the window to any host",
            f"With {form.format(again)!r} in {part.describe()} the page itself took the top window to {again}, "
            f"a random host. The browser stopped the navigation, so nothing was sent there. Seen in two browser "
            f"contexts; a harmless value led to neither host.", severity="medium")
        return self._proven(s, result, baseline=control, attack=repeat, controls=(last,))

    async def _script_address(self, s: _Attempt, first, part: ap.Part, marker: _Marker) -> ValidationResult:
        """A javascript: address ran: DOM XSS, reported as that and nothing else."""
        url = s.exchange.url
        control = await s.load(first, ap.with_values(url, {part: _word()}))
        fresh, again = await s.probe.context(s.headers), _Marker.new()
        repeat = await s.load(fresh, ap.with_values(url, {part: _payload(ms.ADDRESS, again.a, again.b)}))
        last = await s.load(fresh, ap.with_values(url, {part: _word()}))
        if any(m.ran(obs, s.origin) for m in (marker, again) for obs in (control, last)):
            return self._open(REDIRECT, "the marker also showed with a harmless value")
        if not again.ran(repeat, s.origin):
            return self._open(REDIRECT, "the marker ran once and not again in a fresh browser context")
        result = self._result(
            DOM_XSS, "confirmed",
            f"DOM-based XSS: the page's script goes to a javascript: address in {part.describe()} of "
            f"{s.origin}{urlsplit(url).path}",
            f"The page logged {again.product}, the product of {again.a}*{again.b}, which the address computes "
            f"but does not contain. Seen in two browser contexts; a harmless value showed nothing in either.")
        return self._proven(s, result, baseline=control, attack=repeat, controls=(last,))


def _who_sent(s: _Attempt) -> str:
    if not s.sender:
        return "The handler does not refuse a foreign origin."
    sent = urlsplit(s.sender)
    return (f"The handler reads the origin and accepts {sent.scheme}://{sent.netloc}, a name anyone could "
            f"register (answered inside the browser, never contacted).")


def _senders(s: _Attempt, origin_check: str) -> list[str]:
    """The addresses our page sends from, in order: for a handler that reads the origin, both
    names built around the target's, the likelier one first; else the loopback port's."""
    names = s.probe.sender.lookalikes
    if not origin_check or not names:
        return [""]
    return [names[origin_check], *(url for kind, url in names.items() if kind != origin_check)]


def browser_driver_not_used() -> type[Exception]:
    from harness import browser_driver
    return browser_driver.BrowserNotUsed


def _origin_text(split) -> str:
    """The origin as a page's `self.origin` spells it: no default port."""
    port = split.port
    default = {"http": 80, "https": 443}.get(split.scheme)
    host = (split.hostname or "").lower()
    host = f"[{host}]" if ":" in host else host
    return f"{split.scheme}://{host}" + (f":{port}" if port and port != default else "")


def _own(obs, s: _Attempt) -> list:
    """The requests the page's script sent, or tried to send, to its own origin."""
    return [r for r in obs.requests if _origin_text(urlsplit(r.url)) == s.origin]


def _in_path(value: str, request) -> bool:
    """Whether `value` stands in the request's path, by itself or as a word of a segment."""
    word = re.compile(rf"(?<![A-Za-z0-9]){re.escape(value)}(?![A-Za-z0-9])")
    return any(word.search(segment) for segment in ap.path_segments(request.url))


def _carries_login(request, s: _Attempt) -> str:
    """What of the user's login the browser would send with the page's request, or "". The
    captured cookies go along unless the page leaves them out. A captured token goes along
    only when the page sets a token header itself."""
    own = [h for h in request.header_names if h.lower() != "cookie"]
    if own:
        return f"token header {', '.join(own)}"
    cookies = any(h.lower() == "cookie" and v for h, v in s.headers.items())
    return "cookies" if cookies and not request.cookies_omitted else ""


class _Built:
    """How the page builds a request around a value: the path before and after it."""

    def __init__(self, request, word: str) -> None:
        self.method, self.word = request.method, word
        self.prefix, _, self.suffix = urlsplit(request.url).path.partition(word)

    def step(self, word: str) -> str:
        return f"../{word}" if self.prefix.endswith("/") else f"x/../{word}"

    def moved(self, requests: list, word: str):
        """The request that went one level above where the page builds it, or None."""
        above = self.prefix.rstrip("/").rpartition("/")[0]
        expected = f"{above}/{word}{self.suffix}"
        if not self.prefix.strip("/"):
            return None         # already at the top: there is no level above
        return next((r for r in requests if r.method == self.method
                     and urlsplit(r.url).path == expected), None)
