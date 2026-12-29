"""Injection that only the browser can show (validators.client_injection, off by default).

browser_xss and dom_xss look for script of ours that runs. This check looks at four neighbours, on a
captured GET of a page and with nothing but page loads:

- a client-side template (WSTG-CLNT-15): the page's own library computes an expression that came
  with the address. Proof: a product of two random numbers stands between two random words in the
  page, and in no raw answer of the server (there it is ssti's);
- client-side prototype pollution (AV-CLNT-PROTO-01): a name in the address gives every object of the
  page a property. Proof: a fresh `{}` has it. What could be done with it is a lead, never claimed;
- DOM clobbering (WSTG-CLNT-16): an element of ours takes the place of a variable the page's script
  reads. Proof: the script uses our address, in a request the driver drops or in the page;
- markup without script (WSTG-CLNT-03): the browser's own tree holds our form, frame or style. Where
  event handlers pass too, it is the XSS checks' flaw, and only a lead here.

Proof: attack and control follow a secret random order, READ_REPEATS a side, each load with new
random words in a fresh context; the first misfit ends it. The control has the same characters
without the meaning. The driver (browser_driver_probe) drops every write and every request our
own markup asks for; nothing is submitted or stored. Markup that stored_xss left on the target in
this run is looked for in the pages opened anyway: a lead, because its control would be a write.

Limits: at most 6 loads to examine a page for one part, 16 more to prove, `max_pages` in a run
(its own, not browser_messages'), one at a time. The first load of a page, with its own values,
serves all four parts. What was left out is said in the result.
"""
from __future__ import annotations

import re
from collections.abc import AsyncIterator, Callable
from typing import Any
from urllib.parse import urlsplit

from harness import guardrails, scope_lock
from harness.categories import finding_class
from harness.models import Finding, HttpExchange

from . import address_parts as ap
from . import client_injection_table as t
from . import effects as fx
from .base import ValidationResult, Validator, class_key
from .browser_messages_validator import BrowserMessagesValidator
from .browser_proof import name_page_proof
from .page_loads import Attempt, NotLoaded, OutOfPages, RunPages, origin_text, run_pages
from .random_order import READ_REPEATS, follows
from .readiness import Refusal
from .stored_xss_validator import LEFT_IN_RUN

TEMPLATE, POLLUTION, CLOBBERING, MARKUP = (
    "client_template_injection", "client_prototype_pollution", "dom_clobbering", "html_injection")
PROOF_LOADS = 2 * READ_REPEATS
MAX_PAGES = 20
PAGE_SECONDS = 15.0
_MAX_DIALECTS = 3
_BY_ITSELF = " by itself"
_WHAT = {TEMPLATE: "templates computed in the browser", POLLUTION: "prototype pollution from the address",
         CLOBBERING: "elements in the place of a script's variable", MARKUP: "markup without script"}
_ORDER = (f"In random order, each time with new random words in a fresh browser context, this held in {READ_REPEATS} "
          f"of {READ_REPEATS} loads, and in none of {READ_REPEATS} with ")


class ClientInjectionValidator(Validator):
    name = "client_injection"
    mechanism_class = TEMPLATE
    finding_classes = {
        TEMPLATE, "client-side template injection", "client side template injection", "csti",
        "angularjs template injection", "vue template injection",
        POLLUTION, "client-side prototype pollution", "client side prototype pollution", "cspp",
        "dom-based prototype pollution",
        CLOBBERING, "dom clobbering", "html id clobbering",
        MARKUP, "html injection", "css injection", "markup injection", "style injection", "form injection"}
    active = True       # drives a real browser
    effects = frozenset({fx.READS, fx.USES_CREDENTIALS, fx.BROWSER})

    def __init__(self, *, allowed_hosts: list[str] | None = None, max_pages: int = MAX_PAGES,
                 page_seconds: float = PAGE_SECONDS, wait_ms: int = 1200,
                 cdp_endpoint: str | None = None, driver=None):
        self.allowed_hosts = allowed_hosts or []
        self.max_pages, self.page_seconds, self.wait_ms = max_pages, page_seconds, wait_ms
        self.cdp_endpoint = cdp_endpoint or None
        self._driver = driver

    @classmethod
    def readiness(cls, q):
        why = BrowserMessagesValidator.unsuitable(q.exchange)
        return Refusal("unsupported", "unsupported_boundary", why) if why else None

    @staticmethod
    def part_for(finding: Finding) -> str:
        label = finding.vulnerability_class or ""
        cls = finding_class(label) or class_key(label)
        return cls if cls in _WHAT else TEMPLATE

    # -- the check ---------------------------------------------------------------------

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        part = self.part_for(finding)
        why = BrowserMessagesValidator.unsuitable(exchange)
        if why:
            return self._skipped(part, why)
        if self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            return self._skipped(part, "target out of scope", guardrail=guardrails.make(
                "scope", reason="target out of scope").to_dict())
        from harness import browser_driver
        driver = self._driver or browser_driver.default_driver(cdp_endpoint=self.cdp_endpoint)
        if driver is None or not hasattr(driver, "page_probe"):
            return self._skipped(part, "no headless browser: " + browser_driver.available(self.cdp_endpoint)[1])
        pages = run_pages(self.run_context, self.name, self.max_pages)
        split = urlsplit(exchange.url)
        page = (split.netloc, split.path, tuple((p.kind, p.name) for p in _inputs(exchange.url)))
        async with pages.lock:      # one page at a time in the whole run
            if (part, page) in pages.tried:
                return self._skipped(part, "this page was already tested in this run")
            if pages.left < 1:
                left = self._skipped(part, f"the {self.max_pages} page loads of this run are used up")
                left.evidence += f". Left out: {_named(_inputs(exchange.url))}."
                return left
            pages.tried.add((part, page))
            return await self._attempt(driver, part, exchange, pages, page)

    async def _attempt(self, driver, part: str, exchange: HttpExchange, pages: RunPages,
                       page: tuple) -> ValidationResult:
        from harness.browser_driver import BrowserNotUsed
        run = self.run_context
        steps = {TEMPLATE: self._templates, POLLUTION: self._pollution, CLOBBERING: self._clobbering,
                 MARKUP: self._markup}[part]
        try:
            async with driver.page_probe(
                    exchange.url, headers=exchange.request_headers, scope=run.scope, cancel=run.cancel,
                    gate=run.gate, budget=run.budget, run_context=run, page_seconds=self.page_seconds,
                    wait_ms=self.wait_ms) as probe:
                s = Attempt(probe, exchange, pages, run, origin_text(urlsplit(exchange.url)))
                try:
                    base = pages.kept.get(page)
                    if base is None:
                        base = pages.kept[page] = await self._first(s)
                    result = (self._open(part, "the page is a sandboxed frame") if base.seen.get("sandboxed")
                              else await steps(s, base))
                except OutOfPages as stop:
                    if not any(note.endswith(_BY_ITSELF) for note in s.notes):
                        s.notes.append(_named(_inputs(exchange.url)))
                    result = self._open(part, f"stopped before a decision: {stop} are used up")
                except NotLoaded as failed:
                    result = self._open(part, f"a page load failed: {failed}")
                if s.notes:
                    result.evidence = f"{result.evidence} Left out: {'; '.join(s.notes)}.".strip()
                return result
        except BrowserNotUsed as refused:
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

    def _lead(self, part: str, why: str, evidence: str = "") -> ValidationResult:
        return self._result(part, "supported", f"Lead, not confirmed: {why}", evidence)

    # -- loads -------------------------------------------------------------------------

    @staticmethod
    async def _look(s: Attempt, url: str, *, bait=(), marks=(), **looked_for):
        """One load of `url` in a context of its own, and what INSPECT_JS says of it."""
        def argument(obs) -> dict:
            return {k: v(obs) if callable(v) else v for k, v in looked_for.items()}
        return await s.load(await s.probe.context(s.headers), url, bait=bait, marks=marks,
                            inspect=(t.INSPECT_JS, argument))

    async def _first(self, s: Attempt):
        """The page with its own values: what is there already is no finding."""
        planted = [m[0] for p in getattr(s.run, LEFT_IN_RUN, None) or ()
                   if (m := re.search(r"\d{6}\*\d{6}", p))]
        return await self._look(s, s.exchange.url, libraries=True, plants=planted,
                                names=lambda obs: [g.name for g in t.globals_read(obs.scripts)][:200])

    @staticmethod
    async def _tries(s: Attempt, base, make: Callable[[], Any], look: Callable) -> AsyncIterator[tuple[dict, Any]]:
        """({input: what was put there}, the load): every input at once; each alone when the server
        answers that with another status than the page itself."""
        inputs = _inputs(s.exchange.url)
        put = {p: make() for p in inputs}
        obs = await look(put)
        yield put, obs
        if len(inputs) > 1 and obs.navigation_status != base.navigation_status:
            for n, p in enumerate(inputs):
                if s.left < 1 or s.pages.left < 1:
                    s.notes.append(_named(inputs[n:]) + _BY_ITSELF)     # the load below ends the part
                put = {p: make()}
                yield put, await look(put)

    async def _prove(self, s: Attempt, part: str, base, attack: Callable, control: Callable,
                     told: str) -> tuple[Any, Any] | ValidationResult:
        """(the last attack's load, the last control's) when every load was its side's. `attack` and
        `control` make one load and return (whether it is its side's, the load)."""
        if s.pages.left < PROOF_LOADS:
            return self._lead(part, f"{told}; the proof takes {PROOF_LOADS} page loads and this run has "
                                    f"{s.pages.left} left")
        s.left, last = PROOF_LOADS, {}

        def side(which: str, step: Callable):
            async def go() -> bool:
                fits, last[which] = await step()
                return fits
            return go
        if not await follows(side("attack", attack), side("control", control), READ_REPEATS):
            return self._open(part, f"{told} once, but not in every repeat, or with the control too")
        return last["attack"], last["control"]

    def _proven(self, s: Attempt, base, loads: tuple, cls: str, summary: str, evidence: str,
                severity: str) -> ValidationResult:
        result = self._result(cls, "confirmed", summary, evidence, severity=severity, severity_cap=severity)
        return name_page_proof(result, validator=self, run_context=s.run, headers=s.headers,
                               baseline=base, attack=loads[0], controls=(loads[1],))

    # -- 1. templates ------------------------------------------------------------------

    async def _templates(self, s: Attempt, base) -> ValidationResult:
        ways = t.dialects(base.seen.get("libraries", []))
        if not ways:
            return self._result(TEMPLATE, "not_confirmed", "The page loads no library that computes templates")
        s.notes += [f"templates of {way.library}" for way in ways[_MAX_DIALECTS:]]
        for way in ways[:_MAX_DIALECTS]:
            async for put, obs in self._tries(s, base, t.Sum, lambda put: self._sums(
                    s, {p: x.value(way) for p, x in put.items()}, list(put.values()))):  # noqa: B023
                for p, x in put.items():
                    if x.product in obs.answered:
                        return self._lead(TEMPLATE, f"the server's own answer holds the product for {p.describe()}: "
                                                    f"that is ssti's to confirm")
                    if x.computed(obs):
                        return await self._computed(s, base, way, p)
        return self._result(TEMPLATE, "not_confirmed", "The page's library computes nothing from the address",
                            f"Tried {_named(_inputs(s.exchange.url))} for "
                            f"{', '.join(w.library for w in ways[:_MAX_DIALECTS])}.")

    async def _sums(self, s: Attempt, values: dict, sums: list[t.Sum]):
        return await self._look(s, ap.with_values(s.exchange.url, values), bait=[x.before for x in sums],
                                marks=[x.product for x in sums], texts=[w for x in sums for w in (x.shown, x.product)])

    async def _computed(self, s: Attempt, base, way: t.Dialect, part: ap.Part) -> ValidationResult:
        turn = 0

        async def attack():
            x = t.Sum()
            obs = await self._sums(s, {part: x.value(way)}, [x])
            return x.computed(obs) and x.product not in obs.answered, obs

        async def control():
            nonlocal turn
            x, turn = t.Sum(), turn + 1
            obs = await self._sums(s, {part: x.controls(way)[turn % 2]}, [x])
            return not x.product_seen(obs) and x.product not in obs.answered, obs
        told = f"{way.library} computed a product put in {part.describe()}"
        loads = await self._prove(s, TEMPLATE, base, attack, control, told)
        if isinstance(loads, ValidationResult):
            return loads
        where = "a request of the page (dropped)" if way.kind == t.HTMX else "the page's tree"
        return self._proven(
            s, base, loads, TEMPLATE,
            f"Client-side template injection: {way.library} computes what {part.describe()} of {_page(s)} holds",
            f"An expression of two random numbers between two random words was put in {part.describe()}. "
            f"{where[0].upper()}{where[1:]} held the product between the words, and no raw answer of the server did. "
            f"{_ORDER}a colon in place of the star or the star where the library does not compute. No function "
            f"was called and no sandbox left.", "medium")

    # -- 2. prototype ------------------------------------------------------------------

    async def _pollution(self, s: Attempt, base) -> ValidationResult:
        for where in ("fragment", "query"):      # the fragment never reaches the server
            put = {form: (t.random_word(), t.random_word()) for form in t.PROTO_FORMS}
            obs = await self._properties(s, where, [(t.PROTO_FORMS[f][0], *pair) for f, pair in put.items()])
            for form, (name, _value) in put.items():
                if name in obs.seen.get("props", ()):
                    return await self._polluted(s, base, where, form)
        return self._result(POLLUTION, "not_confirmed", "No name in the address reaches the prototype of an object",
                            f"Tried {' and '.join(t.PROTO_FORMS)} in the fragment and the query.")

    async def _properties(self, s: Attempt, where: str, named: list[tuple[str, str, str]]):
        url = t.with_pairs(s.exchange.url, where, [(form.format(name), value) for form, name, value in named])
        return await self._look(s, url, props=[[name, value] for _form, name, value in named])

    async def _polluted(self, s: Attempt, base, where: str, form: str) -> ValidationResult:
        def side(which: int):
            async def go():
                name = t.random_word()
                obs = await self._properties(s, where, [(t.PROTO_FORMS[form][which], name, t.random_word())])
                return (name in obs.seen.get("props", ())) is (which == 0), obs
            return go
        told = f"a name in the {where} gave every object of the page a property"
        loads = await self._prove(s, POLLUTION, base, side(0), side(1), told)
        if isinstance(loads, ValidationResult):
            return loads
        known = [f"{lib} ({t.GADGETS[lib]})" for lib in base.seen.get("loaded", []) if lib in t.GADGETS]
        lead = (f"Lead: the page loads {', '.join(known)}, whose options other advisories name as read "
                f"from a plain object" if known else "No library with a known use of it was seen in the page")
        return self._proven(
            s, base, loads, POLLUTION,
            f"Client-side prototype pollution: the {where} of {_page(s)} sets a property of every object",
            f"With {form}=value in the {where}, word and value random, a fresh {{}} in the page has the property. "
            f"{_ORDER}the name misspelt. Shown is that the page can be polluted, not a way to use it. {lead}; "
            f"none was tried.", "medium")

    # -- 3. clobbering -----------------------------------------------------------------

    async def _clobbering(self, s: Attempt, base) -> ValidationResult:
        missing, defined = base.seen.get("undefined", []), base.seen.get("defined", [])
        read = [g for g in t.globals_read(base.scripts) if g.name in missing or (
            g.name in defined and t.undefined_at_read(g.name, True, base.scripts))]
        if not read:
            return self._result(CLOBBERING, "not_confirmed",
                                "The page's scripts read no global that nothing defined")
        if len(read) > t.MAX_NAMES:
            s.notes.append(f"{len(read) - t.MAX_NAMES} more name(s) the scripts read")
        wanted, lead = tuple(read[:t.MAX_NAMES]), None
        async for put, obs in self._tries(s, base, lambda: (t.Takeover(wanted), t.Markup()),
                                          lambda put: self._takeovers(s, put)):
            for p, (x, mark) in put.items():
                name = x.used(obs)
                if name is not None:
                    return await self._took_over(s, base, p, name, t.HANDLER in mark.passed(obs))
                if x.present(obs):
                    lead = lead or (p, x.present(obs))
        if lead is not None:
            return self._lead(CLOBBERING, f"{lead[0].describe()} puts an element named {', '.join(lead[1])} into the "
                                          f"page, a name its script reads; the script did nothing visible with it")
        return self._result(CLOBBERING, "not_confirmed", "No element from the address stands in the page",
                            f"Names the scripts read: {', '.join(g.name for g in wanted)}.")

    async def _takeovers(self, s: Attempt, put: dict):
        return await self._look(
            s, ap.with_values(s.exchange.url, {p: mark.handler() + x.value() for p, (x, mark) in put.items()}),
            bait=[x.word for x, _ in put.values()], markup=[[m.word, m.style] for _, m in put.values()],
            clobber=[one for x, _ in put.values() for one in x.looked_for()])

    async def _took_over(self, s: Attempt, base, part: ap.Part, name: t.Global, scripts: bool) -> ValidationResult:
        def side(other: bool):
            async def go():
                x = t.Takeover((name,), other_names=other)
                obs = await self._takeovers(s, {part: (x, t.Markup())})
                return (x.used(obs) is None) is other, obs
            return go
        told = f"the page's script used an element of {part.describe()} as its {name.name}"
        loads = await self._prove(s, CLOBBERING, base, side(False), side(True), told)
        if isinstance(loads, ValidationResult):
            return loads
        how = "asked for that address (the request was dropped)" if loads[0].baited else "put it into the page"
        also = (" Event handlers pass at the same place, so dom_xss or browser_xss is likely to confirm there too."
                if scripts else "")
        return self._proven(
            s, base, loads, CLOBBERING,
            f"DOM clobbering: an element in {part.describe()} of {_page(s)} takes the place of {name.name}",
            f"The page's script reads {name.name}, which nothing defines. An element with that name and a random "
            f"address was put in {part.describe()}, and the script {how}. {_ORDER}the element under another "
            f"name.{also}", "medium")

    # -- 4. markup ---------------------------------------------------------------------

    async def _markup(self, s: Attempt, base) -> ValidationResult:
        best: tuple[ap.Part, list[str], bool] | None = None
        for handler in (True, False):       # a filter may drop the whole value for the handler in it
            async for put, obs in self._tries(s, base, t.Markup, lambda put: self._elements(
                    s, {p: x.value(handler=handler) for p, x in put.items()}, list(put.values()))):  # noqa: B023
                for p, x in put.items():
                    passed = x.passed(obs)
                    if t.HANDLER in passed:
                        raw = any(f"<u title={x.word} onclick=0>" in body for body in obs.navigation_bodies)
                        return self._lead(
                            MARKUP, f"{p.describe()} lets markup through together with event handlers: that is "
                                    f"{'browser_xss' if raw else 'dom_xss'}'s to confirm", f"Passes: {', '.join(passed)}.")
                    if passed and (best is None or _rank(passed) < _rank(best[1])):
                        best = p, passed, handler
                arrived = any(x.shown(obs) for x in put.values())
            if best is not None or arrived:
                break
        if best is not None and _rank(best[1]) < len(t.STRONG):
            return await self._stands(s, base, *best)
        if best is not None:
            return self._lead(MARKUP, f"{best[0].describe()} lets harmless markup through and no form, frame or style",
                              f"Passes: {', '.join(best[1])}.")
        if base.seen.get("stored"):
            return self._lead(MARKUP, "an element that stored_xss wrote in this run stands in the page",
                              "Not proven: this check does not write. A second write with the same markup escaped "
                              "would show whether the page takes it as an element or as text.")
        return self._result(MARKUP, "not_confirmed", "No element from the address stands in the page")

    async def _elements(self, s: Attempt, values: dict, marks: list[t.Markup]):
        return await self._look(s, ap.with_values(s.exchange.url, values), bait=[m.word for m in marks],
                                markup=[[m.word, m.style] for m in marks], texts=[m.word for m in marks])

    async def _stands(self, s: Attempt, base, part: ap.Part, passed: list[str], handler: bool) -> ValidationResult:
        kind = t.STRONG[_rank(passed)]

        async def attack():
            x = t.Markup()
            obs = await self._elements(s, {part: x.value(handler=handler)}, [x])
            return kind in x.passed(obs), obs

        async def control():
            x = t.Markup()
            obs = await self._elements(s, {part: x.control(handler=handler)}, [x])
            return not x.passed(obs), obs
        told = f"{part.describe()} put {kind} into the page"
        loads = await self._prove(s, MARKUP, base, attack, control, told)
        if isinstance(loads, ValidationResult):
            return loads
        sends = kind in t.SENDS_DATA
        return self._proven(
            s, base, loads, MARKUP,
            f"HTML injection: {part.describe()} of {_page(s)} puts {kind} into the page",
            f"The browser's own tree held {kind} with random words as an element, outside of any sandboxed frame. "
            f"Passes: {', '.join(passed)}; event handlers do not. {_ORDER}the same markup escaped. "
            f"{'What a visitor types there would go to an address of the sender. ' if sends else ''}"
            f"Nothing was submitted.", "medium" if sends else "low")


def _inputs(url: str) -> list[ap.Part]:
    """The query and fragment parts of `url`; its path names the page."""
    return [p for p in ap.parts_of(url) if p.kind != ap.SEGMENT]


def _named(inputs: list[ap.Part]) -> str:
    return ", ".join(p.describe() for p in inputs)


def _rank(passed: list[str]) -> int:
    """The place of the first strong kind in `passed`; len(STRONG) when there is none."""
    return next((i for i, kind in enumerate(t.STRONG) if kind in passed), len(t.STRONG))


def _page(s: Attempt) -> str:
    return f"{s.origin}{urlsplit(s.exchange.url).path}"
