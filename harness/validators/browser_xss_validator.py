"""
Browser-driven XSS validation -- A2.

Every other XSS signal in this harness is inferential: an agent sees a payload
reflected in a response and reasons that it *would* execute. This validator is
the one that actually checks, by loading candidate URLs in a real headless
browser and watching for the injected script to run. The payload alerts and
logs a*b for two random operands; only a console message, or an alert/confirm/
prompt dialog, exactly equal to the product confirms (a dialog counts too, so
a sink that lets only alert() run is not missed). The product appears nowhere in the payload, so a page that
echoes or logs the payload text, shows it in a dialog, or quotes it in an error
cannot produce it -- only evaluating the script can. Any other dialog, or a page
error, is a candidate to check by hand, never a negative. Reflection in the HTML
body does not confirm (that's what the inferential agents already do).

Bounded and safe:
  - GET navigation only, scope-gated to allowed_hosts (URLs are derived from the
    captured exchange's own parameters -- never a model-chosen destination), and
    each visit passes through the global request throttle.
  - The operands are fresh per validate() call (from `secrets`), so a page that
    happens to contain some number can't produce a false confirm.
  - Client-side routes (client_routes.py): a payload also goes into a parameter of
    the URL's own fragment route (`/#/r?p=`) and of each page route a crawled view
    showed issuing the captured request, so an API call whose JSON runs no script
    is tested where its value is rendered. A per-parameter dispatch may name a
    `route` or `page` input; it is tested alone.
  - Degrades cleanly: with no headless browser installed it returns
    status="skipped" naming what to install, never an error or a crash. The
    whole validator is exercised in tests via an injected fake driver.
"""
from __future__ import annotations
from harness import scope_lock
import logging
import secrets
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

from harness import global_throttle, guardrails, proof_pictures
from harness.models import Finding, HttpExchange
from .routing import LabelRule
from .base import Validator, ValidationResult
from .browser_proof import name_browser_proof
from . import effects as fx
from harness.client_routes import fragment_route
from harness.route_templates import PAGE, ROUTE, SEGMENT
from . import route_candidates
from .injection_targets import NAMED_PARAMETER_UNTESTED, PARTIAL_COVERAGE, coverage_note, tested_inputs
from .route_candidates import Candidate

log = logging.getLogger("harness.browser_xss_validator")


def _challenge() -> tuple[int, int, str]:
    """Two random six-digit operands and the text of their product. The payload
    carries `a*b`, never the product, so only evaluating it yields the product."""
    a, b = (100000 + secrets.randbelow(900000) for _ in range(2))
    return a, b, str(a * b)


def _payloads(a: int, b: int) -> list[str]:
    """Execution payloads across the common reflection contexts. Each, if it
    runs, shows the product a*b in an alert and then logs it to the console."""
    # Every payload leads with a dialog: a dialog is the completion oracle used
    # by common XSS benchmark labs, and a sink that lets only alert() run (a
    # filter that strips the console call) still shows the product.
    js = f"alert({a}*{b});console.log({a}*{b})"
    return [
        f"<script>{js}</script>",
        f"\"><script>{js}</script>",
        f"\"><img src=x onerror={js}>",
        f"<svg onload={js}>",
        f"';{js};//",
    ]


_DIALOG_TYPES = ("alert", "confirm", "prompt")


def _dialog_messages(obs) -> list[str]:
    """The message of each alert/confirm/prompt dialog the page raised (the
    driver records one as "type:message")."""
    out = []
    for entry in getattr(obs, "dialogs", None) or []:
        kind, sep, message = str(entry).partition(":")
        if sep and kind in _DIALOG_TYPES:
            out.append(message.strip())
    return out


def _unmatched_signal(obs) -> tuple[str, str]:
    """(note, detail) for a page that raised a dialog or a page error without
    the computed product -- a candidate to check by hand, never a negative -- or ("", "") when it raised neither."""
    if getattr(obs, "dialogs", None):
        return ("a dialog fired, but not with the computed value; check manually",
                f"dialog {str(obs.dialogs[0])[:120]!r}")
    if getattr(obs, "page_errors", None):
        return ("a page error was raised, but no computed value was shown; check manually",
                f"error {str(obs.page_errors[0])[:120]!r}")
    return "", ""


@dataclass
class _XssSweep:
    """One validation's candidate sweep: the browser, the challenge, and what the
    visits saw short of a confirmation."""
    driver: Any
    exchange: HttpExchange
    a: int
    b: int
    expected: str
    tested: Any
    visit_kw: dict
    errors: list[str] = field(default_factory=list)
    signal: tuple[str, str, str] | None = None  # (url, note, detail) of the first candidate


class BrowserXssValidator(Validator):
    name = "browser_xss"
    # Engagement-path labels this leg confirms (validators/routing.py).
    engagement_labels = LabelRule(phrases=("xss", "cross-site scripting", "cross_site_scripting"))
    finding_classes = {"xss"}
    active = True  # executes payloads in a real browser -- gated by active_enabled
    effects = frozenset({fx.READS, fx.USES_CREDENTIALS, fx.BROWSER})

    def __init__(self, *, timeout: float = 15.0, allowed_hosts: list[str] | None = None,
                 wait_ms: int = 1200, max_visits: int = 8, driver=None,
                 cdp_endpoint: str | None = None, run_context=None,
                 proof_controls: bool = False):
        self.timeout = timeout
        # Validators.structured_proof_controls (default off) -- the baseline
        # and benign-value loads a confirmation's proof names (browser_proof.py).
        self.proof_controls = bool(proof_controls)
        self.allowed_hosts = allowed_hosts or []
        self.wait_ms = wait_ms
        self.max_visits = max_visits
        # When set (e.g. ws://127.0.0.1:3000 from a browser container), the
        # engine is driven over CDP instead of launched on the host -- host
        # cleanliness, mirroring sqlmap-in-container. Default: local launch.
        self.cdp_endpoint = cdp_endpoint or None
        # An injected driver (tests / a custom engine) wins; otherwise the best
        # available real driver is resolved lazily at validate() time.
        self._driver = driver
        # Optional RunContext, bound per-dispatch by
        # ValidatorRegistry.bind_run_context (same seam every other active
        # validator uses -- see orchestrator_confirm.py's for_finding/
        # bind_run_context call). When present, its scope/gate/budget/cancel
        # are threaded into the browser's own request interception, so
        # a redirect or subresource the payload triggers mid-visit is policed
        # by the SAME capability policy as every other outbound send in this
        # run, instead of falling back to the driver's same-origin-only
        # default with no gate/budget coverage at all.
        self.run_context = run_context

    def _host_allowed(self, url: str) -> bool:
        if not self.allowed_hosts:
            return True
        host = (urlsplit(url).hostname or "").lower()
        return scope_lock.host_in_scope(url, self.allowed_hosts)

    def _query_candidates(self, exchange: HttpExchange, a: int, b: int,
                          only: str | None = None) -> list[Candidate]:
        """One candidate per (query param, payload): the captured URL with a single
        parameter's value replaced by an execution payload. When the URL has no
        query params, the payloads are tried as a single synthetic `q` parameter so
        a bare reflected endpoint is still probed. `only` (a per-parameter
        dispatch) mutates that parameter alone. The fragment is dropped."""
        parts = urlsplit(exchange.url)
        params = parse_qsl(parts.query, keep_blank_values=True)
        payloads = _payloads(a, b)

        def build(query: str, name: str, pl: str) -> Candidate:
            return Candidate(urlunsplit((parts.scheme, parts.netloc, parts.path, query, "")),
                             route_candidates.QUERY, name, pl)

        out: list[Candidate] = []
        if only is not None:
            i = next(n for n, (k, _v) in enumerate(params) if k == only)
            for pl in payloads:
                mutated = list(params)
                mutated[i] = (only, pl)
                out.append(build(urlencode(mutated), only, pl))
        elif not params:
            for pl in payloads:
                out.append(build(urlencode([("q", pl)]), "q", pl))
        else:
            for i in range(len(params)):
                for pl in payloads:
                    mutated = list(params)
                    mutated[i] = (params[i][0], pl)
                    out.append(build(urlencode(mutated), params[i][0], pl))
        return out

    def _candidate_urls(self, exchange: HttpExchange, a: int, b: int,
                        only: str | None = None) -> list[str]:
        """The query candidates' URLs, bounded by max_visits."""
        return [c.url for c in self._query_candidates(exchange, a, b, only)][: self.max_visits]

    def _candidates(self, exchange: HttpExchange, a: int, b: int, only: str | None,
                    location: str, run_context,
                    routes=route_candidates.UNRESOLVED, named: str = "") -> tuple[list[Candidate], int]:
        """(the URLs to load, how many more there were): every URL this validation loads, bounded by max_visits.

        A per-parameter dispatch tests its one input: a query parameter as before,
        or a client-side route input (`route`: a parameter in the URL's fragment
        route; `page`: a parameter of the page's own query, loaded as the HTML
        document). Otherwise the query parameter the finding names (`named`) comes first with
        all its payloads, then the other query parameters are taken in turn with
        the parameters of the URL's own fragment route and of each page route a
        crawled view showed issuing this request (client_routes.py)."""
        if only is not None and location == route_candidates.QUERY:
            return self._query_candidates(exchange, a, b, only)[: self.max_visits], 0
        dom = route_candidates.dom_payloads(a, b)
        if only is not None:
            return route_candidates.per_parameter(exchange.url, location, only, dom)[: self.max_visits], 0
        by_name: dict[str, list[Candidate]] = {}
        for c in self._query_candidates(exchange, a, b):
            by_name.setdefault(c.parameter, []).append(c)
        first = by_name.pop(named, [])
        groups = list(by_name.values())
        groups += route_candidates.own_route(exchange.url, dom)
        groups += route_candidates.mapped_routes(exchange, dom, run_context, routes)
        every = route_candidates.interleave(groups, len(first) + sum(map(len, groups)))
        every = first + [c for c in every if c.url not in {f.url for f in first}]
        return every[: self.max_visits], max(len(every) - self.max_visits, 0)

    @staticmethod
    def _executed(c: Candidate, obs, how: str, expected: str, a: int, b: int) -> tuple[str, str]:
        """(summary, evidence) for an execution `how` showed, worded by the input
        the candidate placed its payload in."""
        dialog_only = how == "dialog"
        tail = " (shown by a dialog only)" if dialog_only else ""
        shown = (f"a browser dialog showed {expected}" if dialog_only
                 else f"the browser console logged {expected}")
        computed = (f"the product of {a}*{b}, which the payload computes but does not "
                    f"contain, when loading {c.url[:300]}")
        dialog_note = (" Execution was shown by the dialog only, not by the console."
                       if dialog_only else "")
        if c.location == ROUTE:
            parts = urlsplit(c.url)
            page = (f"{parts.scheme}://{parts.netloc}{parts.path}"
                    f"#{parts.fragment.split('?', 1)[0]}")
            return (f"Client-side (DOM-based) XSS executed in a real browser via the fragment "
                    f"route parameter {c.parameter!r} at {page}{tail}",
                    f"Injected payload executed: {shown}, {computed}. The payload was in "
                    f"{route_candidates.describe(c)}, so page script read it from the route "
                    f"and wrote it to a sink.{dialog_note}")
        if c.location == SEGMENT and not route_candidates.segment_sent(c.url):
            return (f"Client-side (DOM-based) XSS executed in a real browser via the route path "
                    f"segment :{c.parameter} at {c.url[:200]}{tail}",
                    f"Injected payload executed: {shown}, {computed}. The payload was in "
                    f"{route_candidates.describe(c)}, so page script read it from the route "
                    f"and wrote it to a sink.{dialog_note}")
        if c.location in (PAGE, SEGMENT):
            what = (f"the page query parameter {c.parameter!r} at {c.url.split('?')[0]}"
                    if c.location == PAGE else
                    f"the route path segment :{c.parameter} at {c.url[:200]}")
            served = route_candidates.served_payload(obs, c.payload)
            origin = ("" if served is None else
                      " The document the server returned carried the payload verbatim "
                      "(server reflection)." if served else
                      " The document the server returned did not carry the payload "
                      "verbatim, so page script placed it in the DOM.")
            return (f"XSS executed in a real browser via {what}{tail}",
                    f"Injected payload executed: {shown}, {computed}.{origin}{dialog_note}")
        return (f"Reflected XSS executed in a real browser at {c.url.split('?')[0]}{tail}",
                f"Injected payload executed: {shown}, {computed}.{dialog_note}")

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        driver = self._driver
        if driver is None:
            from harness import browser_driver
            driver = browser_driver.default_driver(cdp_endpoint=self.cdp_endpoint)
            if driver is None:
                _, reason = browser_driver.available(self.cdp_endpoint)
                return ValidationResult(
                    validator=self.name, status="skipped", finding_class="xss",
                    summary="browser XSS validation unavailable", evidence=reason)

        if not exchange.url.startswith(("http://", "https://")):
            return ValidationResult(validator=self.name, status="skipped", finding_class="xss",
                                    summary="unsupported URL scheme", evidence=exchange.url[:200])
        if not self._host_allowed(exchange.url):
            return ValidationResult(validator=self.name, status="skipped", finding_class="xss",
                                    summary="target out of scope", evidence=urlsplit(exchange.url).hostname or "",
                                    guardrail=guardrails.make("scope", reason="target out of scope").to_dict())

        only, location = None, ""
        if getattr(finding, "parameter_only", False):
            # Per-parameter dispatch: test the named input alone, so the verdict is
            # bound to it; any other input is not tested at all.
            only = (finding.parameter_name or "").strip()
            location = (finding.parameter_location or "").strip().lower()
            unreachable = self._xss_unreachable(finding, exchange, only, location)
            if unreachable is not None:
                return unreachable
        tested = tested_inputs(finding, [only] if only is not None else [])

        a, b, expected = _challenge()
        # Forwarded only when a RunContext is actually bound -- omitted
        # entirely otherwise, so a standalone/no-context caller (and every
        # fake driver in the test suite, which doesn't accept these kwargs)
        # sees byte-identical behavior to before this wiring existed.
        rc = self.run_context
        # The stored route map is read off the event loop, here.
        routes = await route_candidates.resolve_routes(exchange, rc)
        named, coverage = self._named_query(finding, exchange)
        candidates, left = self._candidates(exchange, a, b, only, location, rc, routes, named)
        if only is not None:
            coverage = ""
        elif left and not coverage and not named:
            coverage = PARTIAL_COVERAGE
        if not candidates:
            return ValidationResult(
                validator=self.name, status="skipped", finding_class="xss",
                summary=f"no candidate URL places a payload in {location or 'an'} input {only!r}",
                control_outcome=NAMED_PARAMETER_UNTESTED)
        visit_kw = (dict(scope=rc.scope, gate=rc.gate, budget=rc.budget, cancel=rc.cancel,
                         run_context=rc)
                    if rc is not None else {})
        sweep = _XssSweep(driver, exchange, a, b, expected, tested, visit_kw)
        for c in candidates:
            confirmed = await self._xss_visit(sweep, c)
            if confirmed is not None:
                return confirmed
        result = self._xss_unconfirmed(sweep, candidates)
        if coverage and not result.control_outcome:
            result.control_outcome = coverage
            result.evidence += coverage_note(coverage, finding)
        return result

    @staticmethod
    def _named_query(finding: Finding, exchange: HttpExchange) -> tuple[str, str]:
        """(the query parameter the finding names, or ""; the coverage marker when it names an
        input that no candidate here can carry)."""
        name = (getattr(finding, "parameter_name", "") or "").strip()
        location = (getattr(finding, "parameter_location", "") or "").strip().lower()
        if not name or location in (ROUTE, SEGMENT, PAGE):
            return "", ""
        present = {k for k, _v in parse_qsl(urlsplit(exchange.url).query, keep_blank_values=True)}
        if location in ("", "query", "url") and name in present:
            return name, ""
        return "", NAMED_PARAMETER_UNTESTED

    def _xss_unreachable(self, finding: Finding, exchange: HttpExchange, only: str,
                         location: str) -> ValidationResult | None:
        """The skipped result when the named input is not in the replayed URL, else None."""
        if location == route_candidates.QUERY:
            present = [k for k, _v in parse_qsl(urlsplit(exchange.url).query,
                                                keep_blank_values=True)]
            reachable, why = only in present, "is not a query parameter of the replayed URL"
        elif location == ROUTE:
            # A route parameter lives in the replayed URL's fragment route.
            reachable = bool(only) and fragment_route(urlsplit(exchange.url).fragment) is not None
            why = "has no fragment route in the replayed URL"
        elif location == SEGMENT:
            reachable = bool(only) and only in route_candidates.segment_names(exchange.url)
            why = "is not a path segment of the replayed URL's route"
        elif location == PAGE:
            reachable, why = bool(only), "is unnamed"
        else:
            reachable, why = False, "is not a query parameter of the replayed URL"
        if reachable:
            return None
        return ValidationResult(
            validator=self.name, status="skipped", finding_class="xss",
            summary=(f"the {finding.parameter_location or 'unnamed'} parameter {only!r} "
                     f"{why}, so it was not tested"),
            control_outcome=NAMED_PARAMETER_UNTESTED)

    async def _xss_visit(self, sweep: _XssSweep, c: Candidate) -> ValidationResult | None:
        """Load one candidate URL: the confirmed result when the payload executed,
        else None (errors and the first signal kept on sweep)."""
        url, expected = c.url, sweep.expected
        if not self._host_allowed(route_candidates.origin_of(url)):
            # Every candidate keeps the captured URL's origin; a mapped route's
            # page is checked again all the same.
            sweep.errors.append(f"{url[:120]}: out of scope")
            return None
        await global_throttle.acquire(self.run_context)
        try:
            # Drive the browser AS the captured identity (auth headers +
            # cookies), so an AUTHENTICATED reflected-XSS sink is reachable.
            obs = await sweep.driver.visit(url, wait_ms=self.wait_ms,
                                           headers=sweep.exchange.request_headers, **sweep.visit_kw)
        except Exception as e:  # boundary: a driver blowing up must not kill the whole pass
            sweep.errors.append(f"{url[:120]}: {e.__class__.__name__}")
            return None
        if obs.load_error:
            sweep.errors.append(f"{url[:120]}: {obs.load_error}")
            return None
        # An exact console message, or dialog message,
        # equal to the computed product. A page that shows the payload's own
        # text carries a*b, never the product, so it cannot match.
        how = ("console" if any(str(m).strip() == expected for m in obs.console) else
               "dialog" if expected in _dialog_messages(obs) else "")
        if how:
            summary, evidence = self._executed(c, obs, how, expected, sweep.a, sweep.b)
            confirmed = ValidationResult(
                validator=self.name, status="confirmed", finding_class="xss",
                confidence=0.95, summary=summary, evidence=evidence,
                raw_output=obs.all_text()[:800], tested_parameters=sweep.tested)
            proof_pictures.keep(self.run_context, obs, url=url)
            # Name the attack load, the captured URL's load and a
            # benign-value control (two more loads, after execution only).
            return await name_browser_proof(
                confirmed, validator=self, driver=sweep.driver, run_context=self.run_context,
                attack_url=url, attack_obs=obs, captured_url=sweep.exchange.url, payload=c.payload,
                expected=expected, headers=sweep.exchange.request_headers, visit_kw=sweep.visit_kw,
                dialog_messages=_dialog_messages)
        note, detail = _unmatched_signal(obs)
        if note and sweep.signal is None:
            sweep.signal = (url, note, detail)
        return None

    def _xss_unconfirmed(self, sweep: _XssSweep, candidates: list[Candidate]) -> ValidationResult:
        """No candidate confirmed: inconclusive on a signal, else not_confirmed (or error)."""
        errors, expected = sweep.errors, sweep.expected
        n = len(candidates)
        if sweep.signal is not None:
            url, note, detail = sweep.signal
            return ValidationResult(
                validator=self.name, status="inconclusive", finding_class="xss",
                confidence=0.0,
                summary=f"Reflected XSS candidate, not confirmed: {note}",
                evidence=(f"Tried {n} candidate URL(s); neither the console nor a dialog "
                          f"showed the computed product {expected}. Loading {url[:300]}: {note} "
                          f"({detail})." + (f" Errors: {'; '.join(errors[:3])}" if errors else "")),
                raw_output="")
        status = "not_confirmed" if not errors or len(errors) < n else "error"
        return ValidationResult(
            validator=self.name, status=status, finding_class="xss",
            confidence=0.0,
            summary="No script execution observed in a headless browser",
            evidence=(f"Tried {n} candidate URL(s){route_candidates.kinds(candidates)}; neither "
                      f"the console nor a dialog showed the computed product {expected}."
                      + (f" Errors: {'; '.join(errors[:3])}" if errors else "")),
            raw_output="", tested_parameters=sweep.tested if status == "not_confirmed" else ())
