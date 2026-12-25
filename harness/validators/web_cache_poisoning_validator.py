"""
Web Cache Poisoning Validator

Active validator for web cache poisoning findings. Tests whether
unkeyed inputs (headers/params not part of the cache key) can change
a cacheable response, and whether a static-looking path suffix causes
a dynamic/authenticated response to be served as if it were a shared
static asset (web cache deception).

Tests performed:
1. Unkeyed header reflection (X-Forwarded-Host / X-Forwarded-Scheme)
2. Cache persistence -- does the poisoned value survive a follow-up
   request that no longer sends the injected header?
3. Cacheability signals on the original response
4. Web cache deception via a static-looking path suffix
5. With validators.web_cache_deception.enabled: the two-client deception proof
   (web_cache_deception.py), the only test here that confirms

Every request carries a query parameter with a random value (_busted), so a cache
keyed on the URL stores this check's answers only under addresses nobody else asks
for. A cache that leaves the query out of its key would store the altered page for
real visitors, so the injected header is sent only once our entry is shown to be a
separate one (_not_separate): the cache served our own address again, and then held
none of several fresh ones; or no cache shows itself and the page forbids shared
caching. Anything else, a cache that never reports a hit included, leaves the header
test not run. The header is never carried across a redirect, whose target would have
no random value.
"""

from __future__ import annotations
import asyncio
import logging
import random
import re
import secrets
import string
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit, urlunsplit

import httpx

from . import web_cache_deception
from .base import Validator, ValidationResult
from . import effects as fx

if TYPE_CHECKING:
    from harness.models import Finding, HttpExchange

log = logging.getLogger("harness.validators.web_cache_poisoning")

_CACHE_INDICATOR_HEADERS = (
    "age", "x-cache", "x-cache-status", "cf-cache-status",
    "x-varnish", "x-served-by", "surrogate-control",
)


def looks_cached(cache_status: str | None, age: str | None) -> bool:
    """A cache-hit indicator (X-Cache: HIT, CF-Cache-Status: HIT ...) or Age > 0.
    Ported from the Burp plane's WebCachePoisoningLogic."""
    if cache_status and "hit" in cache_status.lower():
        return True
    try:
        return int((age or "").strip()) > 0
    except ValueError:
        return False


def cache_status_of(headers) -> str | None:
    """The first cache-status header a response carries."""
    for name in ("X-Cache", "CF-Cache-Status", "X-Cache-Status"):
        value = headers.get(name)
        if value:
            return value
    return None


# The headers in which a cache says what it did with a request: X-Cache,
# X-Proxy-Cache, CF-Cache-Status, Cache-Status, X-Cache-Hits, X-Cache-Lookup ...
# (not Cache-Control or a cache-tag list, whose values are not verdicts).
_CACHE_VERDICT = re.compile(r"(?:^|-)cache(?:-status|-hits|-lookup)?$", re.I)
# An entry the cache already held for the URL, fresh or not.
_HELD = re.compile(r"hit|stale|expired|updating|revalidated", re.I)
_NOT_HELD = re.compile(r"miss|bypass|dynamic|pass|fwd=", re.I)
# Long enough for a cache to store an answer and for its Age to reach 1.
_SETTLE_S = 1.2
# Reads of our own address before giving up on a hit: a pool of cache nodes, or a cache
# that stores a page on its Nth request, misses more than once.
_OWN_READS = 4
# Fresh addresses that must all miss. One miss can be a pool node that had not stored the
# page yet; each read also stores it there.
_FRESH_READS = 3


def _busted(url: str) -> str:
    """`url` with a query parameter nobody else sends, for a cache entry of its own."""
    parts = urlsplit(url)
    own = f"cachebuster={secrets.token_hex(8)}"
    return urlunsplit(parts._replace(query=f"{parts.query}&{own}" if parts.query else own,
                                     fragment=""))


def _cache_headers(headers) -> list[str]:
    """The response headers that show a cache in front of the application."""
    return [k for k in headers if k.lower() in _CACHE_INDICATOR_HEADERS or _CACHE_VERDICT.search(k)]


def held_in_cache(headers) -> bool | None:
    """Whether a cache answered from an entry it already held: True, False, or None
    when the headers do not say."""
    verdict = None
    for name, value in headers.items():
        low = name.lower()
        numbers = [int(n) for n in re.findall(r"\d+", value)]
        if low == "age" or low.endswith("cache-hits"):
            held = any(numbers) if numbers else None
        elif low == "x-varnish":        # a second id names the request that stored the entry
            held = len(numbers) > 1
        elif _CACHE_VERDICT.search(low):
            held = True if _HELD.search(value) else False if _NOT_HELD.search(value) else None
        else:
            held = None
        if held:
            return True
        if held is False:
            verdict = False
    return verdict


@dataclass
class CacheTestResult:
    test_name: str
    passed: bool
    severity: str
    detail: str
    evidence: str
    vulnerable: bool = False
    not_run: str = ""   # why the test sent nothing that could show the weakness

    def to_dict(self) -> dict:
        return {
            "test": self.test_name, "passed": self.passed, "severity": self.severity,
            "detail": self.detail, "evidence": self.evidence, "vulnerable": self.vulnerable,
        }


class WebCachePoisoningValidator(Validator):
    """
    Validator for web cache poisoning and web cache deception.

    Performs active testing by sending requests with unkeyed inputs
    and checking whether they change a cacheable response, and whether
    the poisoned response persists for a follow-up request that no
    longer sends the injected value.
    """

    name = "web_cache_poisoning_validator"
    finding_classes = {"web_cache_poisoning", "cache poisoning", "web cache poisoning", "cache_poisoning"}
    active = True
    effects = frozenset({fx.READS})
    resend_after_park = True   # VG-9: read-only (effects within reads/uses_credentials)

    def __init__(self, timeout: float = 15.0, max_redirects: int = 5,
                 run_context=None, allowed_hosts: list[str] | None = None,
                 deception_proof: bool = False):
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.run_context = run_context
        self.deception_proof = deception_proof
        self.allowed_hosts = allowed_hosts or []  # safety item #12: scope lock
        self.user_agent = (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        )

    def get_name(self) -> str:
        return "web_cache_poisoning_validator"

    def get_capability(self) -> str:
        return "web_cache_poisoning_detection"

    def get_execution_plane(self) -> str:
        return "local_tool"

    def plan(self, finding: Finding, exchange: HttpExchange) -> Any:
        from harness.models import TestPlan
        from harness.categories import canonicalize
        import hashlib
        import json

        # Plan ID must incorporate the FULL exchange, not just the URL --
        # see cors_validator.py's plan() for the real, live-reproduced
        # collision this fixes (two different real requests to the same
        # URL producing the same plan_id and clobbering each other).
        exchange_hash = hashlib.sha256(
            json.dumps(exchange.model_dump(), sort_keys=True).encode()
        ).hexdigest()[:16]
        plan_id = f"cache_poison_test_{finding.vulnerability_class}_{exchange_hash}"

        return TestPlan(
            id=plan_id,
            capability=self.get_capability(),
            finding_class=finding.vulnerability_class,
            category=canonicalize(finding.vulnerability_class),
            source_exchange_url=exchange.url,
            execution_plane=self.get_execution_plane(),
            rationale=f"Web cache poisoning validation for {finding.vulnerability_class}",
            success_signals=["Confirm unkeyed-input cache poisoning or web cache deception"],
            source_exchange_hash=exchange_hash,
        )

    async def validate(self, finding: Finding, exchange: HttpExchange) -> Any:
        from harness import scope_lock
        if not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            return ValidationResult(
                validator=self.get_name(), status="skipped",
                finding_class=finding.vulnerability_class,
                summary=scope_lock.out_of_scope_reason(exchange.url, self.allowed_hosts))
        tests: list[CacheTestResult] = []
        # Every send, as ("ok" | "blocked" | "error", description): a probe that
        # never reached the target is not a negative.
        attempts: list[tuple[str, str]] = []

        try:
            own_url = _busted(exchange.url)
            signals, first = await self._test_cacheability_signals(own_url, attempts)
            tests.append(signals)
            tests.append(await self._test_unkeyed_host_header(exchange, own_url, first, attempts))
            tests.append(await self._test_cache_deception(exchange, attempts))
            proven = await self._proven_deception(finding, exchange, attempts)
            if proven is not None:
                return proven

            vulnerable = any(t.vulnerable for t in tests)
            if vulnerable:
                severities = [t.severity for t in tests if t.vulnerable]
                severity = "critical" if "critical" in severities else ("high" if "high" in severities else "medium")
            else:
                severity = "low"

            vulnerable_tests = [t for t in tests if t.vulnerable]
            unsent = [(kind, why) for kind, why in attempts if kind != "ok"]
            if unsent and not vulnerable_tests:
                answered = len(attempts) - len(unsent)
                refused = any(kind == "blocked" for kind, _ in unsent)
                failed = "; ".join(why for _, why in unsent[:4])
                return ValidationResult(
                    validator=self.get_name(),
                    status="blocked" if refused and not answered else "inconclusive",
                    finding_class=finding.vulnerability_class, confidence=0.0,
                    summary=f"Web cache poisoning check incomplete: {len(unsent)} of {len(attempts)} "
                            f"send(s) got no response ({failed}); not a negative result",
                    evidence=f"{answered} answered probe(s) showed no unkeyed-input primitive, but a "
                             f"probe that never reached the target cannot show one.",
                    raw_output=self._build_raw_output(tests),
                )
            not_run = next((t.not_run for t in tests if t.not_run), "")
            if not_run and not vulnerable_tests:
                return ValidationResult(
                    validator=self.get_name(), status="skipped",
                    finding_class=finding.vulnerability_class, confidence=0.0,
                    summary=f"Web cache poisoning check not run: {not_run}",
                    evidence="No request carried the injected header.",
                    raw_output=self._build_raw_output(tests),
                )
            # RETIRED (review 2026-09-09): reflection of an unkeyed input or a
            # cache-friendly response is NOT a confirmed poisoning -- it does not
            # show the attacker's influence (or private data) is CACHED and served
            # to a DIFFERENT client under the controlled cache key. This no longer
            # emits a confirmed verdict; a match is a CANDIDATE. Re-qualify: a clean
            # SECOND-CLIENT retrieval that returns the attacker's influence/private
            # data under the controlled cache key; only then confirmed=True.
            summary_parts = []
            if vulnerable_tests:
                summary_parts.append(
                    f"Web cache poisoning CANDIDATE (not confirmed): {len(vulnerable_tests)} "
                    f"unkeyed-input reflection primitive(s) -- no second-client cached-retrieval proof")
                for t in vulnerable_tests:
                    summary_parts.append(f"  - {t.test_name}: {t.detail}")
                if not_run:
                    summary_parts.append(f"  - Unkeyed Host Header test not run: {not_run}")
            else:
                summary_parts.append("No unkeyed-input cache poisoning primitive observed with these probes")

            return ValidationResult(
                validator=self.get_name(),
                status="not_confirmed",
                finding_class=finding.vulnerability_class,
                confidence=0.4 if vulnerable_tests else 0.1,
                summary=" ".join(summary_parts),
                evidence=self._build_evidence(tests),
                raw_output=self._build_raw_output(tests),
            )
        except Exception as e:  # boundary: error outcome recorded
            log.error(f"Web cache poisoning validation error: {e}")
            return ValidationResult(
                validator=self.get_name(),
                status="error",
                finding_class=finding.vulnerability_class,
                confidence=0.0,
                summary=f"Web cache poisoning validation failed: {e}",
                evidence="",
                raw_output=str(e),
            )

    async def _proven_deception(self, finding: Finding, exchange: HttpExchange,
                                attempts: list) -> ValidationResult | None:
        """The confirmed result of the two-client proof, or None (off, or not proven)."""
        if not self.deception_proof or self.run_context is None:
            return None
        proof = await web_cache_deception.prove(self.run_context, exchange, capability=self.get_name(),
                                                case_ref=getattr(finding, "finding_id", "") or "")
        if not proof.leaked:
            attempts += [("error", f"cache deception proof: {proof.detail}")] * proof.unanswered
            return None
        return ValidationResult(
            validator=self.get_name(), status="confirmed", finding_class=finding.vulnerability_class,
            confidence=0.95, severity="high",
            summary=f"Web cache deception: after a signed-in user opens {proof.url}, a client with no "
                    f"credentials gets that user's page from the same URL.",
            evidence=f"The second client's answer carries {proof.marks} words that only the signed-in page of "
                     f"{exchange.url} has. A URL of the same form that the user never opened carries none of them, "
                     f"so the copy came from a cache.",
            mechanism_classes=("web_cache_poisoning", "web_cache_deception"),
        ).with_artifacts(baseline=proof.baseline, attack=proof.attack, controls=proof.controls)

    async def _send(self, url: str, method: str = "GET", headers: dict | None = None,
                    attempts: list | None = None, label: str = "",
                    follow: bool = True) -> httpx.Response | None:
        """The response, or None when the send got none. With `attempts`, each
        send is recorded there as ("ok" | "blocked" | "error", description).
        `follow` False returns a redirect itself."""
        headers = dict(headers or {})
        headers.setdefault("User-Agent", self.user_agent)
        record = attempts.append if attempts is not None else (lambda _entry: None)
        try:
            # Only through the run (Validator's no-run guard).
            from harness.run_context import TypedRequest
            outcome = await self.run_context.executor().execute(
                TypedRequest(method, url, headers=headers),
                capability=self.get_name(), max_redirects=self.max_redirects if follow else 0)
            if not outcome.ok:
                if outcome.outcome == "error":
                    failure = (getattr(outcome.artifact, "transport_outcome", "")
                               .partition(":")[2] or outcome.error or "transport error")
                    record(("error", f"{label}: {failure}"))
                else:
                    record(("blocked", f"{label}: refused ({outcome.outcome}"
                            + (f": {outcome.error})" if outcome.error else ")")))
                return None
            record(("ok", label))
            return outcome.to_httpx_response(method, url)
        except Exception as e:  # boundary: error outcome recorded
            log.debug(f"Request failed: {e}")
            record(("error", f"{label}: {e.__class__.__name__}"))
            return None

    async def _test_cacheability_signals(
            self, url: str, attempts: list | None = None) -> tuple[CacheTestResult, httpx.Response | None]:
        """Is this endpoint, read at the random address `url`, cached at all? The result,
        and the answer it was read from (None when neither of two reads was answered)."""
        response = None
        for _ in range(2):
            response = await self._send(url, method="GET",  # cacheability testing is GET-based; never replay the captured method
                                        attempts=attempts, label="cacheability GET", follow=False)
            if response is not None:
                break
        if response is None:
            return CacheTestResult("Cacheability Signals", True, "low", "Could not fetch original URL", "", False), None

        cc = response.headers.get("Cache-Control", "")
        found = [h.lower() for h in _cache_headers(response.headers)]
        publicly_cacheable = "public" in cc.lower() or "s-maxage" in cc.lower()

        if publicly_cacheable or found:
            detail = f"Endpoint is cacheable (Cache-Control: {cc!r}, indicators: {found})"
            return CacheTestResult("Cacheability Signals", True, "info", detail,
                                    f"Cache-Control: {cc}; headers present: {found}", vulnerable=False), response
        return CacheTestResult("Cacheability Signals", True, "low",
                                "No shared-cache indicators observed on this response", "", vulnerable=False), response

    async def _not_separate(self, first_url: str, first: httpx.Response, exchange: HttpExchange,
                            attempts: list | None) -> str | None:
        """Why the injected header must not be sent, or "" once a random query value is
        shown to have a cache entry of its own. None when a read got no answer. `first`
        is the answer of `first_url`, a random address."""
        ignored = ("the cache answers a new query value from an entry it already held, so the query "
                   "is not part of its key and an altered page would reach other visitors")
        if held_in_cache(first.headers):
            return ignored
        if not _cache_headers(first.headers):
            if re.search(r"\b(?:no-store|private)\b", first.headers.get("Cache-Control", ""), re.I):
                return ""
            return ("no response header tells whether a shared cache answers this page, so an entry of "
                    "our own cannot be told from the one other visitors get")
        for _ in range(_OWN_READS - 1):
            await asyncio.sleep(_SETTLE_S)
            again = await self._send(first_url, method="GET", attempts=attempts,
                                     label="cache key GET", follow=False)
            if again is None:
                return None
            if held_in_cache(again.headers):
                break
        else:
            return (f"the cache in front of this page reported no hit in {_OWN_READS} reads of one address, "
                    f"so it cannot be shown that the query is part of its key")
        for _ in range(_FRESH_READS):
            fresh = await self._send(_busted(exchange.url), method="GET", attempts=attempts,
                                     label="cache key GET", follow=False)
            if fresh is None:
                return None
            held = held_in_cache(fresh.headers)
            if held is None:
                return "the cache in front of this page does not always say whether it answered"
            if held:
                return ignored
        return ""

    async def _test_unkeyed_host_header(self, exchange: HttpExchange, first_url: str,
                                        first: httpx.Response | None,
                                        attempts: list | None = None) -> CacheTestResult:
        """Classic unkeyed-input probe: inject X-Forwarded-Host, check reflection, then
        re-request clean, both at one random address of this probe's own."""
        reason = None if first is None else await self._not_separate(first_url, first, exchange, attempts)
        if reason is None:
            return CacheTestResult("Unkeyed Host Header", True, "low",
                                   "The cache key could not be checked, so no header was sent", "", False)
        if reason:
            return CacheTestResult("Unkeyed Host Header", True, "low", f"Not run: {reason}", "", False,
                                   not_run=reason)
        marker = "cache-poison-" + "".join(random.choices(string.ascii_lowercase + string.digits, k=10)) + ".example"
        own_url = _busted(exchange.url)

        poisoned = await self._send(own_url, method="GET", headers={  # never replay the captured method
            "X-Forwarded-Host": marker,
            "X-Forwarded-Scheme": "https",
        }, attempts=attempts, label="poisoning probe GET", follow=False)
        if poisoned is None:
            return CacheTestResult("Unkeyed Host Header", True, "low", "Could not send poisoning probe", "", False)

        reflected = marker in (poisoned.text or "") or marker in poisoned.headers.get("Location", "")
        if not reflected:
            return judge_unkeyed_header(marker, False, False)

        await asyncio.sleep(0.5)
        followup = await self._send(own_url, method="GET",  # never replay the captured method
                                    attempts=attempts, label="follow-up GET", follow=False)
        persisted = followup is not None and (marker in (followup.text or "")  # Location: ported
                                              or marker in followup.headers.get("Location", ""))
        headers = followup.headers if followup is not None else {}
        return judge_unkeyed_header(marker, True, persisted, cache_status_of(headers), headers.get("Age"))

    async def _test_cache_deception(self, exchange: HttpExchange,
                                    attempts: list | None = None) -> CacheTestResult:
        """Append a static-looking suffix to the path and compare to the original response."""
        from urllib.parse import urlparse, urlunparse

        parsed = urlparse(exchange.url)
        if not parsed.path or parsed.path == "/":
            return CacheTestResult("Web Cache Deception", True, "low", "No path segment to test", "", False)

        deceptive_path = parsed.path.rstrip("/") + "/nonexistent-cache-deception-probe.css"
        deceptive_url = _busted(urlunparse(parsed._replace(path=deceptive_path)))

        response = await self._send(deceptive_url, method="GET", attempts=attempts,
                                    label="deception probe GET")
        if response is None:
            return CacheTestResult("Web Cache Deception", True, "low", "Could not fetch deceptive path", "", False)

        cc = response.headers.get("Cache-Control", "")
        looks_cacheable = "public" in cc.lower() or "s-maxage" in cc.lower() or "age" in {k.lower() for k in response.headers}
        # A real deception bug requires the ORIGIN to still serve dynamic/real content
        # under the fake-static path, not a generic 404. A 200 with a non-trivial body
        # and cache-friendly headers is the signal; this can't fully confirm the body
        # is the *authenticated* page without a logged-in session, so this stays a
        # lower-confidence structural signal rather than a hard confirm.
        if response.status_code == 200 and looks_cacheable and len(response.text or "") > 200:
            return CacheTestResult(
                "Web Cache Deception", False, "medium",
                "Static-looking suffix appended to a dynamic path returns 200 with cache-friendly headers "
                "-- worth checking manually whether this actually served the real per-user content "
                "(this probe was unauthenticated, so it cannot confirm that part)",
                f"{deceptive_url} -> {response.status_code}, Cache-Control: {cc}",
                vulnerable=True,
            )
        return CacheTestResult(
            "Web Cache Deception", True, "low",
            f"Deceptive path returned {response.status_code}, not a deception pattern", "", vulnerable=False,
        )

    def _build_evidence(self, tests: list[CacheTestResult]) -> str:
        vulnerable = [t for t in tests if t.vulnerable]
        if not vulnerable:
            return "No web cache poisoning primitive confirmed"
        return " | ".join(f"{t.test_name}: {t.detail} ({t.severity})" for t in vulnerable)

    def _build_raw_output(self, tests: list[CacheTestResult]) -> str:
        import json
        return json.dumps([t.to_dict() for t in tests], indent=2)


def judge_unkeyed_header(marker: str, probe_reflected: bool, followup_reflected: bool,
                         followup_cache_status: str | None = None,
                         followup_age: str | None = None) -> CacheTestResult:
    """The unkeyed-header probe's verdict (pure; Also the judge of the
    Burp plane's web_cache_poisoning_detection observations). The marker
    surviving into a follow-up that did not send the header is the poisoning
    signal, whether or not the probe's own response showed it (ported); a
    cache-hit indicator on that follow-up makes it critical (ported), without
    one it is high."""
    if followup_reflected:
        cached = looks_cached(followup_cache_status, followup_age)
        return CacheTestResult(
            "Unkeyed Host Header", False, "critical" if cached else "high",
            "X-Forwarded-Host was reflected AND persisted on a follow-up request that did not send it "
            + ("and the follow-up is cache-served (cache hit / Age > 0) -- the poisoned response is "
               "being served from cache to other requests" if cached else
               "-- reflection is unkeyed, but no cache-hit indicator was seen on the follow-up; confirm "
               "it is served cross-client before reporting"),
            f"Marker {marker} present in follow-up response without re-sending the header "
            f"(cache status: {followup_cache_status}, Age: {followup_age})",
            vulnerable=True,
        )
    if not probe_reflected:
        return CacheTestResult("Unkeyed Host Header", True, "low",
                               "X-Forwarded-Host not reflected in body or redirect Location", "", vulnerable=False)
    return CacheTestResult(
        "Unkeyed Host Header", False, "medium",
        "X-Forwarded-Host is reflected into the response (confirmed unkeyed-input influence), "
        "but did not persist on this follow-up -- either not cached, cached briefly, or this "
        "cache layer doesn't store single-request probes. Still worth checking with real traffic "
        "in front, since Age/Cache-Control indicate whether caching happens here at all.",
        f"Marker {marker} reflected in initial response but not in follow-up",
        vulnerable=True,
    )
