"""
HTTP Request Smuggling Validator

This validator performs active testing for HTTP Request Smuggling vulnerabilities
(CL.TE, TE.CL, TE.TE) by sending crafted requests and analyzing responses.
"""

from __future__ import annotations
import asyncio
import logging
import re
import secrets
import time
from dataclasses import dataclass, field
from itertools import permutations
from typing import TYPE_CHECKING, Any

import httpx

from .base import Validator, ValidationResult
from . import effects as fx
from .send_failures import SendFailures, case_of, write_shortfall

# Writes for one finding: a POST a probe; on the wire also the rounds that decide one hit.
WRITES_NEEDED, WRITES_NEEDED_ON_THE_WIRE = 4, 10

if TYPE_CHECKING:
    from harness.models import Finding, HttpExchange

log = logging.getLogger("harness.validators.http_request_smuggling")


@dataclass
class SmugglingTestResult:
    """Result of a request smuggling test."""
    test_type: str  # cl_te, te_cl, te_te
    vulnerable: bool
    severity: str
    detail: str
    evidence: str
    confidence: float = 0.0
    
    def to_dict(self) -> dict:
        return {
            "test_type": self.test_type,
            "vulnerable": self.vulnerable,
            "severity": self.severity,
            "detail": self.detail,
            "evidence": self.evidence,
            "confidence": self.confidence,
        }


@dataclass(frozen=True)
class _FramingProbe:
    """One CL/TE framing test: the POST it sends and how its result reads."""
    test_type: str             # cl_te or te_cl
    label: str                 # CL.TE or TE.CL, as the details and logs spell it
    headers: dict
    body: str
    length_in_evidence: bool   # the "suspected" evidence also gives the probe answer's length

    def result(self, vulnerable: bool, severity: str, detail: str, evidence: str,
               confidence: float) -> SmugglingTestResult:
        return SmugglingTestResult(test_type=self.test_type, vulnerable=vulnerable, severity=severity,
                                   detail=detail, evidence=evidence, confidence=confidence)

def is_unexpected_response(status: int, body: str | None, original_status: int | None) -> bool:
    """Whether a probe's response is unexpected (a potential smuggling anomaly, a
    CANDIDATE only): a status other than the captured exchange's, a 404 (the
    smuggled request's target), a 5xx, or error wording in the body. Pure: the
    leg and the Burp-plane judge use it."""
    # Compare with the original exchange
    if status != original_status:
        return True

    # Check for 404 (our smuggled request target)
    if status == 404:
        return True

    # Check for 500 errors (might indicate smuggling)
    if status >= 500:
        return True

    # Check if response content is different from expected
    # (This is a simple check; in practice, you'd need baseline comparison)
    if body:
        # Look for error messages or unexpected content
        error_patterns = [
            r'error',
            r'exception',
            r'traceback',
            r'internal server error',
            r'500',
            r'404',
        ]
        text_lower = body.lower()
        for pattern in error_patterns:
            if re.search(pattern, text_lower):
                return True

    return False


# The rounds after a bare 404 follow-up: three more probes (P) and three controls (C). Left out
# are the orders that a page missing on one or two of up to twelve back ends, asked in turn,
# would match (test_smuggling_wire works them out).
_CONTROL_ORDERS = tuple(sorted({"".join(o) for o in permutations("PPPCCC")} - {"CPCPCP", "PCCCPP", "PCCPPC", "PCPCPC"}))

# Plain reads of the page before a bare 404 confirms. A page that is missing a third of the
# time fits the rounds about three times in a thousand checks; all of these too, never in 100,000.
_STEADY_READS = 16


@dataclass
class _Round:
    """A POST, the page read after it on another connection, and what that read showed."""
    post: Any                       # the wire result of the POST
    follow: Any = None              # the answer of the next GET, None when it got none
    hit: bool = False               # it came back as the answer for the smuggled address
    nonce_seen: bool = False        # ... and names it
    again: Any = None               # the GET after a hit
    settled: bool = False           # ... which reads like the baseline


class HttpRequestSmugglingValidator(Validator):
    """
    Validator for HTTP Request Smuggling vulnerabilities.
    
    Performs active testing by sending crafted requests with conflicting
    Content-Length and Transfer-Encoding headers.
    """
    
    name = "http_request_smuggling_validator"
    finding_classes = {
        "http_request_smuggling",
        "request smuggling",
        "http smuggling",
        "cl.te",
        "te.cl",
        "te.te",
    }
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.BURST})
    
    def __init__(self, timeout: float = 30.0, max_redirects: int = 0,
                 run_context=None, allowed_hosts: list[str] | None = None, raw_wire: bool = False):
        self.timeout = timeout
        # validators.http_request_smuggling.raw_wire: exact framing on a socket of its own. Off
        # by default, because the smuggled prefix can reach another user's request.
        self.raw_wire = raw_wire
        self.max_redirects = max_redirects
        self.run_context = run_context
        self.allowed_hosts = allowed_hosts or []  # safety item #12: scope lock
        self.user_agent = (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        )

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return None
    
    def get_name(self) -> str:
        return self.name
    
    def get_capability(self) -> str:
        return "http_request_smuggling_detection"
    
    def get_execution_plane(self) -> str:
        return "local_tool"
    
    def plan(self, finding: Finding, exchange: HttpExchange) -> Any:
        """Generate a test plan for HRS validation."""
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
        plan_id = f"hrs_{finding.vulnerability_class}_{exchange_hash}"

        return TestPlan(
            id=plan_id,
            capability=self.get_capability(),
            finding_class=finding.vulnerability_class,
            category=canonicalize(finding.vulnerability_class),
            source_exchange_url=exchange.url,
            execution_plane=self.get_execution_plane(),
            # smuggling technique requires a body-bearing method; never replay the captured method verbatim
            rationale=f"HTTP Request Smuggling detection for {exchange.url} (test_types: cl_te, te_cl, te_te)",
            success_signals=["Detect CL.TE, TE.CL, or TE.TE request smuggling vulnerabilities"],
            source_exchange_hash=exchange_hash,
        )
    
    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        """
        Validate an HRS finding by testing for request smuggling vulnerabilities.
        """
        from harness import scope_lock
        if not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            return ValidationResult(
                validator=self.name, status="skipped",
                finding_class=finding.vulnerability_class,
                summary=scope_lock.out_of_scope_reason(exchange.url, self.allowed_hosts))
        try:
            base_url = self._get_base_url(exchange.url)
            if not base_url:
                return ValidationResult(
                    validator=self.name,
                    status="error",
                    finding_class=finding.vulnerability_class,
                    confidence=0.0,
                    summary=f"Could not determine base URL from {exchange.url}",
                    evidence="",
                    raw_output="",
                )
            
            from harness import wire_raw
            on_the_wire = self.raw_wire and wire_raw.real_network(self.run_context)
            short = write_shortfall(
                self.run_context, self.name, case_of(finding), "POST",
                WRITES_NEEDED_ON_THE_WIRE if on_the_wire else WRITES_NEEDED, "the framing probes")
            if short is not None:
                return ValidationResult(self.name, "skipped", finding.vulnerability_class,
                                        summary=short[0], guardrail=short[1].to_dict())
            if on_the_wire:
                return await self._validate_on_the_wire(finding, exchange)

            # Perform HRS tests
            failures = SendFailures(case_ref=case_of(finding))
            tests = await self._perform_hrs_tests(base_url, exchange, failures)
            
            # Check results
            vulnerable_tests = [t for t in tests if t.vulnerable]
            vulnerable = len(vulnerable_tests) > 0
            
            if vulnerable:
                severities = [t.severity for t in vulnerable_tests]
                if "critical" in severities:
                    severity = "critical"
                elif "high" in severities:
                    severity = "high"
                else:
                    severity = "medium"
            else:
                severity = "low"
            
            # The sampler path (the run's client is substituted): a status change /
            # unexpected length / 404 from these probes is NOT a confirmed desync --
            # _send_raw_request uses ordinary httpx and cannot guarantee the claimed
            # CL/TE framing. A match is a CANDIDATE; only the wire path
            # (_validate_on_the_wire) can confirm.
            summary_parts = []
            if vulnerable:
                summary_parts.append(
                    f"HTTP Request Smuggling CANDIDATE (not confirmed): {len(vulnerable_tests)} "
                    f"anomaly type(s) -- ordinary-httpx probe cannot prove raw desync framing")
                for t in vulnerable_tests:
                    summary_parts.append(f"  - {t.test_type.upper()}: {t.detail}")
            else:
                summary_parts.append("No HTTP Request Smuggling anomalies detected")

            if failures.failures and not vulnerable:
                return failures.result(self.name, finding.vulnerability_class, "HTTP smuggling CL_TE/TE_CL/TE_TE")
            return ValidationResult(
                validator=self.name,
                status="not_confirmed",
                finding_class=finding.vulnerability_class,
                confidence=0.4 if vulnerable else 0.1,
                summary=" | ".join(summary_parts),
                evidence=self._build_evidence(tests),
                raw_output=self._build_raw_output(tests),
            )
            
        except Exception as e:  # boundary: error outcome recorded
            log.error(f"HRS validation error: {e}")
            import traceback
            return ValidationResult(
                validator=self.name,
                status="error",
                finding_class=finding.vulnerability_class,
                confidence=0.0,
                summary=f"HRS validation failed: {e}",
                evidence="",
                raw_output=traceback.format_exc(),
            )
    
    # -- the wire path: byte-exact framing (harness/wire_raw.py) -------------

    async def _wire(self, method: str, url: str, headers=(), body: bytes = b"",
                    failures=None, timeout: float | None = None):
        """One byte-exact request on its own connection; the WireResult."""
        from harness import wire_raw
        if failures is not None:
            failures.attempted += 1
        result = await wire_raw.send_raw_h1(
            self.run_context, method, url,
            headers=[("User-Agent", self.user_agent), *headers], body=body,
            capability=self.get_name(), timeout=timeout or min(self.timeout, 10.0),
            case_ref=failures.case_ref if failures is not None else "")
        outcome = result.outcomes[0] if result.outcomes else None
        if failures is not None and outcome is not None and not outcome.ok:
            failures.outcome(SendFailures.label(method, url), outcome)
        return result

    def _probes(self, url: str, nonce: str) -> list[tuple[str, list, bytes]]:
        """(name, headers, body) of each desync probe. Each smuggles the prefix
        of a request for /<nonce>; on a desynced pair the next request through
        the front end becomes that request's tail, so its answer is the
        answer for /<nonce>."""
        from urllib.parse import urlsplit
        host = urlsplit(url).netloc
        prefix = f"GET /{nonce} HTTP/1.1\r\nX-Ignore: X".encode()
        cl_te = b"0\r\n\r\n" + prefix
        smuggled = (f"GET /{nonce} HTTP/1.1\r\nHost: {host}\r\n"
                    f"Content-Type: application/x-www-form-urlencoded\r\n"
                    f"Content-Length: 10\r\n\r\nx=").encode()
        size_line = f"{len(smuggled):x}\r\n".encode()
        te_cl = size_line + smuggled + b"\r\n0\r\n\r\n"
        form = ("Content-Type", "application/x-www-form-urlencoded")
        return [
            ("cl_te", [form, ("Content-Length", str(len(cl_te))),
                       ("Transfer-Encoding", "chunked")], cl_te),
            ("te_cl", [form, ("Content-Length", str(len(size_line))),
                       ("Transfer-Encoding", "chunked")], te_cl),
            ("te_te", [form, ("Content-Length", str(len(cl_te))),
                       ("Transfer-Encoding", "chunked"), ("Transfer-encoding", "identity")], cl_te),
            ("te_te", [form, ("Content-Length", str(len(cl_te))),
                       ("Transfer-Encoding", " chunked")], cl_te),
        ]

    async def _round(self, url: str, baseline: int, headers: list, body: bytes, nonce: str,
                     failures) -> _Round:
        """A POST on its own connection, a GET of the page on a new one, and, when that GET came
        back as the answer for /<nonce>, a third that must read like the baseline again."""
        post = await self._wire("POST", url, headers, body, failures=failures)
        if not post.executed:
            return _Round(post)
        follow = (await self._wire("GET", url, failures=failures)).response
        done = _Round(post, follow)
        if follow is None or follow.status == baseline:
            return done
        done.nonce_seen = nonce in follow.text
        done.hit = done.nonce_seen or (follow.status == 404 and baseline != 404)
        if done.hit:
            done.again = (await self._wire("GET", url, failures=failures)).response
            done.settled = done.again is not None and done.again.status == baseline
        return done

    async def _held_against_control(self, url: str, baseline: int, index: int, first: _Round,
                                    failures) -> str:
        """Why the first round's change is no desync, or "" when it is one.

        The control is the same three requests with a well-formed POST: the same bytes as its
        body, one correct Content-Length and no Transfer-Encoding, so nothing is left over on
        any connection. It must not show the change. An answer that names the random /<nonce>
        needs one control. A bare 404 may be a stray one: then the probe must give it four
        times out of four, and three controls not once, in an order drawn for this check; then
        the page alone must answer as before every time (_STEADY_READS)."""
        order = "C" if first.nonce_seen else secrets.choice(_CONTROL_ORDERS)
        short = write_shortfall(self.run_context, self.name, failures.case_ref, "POST", len(order),
                                "the control of a probe that looks like a hit", "it was not repeated")
        if short is not None:
            return short[0]
        for number, which in enumerate(order, 2):
            nonce = "hrs" + secrets.token_hex(6)
            _name, headers, body = self._probes(url, nonce)[index]
            if which == "C":
                headers = [headers[0], ("Content-Length", str(len(body)))]
            seen = await self._round(url, baseline, headers, body, nonce, failures)
            if seen.follow is None:
                return f"round {number} got no answer"
            if which == "C" and (seen.hit or seen.follow.status != baseline):
                return (f"a well-formed POST was followed by the same change (HTTP {seen.follow.status}, "
                        f"round {number} of {len(order) + 1})")
            if which == "P" and not (seen.hit and seen.settled):
                return f"the probe did not do it again (HTTP {seen.follow.status}, round {number} of {len(order) + 1})"
        for number in range(0 if first.nonce_seen else _STEADY_READS):
            read = (await self._wire("GET", url, failures=failures)).response
            if read is None or read.status != baseline:
                said = "gave no answer" if read is None else f"answered {read.status}"
                return f"the page alone {said} as well (read {number + 1} of {_STEADY_READS})"
        return ""

    async def _validate_on_the_wire(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        """Desync probes with the exact framing on the wire.

        A baseline GET of the page, then for each probe a round (_round): the probe on its own
        connection and a follow-up GET on a NEW connection. When the follow-up came back as
        the smuggled request (its status left the baseline's and it answered for /<nonce>:
        the random nonce in its body, or a 404 where the page answers otherwise), the page
        must answer like the baseline again, and control rounds must not show the change
        (_held_against_control). That is a confirmed desync: the front end and the back end
        framed the probe differently, and the back end joined the probe's leftover bytes to a
        different client's request. A single server that frames the probe either way cannot
        do that (the follow-up shares no connection with the probe). Anything weaker -- an
        unexpected probe answer, a change that does not settle back or that the control
        shows too -- stays a candidate. Stops at the first confirmed probe: the pair's
        shared connection is poisoned after it."""
        url = exchange.url
        failures = SendFailures(case_ref=case_of(finding))
        base = await self._wire("GET", url, failures=failures)
        if base.response is None:
            if failures.failures:
                return failures.result(self.name, finding.vulnerability_class,
                                       "HTTP smuggling baseline")
            return ValidationResult(self.name, "error", finding.vulnerability_class,
                                    summary=f"HTTP smuggling baseline got no answer: {base.error}")
        baseline = base.response.status
        tests: list[SmugglingTestResult] = []
        for index in range(len(self._probes(url, ""))):
            nonce = "hrs" + secrets.token_hex(6)
            name, headers, body = self._probes(url, nonce)[index]
            seen = await self._round(url, baseline, headers, body, nonce, failures)
            why = ""
            if seen.hit and seen.settled:
                why = await self._held_against_control(url, baseline, index, seen, failures)
            tests.append(self._round_verdict(name, nonce, baseline, seen, why))
            if tests[-1].confidence >= 0.95:
                break

        confirmed = [t for t in tests if t.vulnerable and t.confidence >= 0.95]
        leads = [t for t in tests if t.vulnerable and t not in confirmed]
        raw = self._build_raw_output(tests)
        if confirmed:
            t = confirmed[0]
            return ValidationResult(
                self.name, "confirmed", finding.vulnerability_class, confidence=0.95,
                summary=f"HTTP Request Smuggling confirmed ({t.test_type.upper()}): {t.detail}",
                evidence=t.evidence, raw_output=raw)
        if failures.failures and not leads:
            return failures.result(self.name, finding.vulnerability_class,
                                   "HTTP smuggling CL_TE/TE_CL/TE_TE")
        if leads:
            return ValidationResult(
                self.name, "not_confirmed", finding.vulnerability_class, confidence=0.4,
                summary="HTTP Request Smuggling CANDIDATE (not confirmed): "
                        + " | ".join(f"{t.test_type.upper()}: {t.detail}" for t in leads),
                limitation="The framing went out byte-exact, but no follow-up on another "
                           "connection was answered as the smuggled request and settled back.",
                evidence=self._build_evidence(tests), raw_output=raw)
        return ValidationResult(
            self.name, "not_confirmed", finding.vulnerability_class, confidence=0.1,
            summary="No HTTP Request Smuggling anomalies detected (framing sent byte-exact)",
            evidence=self._build_evidence(tests), raw_output=raw)

    @staticmethod
    def _round_verdict(name: str, nonce: str, baseline: int, seen: _Round, why: str) -> SmugglingTestResult:
        """What one probe's round says; `why` is the control's objection to a change it showed."""
        label, post = name.upper(), seen.post
        if not post.executed:
            return SmugglingTestResult(name, False, "low", f"{label} probe not sent: {post.error}", "", 0.0)
        if seen.hit:
            evidence = (f"baseline GET {baseline}; {label} probe sent byte-exact "
                        f"({len(post.sent)} bytes, CL and TE as written); follow-up GET on a "
                        f"new connection answered {seen.follow.status} for the smuggled /{nonce}"
                        f"{' (nonce in body)' if seen.nonce_seen else ''}; re-baseline "
                        f"{seen.again.status if seen.again else 'unanswered'}")
            if not seen.settled:
                return SmugglingTestResult(name, True, "high",
                                           f"{label} follow-up changed but did not settle back", evidence, 0.6)
            if why:
                return SmugglingTestResult(name, True, "medium", f"{label} follow-up changed, but {why}",
                                           f"{evidence}; {why}", 0.4)
            held = ("one round with a well-formed POST of the same bytes did not show it" if seen.nonce_seen
                    else "four probes of four showed it, three rounds with a well-formed POST of the same "
                         f"bytes did not, and {_STEADY_READS} plain reads answered as before")
            return SmugglingTestResult(
                name, True, "critical", f"{label} desync confirmed: a different connection's request was "
                f"answered as the smuggled one", f"{evidence}; control: {held}", 0.95)
        if post.response is None or post.response.status >= 500:
            # A probe the back end hangs on (it waits for bytes the front end
            # never forwarded) or fails on: the timing/error signal of a desync.
            what = (f"answered {post.response.status}" if post.response is not None
                    else f"got no answer ({post.error})")
            return SmugglingTestResult(name, True, "medium", f"{label} probe {what}",
                                       f"baseline {baseline}; probe {what}", 0.5)
        return SmugglingTestResult(name, False, "low", f"No {label} desync detected", "", 0.1)

    def _get_base_url(self, url: str) -> str:
        """Extract base URL from a full URL."""
        from urllib.parse import urlparse
        parsed = urlparse(url)
        return f"{parsed.scheme}://{parsed.netloc}"
    
    async def _perform_hrs_tests(self, base_url: str, exchange: HttpExchange, failures=None) -> list[SmugglingTestResult]:
        """Perform all HRS test types."""
        tests = []
        
        # Test CL.TE
        tests.append(await self._test_cl_te(base_url, exchange, failures))
        
        # Test TE.CL
        tests.append(await self._test_te_cl(base_url, exchange, failures))
        
        # Test TE.TE
        tests.append(await self._test_te_te(base_url, exchange, failures))
        
        return tests
    
    async def _test_cl_te(self, base_url: str, exchange: HttpExchange, failures=None) -> SmugglingTestResult:
        """
        Test for CL.TE vulnerability.
        
        Front-end uses Content-Length, back-end uses Transfer-Encoding.
        """
        # POST with both Content-Length and Transfer-Encoding
        # Body: "0\r\n\r\nGET /404 HTTP/1.1\r\nHost: example.com\r\n\r\n"
        smuggled_request = "GET /404 HTTP/1.1\r\nHost: " + base_url.split('//')[1] + "\r\n\r\n"
        body = "0\r\n\r\n" + smuggled_request
        # Content-Length is the length of "0\r\n\r\n" (6 bytes)
        headers = {
            "Content-Length": "6",
            "Transfer-Encoding": "chunked",
            "User-Agent": self.user_agent,
            "Connection": "keep-alive",
        }
        return await self._run_framing_probe(
            _FramingProbe("cl_te", "CL.TE", headers, body, length_in_evidence=True), exchange, failures)

    async def _test_te_cl(self, base_url: str, exchange: HttpExchange, failures=None) -> SmugglingTestResult:
        """
        Test for TE.CL vulnerability.
        
        Front-end uses Transfer-Encoding, back-end uses Content-Length.
        """
        # POST with both Content-Length and Transfer-Encoding: chunked; the chunked body
        # is chunk_size_hex\r\nchunk_data\r\n0\r\n\r\n, with the smuggled request as the chunk.
        chunk_data = "GET /404 HTTP/1.1\r\nHost: " + base_url.split('//')[1] + "\r\n\r\n"
        chunk_size_hex = format(len(chunk_data), 'x')
        body = f"{chunk_size_hex}\r\n{chunk_data}\r\n0\r\n\r\n"
        # Content-Length is smaller than the body: just the chunk header + 4 bytes, so a
        # back end that frames by Content-Length processes only part of it.
        content_length = len(f"{chunk_size_hex}\r\n") + 4
        headers = {
            "Content-Length": str(content_length),
            "Transfer-Encoding": "chunked",
            "User-Agent": self.user_agent,
            "Connection": "keep-alive",
        }
        return await self._run_framing_probe(
            _FramingProbe("te_cl", "TE.CL", headers, body, length_in_evidence=False), exchange, failures)

    async def _run_framing_probe(self, probe: _FramingProbe, exchange: HttpExchange,
                                 failures=None) -> SmugglingTestResult:
        """The probe POST, then (after a pause) a follow-up GET whose 404 would be the smuggled
        request's answer. A send error makes the result incomplete, never "no anomaly"."""
        try:
            first = await self._send_raw_request(
                "POST",  # smuggling technique requires a body-bearing method; never replay the captured method
                exchange.url,
                failures=failures,
                headers=probe.headers,
                body=probe.body,
            )
            if first is None:
                return probe.result(False, "low", f"Could not send {probe.label} test request", "", 0.0)
            await asyncio.sleep(0.5)  # let the smuggled request be processed
            follow = await self._send_raw_request(
                "GET",
                exchange.url,
                failures=failures,
                headers={"User-Agent": self.user_agent, "Connection": "keep-alive"},
                body="",
            )
            return self._framing_verdict(probe, first, follow, exchange)
        except Exception as e:  # boundary: the error makes the verdict incomplete, never "no anomaly"
            log.debug(f"{probe.label} test error: {e}")
            if failures is not None:
                failures.exception(f"{probe.label} test", e)
            return probe.result(False, "low", f"{probe.label} test failed: {e}", "", 0.0)

    def _framing_verdict(self, probe: _FramingProbe, first, follow, exchange: HttpExchange) -> SmugglingTestResult:
        """A 404 follow-up is the smuggled answer; an unexpected probe answer is a suspicion."""
        if follow and follow.status_code == 404:
            return probe.result(True, "critical",
                                f"{probe.label} vulnerability confirmed - smuggled request was processed",
                                "Smuggled GET /404 returned 404 in follow-up request", 0.95)
        if first and self._is_unexpected_response(first, exchange):
            evidence = f"Response status: {first.status_code}"
            if probe.length_in_evidence:
                evidence += f", content length: {len(first.text)}"
            return probe.result(True, "critical",
                                f"{probe.label} vulnerability suspected - unexpected response received",
                                evidence, 0.85)
        return probe.result(False, "low", f"No {probe.label} vulnerability detected", "", 0.1)
    
    async def _test_te_te(self, base_url: str, exchange: HttpExchange, failures=None) -> SmugglingTestResult:
        """
        Test for TE.TE vulnerability.
        
        Both servers use Transfer-Encoding but handle it differently.
        """
        # Build TE.TE payload with multiple Transfer-Encoding headers
        smuggled_request = "GET /404 HTTP/1.1\r\nHost: " + base_url.split('//')[1] + "\r\n\r\n"
        
        # Body: chunked with obfuscated Transfer-Encoding
        body = "0\r\n\r\n" + smuggled_request
        
        # Multiple Transfer-Encoding headers
        headers = {
            "Transfer-Encoding": "chunked",
            "X-Transfer-Encoding": "identity",  # Obfuscation attempt
            "User-Agent": self.user_agent,
            "Connection": "keep-alive",
        }
        
        try:
            # Try with standard TE.TE
            response1 = await self._send_raw_request(
                "POST",  # smuggling technique requires a body-bearing method; never replay the captured method
                exchange.url,
                failures=failures,
                headers=headers,
                body=body,
            )
            
            if response1 and response1.status_code == 404:
                return SmugglingTestResult(
                    test_type="te_te",
                    vulnerable=True,
                    severity="high",
                    detail="TE.TE vulnerability confirmed with obfuscated headers",
                    evidence=f"Smuggled GET /404 returned 404",
                    confidence=0.90,
                )
            
            # Try with different obfuscation
            headers2 = {
                "Transfer-Encoding": "chunked, identity",
                "User-Agent": self.user_agent,
                "Connection": "keep-alive",
            }
            
            response2 = await self._send_raw_request(
                "POST",  # smuggling technique requires a body-bearing method; never replay the captured method
                exchange.url,
                failures=failures,
                headers=headers2,
                body=body,
            )
            
            if response2 and response2.status_code == 404:
                return SmugglingTestResult(
                    test_type="te_te",
                    vulnerable=True,
                    severity="high",
                    detail="TE.TE vulnerability confirmed with comma-separated headers",
                    evidence=f"Smuggled GET /404 returned 404",
                    confidence=0.90,
                )
            
            if (response1 or response2) and self._is_unexpected_response(response1 or response2, exchange):
                return SmugglingTestResult(
                    test_type="te_te",
                    vulnerable=True,
                    severity="high",
                    detail="TE.TE vulnerability suspected - unexpected response",
                    evidence=f"Response status: {(response1 or response2).status_code}",
                    confidence=0.75,
                )
            
            return SmugglingTestResult(
                test_type="te_te",
                vulnerable=False,
                severity="low",
                detail="No TE.TE vulnerability detected",
                evidence="",
                confidence=0.1,
            )
            
        except Exception as e:  # boundary: the error makes the verdict incomplete, never "no anomaly"
            log.debug(f"TE.TE test error: {e}")
            if failures is not None:
                failures.exception("TE.TE test", e)
            return SmugglingTestResult(
                test_type="te_te",
                vulnerable=False,
                severity="low",
                detail=f"TE.TE test failed: {e}",
                evidence="",
                confidence=0.0,
            )
    
    async def _send_raw_request(
        self,
        method: str,
        url: str,
        headers: dict = None,
        body: str = "",
        failures=None,
    ) -> httpx.Response | None:
        """Send a raw HTTP request with custom headers and body."""
        if failures is not None:
            failures.attempted += 1
        headers = headers or {}
        headers['User-Agent'] = self.user_agent
        
        try:
            from harness.run_context import TypedRequest
            # Only through the run (Validator's no-run guard).
            # The probe writes CL/TE/Connection on purpose; the
            # transport drops them for every caller that has not opted in.
            outcome = await self.run_context.executor().execute(
                TypedRequest(method, url, headers=headers, body=body or None),
                capability=self.get_name(), max_redirects=self.max_redirects,
                case_ref=failures.case_ref if failures is not None else "",
                allow_framing_headers=True)
            if not outcome.ok:
                if failures is not None:
                    failures.outcome(SendFailures.label(method, url), outcome)
                return None
            return outcome.to_httpx_response(method, url)
        except Exception as e:  # boundary: logged at debug
            if failures is not None:
                failures.exception(SendFailures.label(method, url), e)
            log.debug(f"Request to {url} failed: {e}")
            return None
    
    def _is_unexpected_response(self, response: httpx.Response, exchange: HttpExchange) -> bool:
        """Check if a response is unexpected (indicating potential smuggling)."""
        return is_unexpected_response(response.status_code, response.text, exchange.response_status)

    def _build_evidence(self, tests: list[SmugglingTestResult]) -> str:
        """Build evidence string from test results."""
        vulnerable = [t for t in tests if t.vulnerable]
        if not vulnerable:
            return "No HTTP Request Smuggling vulnerabilities detected"
        
        parts = []
        for t in vulnerable:
            parts.append(f"{t.test_type.upper()}: {t.detail} ({t.severity})")
        return " | ".join(parts)
    
    def _build_raw_output(self, tests: list[SmugglingTestResult]) -> str:
        """Build raw output from test results."""
        import json
        return json.dumps([t.to_dict() for t in tests], indent=2)
