"""
CORS Misconfiguration Validator

This validator performs active testing of CORS misconfigurations
by sending crafted requests and analyzing responses.

Tests performed:
1. Wildcard origin reflection
2. Null origin reflection
3. Credentials + wildcard combination
4. Preflight bypass
5. Header injection via Allow-Headers: *
6. Cache poisoning
7. Inconsistent preflight/actual response
"""

from __future__ import annotations
from harness import scope_lock
import asyncio
import contextvars
import logging
import secrets
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

import httpx

from harness import guardrails
from harness.safety_gate import GatedAsyncClient, get_default_gate, SafetyGateBlocked
from .base import Validator, ValidationResult, artifact_id_of, header_fingerprint
from . import effects as fx

if TYPE_CHECKING:
    from harness.models import Finding, HttpExchange

log = logging.getLogger("harness.validators.cors")

# The attacker origin every probe sends. Confirmation compares the returned
# Access-Control-Allow-Origin with THIS origin (R09).
_PROBE_ORIGIN = "https://evil-attacker.com"
# Tests whose vulnerable result means the browser grants the attacker origin
# itself (or "null") access. The other tests are weaknesses that only matter
# once that is true, so they never confirm on their own (R09).
# `Access-Control-Allow-Origin: *` is not a credentialed grant whatever
# Allow-Credentials says: the Fetch standard's CORS check (section 3.3.5) fails
# a credentialed request whose response carries `*` (RV-D2 V3).
_ORIGIN_GRANT_TESTS = {"Origin Reflection", "Null Origin"}
_WILDCARD_CREDENTIALS_DETAIL = (
    "Server returns Access-Control-Allow-Origin: * together with "
    "Access-Control-Allow-Credentials: true. Browsers refuse this combination for credentialed "
    "requests (Fetch standard, CORS check), so it grants no credentialed cross-origin read: an "
    "informational misconfiguration, not exploitable on its own")
# Origin reflection confirms either way (RV-R R2, owner decision 2026-10-21);
# Allow-Credentials decides what the attacker's page can read.
_REFLECTION_CREDENTIALED_DETAIL = (
    "Server reflects arbitrary Origin header with Access-Control-Allow-Credentials: true: the "
    "authenticated response, sent with the user's cookies, is readable cross-origin")
_REFLECTION_UNCREDENTIALED_DETAIL = (
    "Server reflects arbitrary Origin header, without Access-Control-Allow-Credentials: true. "
    "Limited impact: a cross-origin page can read the response only as a visitor without the "
    "user's cookies, so the impact is limited to data the server returns without credentials "
    "(for example on an intranet or IP-allowlisted host)")
# Per-validate() record of each probe's fate ("ok", "blocked", "error"), so a
# probe that never ran is not read as a pass (R08). A ContextVar rather than
# instance state: one validator instance serves concurrent validations.
_PROBES: contextvars.ContextVar[list | None] = contextvars.ContextVar("cors_probes", default=None)


def _note_probe(outcome: str) -> None:
    probes = _PROBES.get()
    if probes is not None:
        probes.append(outcome)


def _note_held(guardrail: dict | None) -> None:
    """G2b: a probe a guardrail refused (its Guardrail dict), kept for the result."""
    held = _HELD.get()
    if guardrail and held is not None:
        held.append(guardrail)


# G2b: per-validate() guardrails of the probes a guardrail refused (the first is reported).
_HELD: contextvars.ContextVar[list | None] = contextvars.ContextVar("cors_held", default=None)


# Per-validate() record of the CORS policy each Origin probe was answered with
# (E2): (grant, Allow-Credentials, Vary). A grant equal to the probe's own origin is
# written "<reflected>", so a server that echoes the origin has one policy however
# many origins were tried.
_POLICIES: contextvars.ContextVar[list | None] = contextvars.ContextVar("cors_policies", default=None)


def _note_policy(sent: dict, received) -> None:
    policies = _POLICIES.get()
    origin = next((v for k, v in (sent or {}).items() if k.lower() == "origin"), None)
    if policies is None or origin is None:
        return
    got = {str(k).lower(): v for k, v in received.items()}
    grant = got.get("access-control-allow-origin", "")
    policies.append((("<reflected>" if grant and grant == origin else grant),
                     got.get("access-control-allow-credentials", ""), got.get("vary", "")))


def _policy_fingerprint() -> str:
    """header_fingerprint of the distinct policies this validate() saw ("" if none)."""
    seen = sorted(set(_POLICIES.get() or ()))
    return header_fingerprint(*(f"{g}|{c}|{v}" for g, c, v in seen)) if seen else ""


@dataclass
class CorsTestResult:
    """Result of a CORS test."""
    test_name: str
    passed: bool
    severity: str
    detail: str
    evidence: str
    vulnerable: bool = False
    # The run exchange behind a vulnerable origin grant (Ticket 6 attack).
    artifact_id: str = ""
    
    def to_dict(self) -> dict:
        return {
            "test": self.test_name,
            "passed": self.passed,
            "severity": self.severity,
            "detail": self.detail,
            "evidence": self.evidence,
            "vulnerable": self.vulnerable,
        }


class CorsValidator(Validator):
    """
    Validator for CORS misconfigurations.
    
    Performs active testing by sending crafted Origin headers
    and analyzing the CORS headers in responses.
    """
    
    name = "cors_validator"
    finding_classes = {"cors", "cors misconfiguration", "cross-origin resource sharing"}
    active = True
    effects = frozenset({fx.READS})
    resend_after_park = True   # VG-9: read-only (effects within reads/uses_credentials)
    
    def __init__(self, timeout: float = 10.0, max_redirects: int = 5,
                 run_context=None, allowed_hosts: list[str] | None = None):
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.run_context = run_context
        # Scope guard: like ssrf/xxe/etc., refuse to probe a host outside the
        # configured engagement scope. Passed from the registry
        # (server.allowed_hosts). Empty means "not scoped here" -- the central
        # backstop in orchestrator dispatch (W-2) still applies.
        self.allowed_hosts = allowed_hosts or []
        self.user_agent = (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        )

    def _skip(self, why: str, guardrail=None) -> ValidationResult:
        return ValidationResult(
            validator=self.get_name(), status="skipped",
            finding_class="cors", confidence=0.0, confirmed=False,
            summary=why, evidence="", raw_output="",
            guardrail=guardrail.to_dict() if guardrail else None,
        )

    def get_name(self) -> str:
        return "cors_validator"
    
    def get_capability(self) -> str:
        return "cors_misconfiguration_detection"
    
    def get_execution_plane(self) -> str:
        return "local_tool"
    
    def plan(self, finding: Finding, exchange: HttpExchange) -> Any:
        """Generate a test plan for CORS validation."""
        from harness.models import TestPlan
        from harness.categories import canonicalize
        import hashlib
        import json

        # Plan ID must incorporate the FULL exchange, not just the URL --
        # found live, against a real Juice Shop run: two different real
        # requests to the same URL (two separate login attempts) produced
        # the exact same plan_id (URL + vulnerability_class only), so the
        # second one's stored source_exchange_hash silently clobbered the
        # first's, and the first's later validation submission was
        # rejected as a "binding_mismatch" -- confirmed live, not
        # hypothetical. Reusing the already-computed full-exchange hash
        # for the plan_id too (not just source_exchange_hash) closes this.
        exchange_hash = hashlib.sha256(
            json.dumps(exchange.model_dump(), sort_keys=True).encode()
        ).hexdigest()[:16]
        plan_id = f"cors_test_{finding.vulnerability_class}_{exchange_hash}"

        return TestPlan(
            id=plan_id,
            capability=self.get_capability(),
            finding_class=finding.vulnerability_class,
            category=canonicalize(finding.vulnerability_class),
            source_exchange_url=exchange.url,
            execution_plane=self.get_execution_plane(),
            rationale=f"CORS misconfiguration validation for {finding.vulnerability_class}",
            success_signals=["Confirm CORS misconfiguration and identify specific vulnerability"],
            source_exchange_hash=exchange_hash,
        )
    
    async def validate(self, finding: Finding, exchange: HttpExchange) -> Any:
        """
        Validate a CORS misconfiguration finding.
        
        Performs multiple CORS tests against the target endpoint.
        """
        
        tests = []
        vulnerable = False

        # Scope guard (defense-in-depth with the central backstop): never send
        # crafted-Origin probes to a host outside the configured engagement.
        host = urlparse(exchange.url).hostname or ""
        if self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            return self._skip(f"host {host!r} out of scope",
                              guardrails.make("scope", reason=f"host {host!r} out of scope"))

        # Extract base URL for testing
        base_url = self._get_base_url(exchange.url)
        if not base_url:
            return ValidationResult(
                validator=self.get_name(),
                status="error",
                finding_class=finding.vulnerability_class,
                confidence=0.0,
                confirmed=False,
                summary="Could not determine base URL for testing",
                evidence="",
                raw_output="",
            )
        
        # Run all CORS tests
        probes: list[str] = []
        probe_scope = _PROBES.set(probes)
        policy_scope = _POLICIES.set([])
        held: list[dict] = []
        held_scope = _HELD.set(held)
        try:
            tests.append(await self._test_wildcard_origin(base_url, exchange))
            tests.append(await self._test_null_origin(base_url, exchange))
            tests.append(await self._test_credentials_wildcard(base_url, exchange))
            tests.append(await self._test_preflight_bypass(base_url, exchange))
            tests.append(await self._test_vary_origin(base_url, exchange))
            tests.append(await self._test_allow_headers_wildcard(base_url, exchange))
            tests.append(await self._test_expose_headers(base_url, exchange))
            tests.append(await self._test_max_age(base_url, exchange))

            # R09: confirm only when the browser would grant the attacker origin
            # access. Header weaknesses (Allow-Headers *, exposed headers, a long
            # Max-Age, ...) matter only then; on their own they are informational.
            origin_granted = any(t.vulnerable and t.test_name in _ORIGIN_GRANT_TESTS
                                 for t in tests)
            if not origin_granted:
                for t in tests:
                    if t.vulnerable:
                        t.vulnerable = False
                        t.severity = "info"
                        t.detail += (f" (informational: the probe origin {_PROBE_ORIGIN} is not "
                                     f"granted access, so this is not exploitable on its own)")

            # Check if any test found a vulnerability
            vulnerable = any(t.vulnerable for t in tests)

            # R08: a probe that was blocked (budget, gate, scope) or failed is not a
            # pass. Without every probe answered, a negative is incomplete.
            unanswered = [p for p in probes if p != "ok"]
            if not vulnerable and (unanswered or not probes):
                blocked = "blocked" in unanswered
                answered = len(probes) - len(unanswered)
                return ValidationResult(
                    validator=self.get_name(),
                    status="blocked" if blocked and not answered else "inconclusive",
                    finding_class=finding.vulnerability_class,
                    confidence=0.0,
                    confirmed=False,
                    summary=(f"CORS check incomplete: {len(unanswered)} of {len(probes)} probe(s) "
                             f"got no response ({', '.join(sorted(set(unanswered))) or 'none sent'}); "
                             f"not a negative result"),
                    evidence=self._build_evidence(tests),
                    raw_output=self._build_raw_output(tests),
                    guardrail=held[0] if held else None,
                )

            # Determine severity
            if vulnerable:
                severities = [t.severity for t in tests if t.vulnerable]
                if "critical" in severities or "high" in severities:
                    severity = "high"
                else:
                    severity = "medium"
            else:
                severity = "low"
            
            # Build summary
            vulnerable_tests = [t for t in tests if t.vulnerable]
            passed_tests = [t for t in tests if t.passed and not t.vulnerable]
            # Misconfigurations that grant the probe origin nothing (unconfirmed).
            informational = [t for t in tests if not t.passed and not t.vulnerable]

            summary_parts = []
            if vulnerable_tests:
                summary_parts.append(f"CORS misconfiguration CONFIRMED: {len(vulnerable_tests)} vulnerability(ies) found")
                for t in vulnerable_tests:
                    summary_parts.append(f"  - {t.test_name}: {t.detail}")
            elif informational:
                summary_parts.append("No exploitable CORS misconfiguration: the probe origin is "
                                     "not granted access")
            else:
                summary_parts.append("CORS configuration appears secure")
            if informational:
                summary_parts.append("  Informational, unconfirmed: "
                                     + ", ".join(t.test_name for t in informational))

            if passed_tests:
                summary_parts.append(f"  Passed: {len(passed_tests)} tests")
            if held:   # G2b: a partial run names the probes a guardrail held back
                summary_parts.append(f"  Not tested: {len(held)} probe(s) held by a guardrail "
                                     f"({held[0]['code']})")
            
            return ValidationResult(
                validator=self.get_name(),
                status="confirmed" if vulnerable else "safe",
                finding_class=finding.vulnerability_class,
                confidence=0.95 if vulnerable else 0.1,
                confirmed=vulnerable,
                summary=" ".join(summary_parts),
                evidence=self._build_evidence(tests),
                raw_output=self._build_raw_output(tests),
                header_fingerprint=_policy_fingerprint(),
                guardrail=held[0] if held else None,
            ).with_artifacts(**(await self._proof_exchanges(exchange, tests) if vulnerable else {}))
            
        except Exception as e:
            log.error(f"CORS validation error: {e}")
            return ValidationResult(
                validator=self.get_name(),
                status="error",
                finding_class=finding.vulnerability_class,
                confidence=0.0,
                confirmed=False,
                summary=f"CORS validation failed: {e}",
                evidence="",
                raw_output=str(e),
            )
        finally:
            _PROBES.reset(probe_scope)
            _POLICIES.reset(policy_scope)
            _HELD.reset(held_scope)

    async def _proof_exchanges(self, exchange: HttpExchange, tests: list) -> dict:
        """Ticket 6: the exchanges a confirmed origin grant rests on. Attack: the
        granting probe. Baseline: the same request without an Origin header.
        Control: a second, random untrusted origin; for a reflection it is named
        only when that origin was reflected too (any origin, not one configured
        partner), for a null grant only when it was not granted (not every origin).
        Empty when the grant was not sent through a run."""
        grant = next((t for t in tests if t.vulnerable and t.test_name in _ORIGIN_GRANT_TESTS
                      and t.artifact_id), None)
        if grant is None:
            return {}
        baseline = await self._send_request(exchange.url, headers={})
        origin = f"https://{secrets.token_hex(4)}.cors-control.invalid"
        control = await self._send_request(exchange.url, headers={"Origin": origin})
        if control is not None:
            acao = control.headers.get("Access-Control-Allow-Origin", "").lower()
            if grant.test_name == "Origin Reflection":
                # Rules out one configured partner: the random origin must be reflected too.
                if acao != origin:
                    control = None
            elif acao in (origin, "*"):
                # Rules out a blanket grant: "null" must be trusted, not every origin.
                control = None
        return {"baseline": baseline, "attack": grant.artifact_id, "controls": [control]}

    def _get_base_url(self, url: str) -> str:
        """Extract base URL from a full URL."""
        from urllib.parse import urlparse
        
        parsed = urlparse(url)
        # Remove path and query
        return f"{parsed.scheme}://{parsed.netloc}"
    
    async def _send_request(
        self,
        url: str,
        method: str = "GET",
        headers: dict = None,
        follow_redirects: bool = False,
    ) -> httpx.Response | None:
        """Send an HTTP request with custom headers."""
        headers = headers or {}
        headers["User-Agent"] = self.user_agent

        try:
            if self.run_context is not None:
                from harness.run_context import TypedRequest
                outcome = await self.run_context.executor().execute(
                    TypedRequest(method, url, headers=headers),
                    capability=self.get_name(),
                    max_redirects=self.max_redirects if follow_redirects else 0)
                if not outcome.ok:
                    _note_probe("error" if outcome.outcome == "error" else "blocked")
                    _note_held(guardrails.from_outcome(outcome))
                    return None
                response = outcome.to_httpx_response(method, url)
                _note_policy(headers, outcome.headers or {})
                _note_probe("ok")
                return response
            from harness import global_throttle
            await global_throttle.acquire()
            # No run_context (e.g. the header-audit or a standalone path): route
            # through the SafetyGate rather than a raw client, so this validator
            # can never send an ungated request when active mode is on. CORS
            # probes are GET/OPTIONS only (see _test_preflight_bypass), so the
            # gate admits them without allow_mutating_replay.
            async with GatedAsyncClient(
                get_default_gate(), self.get_name(),
                timeout=self.timeout,
                follow_redirects=follow_redirects,
                max_redirects=self.max_redirects,
            ) as client:
                response = await client.request(method, url, headers=headers)
            _note_policy(headers, response.headers)
            _note_probe("ok")
            return response
        except SafetyGateBlocked as e:
            log.debug(f"CORS request blocked by safety gate: {e}")
            g = guardrails.from_authorization(e.decision)
            _note_probe("blocked")
            _note_held(g.to_dict() if g else None)
            return None
        except Exception as e:
            log.debug(f"Request failed: {e}")
            _note_probe("error")
            return None
    
    async def _test_wildcard_origin(self, base_url: str, exchange: HttpExchange) -> CorsTestResult:
        """Test if server reflects wildcard origin."""
        # Test with arbitrary origin
        test_origin = _PROBE_ORIGIN
        
        headers = {
            "Origin": test_origin,
        }
        
        # Try both GET and POST (depending on original method)
        for method in ["GET"]:  # CORS reflection is method-independent; never replay a captured mutating method
            response = await self._send_request(
                exchange.url,
                method=method,
                headers=headers,
            )
            
            if response is None:
                continue
            
            # Check for wildcard
            acao = response.headers.get("Access-Control-Allow-Origin", "")
            acac = response.headers.get("Access-Control-Allow-Credentials", "")

            if acao == "*":
                # A bare `Access-Control-Allow-Origin: *` WITHOUT
                # `Access-Control-Allow-Credentials: true` is NOT a
                # vulnerability -- it's the intended, low-risk pattern for a
                # public read-only API, and browsers forbid sending
                # credentials to a wildcard origin. Marking it vulnerable here
                # was the single largest source of false "confirmed" findings
                # in the Juice Shop run (58 of 60 confirmations traced to this
                # check firing on secure and vulnerable endpoints alike). The
                # bare case is reported as informational only so it never flips
                # the finding's `confirmed` flag. Wildcard WITH credentials is no
                # different for an attacker (RV-D2 V3): browsers fail the CORS
                # check for a credentialed request answered with `*`, so it is a
                # misconfiguration, reported informational too.
                if acac.lower() == "true":
                    return CorsTestResult(
                        test_name="Wildcard Origin + Credentials",
                        passed=False,
                        severity="info",
                        detail=_WILDCARD_CREDENTIALS_DETAIL,
                        evidence="Access-Control-Allow-Origin: *, Access-Control-Allow-Credentials: true",
                        vulnerable=False,
                    )
                return CorsTestResult(
                    test_name="Wildcard Origin",
                    passed=True,
                    severity="info",
                    detail="Server returns Access-Control-Allow-Origin: * without Access-Control-Allow-Credentials -- the intended, low-risk pattern for a public read-only API. Informational, not exploitable on its own.",
                    evidence="Response header: Access-Control-Allow-Origin: * (no Allow-Credentials)",
                    vulnerable=False,
                )

            # Check if our origin is reflected. RV-R R2 (owner decision
            # 2026-10-21): it confirms with or without Allow-Credentials, but the
            # wording says which: without it the browser sends no cookies, so a
            # cross-origin page reads only what an anonymous visitor could.
            if acao.lower() == test_origin.lower():
                grant = f"Origin: {test_origin} -> Access-Control-Allow-Origin: {acao}"
                if acac.strip().lower() == "true":
                    detail = _REFLECTION_CREDENTIALED_DETAIL
                    evidence = f"{grant}, Access-Control-Allow-Credentials: {acac}"
                else:
                    detail = _REFLECTION_UNCREDENTIALED_DETAIL
                    evidence = (f"{grant}, no Access-Control-Allow-Credentials: true (a cross-origin "
                                f"read is without the user's cookies)")
                return CorsTestResult(
                    test_name="Origin Reflection",
                    passed=False,
                    severity="medium",
                    detail=detail,
                    evidence=evidence,
                    vulnerable=True,
                    artifact_id=artifact_id_of(response),
                )
        
        return CorsTestResult(
            test_name="Wildcard Origin",
            passed=True,
            severity="low",
            detail="Server does not use wildcard origin",
            evidence="",
            vulnerable=False,
        )
    
    async def _test_null_origin(self, base_url: str, exchange: HttpExchange) -> CorsTestResult:
        """Test if server allows null origin."""
        headers = {
            "Origin": "null",
        }
        
        for method in ["GET"]:  # CORS reflection is method-independent; never replay a captured mutating method
            response = await self._send_request(
                exchange.url,
                method=method,
                headers=headers,
            )
            
            if response is None:
                continue
            
            acao = response.headers.get("Access-Control-Allow-Origin", "")
            
            if acao.lower() == "null":
                return CorsTestResult(
                    test_name="Null Origin",
                    passed=False,
                    severity="high",
                    detail="Server allows null origin (can be exploited from sandboxed iframes)",
                    evidence=f"Origin: null -> Access-Control-Allow-Origin: {acao}",
                    vulnerable=True,
                    artifact_id=artifact_id_of(response),
                )
        
        return CorsTestResult(
            test_name="Null Origin",
            passed=True,
            severity="low",
            detail="Server does not allow null origin",
            evidence="",
            vulnerable=False,
        )
    
    async def _test_credentials_wildcard(self, base_url: str, exchange: HttpExchange) -> CorsTestResult:
        """Test if server allows credentials with wildcard origin."""
        # A spec violation that browsers refuse for credentialed requests, so it
        # is reported as an informational misconfiguration (RV-D2 V3).
        test_origin = _PROBE_ORIGIN
        
        headers = {
            "Origin": test_origin,
        }
        
        for method in ["GET"]:  # CORS reflection is method-independent; never replay a captured mutating method
            response = await self._send_request(
                exchange.url,
                method=method,
                headers=headers,
            )
            
            if response is None:
                continue
            
            acao = response.headers.get("Access-Control-Allow-Origin", "")
            acac = response.headers.get("Access-Control-Allow-Credentials", "")
            
            # Check for the dangerous combination
            if acao == "*" and acac.lower() == "true":
                return CorsTestResult(
                    test_name="Credentials + Wildcard",
                    passed=False,
                    severity="info",
                    detail=_WILDCARD_CREDENTIALS_DETAIL,
                    evidence=f"Access-Control-Allow-Origin: {acao}, Access-Control-Allow-Credentials: {acac}",
                    vulnerable=False,
                )
        
        return CorsTestResult(
            test_name="Credentials + Wildcard",
            passed=True,
            severity="low",
            detail="Server does not allow credentials with wildcard",
            evidence="",
            vulnerable=False,
        )
    
    async def _test_preflight_bypass(self, base_url: str, exchange: HttpExchange) -> CorsTestResult:
        """Test if preflight can be bypassed."""
        # Whether the server hands back per-origin CORS headers on a plain
        # ("simple") request that browsers never preflight is method-INDEPENDENT
        # -- it depends on the Origin, not the verb -- so we probe with GET and
        # never send a mutating method (a POST here was an ungated state-changing
        # request to the target; see W-1). The OPTIONS preflight below is also
        # non-mutating.
        test_origin = _PROBE_ORIGIN
        headers = {
            "Origin": test_origin,
        }

        # Simple GET carrying the attacker Origin -- browsers do not preflight it.
        response = await self._send_request(
            exchange.url,
            method="GET",
            headers=headers,
        )
        
        if response is None:
            return CorsTestResult(
                test_name="Preflight Bypass",
                passed=True,
                severity="low",
                detail="Could not test preflight bypass",
                evidence="",
                vulnerable=False,
            )
        
        # Check if CORS headers are present without preflight
        acao = response.headers.get("Access-Control-Allow-Origin", "")

        if acao and acao != "*" and acao.lower() != test_origin.lower():
            # R09: one fixed allowed origin that is NOT the probe origin is the
            # secure allow-list pattern -- the browser refuses the attacker origin
            # whatever Allow-Credentials says. It is not a bypass.
            return CorsTestResult(
                test_name="Preflight Bypass",
                passed=True,
                severity="info",
                detail=f"Server allows a fixed origin ({acao}) that is not the probe origin; "
                       f"the browser refuses {test_origin}",
                evidence=f"Simple GET with attacker Origin returned Access-Control-Allow-Origin: {acao}",
                vulnerable=False,
            )
        
        # Test actual preflight
        preflight_response = await self._send_request(
            exchange.url,
            method="OPTIONS",
            headers={
                "Origin": test_origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type",
            },
        )
        
        if preflight_response is None:
            return CorsTestResult(
                test_name="Preflight Bypass",
                passed=True,
                severity="low",
                detail="Could not test preflight",
                evidence="",
                vulnerable=False,
            )
        
        # Check if preflight response differs from actual response
        preflight_acao = preflight_response.headers.get("Access-Control-Allow-Origin", "")
        if acao and preflight_acao and acao != preflight_acao:
            return CorsTestResult(
                test_name="Preflight Inconsistency",
                passed=False,
                severity="medium",
                detail="Preflight and actual response have different CORS headers",
                evidence=f"Preflight: {preflight_acao}, Actual: {acao}",
                vulnerable=True,
            )
        
        return CorsTestResult(
            test_name="Preflight Bypass",
            passed=True,
            severity="low",
            detail="Preflight handling appears correct",
            evidence="",
            vulnerable=False,
        )
    
    async def _test_vary_origin(self, base_url: str, exchange: HttpExchange) -> CorsTestResult:
        """Test if Vary: Origin header is present."""
        test_origin = _PROBE_ORIGIN
        headers = {
            "Origin": test_origin,
        }
        
        response = await self._send_request(
            exchange.url,
            headers=headers,
        )
        
        if response is None:
            return CorsTestResult(
                test_name="Vary Origin",
                passed=True,
                severity="low",
                detail="Could not test Vary header",
                evidence="",
                vulnerable=False,
            )
        
        vary = response.headers.get("Vary", "").lower()
        acao = response.headers.get("Access-Control-Allow-Origin", "")
        reflects_origin = acao.lower() == test_origin.lower()

        if "origin" not in vary:
            # A missing `Vary: Origin` is ONLY a real cache-poisoning risk
            # when the server REFLECTS the request Origin into
            # Access-Control-Allow-Origin (a per-origin/dynamic value a
            # shared cache could then serve to the wrong origin). With a
            # static `*` ACAO -- or no ACAO at all -- there is nothing
            # origin-specific to cache, so a missing Vary: Origin is
            # harmless. Flagging it unconditionally was the SECOND driver of
            # the Juice Shop CORS false-confirmation storm (after
            # _test_wildcard_origin), independently keeping the finding
            # confirmed via validate()'s any(t.vulnerable) OR even after the
            # wildcard case was downgraded. Only the reflected case is
            # vulnerable; otherwise this is informational.
            if reflects_origin:
                return CorsTestResult(
                    test_name="Vary Origin",
                    passed=False,
                    severity="medium",
                    detail="Reflected Origin without Vary: Origin (a shared cache may serve one origin's CORS response to another)",
                    evidence=f"Access-Control-Allow-Origin: {acao} (reflected), Vary: {vary or '(absent)'}",
                    vulnerable=True,
                )
            return CorsTestResult(
                test_name="Vary Origin",
                passed=True,
                severity="info",
                detail="Missing Vary: Origin, but Access-Control-Allow-Origin is not origin-reflected (static/wildcard/absent) -- no origin-specific response to cache-poison. Informational.",
                evidence=f"Access-Control-Allow-Origin: {acao or '(absent)'}, Vary: {vary or '(absent)'}",
                vulnerable=False,
            )

        return CorsTestResult(
            test_name="Vary Origin",
            passed=True,
            severity="low",
            detail="Vary: Origin header is present",
            evidence=f"Vary: {vary}",
            vulnerable=False,
        )
    
    async def _test_allow_headers_wildcard(self, base_url: str, exchange: HttpExchange) -> CorsTestResult:
        """Test if Access-Control-Allow-Headers: * is present."""
        test_origin = _PROBE_ORIGIN
        headers = {
            "Origin": test_origin,
        }
        
        response = await self._send_request(
            exchange.url,
            headers=headers,
        )
        
        if response is None:
            return CorsTestResult(
                test_name="Allow-Headers Wildcard",
                passed=True,
                severity="low",
                detail="Could not test Allow-Headers",
                evidence="",
                vulnerable=False,
            )
        
        acah = response.headers.get("Access-Control-Allow-Headers", "")
        
        if acah == "*":
            return CorsTestResult(
                test_name="Allow-Headers Wildcard",
                passed=False,
                severity="medium",
                detail="Access-Control-Allow-Headers: * allows any header (can bypass header-based security)",
                evidence=f"Access-Control-Allow-Headers: {acah}",
                vulnerable=True,
            )
        
        return CorsTestResult(
            test_name="Allow-Headers Wildcard",
            passed=True,
            severity="low",
            detail="Allow-Headers is not wildcard",
            evidence=f"Access-Control-Allow-Headers: {acah}",
            vulnerable=False,
        )
    
    async def _test_expose_headers(self, base_url: str, exchange: HttpExchange) -> CorsTestResult:
        """Test if sensitive headers are exposed."""
        test_origin = _PROBE_ORIGIN
        headers = {
            "Origin": test_origin,
        }
        
        response = await self._send_request(
            exchange.url,
            headers=headers,
        )
        
        if response is None:
            return CorsTestResult(
                test_name="Expose Headers",
                passed=True,
                severity="low",
                detail="Could not test Expose-Headers",
                evidence="",
                vulnerable=False,
            )
        
        aceh = response.headers.get("Access-Control-Expose-Headers", "").lower()
        
        sensitive_headers = ["authorization", "cookie", "set-cookie", "proxy-authorization"]
        
        for sh in sensitive_headers:
            if sh in aceh:
                return CorsTestResult(
                    test_name="Expose Headers",
                    passed=False,
                    severity="high",
                    detail=f"Sensitive header '{sh}' exposed via Access-Control-Expose-Headers",
                    evidence=f"Access-Control-Expose-Headers: {aceh}",
                    vulnerable=True,
                )
        
        if aceh == "*":
            return CorsTestResult(
                test_name="Expose Headers",
                passed=False,
                severity="medium",
                detail="Access-Control-Expose-Headers: * (exposes all headers)",
                evidence=f"Access-Control-Expose-Headers: {aceh}",
                vulnerable=True,
            )
        
        return CorsTestResult(
            test_name="Expose Headers",
            passed=True,
            severity="low",
            detail="No sensitive headers exposed",
            evidence=f"Access-Control-Expose-Headers: {aceh}",
            vulnerable=False,
        )
    
    async def _test_max_age(self, base_url: str, exchange: HttpExchange) -> CorsTestResult:
        """Test if Access-Control-Max-Age is too high."""
        test_origin = _PROBE_ORIGIN
        headers = {
            "Origin": test_origin,
        }
        
        response = await self._send_request(
            exchange.url,
            headers=headers,
        )
        
        if response is None:
            return CorsTestResult(
                test_name="Max Age",
                passed=True,
                severity="low",
                detail="Could not test Max-Age",
                evidence="",
                vulnerable=False,
            )
        
        acma = response.headers.get("Access-Control-Max-Age", "")
        
        if acma:
            try:
                max_age = int(acma)
                # More than 1 hour (3600 seconds) is suspicious
                if max_age > 3600:
                    return CorsTestResult(
                        test_name="Max Age",
                        passed=False,
                        severity="low",
                        detail=f"Access-Control-Max-Age is very high ({max_age}s), allows preflight cache poisoning",
                        evidence=f"Access-Control-Max-Age: {acma}",
                        vulnerable=True,
                    )
            except ValueError:
                pass
        
        return CorsTestResult(
            test_name="Max Age",
            passed=True,
            severity="low",
            detail="Max-Age is reasonable",
            evidence=f"Access-Control-Max-Age: {acma}",
            vulnerable=False,
        )
    
    def _build_evidence(self, tests: list[CorsTestResult]) -> str:
        """Build evidence string from test results."""
        vulnerable = [t for t in tests if t.vulnerable]
        if not vulnerable:
            informational = [f"{t.test_name}: {t.detail} (info)" for t in tests if not t.passed]
            if informational:
                return " | ".join(["No exploitable CORS vulnerability detected; informational, "
                                   "unconfirmed:", *informational])
            return "No CORS vulnerabilities detected"
        
        parts = []
        for t in vulnerable:
            parts.append(f"{t.test_name}: {t.detail} ({t.severity})")
        return " | ".join(parts)
    
    def _build_raw_output(self, tests: list[CorsTestResult]) -> str:
        """Build raw output from test results."""
        import json
        return json.dumps([t.to_dict() for t in tests], indent=2)
