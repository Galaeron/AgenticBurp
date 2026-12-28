"""
HTTP Header Injection (CRLF) Validator

Active validator: identifies request parameters whose values are
reflected into response headers (from the captured exchange), then
resends the request with a CRLF-plus-marker-header payload in each
candidate parameter and checks whether the injected header actually
appears in the raw response.

This validator cannot confirm the email/SMTP-header variant of the
vulnerability (it has no visibility into what happens after a form
submission reaches a mail-sending backend) -- it only handles the
HTTP-response-header case, and says so explicitly when it can't apply.
"""

from __future__ import annotations
import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qsl, quote, urlparse, urlunparse

import httpx

from .base import Validator, ValidationResult
from . import effects as fx
from .injection_targets import QUERY, coverage_note, select_targets
from .probe_refusal import turned_away

if TYPE_CHECKING:
    from harness.models import Finding, HttpExchange

log = logging.getLogger("harness.validators.header_injection")

_MARKER_HEADER = "X-Harness-Crlf-Probe"
_MARKER_VALUE = "injected"
_MAX_PARAMS = 5  # bounded, same discipline as the other new validators


@dataclass
class HeaderInjectionTestResult:
    test_name: str
    passed: bool
    severity: str
    detail: str
    evidence: str
    vulnerable: bool = False
    checked: bool = True
    # Why the probe did not reach the page: "blocked" (refused by scope,
    # gate or budget), "error" (transport failure) or "turned_away"; empty otherwise.
    unsent: str = ""

    def to_dict(self) -> dict:
        return {
            "test": self.test_name, "passed": self.passed, "severity": self.severity,
            "detail": self.detail, "evidence": self.evidence,
            "vulnerable": self.vulnerable, "checked": self.checked, "unsent": self.unsent,
        }


class HeaderInjectionValidator(Validator):
    """Validator for HTTP response header (CRLF) injection."""

    name = "header_injection_validator"
    polling_excluded = True
    finding_classes = {"header_injection", "header injection", "crlf injection", "crlf_injection",
                        "response splitting", "smtp header injection", "email header injection"}
    active = True
    effects = frozenset({fx.READS})
    resend_after_park = True   # VG-9: read-only (effects within reads/uses_credentials)

    def __init__(self, timeout: float = 10.0, max_redirects: int = 0,
                 run_context=None, allowed_hosts: list[str] | None = None):
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.run_context = run_context
        self.allowed_hosts = allowed_hosts or []  # safety item #12: scope lock
        self.user_agent = (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        )

    def get_name(self) -> str:
        return "header_injection_validator"

    def get_capability(self) -> str:
        return "header_injection_validation"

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
        plan_id = f"header_inj_test_{finding.vulnerability_class}_{exchange_hash}"

        return TestPlan(
            id=plan_id,
            capability=self.get_capability(),
            finding_class=finding.vulnerability_class,
            category=canonicalize(finding.vulnerability_class),
            source_exchange_url=exchange.url,
            execution_plane=self.get_execution_plane(),
            rationale=f"Header injection validation for {finding.vulnerability_class}",
            success_signals=["Confirm CRLF injection into a response header via a query parameter"],
            source_exchange_hash=exchange_hash,
        )

    async def validate(self, finding: Finding, exchange: HttpExchange) -> Any:
        from harness import scope_lock
        if not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            return ValidationResult(
                validator=self.get_name(), status="skipped",
                finding_class=finding.vulnerability_class,
                summary=scope_lock.out_of_scope_reason(exchange.url, self.allowed_hosts))
        tests: list[HeaderInjectionTestResult] = []
        try:
            if "smtp" in finding.vulnerability_class.lower() or "email" in finding.vulnerability_class.lower():
                return ValidationResult(
                    validator=self.get_name(), status="skipped",
                    finding_class=finding.vulnerability_class, confidence=0.0,
                    summary="This validator can only test HTTP response header injection via a live "
                            "request/response cycle -- it has no visibility into an email-sending backend "
                            "to confirm SMTP header injection. Manual confirmation needed (send the probe "
                            "value and check the actual outbound email headers).",
                    evidence="", raw_output="[]",
                )

            candidates = self._extract_query_params(exchange)
            if not candidates:
                return ValidationResult(
                    validator=self.get_name(), status="skipped",
                    finding_class=finding.vulnerability_class, confidence=0.0,
                    summary="No query parameters in this exchange to probe for header injection",
                    evidence="", raw_output="[]",
                )

            targets, coverage = select_targets(finding, [(QUERY, p) for p in candidates], _MAX_PARAMS)
            if not targets:
                return ValidationResult(
                    validator=self.get_name(), status="skipped",
                    finding_class=finding.vulnerability_class, confidence=0.0, control_outcome=coverage,
                    summary=f"The parameter {finding.parameter_name!r} is not in the query string, the only "
                            "place this check injects into; it was not tested")
            for _location, param in targets:
                tests.append(await self._probe_param(exchange, param))

            vulnerable_tests = [t for t in tests if t.vulnerable]
            vulnerable = bool(vulnerable_tests)
            # A probe that never reached the target is not a negative.
            unsent = [t for t in tests if t.unsent]
            if unsent and not vulnerable:
                answered = len(tests) - len(unsent)
                refused = any(t.unsent == "blocked" for t in unsent)
                why = "; ".join(t.detail for t in unsent[:4])
                return ValidationResult(
                    validator=self.get_name(),
                    status="blocked" if refused and not answered else "inconclusive",
                    finding_class=finding.vulnerability_class, confidence=0.0,
                    summary=f"Header-injection check incomplete: {len(unsent)} of {len(tests)} "
                            f"probe(s) did not reach the page ({why}); not a negative result",
                    evidence=f"{answered} answered probe(s) showed no injected header, but a probe "
                             f"that never reached the page cannot show one.",
                    raw_output=self._build_raw_output(tests),
                )
            summary_parts = []
            if vulnerable_tests:
                summary_parts.append(f"Header injection CONFIRMED via {len(vulnerable_tests)} parameter(s)")
                for t in vulnerable_tests:
                    summary_parts.append(f"  - {t.test_name}: {t.detail}")
            else:
                summary_parts.append(f"Probed {len(targets)} parameter(s), no CRLF injection into response headers confirmed" + coverage_note(coverage, finding))

            return ValidationResult(
                validator=self.get_name(),
                status="confirmed" if vulnerable else "not_confirmed",
                finding_class=finding.vulnerability_class,
                confidence=0.9 if vulnerable else 0.2,
                summary=" ".join(summary_parts),
                evidence=self._build_evidence(tests),
                raw_output=self._build_raw_output(tests),
                control_outcome="" if vulnerable else coverage,
                # Measured impact (confirmed only): parameters injected of parameters answered.
                impact_hits=len(vulnerable_tests) if vulnerable else 0,
                impact_trials=len(tests) - len(unsent) if vulnerable else 0,
                impact_unit="query parameters injected a response header" if vulnerable else "",
            )
        except Exception as e:  # boundary: error outcome recorded
            log.error(f"Header injection validation error: {e}")
            return ValidationResult(
                validator=self.get_name(), status="error",
                finding_class=finding.vulnerability_class, confidence=0.0,
                summary=f"Header injection validation failed: {e}", evidence="", raw_output=str(e),
            )

    def _extract_query_params(self, exchange: HttpExchange) -> list[str]:
        return list(dict.fromkeys(k for k, _v in parse_qsl(urlparse(exchange.url).query, keep_blank_values=True)))

    async def _probe_param(self, exchange: HttpExchange, param: str) -> HeaderInjectionTestResult:
        parsed = urlparse(exchange.url)
        # The payload's CR LF goes out as the literal %0d%0a, so the query is built here; every
        # other parameter keeps its captured value.
        injected = f"%0d%0a{_MARKER_HEADER}:%20{_MARKER_VALUE}"
        probe_url = urlunparse(parsed._replace(query="&".join(
            f"{quote(k, safe='')}={quote(v, safe='')}{injected if k == param else ''}"
            for k, v in parse_qsl(parsed.query, keep_blank_values=True))))

        try:
            # Only through the run (Validator's no-run guard), as the captured identity.
            from harness.run_context import TypedRequest
            from .transport import bind_session
            headers = {"User-Agent": self.user_agent,
                       **{k: v for k, v in (exchange.request_headers or {}).items()
                          if k.lower() not in ("host", "content-length", "content-type", "if-none-match",
                                               "if-modified-since", "range")}}
            session_ref, headers = bind_session(self.run_context, headers)
            outcome = await self.run_context.executor().execute(
                TypedRequest("GET", probe_url, headers=headers), session_ref=session_ref,
                capability=self.get_name(), max_redirects=self.max_redirects)
            if not outcome.ok:
                if outcome.outcome == "error":
                    failure = (getattr(outcome.artifact, "transport_outcome", "")
                               .partition(":")[2] or outcome.error or "transport error")
                    return self._unsent(param, "error", failure)
                return self._unsent(param, "blocked", f"refused ({outcome.outcome}"
                                    + (f": {outcome.error})" if outcome.error else ")"))
        except Exception as e:  # boundary: error outcome recorded
            log.debug(f"Header injection probe failed for param {param}: {e}")
            return self._unsent(param, "error", e.__class__.__name__)

        judged = judge_header_probe(param, _MARKER_HEADER, _MARKER_VALUE,
                                    header_value(exchange.response_headers, _MARKER_HEADER) is not None,
                                    header_value(outcome.headers, _MARKER_HEADER),
                                    f"Status: {outcome.status}")
        away = turned_away(outcome.status, outcome.headers, exchange.response_status, exchange.url)
        if away and not judged.vulnerable:
            return self._unsent(param, "turned_away", f"turned away ({away})")
        return judged

    def _unsent(self, param: str, kind: str, why: str) -> HeaderInjectionTestResult:
        """A probe that got no response, or was turned away before the page: unchecked, never a pass."""
        return HeaderInjectionTestResult(f"Probe: {param}", False, "low",
                                          f"probe of {param!r}: {why}", "", checked=False,
                                          vulnerable=False, unsent=kind)

    def _build_evidence(self, tests: list[HeaderInjectionTestResult]) -> str:
        vulnerable = [t for t in tests if t.vulnerable]
        if not vulnerable:
            return "No header injection confirmed"
        return " | ".join(f"{t.test_name}: {t.detail} ({t.severity})" for t in vulnerable)

    def _build_raw_output(self, tests: list[HeaderInjectionTestResult]) -> str:
        import json
        return json.dumps([t.to_dict() for t in tests], indent=2)


# The pure judge below is also the Burp plane's header_injection_validation
# judge (harness/plane_observations.py); the rules marked "ported" come from its
# deleted HeaderInjectionLogic.

def header_value(headers, name: str) -> str | None:
    """A response header's value by case-insensitive name, or None."""
    for k, v in (headers or {}).items():
        if k.lower() == name.lower():
            return v
    return None


def judge_header_probe(param: str, marker_name: str, marker_value: str, baseline_has_marker: bool,
                       response_marker_value: str | None, detail: str = "") -> HeaderInjectionTestResult:
    """The verdict of one CRLF probe (pure). Ported: a marker header the
    unmodified response already carried proves nothing (unchecked), and the
    injected value is compared trimmed."""
    if baseline_has_marker:
        return HeaderInjectionTestResult(
            f"Probe: {param}", False, "low",
            f"the unmodified response already carries a {marker_name} header; it cannot mark an injection",
            "", checked=False)
    if response_marker_value is not None and response_marker_value.strip() == marker_value:
        return HeaderInjectionTestResult(
            f"Probe: {param}", False, "high",
            f"CRLF injection confirmed -- injected header {marker_name} appeared in the raw "
            f"response after being smuggled through the '{param}' parameter",
            f"Response contained header {marker_name}: {marker_value}", vulnerable=True,
        )
    return HeaderInjectionTestResult(
        f"Probe: {param}", True, "low",
        f"'{param}' does not appear to allow CRLF injection into response headers",
        detail, vulnerable=False,
    )
