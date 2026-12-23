"""
Verbose Error / Stack Trace / Debug Info Validator

Passive validator: scans captured response bodies for stack traces, debug
information, internal path disclosure, and framework debug pages. No network
traffic -- pure pattern matching on the already-captured exchange.

Findings from this validator are informational (info-disclosure) but can
feed re-discovery: a stack trace often reveals internal file paths and
framework versions; a debug page may list routes or configuration.
"""
from __future__ import annotations

import logging
import re
from typing import TYPE_CHECKING, Any

from harness.error_disclosure import scan_exchange

from .base import Validator, ValidationResult
from . import effects as fx

if TYPE_CHECKING:
    from harness.models import Finding, HttpExchange

log = logging.getLogger("harness.validators.verbose_error")

class VerboseErrorValidator(Validator):
    """Passive validator: detects verbose errors, stack traces, and debug info
    in captured HTTP responses."""

    name = "verbose_error_validator"
    header_audit = True
    finding_classes = {
        "verbose_error", "stack_trace", "debug_info", "information_disclosure",
        "error_disclosure", "debug_mode",
    }
    active = False  # pure passive -- no network requests
    effects = frozenset({fx.SENDS_NOTHING})

    def get_name(self) -> str:
        return "verbose_error_validator"

    def get_capability(self) -> str:
        return "verbose_error_detection"

    def get_execution_plane(self) -> str:
        return "local_analysis"

    def plan(self, finding: "Finding", exchange: "HttpExchange") -> Any:
        from harness.models import TestPlan
        from harness.categories import canonicalize
        import hashlib
        import json

        exchange_hash = hashlib.sha256(
            json.dumps(exchange.model_dump(), sort_keys=True).encode()
        ).hexdigest()[:16]
        plan_id = f"verbose_error_{finding.vulnerability_class}_{exchange_hash}"

        return TestPlan(
            id=plan_id,
            capability=self.get_capability(),
            finding_class=finding.vulnerability_class,
            category=canonicalize(finding.vulnerability_class),
            source_exchange_url=exchange.url,
            execution_plane=self.get_execution_plane(),
            rationale="Verbose error / stack trace / debug info detection",
            success_signals=["Confirm verbose error or debug information exposure"],
            source_exchange_hash=exchange_hash,
        )

    async def validate(self, finding: "Finding", exchange: "HttpExchange") -> ValidationResult:
        return judge_scan(scan_exchange(exchange), finding.vulnerability_class,
                          claims_verbose_error(finding), self.get_name())


def judge_scan(matches: list[tuple[str, str, str]], finding_class: str, claims_error: bool,
               validator: str = "verbose_error_validator") -> ValidationResult:
    """The verdict on one scanned response (pure; The Burp plane's
    info_disclosure_scan posts the response, this judges it)."""
    if not matches and not claims_error:
        # A broad "Information Disclosure" claim (r5: /api/SecurityQuestions/
        # serving data) is about WHAT the response exposes, which a stack-trace
        # detector cannot judge. Finding no trace is no applicable leg, not a
        # controlled negative (not_confirmed would refute the claim).
        return ValidationResult(
            validator=validator,
            status="skipped",
            finding_class=finding_class,
            confidence=0.0,
            summary=("no_applicable_leg: the verbose-error detector tests stack traces "
                     "and debug output only; this disclosure claim is about the data "
                     "the response serves and was not tested"),
            evidence="",
            raw_output="",
        )
    if not matches:
        return ValidationResult(
            validator=validator,
            status="not_confirmed",
            finding_class=finding_class,
            confidence=0.1,
            summary="No verbose error patterns detected in response",
            evidence="",
            raw_output="",
        )
    evidence_parts = [f"{name}: {snippet[:200]}" for name, _, snippet in matches]
    return ValidationResult(
        validator=validator,
        status="confirmed",
        finding_class=finding_class,
        confidence=0.95,
        summary=f"Verbose error/debug info confirmed: {len(matches)} pattern(s) matched",
        evidence=" | ".join(evidence_parts),
        raw_output="\n".join(evidence_parts),
    )


_ERROR_CLAIM = re.compile(r"\b(?:verbose|error|stack|trace|debug|exception|crash)", re.I)


def claims_verbose_error(finding: "Finding") -> bool:
    """Whether the finding's own claim is the one this detector tests: a verbose
    error, stack trace or debug output (in its class or summary)."""
    return claims_verbose_error_text(finding.vulnerability_class or "", getattr(finding, "summary", "") or "")


def claims_verbose_error_text(*texts: str) -> bool:
    """claims_verbose_error over plain text (a stored plan's finding class)."""
    return bool(_ERROR_CLAIM.search(" ".join(texts)))


def findings_from_exchange(exchange: "HttpExchange") -> list:
    """Produce Finding objects for any verbose-error patterns in the exchange.
    Called from the orchestrator's deterministic-detector pass."""
    from harness.evidence import confirm_finding
    from harness.models import Finding

    matches = scan_exchange(exchange)
    if not matches:
        return []

    worst_severity = "low"
    for _, sev, _ in matches:
        if sev == "high":
            worst_severity = "high"
        elif sev == "medium" and worst_severity != "high":
            worst_severity = "medium"

    evidence_parts = [f"{name}: {snippet[:150]}" for name, _, snippet in matches]
    finding = Finding(
        vulnerability_class="verbose_error_disclosure",
        severity=worst_severity,
        confidence=0.9,
        summary=f"Verbose error/debug info: {', '.join(name for name, _, _ in matches)}",
        evidence="; ".join(evidence_parts),
        suggested_test="Review the error response for leaked secrets, internal paths, or debug endpoints",
        basis="derived",
        confirmation_method="verbose_error_validator",
    )
    confirm_finding(finding, leg="verbose_error_validator")
    return [finding]


def extract_disclosed_paths(exchange: "HttpExchange") -> list[str]:
    """Extract internal paths, routes, and endpoints mentioned in error
    responses. Useful for feeding back into discovery."""
    body = getattr(exchange, "response_body", "") or ""
    if not body:
        return []

    paths: list[str] = []
    # URL-like paths in stack traces / debug output
    for m in re.finditer(r'(?:GET|POST|PUT|DELETE|PATCH)\s+(/[a-zA-Z0-9_/\-{}.<>]+)', body):
        paths.append(m.group(1))
    # Route definitions
    for m in re.finditer(r'["\'](/(?:api|web|app|admin|v\d+)/[a-zA-Z0-9_/\-{}.<>]+)["\']', body):
        paths.append(m.group(1))
    # Flask/Django route patterns
    for m in re.finditer(r'@\w+\.route\(["\'](/[^"\']+)["\']', body):
        paths.append(m.group(1))
    # Deduplicate
    return sorted(set(paths))
