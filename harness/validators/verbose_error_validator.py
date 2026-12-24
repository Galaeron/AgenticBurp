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

from harness.error_disclosure import scan_exchange, scan_proof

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
        return judge_scan(exchange, finding.vulnerability_class,
                          getattr(finding, "summary", "") or "", self.get_name())


def judge_scan(exchange: "HttpExchange", finding_class: str, summary: str = "",
               validator: str = "verbose_error_validator") -> ValidationResult:
    """The verdict on one scanned response (pure; The Burp plane's
    info_disclosure_scan posts the response, this judges it).

    Only proof (error_disclosure.scan_proof) confirms, and only a claim it is about.
    A hint decides nothing: it neither confirms the claim nor refutes it."""
    proof = scan_proof(exchange)
    about = [match for match in proof if _answers_claim(match, finding_class, summary)]
    if about:
        evidence_parts = [f"{name}: {snippet[:200]}" for name, _, snippet in about]
        return ValidationResult(
            validator=validator,
            status="confirmed",
            finding_class=finding_class,
            confidence=0.95,
            summary=f"Verbose error/debug info confirmed: {len(about)} pattern(s) matched",
            evidence=" | ".join(evidence_parts),
            raw_output="\n".join(evidence_parts),
        )
    hints = scan_exchange(exchange)
    if not claims_verbose_error_text(finding_class, summary):
        # A broad "Information Disclosure" claim (r5: /api/SecurityQuestions/
        # serving data) is about WHAT the response exposes, which a stack-trace
        # detector cannot judge. Finding no trace is no applicable leg, not a
        # controlled negative (not_confirmed would refute the claim).
        reason = ("no_applicable_leg: the verbose-error detector tests stack traces "
                  "and debug output only; this disclosure claim is about the data "
                  "the response serves and was not tested")
    elif proof:
        reason = ("no_applicable_leg: the response shows "
                  f"{', '.join(name for name, _, _ in proof)}, which is not what this claim is about")
    elif hints:
        reason = (f"undecided: only weak hints matched ({', '.join(name for name, _, _ in hints)}); "
                  "ordinary pages contain them too")
    else:
        return ValidationResult(
            validator=validator,
            status="not_confirmed",
            finding_class=finding_class,
            confidence=0.1,
            summary="No verbose error patterns detected in response",
            evidence="",
            raw_output="",
        )
    return ValidationResult(validator=validator, status="skipped", finding_class=finding_class,
                            confidence=0.0, summary=reason, evidence="", raw_output="")


_ERROR_CLAIM = re.compile(r"(?:\b|_)(?:verbose|error|stack|trace|debug|exception|crash)", re.I)
# In a summary's free text a bare "error" or "stack" may be about anything.
_ERROR_SUMMARY = re.compile(
    r"stack[\s_-]*trace|traceback|\bverbose\b|\bexceptions?\b|\bdebug|\bcrash|"
    r"\berrors?[\s_-]+(?:messages?|pages?|details?|output|text|responses?|disclos\w+)|"
    r"\b(?:sql|database|db|query|server|internal|unhandled|detailed|framework)\s+(?:\w+\s+)?errors?\b", re.I)
_TRACE_CLAIM = re.compile(r"stack[\s_-]*trace|traceback", re.I)
_DATABASE_CLAIM = re.compile(r"\b(?:sql|database|db|query)[\s_-]+(?:\w+\s+)?(?:error|exception)", re.I)
_DEBUG_MODE_CLAIM = re.compile(r"debug[\s_-]*(?:mode|page|toolbar|console)|debugger", re.I)
_DATABASE_TEXT = re.compile(r"sql|\bpg_|oracle|\bora-|odbc|jdbc", re.I)
# Labels that name no subject: with no summary of their own they claim any disclosure.
_BROAD_LABELS = frozenset({"information disclosure", "info disclosure", "information leak"})
_DEBUG_PROOF = frozenset({"flask_debug", "django_debug", "header_x-debug-token", "header_x-debug-token-link"})


def _label(text: str) -> str:
    return " ".join(re.sub(r"[\s_-]+", " ", text or "").lower().split())


def _answers_claim(match: tuple[str, str, str], finding_class: str, summary: str) -> bool:
    """Whether a proof is about this claim: a claim that names a stack trace, a
    database error or debug mode needs that kind; any other error claim takes all."""
    if not claims_verbose_error_text(finding_class, summary):
        return _label(finding_class) in _BROAD_LABELS and _label(summary) in ("", _label(finding_class))
    name, _, snippet = match
    text = f"{finding_class} {summary}"
    wanted = []
    if _TRACE_CLAIM.search(text):
        wanted.append(name != "sql_error_detail")
    if _DATABASE_CLAIM.search(text):
        wanted.append(name == "sql_error_detail" or bool(_DATABASE_TEXT.search(snippet)))
    if _DEBUG_MODE_CLAIM.search(text):
        wanted.append(name in _DEBUG_PROOF)
    return any(wanted) if wanted else True


def claims_verbose_error_text(finding_class: str, summary: str = "") -> bool:
    """Whether the claim is the one this detector tests: a verbose error, stack
    trace or debug output, in its class or its summary. A claim of another known
    class (SQL injection "seen in an error message") is that class's own check."""
    from harness.categories import canonicalize
    if canonicalize(finding_class) not in (None, "info_disclosure", "misconfig"):
        return False
    return bool(_ERROR_CLAIM.search(finding_class or "") or _ERROR_SUMMARY.search(summary or ""))


def findings_from_exchange(exchange: "HttpExchange") -> list:
    """The exchange's verbose-error finding, if any: confirmed on proof, else one
    unconfirmed low-severity observation naming the weak hints. Called from the
    orchestrator's deterministic-detector pass."""
    from harness.evidence import confirm_finding
    from harness.models import Finding

    proof, hints = scan_proof(exchange), scan_exchange(exchange)
    if not proof and not hints:
        return []
    shown = proof or hints
    names = ", ".join(name for name, _, _ in shown)
    evidence_parts = [f"{name}: {snippet[:150]}" for name, _, snippet in shown]
    if not proof:
        return [Finding(
            vulnerability_class="verbose_error_disclosure",
            severity="low",
            confidence=0.3,
            summary=f"Possible error or debug detail, not confirmed: {names}",
            evidence="; ".join(evidence_parts),
            suggested_test="Check whether this is application output or ordinary page content",
            basis="derived",
        )]
    proven = {name for name, _, _ in proof}
    others = [name for name, _, _ in hints if name not in proven]
    if others:
        evidence_parts.append(f"also seen, not confirmed: {', '.join(others)}")
    finding = Finding(
        vulnerability_class="verbose_error_disclosure",
        severity=max((sev for _, sev, _ in proof), key=("low", "medium", "high").index),
        confidence=0.9,
        summary=f"Verbose error/debug info: {names}",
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
