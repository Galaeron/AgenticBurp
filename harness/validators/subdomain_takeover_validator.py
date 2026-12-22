"""
Subdomain Takeover Validator

Active validator: extracts candidate third-party-service hostnames
from the exchange (or uses the exchange's own hostname if it already
looks like one), fetches them, and compares the response against a
curated set of known "unclaimed resource" fingerprints published by
major cloud/SaaS providers.

This is a SUBSET of the fingerprint databases maintained by dedicated
tools (e.g. the community-maintained "can-i-take-over-xyz" list, which
tracks 100+ providers) -- this validator covers roughly a dozen of the
highest-prevalence ones rather than reimplementing the full list.
Absence of a match here is NOT proof the target is safe; it only means
none of these specific fingerprints matched.

This validator does not attempt to actually claim/register the
resource on the third-party provider -- that would have real
side effects on infrastructure this harness doesn't own, and stays
strictly an analyst-approved, out-of-band step.
"""

from __future__ import annotations
import logging
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

import httpx

from .base import Validator, ValidationResult
from .send_failures import SendFailures

if TYPE_CHECKING:
    from harness.models import Finding, HttpExchange

log = logging.getLogger("harness.validators.subdomain_takeover")

# (provider label, hostname suffix pattern, body fingerprint regex)
# Deliberately a small, high-confidence subset -- see module docstring.
_FINGERPRINTS: list[tuple[str, str, re.Pattern]] = [
    ("GitHub Pages", "github.io", re.compile(r"There isn't a GitHub Pages site here", re.IGNORECASE)),
    ("Amazon S3", "s3.amazonaws.com", re.compile(r"NoSuchBucket|The specified bucket does not exist", re.IGNORECASE)),
    ("Heroku", "herokuapp.com", re.compile(r"No such app|herokucdn\.com/error-pages/no-such-app", re.IGNORECASE)),
    ("Heroku (DNS)", "herokudns.com", re.compile(r"No such app|herokucdn\.com/error-pages/no-such-app", re.IGNORECASE)),
    ("Fastly", "fastly.net", re.compile(r"Fastly error: unknown domain|do not know of this page", re.IGNORECASE)),
    ("Bitbucket", "bitbucket.io", re.compile(r"Repository not found", re.IGNORECASE)),
    ("Surge.sh", "surge.sh", re.compile(r"project not found", re.IGNORECASE)),
    ("Shopify", "myshopify.com", re.compile(r"Sorry, this shop is currently unavailable", re.IGNORECASE)),
    ("Ghost(Pro)", "ghost.io", re.compile(r"The thing you were looking for is no longer here", re.IGNORECASE)),
    ("WP Engine", "wpengine.com", re.compile(r"The site you were looking for couldn't be found", re.IGNORECASE)),
    ("Webflow", "webflow.io", re.compile(r"The page you are looking for doesn't exist or has been moved", re.IGNORECASE)),
    ("Tilda", "tilda.ws", re.compile(r"Please renew your subscription", re.IGNORECASE)),
    ("Statuspage", "statuspage.io", re.compile(r"You are being <a href=\"https://www\.statuspage\.io\">redirected", re.IGNORECASE)),
]

# Third-party hostname suffixes worth flagging as "dangling reference"
# even without a body fingerprint match on THIS response, since the
# agent may have spotted them in a link rather than the response
# actually coming from that host.
_WATCHED_SUFFIXES = tuple(sorted({p[1] for p in _FINGERPRINTS}))


# Body-only leads (no provider suffix to bind them to a CNAME): an
# application's own not-found page can carry the same words.
_BODY_LEADS: list[tuple[str, re.Pattern]] = [
    ("Fastly", re.compile(r"do not know how to serve", re.IGNORECASE)),
    ("CloudFront/S3", re.compile(r"the request could not be satisfied", re.IGNORECASE)),
    ("Netlify/Vercel", re.compile(r"this domain is not configured", re.IGNORECASE)),
    ("Shopify", re.compile(r"backend not found", re.IGNORECASE)),
    ("Help Scout", re.compile(r"we could not find what you're looking for", re.IGNORECASE)),
    ("Zendesk/Tumblr", re.compile(r"unrecognized domain", re.IGNORECASE)),
    ("GitHub/Bitbucket", re.compile(r"repository not found", re.IGNORECASE)),
]


def judge_takeover(host: str, cname_chain: list[str] | None, status: int | None,
                   body: str) -> tuple[str, float, str, str]:
    """(status, confidence, summary, evidence) for one host from passive data:
    its CNAME chain (None = not resolved) and the captured answer. A provider
    fingerprint on a host that is, or CNAMEs to, that provider's suffix is the
    validator's confirmation rule; a fingerprint without that DNS binding, or a
    404 on a CNAME, is a lead; nothing else is evidence. Nothing is claimed."""
    host = (host or "").lower().rstrip(".")
    chain = [c.lower().rstrip(".") for c in (cname_chain or [])]
    names = [host, *chain]
    dns = "not resolved" if cname_chain is None else (" -> ".join(chain) or "no CNAME")
    evidence = f"host={host} cname={dns} status={status}"
    if status is None:
        return "inconclusive", 0.0, "No captured response to match against takeover fingerprints.", evidence
    text = body or ""
    for provider, suffix, pattern in _FINGERPRINTS:
        if pattern.search(text):
            bound = next((n for n in names if n.endswith(suffix)), None)
            if bound:
                return ("confirmed", 0.9,
                        f"{host} serves {provider}'s unclaimed-resource page and {bound} is at {provider} "
                        f"({suffix}): if the resource is unclaimed, whoever registers it controls the subdomain.",
                        f"{evidence} provider={provider}")
            return ("supported", 0.4,
                    f"The captured answer carries the {provider} unclaimed-resource fingerprint, but DNS does not "
                    f"place {host} at {provider} ({dns}): a lead to check by hand, not proof.",
                    f"{evidence} provider={provider}")
    for provider, pattern in _BODY_LEADS:
        if pattern.search(text):
            return ("supported", 0.4,
                    f"The captured answer carries a {provider} unclaimed-resource wording -- a takeover lead, not "
                    "proof: an application's own not-found page can use the same words.",
                    f"{evidence} provider={provider}")
    at_provider = next((n for n in chain if n.endswith(_WATCHED_SUFFIXES)), None)
    if status == 404 and at_provider:
        return ("supported", 0.5, f"{host} CNAMEs to {at_provider} and answers 404 with no known fingerprint: "
                                  "check whether that provider resource is unclaimed.", evidence)
    if not text.strip():
        return "rejected", 0.6, "No response body to match against subdomain-takeover fingerprints.", evidence
    if status == 404:
        return ("supported", 0.35, "The endpoint returns 404 with no known takeover fingerprint -- check whether "
                                   "this host's CNAME points at an unclaimed provider resource.", evidence)
    return "rejected", 0.7, "No dangling-service fingerprint matched in the captured response.", evidence


@dataclass
class TakeoverTestResult:
    test_name: str
    passed: bool
    severity: str
    detail: str
    evidence: str
    vulnerable: bool = False
    checked: bool = True
    failure: str = ""
    refused: bool = False

    def to_dict(self) -> dict:
        return {
            "test": self.test_name, "passed": self.passed, "severity": self.severity,
            "detail": self.detail, "evidence": self.evidence,
            "vulnerable": self.vulnerable, "checked": self.checked,
            "failure": self.failure, "refused": self.refused,
        }


class SubdomainTakeoverValidator(Validator):
    """
    Validator for subdomain takeover findings.

    Fetches candidate third-party hostnames referenced in the exchange
    (or the exchange's own URL, if it already targets one of the
    watched suffixes) and checks the response against a curated set of
    provider "unclaimed resource" fingerprints.
    """

    name = "subdomain_takeover_validator"
    finding_classes = {"subdomain_takeover", "subdomain takeover", "dangling dns", "dangling_dns"}
    active = True

    def __init__(self, timeout: float = 15.0, max_redirects: int = 3,
                 run_context=None):
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.run_context = run_context
        self.user_agent = (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        )

    def get_name(self) -> str:
        return "subdomain_takeover_validator"

    def get_capability(self) -> str:
        return "subdomain_takeover_detection"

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
        plan_id = f"takeover_test_{finding.vulnerability_class}_{exchange_hash}"

        return TestPlan(
            id=plan_id,
            capability=self.get_capability(),
            finding_class=finding.vulnerability_class,
            category=canonicalize(finding.vulnerability_class),
            source_exchange_url=exchange.url,
            execution_plane=self.get_execution_plane(),
            rationale=f"Subdomain takeover validation for {finding.vulnerability_class}",
            success_signals=["Confirm an unclaimed third-party resource fingerprint"],
            source_exchange_hash=exchange_hash,
        )

    async def validate(self, finding: Finding, exchange: HttpExchange) -> Any:
        tests: list[TakeoverTestResult] = []
        try:
            candidates = self._extract_candidate_hostnames(exchange)
            if not candidates:
                return ValidationResult(
                    validator=self.get_name(), status="skipped",
                    finding_class=finding.vulnerability_class, confidence=0.0,
                    summary="No hostname in this exchange (its own URL, or referenced links) matches "
                            "any of this validator's watched third-party-service suffixes",
                    evidence="", raw_output="[]",
                )

            for host in candidates:
                tests.append(await self._check_fingerprint(host))

            vulnerable_tests = [t for t in tests if t.vulnerable]
            vulnerable = bool(vulnerable_tests)
            failed = [t for t in tests if t.failure]
            if failed and not vulnerable:
                sends = SendFailures(
                    attempted=len([t for t in tests if t.failure or t.test_name.startswith("Fingerprint:")]),
                    failures=[t.failure for t in failed], refused=sum(t.refused for t in failed))
                return sends.result(self.get_name(), finding.vulnerability_class, "subdomain_takeover")


            summary_parts = []
            if vulnerable_tests:
                summary_parts.append(f"Subdomain takeover CONFIRMED for {len(vulnerable_tests)} host(s)")
                for t in vulnerable_tests:
                    summary_parts.append(f"  - {t.test_name}: {t.detail}")
            else:
                summary_parts.append(
                    f"Checked {len(candidates)} candidate host(s), no unclaimed-resource fingerprint "
                    "matched -- note this validator covers ~13 providers, not the full universe of "
                    "CNAME-able services, so a negative result here is not a clean bill of health"
                )

            # Measured impact (confirmed only): hosts matched of hosts answered.
            answered = [t for t in tests if t.checked and not t.failure]
            return ValidationResult(
                validator=self.get_name(),
                status="confirmed" if vulnerable else "not_confirmed",
                finding_class=finding.vulnerability_class,
                confidence=0.9 if vulnerable else 0.2,
                summary=" ".join(summary_parts),
                evidence=self._build_evidence(tests),
                raw_output=self._build_raw_output(tests),
                impact_hits=sum(t.vulnerable for t in answered) if vulnerable else 0,
                impact_trials=len(answered) if vulnerable else 0,
                impact_unit="candidate hosts matched an unclaimed-resource fingerprint" if vulnerable else "",
            )
        except Exception as e:  # boundary: error outcome recorded
            log.error(f"Subdomain takeover validation error: {e}")
            return ValidationResult(
                validator=self.get_name(), status="error",
                finding_class=finding.vulnerability_class, confidence=0.0,
                summary=f"Subdomain takeover validation failed: {e}", evidence="", raw_output=str(e),
            )

    def _extract_candidate_hostnames(self, exchange: HttpExchange) -> list[str]:
        """Own URL's host, plus any watched-suffix hostname found in the response body."""
        candidates: set[str] = set()

        own_host = urlparse(exchange.url).netloc
        if any(own_host.endswith(suf) for suf in _WATCHED_SUFFIXES):
            candidates.add(own_host)

        body = exchange.response_body or ""
        # Cheap hostname-shaped token scan restricted to the watched suffixes,
        # not a general-purpose URL parser -- good enough to catch links/CNAMEs
        # mentioned in HTML/JSON without pulling in a full HTML parser here.
        for suf in _WATCHED_SUFFIXES:
            for m in re.finditer(r"[a-zA-Z0-9][a-zA-Z0-9\-\.]*\." + re.escape(suf), body):
                candidates.add(m.group(0))

        return sorted(candidates)[:5]  # bounded: don't fan out unboundedly on a busy page

    def _fingerprint_url(self, host: str) -> str:
        return f"https://{host}/"

    async def _check_fingerprint(self, host: str) -> TakeoverTestResult:
        url = self._fingerprint_url(host)
        outcome = None
        try:
            # Only through the run (Validator's no-run guard).
            from types import SimpleNamespace
            from harness.run_context import TypedRequest
            outcome = await self.run_context.executor().execute(
                TypedRequest("GET", url, headers={"User-Agent": self.user_agent}),
                capability=self.get_name(), max_redirects=self.max_redirects)
            if not outcome.ok:
                raise httpx.TransportError(outcome.error or outcome.outcome)
            response = SimpleNamespace(status_code=outcome.status,
                                       text=outcome.body, headers=outcome.headers)
        except Exception as e:  # boundary: logged at debug
            log.debug(f"Fingerprint fetch failed for {host}: {e}")
            return TakeoverTestResult(
                f"Fingerprint: {host}", True, "low",
                f"Could not fetch {url} ({e}) -- inconclusive, not a negative result", "",
                vulnerable=False, checked=False,
                failure=f"{url}: {type(e).__name__}: " + (outcome.outcome if outcome is not None else "transport failure"),
                refused=outcome is not None and not outcome.executed,
            )

        body = response.text or ""
        for provider, suffix, pattern in _FINGERPRINTS:
            if host.endswith(suffix) and pattern.search(body):
                return TakeoverTestResult(
                    f"Fingerprint: {host}", False, "high",
                    f"{host} responds with {provider}'s unclaimed-resource page -- if any DNS record "
                    "under the organization's domain still CNAMEs to this host, an attacker who "
                    f"registers this name on {provider} takes control of that subdomain",
                    f"HTTP {response.status_code}, matched {provider} fingerprint pattern",
                    vulnerable=True,
                )

        return TakeoverTestResult(
            f"Fingerprint: {host}", True, "low",
            f"{host} returned HTTP {response.status_code}, no watched fingerprint matched "
            "(resource may be actively claimed, or unclaimed in a way this validator's "
            "fingerprint list doesn't cover)",
            f"HTTP {response.status_code}", vulnerable=False,
        )

    def _build_evidence(self, tests: list[TakeoverTestResult]) -> str:
        vulnerable = [t for t in tests if t.vulnerable]
        if not vulnerable:
            return "No unclaimed-resource fingerprint matched"
        return " | ".join(f"{t.test_name}: {t.detail} ({t.severity})" for t in vulnerable)

    def _build_raw_output(self, tests: list[TakeoverTestResult]) -> str:
        import json
        return json.dumps([t.to_dict() for t in tests], indent=2)
