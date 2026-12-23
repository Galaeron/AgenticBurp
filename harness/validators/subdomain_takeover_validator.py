"""
Subdomain Takeover Validator

Passive validator: sends no request to the target or to any candidate
host. It judges the captured exchange's own host with judge_takeover:
the host's CNAME chain followed by DNS CNAME queries (and whether its
last target exists), plus the captured response
matched against a curated set of known "unclaimed resource" fingerprints
published by major cloud/SaaS providers. The Burp arm applies the same
rule to the same inputs.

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
import asyncio
import ipaddress
import logging
import re
from typing import TYPE_CHECKING, Any, Callable, NamedTuple
from urllib.parse import urlparse

import dns.exception
import dns.resolver

from . import effects as fx
from .base import Validator, ValidationResult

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

# Third-party hostname suffixes: a CNAME into one of them answering 404
# with no known fingerprint is still a lead.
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
                   body: str, dangling: bool = False) -> tuple[str, float, str, str]:
    """(status, confidence, summary, evidence) for one host from passive data:
    its CNAME chain (None = not resolved), whether the chain's last name does
    not exist (NXDOMAIN, `dangling`), and the captured answer. A provider
    fingerprint on a host that is, or CNAMEs to, that provider's suffix is the
    validator's confirmation rule. A CNAME into a watched provider suffix whose
    target does not exist is the strongest lead (supported 0.6): DNS shows the
    name is free, not that the provider lets anyone claim it. A fingerprint
    without that DNS binding, or a 404 on a CNAME, is a weaker lead; nothing else
    is evidence. Nothing is claimed."""
    host = (host or "").lower().rstrip(".")
    chain = [c.lower().rstrip(".") for c in (cname_chain or [])]
    names = [host, *chain]
    dns_text = "not resolved" if cname_chain is None else (" -> ".join(chain) or "no CNAME")
    if cname_chain is not None and dangling:
        dns_text += " (NXDOMAIN)"
    evidence = f"host={host} cname={dns_text} status={status}"
    target = chain[-1] if chain else ""
    if cname_chain is not None and dangling and target.endswith(_WATCHED_SUFFIXES):
        return ("supported", 0.6,
                f"{host} CNAMEs to {target}, which does not exist (NXDOMAIN) under a watched provider suffix: "
                "a dangling CNAME -- if that provider lets anyone register the name, they control the subdomain. "
                "Check the provider's claim rules before treating it as a takeover.",
                f"{evidence} dangling={target}")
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
                    f"place {host} at {provider} ({dns_text}): a lead to check by hand, not proof.",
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


# judge_takeover's words for a local ValidationResult: "rejected" (an answer
# with no fingerprint) is this leg's not_confirmed.
_LOCAL_STATUS = {"rejected": "not_confirmed"}

# Most CNAME hops reported (as SubdomainTakeoverLogic.MAX_HOPS on the Burp arm).
_MAX_HOPS = 8


def _norm(name: str) -> str:
    return (name or "").strip().lower().rstrip(".")


# Seconds one CNAME query may take (all of the resolver's servers and retries).
_DNS_LIFETIME = 3.0


class NoSuchName(Exception):
    """A CNAME lookup's answer: the name does not exist (NXDOMAIN)."""


class CnameChain(NamedTuple):
    """A host's CNAME targets in order (the host excluded), and whether the
    last name queried does not exist (NXDOMAIN): a dangling chain."""
    names: list[str]
    dangling: bool


def dns_cname(name: str) -> str | None:
    """One CNAME query through dnspython with the system resolver's
    configuration: the target, or None when the name has no CNAME. Raises
    NoSuchName for NXDOMAIN and dns.exception.DNSException when the lookup
    fails or times out. A DNS query, never a request to the host."""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = _DNS_LIFETIME
    try:
        answer = resolver.resolve(name, "CNAME", search=False)
    except dns.resolver.NXDOMAIN:
        raise NoSuchName(name) from None
    except dns.resolver.NoAnswer:
        return None
    for record in answer:
        return str(getattr(record, "target", ""))
    return None


def _is_ip(name: str) -> bool:
    try:
        ipaddress.ip_address(name.strip("[]"))
    except ValueError:
        return False
    return True


def cname_chain(host: str, lookup: Callable[[str], str | None] = dns_cname) -> CnameChain | None:
    """Follows `lookup` (name -> its CNAME target, None = none, NoSuchName =
    NXDOMAIN) from `host`, one query per hop, at most _MAX_HOPS, stopping at a
    loop; the same walk as SubdomainTakeoverLogic.resolve on the Burp arm. An
    IP literal has no CNAME and is not queried. Names are lowercased without the trailing dot. None when a lookup fails
    or times out."""
    name = _norm(host)
    chain: list[str] = []
    if not name or _is_ip(name):
        return CnameChain(chain, False)
    try:
        for _ in range(_MAX_HOPS):
            target = lookup(name)
            if not target or not target.strip():
                break
            target = _norm(target)
            if target == name or target in chain:
                break
            chain.append(target)
            name = target
    except NoSuchName:
        return CnameChain(chain, True)
    except (dns.exception.DNSException, OSError, UnicodeError, ValueError):
        return None
    return CnameChain(chain, False)


class SubdomainTakeoverValidator(Validator):
    """
    Validator for subdomain takeover findings (passive).

    Judges the captured exchange's own host from DNS (its CNAME chain)
    and the captured response, with judge_takeover. No request is sent.
    """

    name = "subdomain_takeover_validator"
    finding_classes = {"subdomain_takeover", "subdomain takeover", "dangling dns", "dangling_dns"}
    active = False
    effects = frozenset({fx.SENDS_NOTHING})   # DNS lookups only; nothing goes to the target

    def __init__(self, timeout: float = 15.0, max_redirects: int = 3,
                 run_context=None):
        # timeout and max_redirects are kept for the factory's signature; the
        # passive leg sends nothing.
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.run_context = run_context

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
        try:
            host = _norm(urlparse(exchange.url).hostname or "")
            if not host:
                return ValidationResult(
                    validator=self.get_name(), status="skipped",
                    finding_class=finding.vulnerability_class, confidence=0.0,
                    summary="The captured exchange has no hostname to resolve or judge.",
                    evidence="", raw_output="{}",
                )
            resolved = await asyncio.to_thread(cname_chain, host)
            chain = None if resolved is None else resolved.names
            dangling = resolved is not None and resolved.dangling
            status, confidence, summary, evidence = judge_takeover(
                host, chain, exchange.response_status, exchange.response_body or "", dangling)
            if status == "inconclusive" and chain is None:
                summary += " The host's DNS lookup failed as well."
            import json
            return ValidationResult(
                validator=self.get_name(),
                status=_LOCAL_STATUS.get(status, status),
                finding_class=finding.vulnerability_class,
                confidence=confidence,
                summary=summary + " (Passive: DNS and the captured answer only; nothing was sent.)",
                evidence=evidence,
                raw_output=json.dumps({"host": host, "cname_chain": chain,
                                       "cname_dangling": dangling,
                                       "response_status": exchange.response_status,
                                       "verdict": status}),
            )
        except Exception as e:  # boundary: error outcome recorded
            log.error(f"Subdomain takeover validation error: {e}")
            return ValidationResult(
                validator=self.get_name(), status="error",
                finding_class=finding.vulnerability_class, confidence=0.0,
                summary=f"Subdomain takeover validation failed: {e}", evidence="", raw_output=str(e),
            )
