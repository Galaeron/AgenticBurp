"""Names seen from outside (P34, D3; `outside_names`, off as shipped): what public services
already show about the target.

Each service has a switch and must also be named in `engagement_terms.outside_services`,
because it learns who is tested. It is asked about a domain and nothing else: the target's
host, and the base of a wildcard the scope itself holds. A parent domain is never guessed.

  certificate_logs  names in the public certificate logs
  web_archive       names the web archive has pages of
  github_search     public repositories that mention the domain: their names, no content
  breaches          breaches of the domain's own service: names and dates, no accounts
  dns               the operator's resolver: where each name found points, and names that point to
                    a hosting service where the target no longer exists

Every name found is asked of the scope and listed. None is contacted here, in scope or out.
A name whose hosted target is gone is a lead (somebody could take it); nothing is registered.
The firewall in front of the target is read from the captures and one plain GET, so that the
operator can agree on the pace with whoever runs it; it is not used to get round it.
"""
from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlsplit

import dns.exception
import dns.resolver

from harness import outside_lookup
from harness.engagement_terms import EngagementTerms
from harness.models import HttpExchange
from harness.outside_lookup import LookupFailed

LEG = "outside_names"
_NAME = re.compile(r"(?=.{4,253}\Z)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}\Z")
_LOCAL = (".test", ".local", ".localhost", ".internal", ".invalid", ".example", ".lan", ".home", ".corp")
_REPOSITORY = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}\Z")
_WORD = re.compile(r"[A-Za-z0-9 ._()-]{1,80}\Z")

# The one address of each service; {} is the domain. A test replaces them, nothing else can.
ADDRESSES = {
    "certificate_logs": "https://crt.sh/?q=%25.{}&output=json",
    "web_archive": "https://web.archive.org/cdx/search/cdx?url={}&matchType=domain&output=json&fl=original"
                   "&collapse=urlkey&limit=5000",
    "github_search": "https://api.github.com/search/repositories?q=%22{}%22&per_page=20",
    "breaches": "https://haveibeenpwned.com/api/v3/breaches?domain={}"}

# (product, header, what stands in it). A header of the product itself, never a word in a page.
FIREWALLS: tuple[tuple[str, str, re.Pattern[str]], ...] = tuple(
    (product, header, re.compile(pattern, re.I)) for product, header, pattern in (
        ("Cloudflare", "cf-ray", r"[0-9a-f]{16}"), ("AWS WAF", "x-amzn-waf-action", r"."),
        ("Sucuri", "x-sucuri-id", r"\d"), ("Imperva", "x-iinfo", r"\d"), ("Imperva", "set-cookie", r"(?:^|[ ,;])incap_ses_"),
        ("Akamai", "server", r"AkamaiGHost"), ("F5 BIG-IP ASM", "set-cookie", r"(?:^|[ ,;])TS[0-9a-f]{8}="),
        ("Barracuda", "set-cookie", r"(?:^|[ ,;])barra_counter_session="), ("ModSecurity", "server", r"mod_security")))


@dataclass(frozen=True)
class Place:
    """Where a name points: `state` is found | gone | unanswered."""
    state: str
    canonical: str = ""
    addresses: tuple[str, ...] = ()


def look_up(name: str) -> Place:
    """Ask the operator's resolver for `name`."""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 3.0
    try:
        answer = resolver.resolve(name, "A", raise_on_no_answer=False)
    except dns.resolver.NXDOMAIN as exc:
        try:
            return Place("gone", str(exc.canonical_name).rstrip(".").lower())
        except dns.exception.DNSException:
            return Place("gone", name)
    except dns.exception.DNSException:
        return Place("unanswered")
    return Place("found", str(answer.canonical_name).rstrip(".").lower(),
                 tuple(sorted(r.address for r in answer.rrset or ()))[:8])


@dataclass
class Report:
    domains: list[str] = field(default_factory=list)
    services: dict[str, str] = field(default_factory=dict)       # what became of each switched-on service
    names: dict[str, dict] = field(default_factory=dict)
    repositories: list[str] = field(default_factory=list)
    breaches: list[dict] = field(default_factory=list)
    firewalls: dict[str, str] = field(default_factory=dict)      # product: the header that shows it
    not_taken: int = 0
    reason: str = ""

    def to_dict(self) -> dict:
        return {"reason": self.reason, "domains": self.domains, "services": self.services, "names": self.names,
                "names_past_the_limit": self.not_taken, "repositories": self.repositories, "breaches": self.breaches,
                "firewalls": self.firewalls}


def asked_domains(host: str, scope_entries: Iterable[str]) -> list[str]:
    """The domains a service may be asked about: the host, and a wildcard's base from the scope."""
    wanted = [host.lower().rstrip("."), *(e[2:].lower().rstrip(".") for e in scope_entries if str(e).startswith("*."))]
    return [d for d in dict.fromkeys(wanted) if _NAME.match(d) and not d.endswith(_LOCAL)][:5]


def _names_in(texts: Iterable[Any], domain: str) -> list[str]:
    found = []
    for text in texts:
        for part in text.lower().split("\n") if isinstance(text, str) else ():
            name = part.strip().removeprefix("*.").rstrip(".")
            if _NAME.match(name) and (name == domain or name.endswith("." + domain)):
                found.append(name)
    return list(dict.fromkeys(found))


def _rows(text: str) -> list:
    try:
        value = json.loads(text or "[]")
    except (ValueError, RecursionError) as exc:
        raise LookupFailed("the answer is not JSON") from exc
    if not isinstance(value, list):
        raise LookupFailed("the answer is not a list")
    return value[:20000]


def _host_of(address: Any) -> str:
    try:
        return urlsplit(address).hostname or "" if isinstance(address, str) else ""
    except ValueError:
        return ""


def _read_answer(service: str, text: str, domain: str, report: Report) -> list[str]:
    """Put what a service said into `report`; the names it holds are returned."""
    if service == "certificate_logs":
        return _names_in((row.get("name_value") for row in _rows(text) if isinstance(row, dict)), domain)
    if service == "web_archive":
        return _names_in((_host_of(row[0]) for row in _rows(text) if isinstance(row, list) and row), domain)
    if service == "github_search":
        found = json.loads(text) if text.startswith("{") else {}
        rows = found.get("items") if isinstance(found, dict) else None
        report.repositories += [r["full_name"] for r in (rows if isinstance(rows, list) else [])[:20] if isinstance(r, dict)
                                and isinstance(r.get("full_name"), str) and _REPOSITORY.match(r["full_name"])]
        return []
    report.breaches += [{"name": row["Name"], "date": str(row.get("BreachDate"))[:10]} for row in _rows(text)[:50]
                        if isinstance(row, dict) and isinstance(row.get("Name"), str) and _WORD.match(row["Name"])]
    return []


def firewalls_in(exchanges: Iterable[HttpExchange]) -> dict[str, str]:
    found: dict[str, str] = {}
    for item in exchanges:
        headers = {str(k).lower(): str(v) for k, v in (item.response_headers or {}).items()}
        for product, header, pattern in FIREWALLS:
            if product not in found and header in headers and pattern.search(headers[header]):
                found[product] = header
    return found


async def run(ctx: Any, base_url: str, exchanges: list[HttpExchange], section: Any, *, lookups: bool,
              resolve: Callable[[str], Place] | None = None) -> Report:
    report, resolve = Report(), resolve or look_up
    terms = EngagementTerms.from_config(ctx.config)
    report.domains = asked_domains(urlsplit(base_url).hostname or "", ctx.scope.allowed_hosts)
    asked = 0

    def why_not(service: str) -> str:
        if service not in terms.outside_services:
            return "not asked: engagement_terms.outside_services does not name it"
        if not lookups:
            return "not asked: privacy.external_lookups is off"
        if ctx.cancel.cancelled or terms.window_denial():
            return "not asked: the run or the engagement window is over"
        return "" if report.domains else "not asked: the target has no public name"

    found: dict[str, list[str]] = {}
    for service, address in ADDRESSES.items():
        if not getattr(section, service):
            continue
        if reason := why_not(service):
            report.services[service] = reason
            continue
        report.services[service] = "asked"
        for domain in report.domains:
            if asked >= section.max_requests:
                report.services[service] = "stopped: outside_names.max_requests is reached"
                break
            if asked:
                await asyncio.sleep(section.pause_seconds)
            asked += 1
            try:
                answer = await outside_lookup.read(address.replace("{}", quote(domain, safe="")), seconds=30,
                                                   max_bytes=8 * 1024 * 1024)
                if answer.status == 404 and service == "breaches":
                    continue
                if answer.status != 200:
                    raise LookupFailed(f"it answered {answer.status}")
                for name in _read_answer(service, answer.text, domain, report):
                    found.setdefault(name, []).append(service)
            except (LookupFailed, ValueError) as exc:
                report.services[service] = f"no result: {str(exc)[:100]}"
    await _place_names(ctx, report, found, section, resolve, why_not)
    if section.firewall:
        report.firewalls = firewalls_in(x for x in exchanges if ctx.scope.in_scope(x.url))
        if not report.firewalls:
            out = await ctx.target_transport().send("GET", base_url, capability=LEG)
            if out.outcome == "ok":
                report.firewalls = firewalls_in([HttpExchange(url=base_url, method="GET", response_status=out.status,
                                                              response_headers=dict(out.headers or {}))])
    return report


async def _place_names(ctx, report, found, section, resolve, why_not) -> None:
    """List every name with its scope and, with `dns` on, where it points."""
    from harness.validators.subdomain_takeover_validator import _WATCHED_SUFFIXES
    reason = why_not("dns") if section.dns else "off"
    if section.dns:
        report.services["dns"] = reason or "asked"
    names = list(dict.fromkeys([*(report.domains if section.dns and not reason else ()), *sorted(found)]))
    report.not_taken = max(0, len(names) - section.max_names)
    for name in names[:section.max_names]:
        entry: dict[str, Any] = {"seen_in": found.get(name, []), "in_scope": bool(ctx.scope.in_scope(f"https://{name}/"))}
        report.names[name] = entry
        if reason or ctx.cancel.cancelled:
            continue
        place = await asyncio.to_thread(resolve, name)
        entry.update(state=place.state, addresses=list(place.addresses))
        if place.canonical and place.canonical != name and _NAME.match(place.canonical):
            entry["points_to"] = place.canonical
            entry["target_is_free"] = place.state == "gone" and place.canonical.endswith(_WATCHED_SUFFIXES)


def finding_records(report: Report, base_url: str):
    """(finding, None, exchange): observations and leads; nothing here is confirmed."""
    def finding(cls: str, summary: str, evidence: str, test: str, url: str = base_url):
        return ({"vulnerability_class": cls, "severity": "info", "confidence": 0.3, "confirmed": False, "basis": "derived",
                 "validator": LEG, "method": "GET", "url": url, "summary": summary, "evidence": evidence,
                 "suggested_test": test}, None, HttpExchange(url=url, method="GET"))
    inside = [n for n, e in report.names.items() if e["in_scope"]]
    if report.names:
        yield finding("info_disclosure", f"Observation: {len(report.names)} names of the target are known outside, "
                      f"{len(inside)} of them in scope", f"In scope: {', '.join(inside[:30]) or 'none'}. The rest is listed in the "
                      "report and was not contacted.", "Decide which of the names belong to the engagement.")
    for name, entry in report.names.items():
        if entry.get("target_is_free"):
            yield finding("subdomain_takeover", f"Lead: {name} points to {entry['points_to']}, which does not exist",
                          "The resolver knows no such target at a hosting service whose names can be registered. Nothing was "
                          "registered and the name was not contacted.",
                          "Remove the DNS record, or let its owner register the target again.", f"https://{name}/")
    if report.breaches:
        yield finding("info_disclosure", f"Observation: {len(report.breaches)} known breaches of the target's own service",
                      ", ".join(f"{b['name']} ({b['date']})" for b in report.breaches[:20]) + ". No account was looked up.",
                      "Check that the passwords of that time were reset.")
    if report.repositories:
        yield finding("info_disclosure", f"Observation: {len(report.repositories)} public repositories mention the target",
                      ", ".join(report.repositories) + ". None was opened.", "Look through them for keys and inner addresses.")
    if report.firewalls:
        yield finding("misconfig", f"Observation: {', '.join(report.firewalls)} stands in front of the target",
                      f"Seen in the header {', '.join(report.firewalls.values())}.",
                      "Agree on the pace and the marker header with whoever runs it.")
