"""What `engagement.source` adds to a run (P38): the map of the application's source, read once and offline.

Routes the crawl does not know go to discovery as seed paths, so its own rules decide whether they are requested. A path from
an input to a dangerous call becomes a lead for the check the harness has for that class, before the worklist, and what stays
open raises its endpoint in the worklist. Only the check confirms; a confirmed finding then names file and line.
No source text goes to a model: a hypothesis holds the name of a parameter and the kind of call, nothing else.
"""
from __future__ import annotations

import asyncio
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

from harness.models import HttpExchange
from harness.outside_tools.stage import as_exchanges, confirmed_severity
from harness.source_map import rules
from harness.source_map.build import SURE, SourceMap, build
from harness.source_map.folder import Limits
from harness.source_map.routes import Route

BASIS = "source_path"
CAPABILITY = "source_lead"
_NAME = re.compile(r"[A-Za-z0-9_.\[\]$-]{1,80}\Z")
_FEW = 4                # static routes below this say nothing about the version


@dataclass
class Lead:
    """One input of one route that reaches a kind of dangerous call; `places` is where, the best read first."""
    kind: str
    method: str
    path: str
    where: str
    name: str
    login: str
    places: list[dict] = field(default_factory=list)
    finding: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"class": self.kind, "method": self.method, "path": self.path, "input": {"in": self.where, "name": self.name}, "places": self.places,
                "confirmed": bool(self.finding.get("confirmed")), **({"not_checked": self.finding["not_checked"]} if self.finding.get("not_checked") else {})}


@dataclass
class SourceRun:
    map: SourceMap | None = None
    reason: str = ""                                    # why there is no map
    seeds: list[str] = field(default_factory=list)
    known: str = "not looked at"                        # whether the running application has the routes of this source
    leads: list[Lead] = field(default_factory=list)
    not_taken: int = 0

    def report(self) -> dict:
        if self.map is None:
            return {"reason": self.reason}
        routes = [r for r in self.map.routes if not r.test]
        return {"files": self.map.files, "routes": len(routes), "seeds": len(self.seeds), "same_version": self.known,
                "leads": [lead.to_dict() for lead in self.leads], "leads_past_the_limit": self.not_taken,
                "paths_ended_by_a_clean_up": sum(t.clean and not t.test for t in self.map.traces),
                "not_understood": dict(self.map.not_understood), "not_read": dict(self.map.left_out),
                **({"ended_early": self.map.ended} if self.map.ended else {})}


async def read(settings: Any) -> SourceRun | None:
    """The map of `engagement.source`; None when no folder is named."""
    folder = settings.engagement.source
    if not folder:
        return None
    section = settings.source
    limits = Limits(**{name: getattr(section, name) for name in Limits.__dataclass_fields__})
    try:
        out = SourceRun(await asyncio.to_thread(build, folder, limits))
    except (ValueError, OSError) as exc:
        return SourceRun(reason=f"the source was not read: {exc.strerror if isinstance(exc, OSError) else exc}")
    out.seeds = seed_paths(out.map.routes if out.map else [], section.max_seeds)
    out.leads, out.not_taken = leads_of(out.map, section.max_leads) if out.map else ([], 0)
    return out


def seed_paths(routes: Iterable[Route], most: int) -> list[str]:
    """The GET routes as discovery takes them: `{id}` for each open part, plain ones first."""
    paths = [re.sub(r"\{[^}/]*\}", "{id}", r.path) for r in routes if r.method == "GET" and not r.test and not re.search(r"[*\s]", r.path)]
    return sorted(dict.fromkeys(paths), key=lambda p: "{" in p)[:most]


def leads_of(found: SourceMap, most: int) -> tuple[list[Lead], int]:
    out: dict[tuple, Lead] = {}
    for t in found.open_traces:         # already in the order of how surely they were read
        if t.route < 0 or found.routes[t.route].test:
            continue
        r = found.routes[t.route]
        name = t.name if _NAME.match(t.name) else ""
        lead = out.setdefault((t.kind, r.method, r.path, t.where, name), Lead(t.kind, r.method, r.path, t.where, name, r.login))
        place = {"file": t.file, "line": t.line, "call": t.callee, "read": SURE[t.sure]}
        if place not in lead.places and len(lead.places) < 5:
            lead.places.append(place)
    kept = list(out.values())
    return kept[:most], len(kept[most:])


def shape(path: str) -> re.Pattern[str]:
    """A route's path as a pattern for the addresses it answers."""
    parts = re.split(r"\{[^}/]*\}", path.rstrip("/"))
    return re.compile("[^/]+".join(re.escape(p) for p in parts) + r"/?\Z")


def under(base_url: str, path: str) -> str:
    """The path below the base address; a source that writes the base itself is not given it twice."""
    own = urlsplit(base_url).path.rstrip("/")
    return path if not own or path == own or path.startswith(own + "/") else own + path


def compare(run: SourceRun, state: Any, base_url: str, looked: bool) -> None:
    """Say whether the application that runs has the routes of this source."""
    from harness.engagement import normalize_path
    plain = [p for p in run.seeds if "{" not in p]
    if not looked or len(plain) < _FEW:
        run.known = "not looked at" if not looked else "too few plain routes to say"
        return
    there = sum(f"GET {normalize_path(under(base_url, p))}" in state.endpoints for p in plain)
    share = f"{there} of {len(plain)} plain GET routes of the source answer"
    run.known = f"no: only {share}; it may be another version, so its paths may not fit" if there * 3 < len(plain) else f"yes: {share}"


def finding_of(lead: Lead) -> dict:
    said = f"{lead.name} ({lead.where})" if lead.name else f"an input ({lead.where})"
    first = lead.places[0]
    return {"vulnerability_class": lead.kind, "severity": "info", "confidence": 0.3, "confirmed": False, "basis": BASIS, "method": lead.method, "url": lead.path,
            "parameter": lead.name, "parameter_name": lead.name, "parameter_location": lead.where if lead.where != rules.ANY else "",
            "source_places": lead.places, "source_route": f"{lead.method} {lead.path}", "summary": f"Lead of the source: {lead.name or 'an input'} reaches {rules.WORDS[lead.kind]}",
            "evidence": f"In the source, {said} of {lead.method} {lead.path} reaches {first['call']} in {first['file']}:{first['line']} ({first['read']}). "
                        "That is a reading of the code: no check has proved it on the running application.",
            "suggested_test": "Send the request with a harmless marker in this input and compare the answer with one without it."}


def _has(exchange: HttpExchange, lead: Lead) -> bool:
    """Whether the capture carries the lead's input."""
    if not lead.name or lead.where in (rules.IN_PATH, rules.COOKIE, rules.HEADER):
        return True
    if lead.name in dict(parse_qsl(urlsplit(exchange.url).query, keep_blank_values=True)):
        return True
    return lead.where != rules.QUERY and re.search(rf"(?<![\w-]){re.escape(lead.name)}(?![\w-])", exchange.request_body or "") is not None


async def exchange_for(args: Any, state: Any, lead: Lead, exchanges: list[HttpExchange]) -> tuple[HttpExchange | None, str]:
    """(a request that carries the lead's input, or None and why). A GET that no capture shows is asked once."""
    fits = shape(under(args.base_url, lead.path))
    same = [x for x in exchanges if (x.method or "GET").upper() == lead.method and fits.match(urlsplit(x.url).path or "/")]
    if (held := next((x for x in same if _has(x, lead)), None)) is not None:
        return held, ""
    if lead.method != "GET" or lead.where in (rules.BODY, rules.FILE):
        return None, "no capture shows a request with this input, and a write is not made up"
    parts = urlsplit(args.base_url)
    path = quote(re.sub(r"\{[^}/]*\}", "1", under(args.base_url, lead.path)), safe="/%:@!$&'()*+,;=~-._")
    url = same[0].url if same else f"{parts.scheme}://{parts.netloc}{path}"
    if lead.name and lead.where in (rules.QUERY, rules.ANY):
        url += ("&" if urlsplit(url).query else "?") + urlencode({lead.name: "1"})
    run = args.run_context
    from harness.destructive_urls import withheld
    if withheld(url, guessed=True) is not None:
        return None, "its address reads like a change of state"
    if run.target_policy.listed_login_denial(url):
        return None, "its address belongs to a listed login"
    headers = dict(same[0].request_headers or {}) if same else _role_headers(args, lead)
    session, extra = run.sessions.bind_headers(headers)
    if headers and session is None:
        return None, "its login has no registered session"
    from harness.run_context import TypedRequest
    out = await run.target_transport().execute(TypedRequest("GET", url, headers=extra), capability=CAPABILITY, session_ref=session,
                                                  max_redirects=0)      # the answer itself counts, not where it leads
    if out.outcome != "ok" or out.status in (404, 405, 410, 501):
        return None, f"the running application does not have it (status {out.status})" if out.outcome == "ok" else f"not sent or no answer ({out.outcome})"
    exchange = HttpExchange(url=url, method="GET", request_headers=headers, response_status=out.status, response_headers=dict(out.headers or {}),
                            response_body=out.body or "")
    state.record_template(url, "GET", exchange)
    return exchange, ""


def _role_headers(args: Any, lead: Lead) -> dict:
    """The first given login for a route behind one; none for the others."""
    if lead.login != "yes":
        return {}
    return next((dict(r.headers) for r in args.roles if r.headers), {})


async def decide(args: Any, disc: Any, captured: Iterable[Any], decide_lead: Any) -> tuple[dict, list[dict]] | None:
    """(the report, the leads as findings) after each lead went to its check; None without a source."""
    source: SourceRun | None = disc.source
    if source is None:
        return None
    if source.map is None:
        return source.report(), []
    exchanges = as_exchanges(captured)
    active = args.run_context is not None and args.run_context.gate.config.active_enabled
    for lead in source.leads:
        finding = lead.finding = finding_of(lead)
        if not active:
            finding["not_checked"] = "validators.active_enabled is off; nothing was sent"
            _raise(disc.state, args.base_url, lead)
            continue
        exchange, why = await exchange_for(args, disc.state, lead, exchanges)
        if exchange is None:
            finding["not_checked"] = why
        else:
            finding["url"] = exchange.url
            await decide_lead(finding, exchange)
        if finding["confirmed"]:
            finding["severity"] = confirmed_severity(finding)
        else:
            _raise(disc.state, args.base_url, lead)
    return source.report(), [lead.finding for lead in source.leads]


async def add_scans(args: Any, disc: Any, settings: Any, report: dict) -> None:
    """The scanners and package checks of `source` (P39) into the report of the source. They send nothing to the target."""
    if not (settings.source.scanners.enabled or settings.source.packages.enabled):
        return
    from harness.source_tools import stage
    try:
        report["scans"] = await stage.run(settings, settings.engagement.source, disc.source.map, cancel=getattr(args.run_context, "cancel", None))
    except (ValueError, OSError) as exc:
        report["scans"] = {"reason": f"not run ({type(exc).__name__})"}


def _raise(state: Any, base_url: str, lead: Lead) -> None:
    """Put the open lead's endpoint to the front of the worklist."""
    fits = shape(under(base_url, lead.path))
    for endpoint in state.endpoints.values():
        if endpoint.method.upper() == lead.method and fits.match(endpoint.path):
            row = {"class": lead.kind, "input": lead.name, "in": lead.where, "reaches": rules.WORDS[lead.kind]}
            if row not in endpoint.source_leads:
                endpoint.source_leads.append(row)


def name_places(findings: list[dict], source: SourceRun | None, base_url: str) -> list[dict]:
    """Each confirmed finding of a class and route the source has a path for, with file and line."""
    if source is None or not source.leads:
        return findings
    from harness.categories import canonicalize
    out = []
    for finding in findings:
        places = finding.get("source_places") if finding.get("basis") == BASIS else None
        if finding.get("confirmed") and places is None:
            path, name = urlsplit(finding.get("url") or "").path or "/", finding.get("parameter_name") or finding.get("parameter") or ""
            leads = [lead for lead in source.leads if lead.kind == canonicalize(finding.get("vulnerability_class") or "")
                      and lead.method == (finding.get("method") or "GET").upper() and shape(under(base_url, lead.path)).match(path)
                     and (not name or not lead.name or name == lead.name)]
            places = [p for lead in leads for p in lead.places][:5]
            finding = dict(finding, source_route=f"{leads[0].method} {leads[0].path}") if leads else finding
        if finding.get("confirmed") and places:
            said = "; ".join(f"{p['file']}:{p['line']} ({p['call']})" for p in places)
            text = finding.get("evidence") or ""
            finding = dict(finding, source_places=places, evidence=text if "In the source: " in text else f"{text} In the source: {said}.".strip())
        out.append(finding)
    return out


__all__ = ["BASIS", "CAPABILITY", "Lead", "SourceRun", "add_scans", "compare", "decide", "exchange_for", "finding_of", "leads_of", "name_places", "read", "seed_paths", "shape", "under"]
