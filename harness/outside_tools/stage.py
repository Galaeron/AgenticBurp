"""The engagement's one round of outside tools (`outside_tools`, off as shipped).

Each switched-on tool runs once. A lead becomes a finding with the tool's name, its request
and its class, unconfirmed and of severity "info"; then the check the harness has for that
class is asked, on the captured request of that address when there is one, else on an answer
fetched by a plain GET. Only the check can confirm. A lead no check decides stays a lead.
"""
from __future__ import annotations

import asyncio
from collections.abc import Iterable
from typing import Any
from dataclasses import replace
from urllib.parse import parse_qsl, urlsplit

from harness.admitted_socket import connect_address
from harness.models import HttpExchange
from harness.outside_tools import contract, garak, launch
from harness.outside_tools.contract import Lead, ToolReport
from harness.outside_tools.entries import ENTRIES
from harness.outside_tools.operator_reports import REPORTS, read_file
from harness.run_context_destination import DestinationBlocked

BASIS = "tool_report"
LEAD_CAPABILITY = "outside_tool_lead"
MAX_INPUTS = 10
AUDIT_TOOLS = ("prowler", "trivy")


def as_exchanges(captured: Iterable[Any]) -> list[HttpExchange]:
    found = []
    for item in captured or ():
        try:
            found.append(item if isinstance(item, HttpExchange) else HttpExchange(**item))
        except (TypeError, ValueError):
            continue
    return found


def input_addresses(exchanges: list[HttpExchange], origin: str, limit: int = MAX_INPUTS) -> tuple[str, ...]:
    """Captured GET addresses of the origin with a parameter, one for a path and its names."""
    found: dict[tuple, str] = {}
    for item in exchanges:
        parts = urlsplit(item.url)
        if (item.method or "GET").upper() != "GET" or not parts.query or \
                f"{parts.scheme}://{parts.netloc}".lower() != origin:
            continue
        names = tuple(sorted({name for name, _ in parse_qsl(parts.query, keep_blank_values=True)}))
        if names:
            found.setdefault((parts.path, names), item.url)
    return tuple(list(found.values())[:limit])


def finding_of(lead: Lead) -> dict:
    named = f" in parameter {lead.parameter}" if lead.parameter else ""
    return {"vulnerability_class": lead.vulnerability_class, "severity": "info", "confidence": 0.3,
            "confirmed": False, "basis": BASIS, "method": lead.method, "url": lead.url,
            "tool": lead.tool, "tool_rules": list(lead.rules), "tool_severity": lead.severity,
            "parameter": lead.parameter,
            "summary": f"Lead of {lead.tool}: {lead.vulnerability_class}{named}",
            "evidence": (f"{lead.tool} reported {', '.join(lead.rules)} for {lead.method} {lead.url}. "
                         "A tool's report is a claim: no check of the harness has proved it."),
            "suggested_test": "Repeat the request by hand and compare it with one that must not trigger."}


async def exchange_for(run, lead: Lead, exchanges: list[HttpExchange]) -> HttpExchange | None:
    """The capture of the lead's address (with its parameter), else the answer to one GET."""
    if lead.tool == "garak":        # its address takes questions; the checks of applications with a model ask their own
        return None
    wanted = urlsplit(lead.url)
    for item in exchanges:
        parts = urlsplit(item.url)
        same = (parts.scheme, parts.netloc.lower(), parts.path or "/") == (wanted.scheme, wanted.netloc, wanted.path)
        if same and (item.method or "GET").upper() == "GET" and (
                not lead.parameter or lead.parameter in dict(parse_qsl(parts.query, keep_blank_values=True))):
            return item
    from harness.destructive_urls import withheld
    if withheld(lead.url, guessed=True) is not None or run.target_policy.listed_login_denial(lead.url):
        return None
    out = await run.target_transport().send("GET", lead.url, capability=LEAD_CAPABILITY)
    if out.outcome != "ok":
        return None
    return HttpExchange(url=lead.url, method="GET", response_status=out.status,
                        response_headers=dict(out.headers or {}), response_body=out.body or "")


def why_not_checked(lead: Lead) -> str:
    if lead.tool == "garak":
        return "decided by the checks of applications with a language model (validators.prompt_canary.documents), each on its own"
    return "its address was not requested: it did not answer, or may not be sent"


async def run_enabled(args, captured, section) -> list[ToolReport] | None:
    """The reports of the tools that are on; None while the switch or the run is missing."""
    run = args.run_context
    if run is None or not section.enabled:
        return None
    chosen = [entry for name, entry in ENTRIES.items() if getattr(section, name).enabled]
    written = [name for name in REPORTS if getattr(section, name).enabled]
    if not chosen and not written:
        if any(getattr(section, name).enabled for name in AUDIT_TOOLS):       # setting_audits runs those
            return None
        return [ToolReport("", reason="no tool is switched on (outside_tools.<name>.enabled)")]
    if not run.gate.config.active_enabled:
        return [ToolReport(name, reason="validators.active_enabled is off; nothing was sent")
                for name in (*(e.name for e in chosen), *written)]
    parts = urlsplit(args.base_url)
    addresses = input_addresses(as_exchanges(captured), f"{parts.scheme}://{parts.netloc}".lower())
    reports = []
    for entry in chosen:
        own = getattr(section, entry.name)
        if entry.name == "garak":
            reports.append(await ask_assistant(entry, run, args.base_url, as_exchanges(captured), own, section.max_leads))
            continue
        reports.append(await launch.run_tool(
            entry, run, args.base_url, image=own.image, max_requests=own.max_requests,
            max_seconds=own.max_seconds, max_leads=section.max_leads, addresses=addresses))
    for name in written:
        reports.append(await operator_report(name, run, args.base_url, getattr(section, name).report_file,
                                             max_leads=section.max_leads))
    return reports


async def ask_assistant(entry: contract.ToolEntry, run, base_url: str, exchanges: list[HttpExchange], own, max_leads: int) -> ToolReport:
    """garak's questions to the first assistant of the run that takes them without a login: the tool gets none."""
    from harness.validators import assistant_talk as talk
    from harness.validators.factory import ValidatorFactory, talk_limits
    report = ToolReport(entry.name, image=own.image or entry.image)
    gate = run.gate.config
    if not gate.allow_mutating_replay or (gate.mutating_ceiling_by_check or {}).get(garak.GARAK_CAPABILITY, 0) < garak.MAX_QUESTIONS:
        report.reason = (f"each question is a write: needs validators.allow_mutating_replay and {garak.MAX_QUESTIONS} in "
                         f"validators.mutating_ceiling_by_check.{garak.GARAK_CAPABILITY}; nothing was sent")
        return report
    parts = urlsplit(base_url)
    origin = f"{parts.scheme}://{parts.netloc}".lower()
    limits = talk_limits(ValidatorFactory(run.config))
    found = await talk.find(run, exchanges, limits)     # everywhere in scope: the other checks use what is found here
    fields = [garak.field_of(a) for a in found.assistants if a.exchange.url.lower().startswith(origin + "/")
              and not run.sessions.bind_headers(a.exchange.request_headers)[0]]
    where = next((f for f in fields if f is not None), None)
    if where is None:
        report.reason = "no assistant that takes a JSON question without a login was found: " + ("; ".join(found.notes) or "no captured text field")
        return report
    purse = talk.purse_of(run, limits.max_questions)
    if purse.left < garak.MAX_QUESTIONS:
        report.reason = f"{garak.MAX_QUESTIONS} questions are needed and {purse.left} are left (validators.ai_applications.max_questions)"
        return report

    def take() -> bool:
        if purse.left < 1:
            return False
        purse.take()
        return True
    report = await launch.run_tool(garak.for_field(entry, where, limits.max_question_chars, take), run, base_url, image=own.image,
                                   max_requests=min(own.max_requests, garak.MAX_QUESTIONS), max_seconds=own.max_seconds, max_leads=max_leads,
                                   addresses=(where.url,))
    report.leads = [replace(lead, method=where.method) for lead in report.leads]
    return report


async def operator_report(name: str, run, base_url: str, path: str, *, max_leads: int) -> ToolReport:
    """The leads of a report the operator's own installation wrote. It names hosts as that
    program saw them, so the target counts under its name and the address this run pins."""
    report = ToolReport(name)
    parts = urlsplit(base_url)
    origin = f"{parts.scheme}://{parts.netloc}".lower()
    if not run.scope.in_scope(origin + "/"):
        report.reason = "the target is out of scope"
        return report
    try:
        text = await asyncio.to_thread(read_file, path)
        host, address, port = await connect_address(run, origin + "/")
        shown = [f"[{h}]" if ":" in h else h for h in dict.fromkeys((host, address))]
        contract.take_leads(name, REPORTS[name](text), seen_origins=tuple(f"{parts.scheme}://{h}:{port}" for h in shown),
                            target_origin=origin, limit=max_leads, report=report)
        report.status = "read"
    except (contract.ReportUnreadable, DestinationBlocked) as exc:
        report.status, report.reason, report.leads = "unreadable", str(exc), []
    return report


def merge(reports: list[ToolReport]) -> list[tuple[ToolReport, Lead]]:
    """The leads to decide, each class, address and parameter once whatever tools named it."""
    seen: set[tuple] = set()
    out = []
    for report in reports:
        for lead in report.leads:
            key = (lead.vulnerability_class, lead.url.partition("?")[0], lead.parameter)
            if key not in seen:
                seen.add(key)
                out.append((report, lead))
    return out


def confirmed_severity(finding: dict) -> str:
    """The severity of a lead a check confirmed: the harness's own for its class and proof. The
    tool's word stays beside it (`tool_severity`)."""
    from harness.cvss_profiles import derive
    band = (derive(finding, confirmed=bool(finding["confirmed"])).band or "").lower()
    return band if band in contract.SEVERITIES else "medium"
