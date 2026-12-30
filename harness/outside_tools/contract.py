"""What an outside tool is to the harness, and how its report is read.

A report is data from a program that repeats what the target said. So nothing of it is
opened, followed or executed, and no free text of it is kept: a lead holds a class of the
harness's own list, an address on the tested origin, a parameter's name and the tool's
rule name in a restricted alphabet. A line about another host is dropped and counted.
"""
from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlsplit

HTTP, TLS = "http", "tls"
SEVERITIES = ("info", "low", "medium", "high", "critical")
MAX_REPORT_ROWS = 5000
_RULE = re.compile(r"[^A-Za-z0-9._:/-]+")
_PARAMETER = re.compile(r"[A-Za-z0-9_.\[\]$-]{1,80}\Z")
_PLAIN_VALUE = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")
_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


class ReportUnreadable(ValueError):
    """The tool's report is not what its reader expects; no lead was taken from it."""


@dataclass(frozen=True)
class Reported:
    """One claim of a report, as its reader understood it. `where` is an address or path."""
    rule: str
    vulnerability_class: str
    where: str
    method: str = "GET"
    parameter: str = ""
    severity: str = "low"


@dataclass(frozen=True)
class Lead:
    """A claim about the tested origin that a check may decide."""
    tool: str
    rules: tuple[str, ...]
    vulnerability_class: str
    url: str
    method: str
    parameter: str
    severity: str

    def to_dict(self) -> dict:
        return {"tool": self.tool, "rules": list(self.rules), "class": self.vulnerability_class,
                "url": self.url, "method": self.method, "parameter": self.parameter,
                "tool_severity": self.severity}


@dataclass(frozen=True)
class ToolRequest:
    """A request a tool wants to send, and `given`: the target's address it was started with."""
    method: str
    url: str
    headers: tuple[tuple[str, str], ...]
    body: str
    given: str


@dataclass(frozen=True)
class ToolEntry:
    """One tool. `arguments(url, seconds)` is its command line; `max_writes` is how many
    writes it may send (0: it reads); `per_input` tools are given each captured address
    that has a parameter, the others the origin."""
    name: str
    image: str
    category: str                 # engagement_terms.TOOL_CATEGORIES
    arguments: Callable[[str, int], list[str]]
    reader: Callable[[str], Iterable[Reported]]
    route: str = HTTP
    max_writes: int = 0
    per_input: bool = False
    max_output: int = 8 * 1024 * 1024
    # What this tool is held to beyond the rules for every tool: why it may not send this, or "".
    request_rule: Callable[[ToolRequest], str] | None = None


@dataclass
class ToolReport:
    """What one tool did: `status` is ran | not_run | stopped | unreadable, or read for a
    report the operator's own installation wrote."""
    tool: str
    status: str = "not_run"
    reason: str = ""
    requests: int = 0
    refused: dict[str, int] = field(default_factory=dict)
    out_of_scope: list[str] = field(default_factory=list)
    leads: list[Lead] = field(default_factory=list)
    other_hosts: int = 0          # claims about an address that was not tested
    not_taken: int = 0            # leads past the limit
    image: str = ""
    confirmed: int = 0

    def to_dict(self) -> dict:
        return {"tool": self.tool, "status": self.status, "reason": self.reason, "image": self.image,
                "requests": self.requests, "refused": dict(self.refused),
                "out_of_scope": list(self.out_of_scope), "leads": [x.to_dict() for x in self.leads],
                "claims_about_other_hosts": self.other_hosts, "leads_past_the_limit": self.not_taken,
                "confirmed_by_a_check": self.confirmed}


def json_report(text: str) -> Any:
    try:
        return json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise ReportUnreadable(f"the report is not JSON ({type(exc).__name__})") from exc


def json_lines(text: str) -> list[dict]:
    """The objects of a JSON-lines report. Lines that are no object are skipped; a report
    with text and no object at all is unreadable."""
    rows: list[dict] = []
    lines = [line for line in text.splitlines() if line.strip()]
    for line in lines[:MAX_REPORT_ROWS]:
        try:
            row = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if isinstance(row, dict):
            rows.append(row)
    if lines and not rows:
        raise ReportUnreadable("the report holds no JSON line")
    return rows


def text_of(row: Any, key: str) -> str:
    value = row.get(key) if isinstance(row, dict) else None
    return value if isinstance(value, str) else ""


def rule_name(text: str) -> str:
    return _RULE.sub("_", str(text or ""))[:80] or "unnamed"


def placed(claim: Reported, *, seen_origins: tuple[str, ...], target_origin: str, asked: str = "") -> tuple[str, str] | None:
    """(address on the target, parameter) of a claim, or None when it is about another host.
    `seen_origins` are the origins that mean the target in this report, the one the tool was
    given first; a claim that names no address is about `asked`. A value the tool put into a parameter is
    replaced: the check brings its own."""
    try:
        parts = urlsplit(urljoin(seen_origins[0] + "/", claim.where or asked or "/"))
        origin = f"{parts.scheme}://{parts.netloc}".lower()
        pairs = parse_qsl(parts.query, keep_blank_values=True, max_num_fields=50)
    except ValueError:
        return None
    if origin not in (*(seen.lower() for seen in seen_origins), target_origin.lower()):
        return None
    parameter = claim.parameter if _PARAMETER.match(claim.parameter or "") else ""
    kept = [(name, value if name != parameter and _PLAIN_VALUE.match(value) else "1")
            for name, value in pairs if _PARAMETER.match(name)]
    if parameter and parameter not in dict(kept):
        kept.append((parameter, "1"))
    path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=~-._")[:500]
    if not path.startswith("/") or path.startswith("//"):
        return None
    return target_origin + path + (f"?{urlencode(kept)}" if kept else ""), parameter


def take_leads(tool: str, claims: Iterable[Reported], *, seen_origins: tuple[str, ...], target_origin: str,
               limit: int, report: ToolReport, asked: str = "") -> None:
    """Put the claims about the tested origin into `report`, one lead for a class, address
    and parameter, the most severe first, at most `limit`."""
    from harness.categories import canonicalize
    found: dict[tuple, Lead] = {}
    for claim in claims:
        spot = placed(claim, seen_origins=seen_origins, target_origin=target_origin, asked=asked)
        if spot is None:
            report.other_hosts += 1
            continue
        cls = canonicalize(claim.vulnerability_class) or "misconfig"
        method = claim.method.upper() if claim.method.upper() in _METHODS else "GET"
        severity = claim.severity.lower() if claim.severity.lower() in SEVERITIES else "low"
        key = (cls, spot[0].partition("?")[0], spot[1], method)
        rule, old = rule_name(claim.rule), found.get(key)
        rules = (rule,) if old is None else old.rules if rule in old.rules else (*old.rules, rule)[:10]
        if old is not None:
            severity = max(severity, old.severity, key=SEVERITIES.index)
        found[key] = Lead(tool, rules, cls, old.url if old else spot[0], method, spot[1], severity)
    ranked = sorted(found.values(), key=lambda x: -SEVERITIES.index(x.severity))
    known = {(x.vulnerability_class, x.url, x.parameter) for x in report.leads}
    fresh = [x for x in ranked if (x.vulnerability_class, x.url, x.parameter) not in known]
    room = max(0, limit - len(report.leads))
    report.leads.extend(fresh[:room])
    report.not_taken += len(fresh[room:])
