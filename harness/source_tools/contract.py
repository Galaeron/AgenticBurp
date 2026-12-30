"""A scanner's claim about a place in the source, and the one lead that all claims about a place become."""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from harness.outside_tools.contract import SEVERITIES, rule_name
from harness.source_map.folder import is_test, shown

SECRET, PACKAGE, OTHER = "leaked_key", "supply_chain", "misconfig"
_VENDORED = re.compile(r"(?i)(?:^|/)(?:node_modules|bower_components|vendor|third[_-]party|site-packages|dist|\.git)/|\.min\.\w+$|(?:^|/)(?:jquery|bootstrap)[\w.-]*\.js$")
_WRITTEN = re.compile(r"(?i)(?:^|/)(?:docs?|documentation)/|\.(?:md|rst|adoc|txt|ipynb)$|(?:^|[/._-])(?:example|sample)s?(?:\.[a-z0-9]+)?$|(?:^|[/.-])(?:template|dist)(?:\.[a-z0-9]+)?$|(?:^|/)(?:examples?|samples?)/")
_MADE_UP = re.compile(r"(?i)example|dummy|sample|placeholder|change[_-]?me|your[_-]?(?:key|token|secret|password|api)|fake|not[_-]?a[_-]?real|xxxx|1234567|abcdef|<[\w -]+>|\$\{")
_VERSION = re.compile(r"[^\w.+~:-]")


@dataclass(frozen=True)
class Claim:
    """What one line of a report says, as its reader understood it."""
    rule: str
    kind: str
    path: str                   # below the source folder
    line: int = 0
    severity: str = "low"
    package: str = ""
    version: str = ""
    cve: str = ""


@dataclass
class Lead:
    kind: str
    file: str
    line: int
    severity: str
    tools: dict[str, list[str]] = field(default_factory=dict)       # tool -> its rules
    low: str = ""                       # why it counts little: a test, an example, somebody else's code
    package: str = ""
    version: str = ""
    cves: list[str] = field(default_factory=list)
    reached: list[str] = field(default_factory=list)                # routes whose input the map follows to this place
    exploited: bool = False             # in CISA's list of holes that attackers use
    likelihood: float | None = None     # EPSS: how likely an attack within 30 days is

    def to_dict(self) -> dict:
        extra = {"low_because": self.low, "package": self.package, "version": self.version, "cves": self.cves, "reached_from": self.reached,
                 "known_exploited": self.exploited, "epss": self.likelihood}
        return {"class": self.kind, "file": self.file, "line": self.line, "tool_severity": self.severity, "tools": self.tools,
                **{name: value for name, value in extra.items() if value}}


def why_low(path: str, text: str = "") -> str:
    """Why a claim about this file (and its line's text) counts little, or ""."""
    if _VENDORED.search(path):
        return "code of others or a build's result"
    if is_test(path):
        return "a test"
    if _WRITTEN.search(path):
        return "documentation or an example"
    return "a value that reads made up" if text and _MADE_UP.search(text) else ""


def merge(claims: Iterable[tuple[str, Claim]], line_text=lambda path, line: "") -> list[Lead]:
    """One lead for a place and a class (or a package and version), whatever tools name it."""
    found: dict[tuple, Lead] = {}
    for tool, claim in claims:
        path = shown(claim.path)
        key = ("package", claim.package.lower(), claim.version) if claim.package else (claim.kind, path, claim.line)
        severity = claim.severity if claim.severity in SEVERITIES else "low"
        lead = found.get(key)
        if lead is None:
            text = line_text(claim.path, claim.line) if claim.kind == SECRET else ""
            lead = found[key] = Lead(claim.kind, path, claim.line, severity, low=why_low(path, text) if not claim.package else "",
                                     package=shown(claim.package), version=_VERSION.sub("", claim.version)[:60])
        lead.severity = max(lead.severity, severity, key=SEVERITIES.index)
        rules = lead.tools.setdefault(tool, [])
        if (rule := rule_name(claim.rule)) not in rules and len(rules) < 10:
            rules.append(rule)
        if claim.cve and claim.cve not in lead.cves:
            lead.cves.append(claim.cve)
    return _without_vague(list(found.values()))


def _without_vague(leads: list[Lead]) -> list[Lead]:
    """A claim of no class of ours goes into the lead of the same line that has one."""
    known = {(lead.file, lead.line): lead for lead in leads if lead.kind != OTHER and not lead.package and lead.line}
    out = []
    for lead in leads:
        home = known.get((lead.file, lead.line)) if lead.kind == OTHER and not lead.package else None
        if home is None:
            out.append(lead)
            continue
        for tool, rules in lead.tools.items():
            home.tools.setdefault(tool, []).extend(r for r in rules if r not in home.tools.get(tool, []))
    return out


def ordered(leads: list[Lead]) -> list[Lead]:
    """What is known to be attacked first, then what an input reaches, then likelihood and the tools' word. Only the order."""
    return sorted(leads, key=lambda x: (bool(x.low), not x.exploited, not x.reached, -(x.likelihood or 0.0), -SEVERITIES.index(x.severity), -len(x.tools),
                                        x.file, x.line, x.package))


__all__ = ["Claim", "Lead", "OTHER", "PACKAGE", "SECRET", "merge", "ordered", "why_low"]
