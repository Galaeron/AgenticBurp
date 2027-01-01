"""What a setting audit reads and how it reports: accounts, rules, readings, findings."""
from __future__ import annotations

import datetime as _dt
import os
import re
from collections.abc import Awaitable, Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

from harness.models import HttpExchange
from harness.validators.base import ValidationResult

LEG = "setting_audit"
FINDING_CLASS = "insecure_setting"
MAX_ACCOUNT_BYTES = 64 * 1024
MAX_READINGS = 200                      # of one rule; the rest is counted
_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")


class AccountUnusable(ValueError):
    """The account cannot be used; the message never holds any of it."""


class NotRead(Exception):
    """A setting could not be read; the message is safe to show. `status` is the provider's, or 0."""

    def __init__(self, reason: str, status: int = 0):
        self.status = status
        super().__init__(reason)


class Stopped(NotRead):
    """The run, the terms or a limit ended the audit: nothing more is asked."""


def account_text(file: str, variable: str) -> str:
    """The text of the account the operator named, from its file or environment variable."""
    if bool(file) == bool(variable):
        raise AccountUnusable("name either account_file or account_env")
    if variable:
        if not (text := os.environ.get(variable, "")):
            raise AccountUnusable("the environment variable named in account_env is empty")
        return text
    try:
        with Path(file).open("rb") as handle:
            data = handle.read(MAX_ACCOUNT_BYTES + 1)
        text = data.decode("utf-8")
    except (OSError, UnicodeError) as exc:
        raise AccountUnusable(f"the account file cannot be read ({type(exc).__name__})") from None
    if len(data) > MAX_ACCOUNT_BYTES or not text.strip():
        raise AccountUnusable("the account file is empty or too large")
    return text


@dataclass(frozen=True)
class Rule:
    """One rule a setting can break. `sentence` is what the finding quotes."""
    name: str
    sentence: str
    severity: str
    fix: str


@dataclass(frozen=True)
class Reading:
    """One setting that breaks its rule, as the provider gave it. `by_design` says why it is an
    observation all the same, and no finding."""
    rule: Rule
    resource: str
    setting: str
    by_design: str = ""


@dataclass
class Provider:
    """One account to audit. `identity` reads back who the login belongs to, `writes` names what
    it may change (None: that could not be read), `control` is a read with a made-up login that
    must be refused, `reads` gives the readings of each rule."""
    kind: str
    name: str
    host: str                            # shown in a finding's address
    calls: Any                           # calls.Caller
    identity: Callable[[], Awaitable[str]]
    writes: Callable[[], Awaitable[list[str] | None]]
    control: Callable[[], Awaitable[bool]]
    reads: list[tuple[Rule, Callable[[], Awaitable[list[Reading]]]]]
    skipped: dict[str, str] = field(default_factory=dict)     # "rule resource": why it was not read
    asked_wrong: str = "the same question with a made-up login"


@dataclass(frozen=True)
class ToolLead:
    """A claim of an outside tool about the audited account. `rule`: the harness's own rule
    on the same subject, or ""."""
    tool: str
    check: str
    resource: str
    severity: str
    rule: str = ""


@dataclass
class Confirmed:
    reading: Reading
    artifacts: tuple[str, str, str] = ("", "", "")      # first read, second read, made-up login


@dataclass
class AuditReport:
    """`status` is read | not_run | stopped."""
    kind: str
    name: str
    host: str = ""
    asked_wrong: str = ""
    status: str = "not_run"
    reason: str = ""
    warnings: list[str] = field(default_factory=list)
    requests: int = 0
    rules: dict[str, str] = field(default_factory=dict)       # rule: read, or why it was not
    not_read: dict[str, str] = field(default_factory=dict)    # single resources
    confirmed: list[Confirmed] = field(default_factory=list)
    observed: list[Reading] = field(default_factory=list)
    not_kept: int = 0
    tool: dict = field(default_factory=dict)
    leads: list[ToolLead] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"kind": self.kind, "name": self.name, "status": self.status, "reason": self.reason,
                "warnings": list(self.warnings), "requests": self.requests, "rules": dict(self.rules),
                "not_read": dict(list(self.not_read.items())[:100]), "findings": len(self.confirmed),
                "observations": len(self.observed), "readings_past_the_limit": self.not_kept, "tool": dict(self.tool),
                "leads": len(self.leads)}


async def each(skipped: dict[str, str], rule: Rule, resources: Iterable[str],
               read: Callable[[str], Awaitable[list[Reading]]]) -> list[Reading]:
    """`read(resource)` of each. One that cannot be read is named in `skipped` and left out; when
    none could be read, the rule was not."""
    out: list[Reading] = []
    asked, failed = 0, ""
    for resource in resources:
        asked += 1
        try:
            out += await read(resource)
        except Stopped:
            raise
        except NotRead as exc:
            asked, failed = asked - 1, str(exc)
            skipped[f"{rule.name} {plain(resource)}"] = failed
    if failed and not asked:
        raise NotRead(failed)
    return out


def moment(text: str) -> _dt.datetime:
    """A provider's date, with its zone."""
    try:
        made = _dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise NotRead("a date cannot be read") from None
    return made if made.tzinfo else made.replace(tzinfo=_dt.timezone.utc)


def a_year_ago() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=365)


def plain(text: Any, limit: int = 200) -> str:
    """A name or setting of the provider on one line."""
    return _CONTROL.sub(" ", str(text))[:limit]


def address(host: str, rule: str, resource: str) -> str:
    """The address a finding is kept under. It names the setting; nothing is fetched from it."""
    return f"https://{host}/{quote(rule, safe='')}/{quote(plain(resource), safe='')}"


def finding_records(reports: list[AuditReport]) -> Iterator[tuple[dict, ValidationResult | None, HttpExchange]]:
    """(finding, ValidationResult or None, exchange) of every report."""
    for report in reports:
        def finding(rule: str, resource: str, severity: str, confidence: float, summary: str, evidence: str, fix: str,
                    where: str = report.host, **more) -> dict:
            return {"vulnerability_class": FINDING_CLASS, "severity": severity, "confidence": confidence, "confirmed": False,
                    "basis": "derived", "validator": LEG, "method": "GET", "url": address(where, rule, resource),
                    "parameter": rule, "summary": summary, "evidence": evidence, "suggested_test": fix, **more}
        account = f"{report.kind} {report.name}"
        also = {(lead.rule, lead.resource): lead for lead in report.leads if lead.rule}
        for item in report.confirmed:
            r, first, second, refused = item.reading, *item.artifacts
            tool = also.get((r.rule.name, r.resource))
            summary = f"{r.resource}: {r.setting} ({account})"
            evidence = (f"Rule: {r.rule.sentence} Read twice from the provider itself, both times \"{r.setting}\"; "
                        f"{report.asked_wrong} was refused." + (f" {tool.tool} reported it too ({tool.check})." if tool else ""))
            done = finding(r.rule.name, r.resource, r.rule.severity, 0.95, summary, evidence, r.rule.fix)
            yield done, ValidationResult(
                LEG, "confirmed", FINDING_CLASS, confidence=0.95, severity=r.rule.severity, summary=summary, evidence=evidence,
                mechanism_classes=(FINDING_CLASS,)).with_artifacts(baseline=first, attack=second, controls=[refused]), \
                HttpExchange(url=done["url"], method="GET")
        for r in report.observed:
            done = finding(r.rule.name, r.resource, "info", 0.3, f"Observation: {r.resource}: {r.setting} ({account})",
                           f"Rule: {r.rule.sentence} No finding: {r.by_design}.", r.rule.fix)
            yield done, None, HttpExchange(url=done["url"], method="GET")
        proved = {(c.reading.rule.name, c.reading.resource) for c in report.confirmed}
        for lead in report.leads:
            if (lead.rule, lead.resource) in proved:
                continue
            own = "The harness read the same subject itself and found nothing. " \
                if report.rules.get(lead.rule) == "read" and lead.rule not in {rule for rule, _ in proved} else ""
            done = finding(lead.check, lead.resource, "info", 0.3, f"Lead of {lead.tool}: {lead.check} on {lead.resource} ({account})",
                           f"{own}A tool's report is a claim: no read of the harness has proved it.",
                           "Read the setting in the provider's console.", basis_tool=lead.tool, tool_severity=lead.severity)
            yield done, None, HttpExchange(url=done["url"], method="GET")
