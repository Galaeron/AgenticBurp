"""What every export format reads: the host's issues with the state each may be shown in,
what was tested clean, what could not be tested, and the escaping of target text.

The state is the issue export's own (issues.evidence_state) plus one question the export
does not answer: whether a retest has since shown the issue closed (issue_retest). An issue
is closed only when every proven place of it was retested, held, and was not proven again
afterwards; a retest of one place leaves the others open.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlsplit

PROVEN = "proven"
CLOSED = "closed"              # proven once; the newest retest of each place held
TOOL_REPORTED = "tool_reported"    # an outside tool's detection the harness did not reproduce
UNPROVEN = "unproven"

SEVERITIES = ("info", "low", "medium", "high", "critical")


@dataclass(frozen=True)
class Item:
    """One issue of the export, with the state a format may show it in."""
    issue_id: str
    cls: str
    title: str
    state: str
    severity: str              # of the proven members; an unproven issue's is only a claim
    places: tuple[str, ...]    # for a proven issue the proven places only
    unproven_places: int       # further places of a proven issue that are not proven
    closed_at: float
    export: dict


@dataclass(frozen=True)
class ReportData:
    host: str
    items: tuple[Item, ...]
    clean: tuple[dict, ...]        # report_negatives.tested_clean_entries
    not_tested: tuple[dict, ...]   # {"vulnerability_class", "target", "why", "detail"}
    run_state: str = ""            # run_handoff.run_state_line: "" when the newest run finished
    clean_elsewhere: int = 0       # clean results that may belong to another engagement or user
    engagement_id: str = ""
    evidence_digest: str = ""
    options: dict = field(default_factory=dict)

    def of(self, *states: str) -> list[Item]:
        return [i for i in self.items if i.state in states]

    @property
    def anything_tested(self) -> bool:
        return bool(self.clean or self.of(PROVEN, CLOSED))


# --- text of the target ---------------------------------------------------------------

def _visible(text: Any, keep: str = "") -> str:
    """`text` without control, format (direction marks, zero-width) and unpaired characters,
    which XML forbids or a reader cannot see; `keep` names the ones that stay."""
    return "".join(c if c in keep or unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp")
                   else " " for c in str(text if text is not None else ""))


def one_line(text: Any, limit: int = 300) -> str:
    """Target text as one masked line without control characters."""
    from harness import issues
    line = " ".join(_visible(issues.redact(_visible(text, "\r\n\t"))).split())
    return line if len(line) <= limit else line[:limit - 1] + "…"


def block(text: Any, limit: int = 4000) -> str:
    """Target text as masked lines, for a place that shows text as it is."""
    from harness import issues
    out = issues.redact(_visible(text, "\r\n\t")).replace("\r\n", "\n").replace("\r", "\n").strip()
    return out if len(out) <= limit else out[:limit - 1] + "…"


def code(text: Any, limit: int = 300) -> str:
    """Target text in a Markdown code span: no markup, link or mention is read there."""
    line = one_line(text, limit).replace("`", "'")
    return f"`{line}`" if line else "`(empty)`"


def fence(text: Any, limit: int = 4000) -> list[str]:
    """Target text in a Markdown code block it cannot end."""
    return ["```text", block(text, limit).replace("`", "'"), "```"]


def class_name(cls: Any) -> str:
    """A class as letters, digits, dots, blanks, "-" and "_". It is free text where the
    harness does not know the class."""
    return re.sub(r"[^A-Za-z0-9 ._-]+", "_", one_line(cls, 80)).strip(" ._-") or "unknown"


def safe_id(value: Any) -> str:
    """An identifier as a part of a file name."""
    return re.sub(r"[^A-Za-z0-9_-]+", "_", str(value or "")).strip("_")[:80] or "none"


def place(url: str) -> str:
    """A URL without user, query and fragment, in ASCII: enough to say where. A query can
    hold a value of the target's, and importers refuse some characters."""
    try:
        parts = urlsplit(_visible(url).strip())
        netloc, path = parts.netloc.rpartition("@")[2], parts.path or "/"
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https", "ws", "wss") or not netloc:
        return ""
    netloc = netloc.encode("idna").decode("ascii") if not netloc.isascii() and _idna(netloc) else netloc
    return f"{parts.scheme}://{quote(netloc, safe='.:[]-')}{quote(one_line(path, 1000), safe='/%:@!$&()*+,;=~.-_{}')}"


def _idna(netloc: str) -> bool:
    try:
        netloc.encode("idna")
        return True
    except UnicodeError:
        return False


# --- the host's data ------------------------------------------------------------------

def _state_of(export: dict) -> str:
    """The export's own verdict; anything but its two proven words is unproven."""
    state = export.get("evidence_state")
    if state == "confirmed" and export.get("confirmed") is True:
        return PROVEN
    return TOOL_REPORTED if state == "tool_reported" else UNPROVEN


def _closed_at(export: dict, engagement_id: str) -> float:
    """When the last open place of a proven issue was seen closed by a retest, else 0.0."""
    from harness import issue_retest, store
    records = [r for r in issue_retest.retest_history(export.get("issue_id") or "", engagement_id=engagement_id)
               if r.get("outcome") in (issue_retest.FIXED, issue_retest.STILL_PRESENT)]
    if not records:
        return 0.0
    newest = {r.get("case_id") or "": r for r in sorted(records, key=lambda r: r.get("at") or 0)}
    proven = [m for m in export.get("member_evidence") or () if m.get("confirmed")]
    closed = []
    for case_id in {m.get("case_id") or "" for m in proven}:
        record = newest.get(case_id)
        if not case_id or record is None or record["outcome"] != issue_retest.FIXED:
            return 0.0
        again = max((p.get("created_at") or 0 for p in store.proofs_for_case(case_id)
                     if p.get("verdict") == "confirmed"), default=0)
        if again >= (record.get("at") or 0):
            return 0.0
        closed.append(float(record["at"]))
    return max(closed, default=0.0)


def item_of(export: dict, *, engagement_id: str = "") -> Item:
    """One issue export as the item every format reads."""
    from harness import severity_calibration
    state, members = _state_of(export), export.get("member_evidence") or []
    closed_at = _closed_at(export, engagement_id) if state == PROVEN else 0.0
    shown = [m for m in members if m.get("state") == "confirmed"] if state == PROVEN else members
    places = tuple(dict.fromkeys(p for m in shown if (p := place(m.get("url") or ""))))
    every = {p for m in members if (p := place(m.get("url") or ""))}
    return Item(issue_id=safe_id(export.get("issue_id")), cls=class_name(export.get("vulnerability_class")),
                title=one_line(export.get("title"), 250), state=CLOSED if closed_at else state,
                severity=severity_calibration.sarif_level_label(export), places=places,
                unproven_places=len(every - set(places)), closed_at=closed_at, export=export)


def _host_label(url: str) -> str:
    from harness import store
    return one_line(store.host_of(url), 200)


def _coverage(url: str, engagement_id: str, captured_principal: str | None) -> tuple[list, list, int]:
    """(clean entries, not tested entries, clean entries left out) of the host's stored checks.

    The stored checks do not say which engagement or captured user they ran for. For a named
    one, a clean result on an address outside its own findings is counted and not shown as
    tested: it may be another's."""
    from harness import report_generator, report_negatives, security, store
    host = store.host_of(url)
    findings = store.all_host_findings(url, include_suppressed=True, engagement_id=engagement_id,
                                       captured_principal=captured_principal, include_chains=True)
    urls = {security.redact_secrets_in_url(f["url"]) for f in findings}
    coverage = store.coverage_report(host)
    left_out = 0
    if engagement_id or captured_principal is not None:
        for cell in coverage:
            tested = cell.get("tested") or []
            cell["tested"] = [leg for leg in tested if leg.get("url") in urls]
            left_out += len(tested) - len(cell["tested"])
            cell["not_tested"] = [leg for leg in cell.get("not_tested") or [] if leg.get("url") in urls]
            if not cell["tested"] and cell.get("status") == "tested_clean":
                cell["status"] = "not_dispatched"
    clean = report_generator._tested_clean_for(host, findings, coverage)
    open_ = report_negatives.partly_tested_entries(coverage)
    open_ += [{"vulnerability_class": cell.get("category") or "", "target": "the host",
               "why": cell.get("reason") or "no check was run", "detail": ""}
              for cell in coverage if cell.get("status") == "not_tested" and not cell.get("not_tested")]
    return clean, open_, left_out


def gather(url: str, *, config: Any = None, engagement_id: str = "",
           captured_principal: str | None = None) -> ReportData:
    """Read everything the formats show for `url`'s host from the store. Blocking; sends nothing."""
    from harness import evidence_bundle, report_generator, run_handoff, store
    exports = report_generator.export_issues_for_host(
        url, config=config, engagement_id=engagement_id, captured_principal=captured_principal)
    items: dict[str, Item] = {}
    for export in exports:
        item = item_of(export, engagement_id=engagement_id)
        held = items.get(item.issue_id)
        if held is None or (held.state != PROVEN and item.state == PROVEN):
            items[item.issue_id] = item
    clean, not_tested, left_out = _coverage(url, engagement_id, captured_principal)
    handoff = report_generator._latest_handoff(store.host_of(url), config)
    # As in the Markdown report: stored findings without a recorded run are analysed traffic.
    run_state = run_handoff.run_state_line(handoff) if handoff or not exports else ""
    rank = {s: n for n, s in enumerate((PROVEN, CLOSED, TOOL_REPORTED, UNPROVEN))}
    ordered = sorted(items.values(), key=lambda i: (rank[i.state], -SEVERITIES.index(i.severity), i.issue_id))
    return ReportData(host=_host_label(url), items=tuple(ordered), clean=tuple(clean),
                      not_tested=tuple(not_tested), run_state=one_line(run_state, 600), clean_elsewhere=left_out,
                      engagement_id=one_line(engagement_id, 128),
                      evidence_digest=evidence_bundle.current_evidence_digest())


def cvss_of(item: Item) -> dict | None:
    """{"vector", "score"} of a proven issue's proof vector; None for any other."""
    vector = item.export.get("cvss")
    if item.state not in (PROVEN, CLOSED) or not isinstance(vector, dict) or vector.get("kind") != "proof":
        return None
    return {"vector": vector["vector"], "score": float(vector["score"])}


def left_out_line(data: ReportData) -> str:
    """How many issues a format without a place for them leaves out; "" for none."""
    unproven, tool = len(data.of(UNPROVEN)), len(data.of(TOOL_REPORTED))
    if not unproven + tool:
        return ""
    return (f"{unproven + tool} issue(s) left out because the harness did not prove them "
            f"({unproven} unproven, {tool} reported by an outside tool only)")
