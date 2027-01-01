"""DefectDojo's "Generic Findings Import" JSON. A file for the operator to import; nothing
is uploaded.

`active` and `verified` come from the proof alone: a proven issue is active and verified; one
a retest closed is verified and mitigated; any other is neither, has severity Info whatever
it claims, and says so in its title.

A second import must not double an issue. DefectDojo compares the unique id or, as shipped
for this format, a hash of title, CWE and description. So those hold only what stays the same
between two exports; what changes (places, evidence, dates) goes into other fields. An
unproven issue has an id of its own: the importer keeps the severity of a finding it knows,
and an issue proven later would stay Info.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from harness import __version__
from harness.report_formats import items as it

# The importer refuses a document with any other key.
FIELDS = frozenset({
    "title", "description", "severity", "date", "cwe", "cvssv3", "cvssv3_score", "mitigation", "impact",
    "steps_to_reproduce", "severity_justification", "references", "active", "verified", "is_mitigated",
    "mitigated", "dynamic_finding", "static_finding", "unique_id_from_tool", "vuln_id_from_tool", "tags",
    "endpoints"})


def _description(item: it.Item) -> str:
    export = item.export
    head = {it.UNPROVEN: ["**Not proven.** No check of the harness confirmed this issue.", ""],
            it.TOOL_REPORTED: ["**Not proven.** An outside tool reported this; the harness did not reproduce it.", ""],
            }.get(item.state, [])
    return "\n".join([
        *head, f"Class: {it.code(item.cls)}", "",
        f"Request: {it.code(export.get('method') or 'any method')} {it.code(export.get('endpoint_family') or '/')}",
        "", f"Input: {it.code(export.get('affected_input'))}", "",
        f"Expected: {it.code((export.get('expected_vs_observed') or {}).get('expected'), 600)}", "",
        f"Issue number: {it.code(item.issue_id)}"])


def _changing(item: it.Item) -> dict[str, Any]:
    """The fields that may differ between two exports of the same issue."""
    export = item.export
    out: dict[str, Any] = {
        "steps_to_reproduce": "\n".join(it.fence("\n".join(it.one_line(s, 1000) for s in export.get("request_sequence") or ()))),
        "impact": it.code(export.get("impact"), 1000), "endpoints": list(item.places)}
    evidence = export.get("evidence")
    if evidence:
        out["severity_justification"] = "\n".join(["Evidence:", "", *it.fence(evidence)])
    history = export.get("run_history") or []
    if history:
        out["date"] = str(history[0].get("first_seen") or "")[:10]
    return {k: v for k, v in out.items() if v}


def _finding(item: it.Item) -> dict[str, Any]:
    from harness import cwe_ids
    from harness.writeups import _remediation_for
    proven = item.state in (it.PROVEN, it.CLOSED)
    mark = {it.UNPROVEN: "[not proven] ", it.TOOL_REPORTED: "[not proven, tool report] "}.get(item.state, "")
    tag = {it.UNPROVEN: "not-proven", it.TOOL_REPORTED: "tool-reported", it.CLOSED: "closed-by-retest"}.get(item.state)
    finding: dict[str, Any] = {
        "title": mark + item.title, "description": _description(item),
        "severity": item.severity.capitalize() if proven else "Info",
        "active": item.state == it.PROVEN, "verified": proven, "is_mitigated": item.state == it.CLOSED,
        "dynamic_finding": True, "static_finding": False,
        "unique_id_from_tool": item.issue_id + ("" if proven else ":not-proven"),
        "vuln_id_from_tool": item.cls, "mitigation": _remediation_for(item.export.get("vulnerability_class") or ""),
        "tags": ["agenticburp", *([tag] if tag else [])], **_changing(item)}
    cwe, cvss = cwe_ids.cwe_of_export(item.export), it.cvss_of(item)
    if cwe:
        finding.update({"cwe": cwe.number, "references": cwe.url})
    if cvss:
        finding.update({"cvssv3": cvss["vector"], "cvssv3_score": cvss["score"]})
    if item.closed_at:
        finding["mitigated"] = datetime.fromtimestamp(item.closed_at, timezone.utc).isoformat(timespec="seconds")
    if not proven and item.severity != "info":
        finding["severity_justification"] = "\n\n".join(filter(None, [
            f"Claimed severity {item.severity}. The claim is not proven and does not set the severity.",
            finding.get("severity_justification")]))
    return finding


def render(data: it.ReportData) -> bytes:
    """The document, UTF-8."""
    note = " ".join(filter(None, [data.run_state, "" if data.anything_tested else "Nothing was tested on this host."]))
    document = {"name": "AgenticBurp", "version": __version__, "dynamic_tool": True,
                "description": f"Assessment of {data.host}. {note}".strip(),
                "findings": [_finding(item) for item in data.items]}
    return json.dumps(document, indent=1, ensure_ascii=False).encode("utf-8") + b"\n"
