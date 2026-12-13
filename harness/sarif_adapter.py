"""Versioned SARIF (2.1.0) export adapter (P2.4/R09).

Export renders this harness's issue exports (issues.export_issue) as a
standard SARIF document another tool (a dashboard, a ticketing pipeline, a
different scanner's aggregator) can consume. (The SARIF import path had no
production caller and was deleted as dead code, refactor item 14, 2026-12-13.)

Each result carries issue id, tool/rule name+version, source revision, the
request METHOD, the AFFECTED INPUT, the ORIGINAL severity (not just its lossy
SARIF `level` bucket), the observation type, and evidence references.
SARIF's `level` enum (error/warning/note/none) is coarser than this harness's
5-value severity scale (critical/high/medium/low/info) -- `level` folds
critical+high into "error" and low+info into "note" -- so the original
severity is additionally stamped into `properties.originalSeverity` (R09).
`observation_type` is driven by the OWN issue export's oracle verification
state (`oracle_verified`/`verification_state`), not just the legacy
`confirmed` flag, so it distinguishes "oracle-verified", "leg-confirmed-only",
and "candidate" instead of collapsing the first two.
"""
from __future__ import annotations

from harness import __version__ as _HARNESS_VERSION

SARIF_SCHEMA_URI = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_NAME = "AgenticBurp"

_LEVEL_BY_SEVERITY = {
    "critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note",
}

# The properties/fields this adapter's export schema actually understands and
# round-trips. `validate_sarif_shape` uses this to describe an unsupported
# document honestly instead of silently pretending a partial parse is complete.
_REQUIRED_TOP_LEVEL_KEYS = ("version", "runs")
_REQUIRED_RUN_KEYS = ("tool", "results")


def _observation_type(issue_export: dict) -> str:
    """R09: driven by the OWN issue export's oracle-verification state, not
    just the legacy `confirmed` flag -- so an oracle-verified finding and a
    merely leg-confirmed one are no longer indistinguishable on export.

    R16: a confirmed finding whose class has NO deterministic leg (a passive
    header/content check such as CORS/CSP) is a confirmed OBSERVATION -- the
    same distinction the Markdown report draws ("Confirmed Observations" vs
    "Confirmed Exploits") -- not a "confirmed_exploit"."""
    if issue_export.get("oracle_verified") or issue_export.get("verification_state") == "verified":
        return "oracle_verified"
    if issue_export.get("confirmed"):
        if issue_export.get("evidence_maturity") == "confirmed_observation":
            return "confirmed_observation"
        return "confirmed_exploit"
    return "candidate"


# R16: the evidence-maturity vocabulary confirmation_gate.finding_triage can emit,
# and the visible (message-text, not property-bag) marker an UNCONFIRMED result
# carries so a SARIF viewer that shows only `level` + `message` cannot read an
# unverified or negatively-reviewed HIGH-impact result as a confirmation. The
# marker is derived from the harness-owned maturity, never from model text.
_KNOWN_MATURITIES = frozenset({
    "confirmed", "confirmed_observation", "controlled_negative", "review_rejected",
    "unverified", "unverified_no_leg",
})
_MESSAGE_MARKER_BY_MATURITY = {
    "unverified_no_leg": "[UNVERIFIED: no confirmation leg; manual verification] ",
    "unverified": "[UNVERIFIED: confirmation not established; manual verification] ",
    "controlled_negative": "[NOT CONFIRMED: controlled negative] ",
    "review_rejected": "[NOT CONFIRMED: review rejected] ",
}


def _effective_state(issue_export: dict) -> tuple[str, str]:
    """(evidence_maturity, triage_priority) a SARIF result may truthfully carry.

    Fail-safe at the export boundary: an unknown/missing maturity is
    "unverified", and a confirmed* maturity is honoured only when the
    harness-owned `confirmed`/oracle fields agree (observation_type != candidate)
    -- an export dict cannot self-declare a confirmation. Unverified states
    always carry the manual-verification priority."""
    maturity = issue_export.get("evidence_maturity") or "unverified"
    priority = issue_export.get("triage_priority") or "manual_verification"
    if maturity not in _KNOWN_MATURITIES:
        maturity = "unverified"
    if maturity.startswith("confirmed") and _observation_type(issue_export) == "candidate":
        maturity = "unverified"
    if maturity.startswith("unverified"):
        priority = "manual_verification"
    return maturity, priority


def _message_marker(issue_export: dict) -> str:
    """Visible unconfirmed-state prefix for the result message ("" when confirmed)."""
    if _observation_type(issue_export) != "candidate":
        return ""
    return _MESSAGE_MARKER_BY_MATURITY.get(_effective_state(issue_export)[0], "")


def _uri_for(issue_export: dict) -> str:
    return f"{issue_export.get('host', '')}{issue_export.get('endpoint_family', '') or '/'}"


def validate_sarif_shape(sarif_doc: dict) -> list[str]:
    """Describe, honestly, which parts of `sarif_doc` this adapter's schema
    does NOT recognize/support, rather than silently ignoring them (R09: "the
    existing 'valid minimal SARIF' test checks a few keys, not the SARIF
    schema"). Returns a list of human-readable problems; an empty list means
    the document has the minimal SARIF 2.1.0 shape a consumer expects. This is
    NOT a full SARIF 2.1.0 JSON-schema validator -- it checks the structural
    keys this adapter itself reads."""
    problems: list[str] = []
    for key in _REQUIRED_TOP_LEVEL_KEYS:
        if key not in sarif_doc:
            problems.append(f"missing required top-level key {key!r}")
    for i, run in enumerate(sarif_doc.get("runs") or []):
        for key in _REQUIRED_RUN_KEYS:
            if key not in run:
                problems.append(f"runs[{i}] missing required key {key!r}")
    return problems


def export_issues_to_sarif(issue_exports: list[dict], *, source_revision: str = "") -> dict:
    """Render a list of issues.export_issue()-shaped dicts as a SARIF 2.1.0
    document. `source_revision` (e.g. a git sha) is stamped on every result
    so an importer can tell which code state produced it."""
    rules_by_id: dict[str, dict] = {}
    results = []
    for exp in issue_exports:
        maturity, priority = _effective_state(exp)
        rule_id = exp.get("vulnerability_class", "unknown")
        rules_by_id.setdefault(rule_id, {
            "id": rule_id, "name": rule_id,
            "properties": {"toolVersion": _HARNESS_VERSION},
        })
        props = {}
        if exp.get("report_section"):
            # HU-8: the report section this issue sits in (only set when the
            # scanner-overlap appendix moved it), so a consumer can make the split.
            props = {"reportSection": exp["report_section"],
                     "scannerOverlapClass": exp.get("scanner_overlap_class", "")}
        results.append({
            "ruleId": rule_id,
            "level": _LEVEL_BY_SEVERITY.get((exp.get("severity") or "info").lower(), "note"),
            "message": {"text": _message_marker(exp) + (exp.get("title", "") or exp.get("evidence", ""))},
            "locations": [{
                "physicalLocation": {"artifactLocation": {"uri": _uri_for(exp)}},
            }],
            "properties": {
                "issue_id": exp.get("issue_id", ""),
                "captured_auth_contexts": exp.get("captured_auth_contexts", []),
                "observation_type": _observation_type(exp),
                "evidence_refs": exp.get("proof_references", []),
                "sourceRevision": source_revision,
                # R09: fields SARIF's own result schema has no first-class slot
                # for, preserved as versioned properties instead of silently
                # dropped -- method, affected input, and the ORIGINAL severity
                # (lossy through `level`'s 4-bucket enum otherwise).
                "requestMethod": exp.get("method", ""),
                "affectedInput": exp.get("affected_input", ""),
                "originalSeverity": exp.get("severity", ""),
                "evidence_maturity": maturity,
                "triage_priority": priority,
                "impact_severity": exp.get("impact_severity", exp.get("severity", "info")),
                # I16: the issue's next step (no SARIF slot; advisory text only).
                "suggestedTest": exp.get("suggested_test", ""),
                "propertiesSchemaVersion": "1",
                **props,
            },
        })
    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {"driver": {"name": TOOL_NAME, "version": _HARNESS_VERSION,
                                "rules": list(rules_by_id.values())}},
            "properties": {"sourceRevision": source_revision},
            "results": results,
        }],
    }


