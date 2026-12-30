"""A submission text for each proven issue, in the fields and Markdown of HackerOne or
Bugcrowd, for the operator to read, complete and paste. Nothing is submitted.

An unproven issue, one only a tool reported and one a retest closed get no text: their number
is given instead. Bugcrowd's own taxonomy (VRT) is named only where the class means exactly
one of its entries, at the level that is certain; otherwise the field is empty and the
operator chooses.
"""
from __future__ import annotations

import json
from typing import Any

from harness.report_formats import items as it

HACKERONE, BUGCROWD = "hackerone", "bugcrowd"

# class -> an identifier of the Bugcrowd Vulnerability Rating Taxonomy (release 2026-07-08).
_MISCONFIGURATION, _INJECTION = "server_security_misconfiguration.", "server_side_injection."
_SESSION = "broken_authentication_and_session_management."
VRT_BY_CLASS: dict[str, str] = {
    "sqli": _INJECTION + "sql_injection",
    "xxe": _INJECTION + "xml_external_entity_injection_xxe",
    "ldap_injection": _INJECTION + "ldap_injection",
    "ssti": _INJECTION + "ssti",
    "command_injection": _INJECTION + "remote_code_execution_rce",
    "xss": "cross_site_scripting_xss",
    "dom_xss": "cross_site_scripting_xss",
    "csrf": "cross_site_request_forgery_csrf",
    "idor": "broken_access_control.idor",
    "open_redirect": "unvalidated_redirects_and_forwards.open_redirect",
    "ssrf": _MISCONFIGURATION + "server_side_request_forgery_ssrf",
    "path_traversal": _MISCONFIGURATION + "path_traversal",
    "race_condition": _MISCONFIGURATION + "race_condition",
    "http_request_smuggling": _MISCONFIGURATION + "request_smuggling",
    "h2_downgrade_smuggling": _MISCONFIGURATION + "request_smuggling",
    "ignored_length_smuggling": _MISCONFIGURATION + "request_smuggling",
    "cors": _MISCONFIGURATION + "unsafe_cross_origin_resource_sharing",
    "default_credentials": _MISCONFIGURATION + "using_default_credentials",
    "subdomain_takeover": _MISCONFIGURATION + "misconfigured_dns.subdomain_takeover",
    "oauth_redirect_address": _MISCONFIGURATION + "oauth_misconfiguration.insecure_redirect_uri",
    "framed_action": _MISCONFIGURATION + "clickjacking",
    "session_fixation": _SESSION + "session_fixation",
    "session_after_password_change": _SESSION + "failure_to_invalidate_session.on_password_change",
    "parallel_sessions": _SESSION + "concurrent_logins",
    "padding_oracle": "cryptographic_weakness.side_channel_attack.padding_oracle_attack",
    "formula_injection": "external_behavior.csv_injection",
    "script_inclusion": "sensitive_data_exposure.xssi",
    "photo_location": "sensitive_data_exposure.exif_geolocation_data_not_stripped_from_uploaded_images",
    "reset_link_poisoning": "sensitive_data_exposure.weak_password_reset_implementation."
                            "token_leakage_via_host_header_poisoning",
    "system_prompt_leak": "ai_application_security.prompt_injection.system_prompt_leakage",
}


def _steps(item: it.Item, engagement_id: str) -> list[str]:
    """The recorded requests of the proven members, else the export's own sequence."""
    from harness import evidence_ledger, issues
    members = zip(item.export.get("member_ids") or (), item.export.get("member_evidence") or ())
    lines: list[str] = []
    for member_id, member in members:
        if member.get("state") != "confirmed" or not member_id:
            continue
        recipe = evidence_ledger.reproduction_recipe_persisted(member_id, engagement_id=engagement_id)
        for step in recipe.get("steps") or []:
            if step.get("request"):
                sent = f"{(step.get('method') or '').upper()} {issues.redact_url(str(step['request']))}".strip()
                answer = f", answer: {it.code(step['response'], 200)}" if step.get("response") else ""
                lines.append(f"Send {it.code(sent, 1000)}{answer}")
        if lines:
            break
    if not lines:
        lines = [it.code(str(s).partition(". ")[2] or s, 600) for s in item.export.get("request_sequence") or ()]
    return [f"{n}. {line}" for n, line in enumerate(lines, 1)]


def _fields(item: it.Item, platform: str) -> dict[str, Any]:
    from harness import cwe_ids
    cwe, cvss = cwe_ids.cwe_of_export(item.export), it.cvss_of(item)
    fields: dict[str, Any] = {"title": item.title, "asset": item.places[0] if item.places else ""}
    if platform == HACKERONE:
        fields.update({"weakness": f"{cwe.id}: {cwe.name}" if cwe else "",
                       "severity": "none" if item.severity == "info" else item.severity,
                       "cvss_vector": cvss["vector"] if cvss else ""})
    else:
        fields.update({"vrt": VRT_BY_CLASS.get(item.export.get("vulnerability_class") or "", ""),
                       "cwe": cwe.id if cwe else "", "cvss_vector": cvss["vector"] if cvss else ""})
    return fields


def _markdown(item: it.Item, fields: dict[str, Any], platform: str, engagement_id: str) -> str:
    from harness.writeups import _remediation_for
    export, expected = item.export, item.export.get("expected_vs_observed") or {}
    names = {"title": "Title", "asset": "Asset", "weakness": "Weakness", "severity": "Severity",
             "cvss_vector": "CVSS vector", "vrt": "VRT category", "cwe": "Weakness"}
    lines = [*(f"- **{names[key]}:** {it.code(value) if value else '(choose: not certain from the proof)'}"
               for key, value in fields.items()), "",
             "## Summary" if platform == HACKERONE else "## Description", "",
             f"Class {it.code(item.cls)} at {it.code(export.get('endpoint_family') or '/')}, "
             f"input {it.code(export.get('affected_input'))}.", "",
             f"Expected: {it.code(expected.get('expected'), 600)}", "",
             f"Observed: {it.code(expected.get('observed'), 600)}", "",
             "## Steps To Reproduce", "", "Use your own session where a value is shown as redacted.", "",
             *_steps(item, engagement_id), "",
             "## Supporting Material" if platform == HACKERONE else "## Proof of Concept", "",
             *it.fence(export.get("evidence") or "(no evidence text recorded)"), "",
             "Proven at:", "", *(f"- {it.code(place, 1000)}" for place in item.places), "",
             "## Impact", "", it.code(export.get("impact"), 1000), "",
             "## Suggested Fix", "", _remediation_for(export.get("vulnerability_class") or "")]
    return "\n".join(lines) + "\n"


def submissions(data: it.ReportData, platform: str) -> list[dict[str, Any]]:
    """[{"issue_id", "filename", "fields", "markdown"}], one per open proven issue."""
    out = []
    for item in data.of(it.PROVEN):
        fields = _fields(item, platform)
        out.append({"issue_id": item.issue_id, "filename": f"{platform}-{item.issue_id}.md", "fields": fields,
                    "markdown": _markdown(item, fields, platform, data.engagement_id)})
    return out


def render(data: it.ReportData, platform: str) -> bytes:
    """All texts as one JSON document, UTF-8, with what was left out."""
    document = {"platform": platform, "host": data.host, "submitted": False,
                "note": "Read and complete each text before you submit it. Only proven issues are listed.",
                "left_out": {"unproven": len(data.of(it.UNPROVEN)), "tool_reported": len(data.of(it.TOOL_REPORTED)),
                             "closed_by_retest": len(data.of(it.CLOSED))},
                "submissions": submissions(data, platform)}
    return json.dumps(document, indent=1, ensure_ascii=False).encode("utf-8") + b"\n"
