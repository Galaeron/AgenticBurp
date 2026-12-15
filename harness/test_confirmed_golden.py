"""Golden output test for refactor item 2: one way of saying a finding is "confirmed".

A realistic engagement's findings (an SQLi proved by a leg, a tool-reported
detection, a passive CORS observation, a refuted XSS, a downgraded IDOR, an
untested SSRF, a confirmation whose proof is missing, an environment observation)
go through the real outputs that say "confirmed":

  - the findings API rows (store.all_host_findings: confirmed, lifecycle_state,
    lead_reason, proof_status) and the Finding JSON (evidence_maturity, triage);
  - the Markdown report and the issue exports;
  - SARIF (level, observation type, message marker);
  - the coverage report (cell status and counts);
  - the per-validator ValidationReport JSON, its proof Verdict and coverage cell.

The fixture (testing_fixtures/confirmed_golden.json) was recorded from the code
BEFORE the confirmation state was given one source of truth (batch H). Keep it
byte-identical; regenerate only on an intended change, listed in the commit:
    python -m harness.test_confirmed_golden --record
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

FIXTURE = os.path.join(os.path.dirname(__file__), "testing_fixtures", "confirmed_golden.json")
HOST = "http://127.0.0.1:3000"


def _ex(method: str, path: str):
    from harness.models import HttpExchange
    return HttpExchange(method=method, url=HOST + path, request_headers={},
                        request_body="", response_status=200, response_headers={},
                        response_body="")


def _finding(cls: str, *, severity="medium", confidence=0.5, verdict=None, **kw):
    from harness.models import Finding
    return Finding(vulnerability_class=cls, confidence=confidence, severity=severity,
                   summary=f"{cls} on the captured request", evidence=f"{cls} evidence",
                   suggested_test=f"verify {cls}", basis="derived", review_verdict=verdict, **kw)


# (validator, status, confirmed, control_outcome, evidence_source): the result
# shapes the legs produce. Each is a pair the code agrees on today.
_RESULTS = (
    ("sqlmap", "confirmed", True, "", ""),
    ("sqlmap", "confirmed", True, "", "tool_reported"),
    ("cross_identity", "not_confirmed", False, "control_held", ""),
    ("cross_identity", "not_confirmed", False, "", ""),
    ("browser_xss", "inconclusive", False, "", ""),
    ("ssrf", "blocked", False, "", ""),
    ("ssrf", "error", False, "not_run", ""),
    ("csp", "skipped", False, "", ""),
)


def _record_engagement() -> dict:
    """Run the scenario against a fresh store and return every output, normalised."""
    from harness import cache, store
    from harness.confirmation_gate import lifecycle_counts
    from harness.evidence import ProofRecord, TestCaseRef, Verdict
    from harness.models import ValidationReport
    from harness.report_generator import generate_markdown_report, issue_exports
    from harness.sarif_adapter import export_issues_to_sarif
    from harness.validators.base import ValidationResult

    out: dict = {}
    ids: dict[str, str] = {}

    def proof(cls, path, validator, status, confirmed, **kw):
        case = TestCaseRef.make(run_id="golden", request_template_id=path, check_id=cls)
        pr = ProofRecord.from_validation_result(case=case, validator=validator, status=status,
                                                confirmed=confirmed, **kw)
        ok, reason = store.persist_proof_record(pr)
        assert ok, reason
        ids[pr.proof_id] = f"<proof:{cls}>"
        return pr, case

    sqli, sqli_case = proof("sql injection", "/rest/products/search", "sqlmap", "confirmed", True)
    tool, tool_case = proof("sql injection", "/rest/user/login", "sqlmap", "confirmed", True,
                            evidence_source="tool_reported")
    cors, cors_case = proof("cors misconfiguration", "/api/Quantitys", "cors_validator",
                            "confirmed", True)
    rows = [
        (_ex("GET", "/rest/products/search"), _finding(
            "sql injection", severity="high", confidence=0.95, verdict="validator-confirmed",
            confirmed=True, confirmed_by_leg="sqlmap", proof_id=sqli.proof_id,
            case_id=sqli_case.case_id, parameter_location="query", parameter_name="q")),
        (_ex("POST", "/rest/user/login"), _finding(
            "sql injection", severity="high", confidence=0.9, verdict="validator-confirmed",
            confirmed=True, confirmed_by_leg="sqlmap", proof_id=tool.proof_id,
            case_id=tool_case.case_id, parameter_location="body_json", parameter_name="email")),
        (_ex("GET", "/api/Quantitys"), _finding(
            "cors misconfiguration", severity="low", confidence=0.95,
            verdict="validator-confirmed", confirmed=True, confirmed_by_leg="cors_validator",
            proof_id=cors.proof_id, case_id=cors_case.case_id)),
        (_ex("GET", "/rest/track-order/1"), _finding(
            "reflected xss", confidence=0.35, severity="low", verdict="unconfirmed_hypothesis")),
        (_ex("GET", "/api/Users/2"), _finding("idor", confidence=0.4, verdict="downgraded")),
        (_ex("POST", "/profile/image/url"), _finding("ssrf", confidence=0.5)),
        (_ex("GET", "/rest/admin/application-version"), _finding(
            "broken access control", severity="high", confidence=0.9,
            verdict="validator-confirmed", confirmed=True, confirmed_by_leg="cross_identity",
            proof_id="missing-proof", case_id="missing-case")),
        (_ex("GET", "/"), _finding("cleartext transport", severity="low", confidence=0.6,
                                   verdict="environment_observation")),
    ]
    for exchange, finding in rows:
        store.persist_findings(exchange, "golden_agent", [finding])
        finding_json = finding.model_dump(mode="json")
        out.setdefault("finding_json", []).append(
            {k: finding_json[k] for k in ("vulnerability_class", "confirmed", "evidence_maturity",
                                          "triage_priority", "impact_severity")})

    api_rows = store.all_host_findings(HOST + "/")
    keep = ("vulnerability_class", "url", "confirmed", "lifecycle_state", "lead_reason",
            "proof_status", "oracle_verified", "verification_state", "review_verdict",
            "evidence_source", "proof_id")
    out["api_rows"] = [{k: r.get(k) for k in keep} for r in api_rows]
    out["lifecycle_counts"] = lifecycle_counts(api_rows)
    out["report"] = generate_markdown_report(
        HOST, api_rows, generated_at=datetime(2026, 12, 15, tzinfo=timezone.utc))
    exports = issue_exports(api_rows)
    sarif = export_issues_to_sarif(exports)
    out["sarif_results"] = [
        {"level": r.get("level"), "message": r["message"]["text"],
         "properties": {k: r.get("properties", {}).get(k)
                        for k in ("observation_type", "evidence_maturity", "triage_priority")}}
        for r in sarif["runs"][0]["results"]]
    out["issue_exports"] = [
        {k: e.get(k) for k in ("vulnerability_class", "confirmed", "evidence_state",
                               "evidence_maturity", "lifecycle_state")} for e in exports]

    # Coverage: the endpoint view's findings (the API rows) plus each leg's verdict event.
    from harness import engagement
    from harness.coverage_tracker import CoverageTracker, endpoint_view
    from harness.coverage_tracker_tables import _CASE_STATUS, _covered_status
    from harness.coverage_model import CellStatus
    st = engagement.EngagementState(host="127.0.0.1:3000")
    for r in api_rows:
        method = "POST" if r["url"].endswith(("/login", "/url")) else "GET"
        ep = st._ep(method, r["url"].replace(HOST, "") or "/")
        ep.reachable_roles = ["user"]
        ep.add_finding(r)
    tracker = CoverageTracker()
    eps = endpoint_view(st)
    tracker.build(eps, ["user"])
    tracker.record_findings_from_state(eps, ["user"])
    report = tracker.report(compact=True)
    out["coverage_summary"] = {k: report.get(k) for k in sorted(report)
                               if isinstance(report.get(k), int) or k == "by_status"}

    validations = []
    for validator, status, confirmed, control, source in _RESULTS:
        res = ValidationResult(validator, status, "sql injection", confidence=0.5,
                               confirmed=confirmed, control_outcome=control,
                               evidence_source=source)
        report_json = ValidationReport(validator=res.validator, status=res.status,
                                       finding_class=res.finding_class,
                                       confidence=res.confidence, confirmed=res.confirmed,
                                       control_outcome=res.control_outcome).model_dump(mode="json")
        verdict = Verdict.from_validation(res.status, res.confirmed,
                                          blocked=res.status == "blocked")
        cell = _CASE_STATUS.get(res.status, CellStatus.INCONCLUSIVE)
        validations.append({"report": report_json, "verdict": verdict.value,
                            "cell": cell.value, "covered_cell": _covered_status(
                                type("Covered", (), {"covered_by": "case-a"})(), cell).value})
    out["validations"] = validations

    from harness import identity_compare as ic
    a, b, anon = ic.Probe(200, "alice secret data 1234"), ic.Probe(200, "bob secret data 5678"), \
        ic.Probe(401, "denied")
    out["identity_compare"] = [
        {"verdict": e.verdict.value, "confirmed": e.confirmed} for e in (
            ic.evaluate("cross_identity_compare", True, a, b, ic.Probe(200, "bob secret data 5678"),
                        anon),
            ic.evaluate("cross_identity_compare", True, a, b, ic.Probe(401, "denied"), anon),
            ic.evaluate("cross_identity_compare", True, a, b, ic.Probe(200, "x"), None),
            ic.evaluate("cross_identity_compare", False, a, b, a, anon))]

    text = json.dumps(out, indent=1, sort_keys=True, default=str)
    for raw, label in sorted(ids.items(), key=lambda kv: -len(kv[0])):
        text = text.replace(raw, label)
    text = re.sub(r"\b[0-9a-f]{16}\b", "<id16>", text)
    text = re.sub(r"\b[0-9a-f]{12,64}\b", "<hex>", text)
    return json.loads(text)


def record_engagement() -> dict:
    from harness import cache, store
    tmp = tempfile.mkdtemp(prefix="confirmed_golden_")
    saved = (store._DB_PATH, cache._cache)
    try:
        store._DB_PATH = Path(tmp) / "state.db"
        cache.init_cache(db_path=os.path.join(tmp, "cache.db"))
        return _record_engagement()
    finally:
        store._DB_PATH, cache._cache = saved
        shutil.rmtree(tmp, ignore_errors=True)


class ConfirmedGoldenTests(unittest.TestCase):
    def test_outputs_match_the_recorded_golden(self):
        with open(FIXTURE, encoding="utf-8") as fh:
            golden = json.load(fh)
        current = record_engagement()
        for key in sorted(set(golden) | set(current)):
            with self.subTest(output=key):
                self.assertEqual(current.get(key), golden.get(key))


if __name__ == "__main__":
    if "--record" in sys.argv:
        with open(FIXTURE, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(record_engagement(), fh, indent=1, sort_keys=True)
            fh.write("\n")
        print(f"recorded {FIXTURE}")
    else:
        unittest.main()
