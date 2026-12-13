"""Hermetic tests for the SARIF export adapter (P2.4). No network, no
live tool -- exercises the export against issues.export_issue()'s real
shape (not a hand-rolled stand-in)."""
from __future__ import annotations

import unittest

from harness import issues, sarif_adapter
from harness import __version__ as _HARNESS_VERSION


def _finding(url, vc, *, confirmed=False, case_id="", proof_id="", pname="id"):
    return {"url": url, "vulnerability_class": vc, "method": "GET",
            "parameter_location": "query", "parameter_name": pname, "confirmed": confirmed,
            "severity": "high", "confidence": 0.8, "case_id": case_id, "proof_id": proof_id,
            "principal_id": "", "evidence": "db error surfaced", "summary": "SQLi in id"}


class TestSarifRoundTrip(unittest.TestCase):
    def _export_one_issue(self, confirmed: bool, pname: str = "id") -> dict:
        grouped = issues.group_findings_into_issues(
            [_finding("https://x.test/api/items", "sqli", confirmed=confirmed,
                     case_id="case-1", proof_id="proof-1", pname=pname)])
        self.assertEqual(len(grouped), 1)
        return issues.export_issue(grouped[0])

    def test_export_preserves_issue_id_tool_version_and_revision(self):
        exp = self._export_one_issue(confirmed=True)
        sarif_doc = sarif_adapter.export_issues_to_sarif([exp], source_revision="abc123def")
        run = sarif_doc["runs"][0]
        self.assertEqual(len(run["results"]), 1)
        props = run["results"][0]["properties"]
        self.assertEqual(props["issue_id"], exp["issue_id"])
        self.assertEqual(run["tool"]["driver"]["name"], sarif_adapter.TOOL_NAME)
        self.assertEqual(run["tool"]["driver"]["version"], _HARNESS_VERSION)
        self.assertEqual(props["sourceRevision"], "abc123def")
        self.assertEqual(run["properties"]["sourceRevision"], "abc123def")

    def test_export_preserves_observation_type_as_metadata(self):
        confirmed_exp = self._export_one_issue(confirmed=True, pname="id")
        candidate_exp = self._export_one_issue(confirmed=False, pname="other_id")
        sarif_doc = sarif_adapter.export_issues_to_sarif([confirmed_exp, candidate_exp])
        types = {r["properties"]["issue_id"]: r["properties"]["observation_type"]
                 for r in sarif_doc["runs"][0]["results"]}
        self.assertEqual(types[confirmed_exp["issue_id"]], "confirmed_exploit")
        self.assertEqual(types[candidate_exp["issue_id"]], "candidate")

    def test_export_preserves_evidence_refs(self):
        exp = self._export_one_issue(confirmed=True)
        self.assertTrue(exp["proof_references"])  # sanity: the fixture actually has refs
        sarif_doc = sarif_adapter.export_issues_to_sarif([exp])
        self.assertEqual(sarif_doc["runs"][0]["results"][0]["properties"]["evidence_refs"],
                         exp["proof_references"])

    def test_export_is_a_valid_minimal_sarif_document(self):
        exp = self._export_one_issue(confirmed=True)
        sarif_doc = sarif_adapter.export_issues_to_sarif([exp])
        self.assertEqual(sarif_doc["version"], "2.1.0")
        self.assertEqual(sarif_doc["$schema"], sarif_adapter.SARIF_SCHEMA_URI)
        run = sarif_doc["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], sarif_adapter.TOOL_NAME)
        self.assertEqual(len(run["results"]), 1)
        self.assertEqual(sarif_adapter.validate_sarif_shape(sarif_doc), [])

    def test_reviewer_repro_critical_severity_exports_exactly(self):
        """R09 reproduction: a critical-severity issue must round-trip as
        "critical", not collapse to "high" through SARIF's coarser 4-level
        `level` enum (critical and high both map to "error")."""
        grouped = issues.group_findings_into_issues(
            [dict(_finding("https://x.test/api/items", "sqli", confirmed=True,
                          case_id="case-1", proof_id="proof-1"), severity="critical")])
        exp = issues.export_issue(grouped[0])
        self.assertEqual(exp["severity"], "critical")
        sarif_doc = sarif_adapter.export_issues_to_sarif([exp])
        result = sarif_doc["runs"][0]["results"][0]
        self.assertEqual(result["level"], "error")          # the lossy SARIF bucket
        self.assertEqual(result["properties"]["originalSeverity"], "critical")

    def test_export_preserves_method_and_affected_input(self):
        """R09 reproduction: method and affected-input context, both already
        present on issues.export_issue()'s output, were previously dropped
        entirely by the SARIF adapter."""
        grouped = issues.group_findings_into_issues(
            [_finding("https://x.test/api/items", "sqli", confirmed=True,
                     case_id="case-1", proof_id="proof-1", pname="id")])
        exp = issues.export_issue(grouped[0])
        self.assertEqual(exp["method"], "GET")
        sarif_doc = sarif_adapter.export_issues_to_sarif([exp])
        props = sarif_doc["runs"][0]["results"][0]["properties"]
        self.assertEqual(props["requestMethod"], "GET")
        self.assertEqual(props["affectedInput"], exp["affected_input"])

    def test_oracle_verified_observation_type_distinct_from_confirmed_only(self):
        """R09/R06: an oracle-verified issue must not be indistinguishable
        from a merely leg-confirmed one in the exported observation_type."""
        oracle_exp = self._export_one_issue(confirmed=True)
        oracle_exp["oracle_verified"] = True
        oracle_exp["verification_state"] = "verified"
        confirmed_only_exp = self._export_one_issue(confirmed=True, pname="other")
        sarif_doc = sarif_adapter.export_issues_to_sarif([oracle_exp, confirmed_only_exp])
        types = {r["properties"]["issue_id"]: r["properties"]["observation_type"]
                for r in sarif_doc["runs"][0]["results"]}
        self.assertEqual(types[oracle_exp["issue_id"]], "oracle_verified")
        self.assertEqual(types[confirmed_only_exp["issue_id"]], "confirmed_exploit")

    def test_validate_sarif_shape_flags_missing_required_keys(self):
        problems = sarif_adapter.validate_sarif_shape({"version": "2.1.0"})
        self.assertTrue(any("runs" in p for p in problems))


if __name__ == "__main__":
    unittest.main()
