"""One issue per proven flaw, and an issue's severity from its proven members only.

Rows go through the real store (proof record, finding row) and are read back through the
issue export, SARIF and the Markdown report."""
from __future__ import annotations

import unittest

from harness import issue_retest, issues, report_generator, sarif_adapter, store
from harness.evidence import ProofRecord, TestCaseRef
from harness.models import Finding, HttpExchange
from harness.testing_fixtures.fake_store import module_temp_store, temp_store

setUpModule, tearDownModule = module_temp_store()
BASE = "https://shop.example.com"
COUPON = "Coupon misuse confirmed: a forged coupon was accepted (HTTP 200) and the read-back shows the discount: 10."
SKIP = "Payment skip confirmed: the settlement with no payment was accepted (HTTP 200) and the read-back shows it."


class _Case(unittest.TestCase):
    def setUp(self):
        temp_store(self)
        self.n = 0

    def add(self, *, proof="", leg="", cls="business_logic", severity="medium", confidence=0.9, method="POST",
            path="/checkout", source="", run="r1", parameter=""):
        """A finding stored as analysis stores it; confirmed by a persisted proof when `leg` is set."""
        self.n += 1
        fields = {}
        if leg:
            case = TestCaseRef.make(run_id=run, request_template_id=path, check_id=cls, finding_ref=f"f{self.n}")
            record = ProofRecord.from_validation_result(
                case=case, validator=leg, status="confirmed", confirmed=True, observed_result=proof, executed=True,
                baseline_artifact_id="b", attack_artifact_id="a", control_artifact_ids=("c",), evidence_source=source)
            ok, why = store.persist_proof_record(record)
            self.assertTrue(ok, why)
            fields = {"confirmed": True, "proof_id": record.proof_id, "case_id": case.case_id}
        store.persist_findings(HttpExchange(url=BASE + path, method=method, response_status=200), "agent", [Finding(
            vulnerability_class=cls, severity=severity, confidence=confidence, summary=f"claim {self.n}", evidence="e",
            suggested_test="t", basis="derived", finding_id=f"f{self.n}", parameter_name=parameter,
            parameter_location="body_json" if parameter else "", **fields)], run_id=run)

    @staticmethod
    def exports():
        return report_generator.export_issues_for_host(BASE)

    @staticmethod
    def report():
        return report_generator.generate_report_for_host(BASE)


class SeverityTests(_Case):
    def test_an_unproven_member_never_raises_a_proven_issue(self):
        self.add(leg="csrf", cls="csrf", proof="token not enforced", severity="low", confidence=0.7)
        self.add(cls="csrf", severity="critical", confidence=0.95)
        [issue] = self.exports()
        self.assertEqual((issue["severity"], issue["confidence"], issue["evidence_state"]), ("low", 0.7, "confirmed"))
        self.assertEqual([c["severity"] for c in issue["unconfirmed_claims"]], ["critical"])
        self.assertTrue(any("up to critical" in line for line in issue["limitations"]))
        result = sarif_adapter.export_issues_to_sarif([issue])["runs"][0]["results"][0]
        self.assertEqual((result["level"], result["properties"]["originalSeverity"]), ("note", "low"))
        self.assertEqual(result["properties"]["unconfirmedClaims"], issue["unconfirmed_claims"])
        self.assertIn("claims severity critical", self.report())

    def test_a_tool_report_never_raises_a_harness_proof(self):
        self.add(leg="csrf", cls="csrf", proof="token not enforced", severity="low")
        self.add(leg="csrf", cls="csrf", proof="tool", severity="critical", source="tool_reported")
        [issue] = self.exports()
        self.assertEqual((issue["severity"], len(issue["unconfirmed_claims"])), ("low", 1))
        self.assertIn("claims severity critical", self.report())

    def test_controls_the_strongest_of_equal_standing_still_counts(self):
        self.add(cls="csrf", severity="low", path="/form/1")
        self.add(cls="csrf", severity="high", confidence=0.4, path="/form/2", source="x")
        [issue] = self.exports()
        self.assertEqual((issue["severity"], issue["confidence"], issue["unconfirmed_claims"]), ("high", 0.9, []))
        self.add(leg="csrf", cls="csrf", proof="p", severity="low", path="/form/1")
        self.add(leg="csrf", cls="csrf", proof="p", severity="medium", run="r2", path="/form/1")
        self.assertEqual(self.exports()[0]["severity"], "medium")


class FlawTests(_Case):
    def test_two_proven_flaws_of_one_class_on_one_route_are_two_issues(self):
        self.add(leg="business_flow", proof=COUPON)
        self.add(leg="business_flow", proof=SKIP, severity="critical")
        exports = self.exports()
        self.assertEqual(sorted(e["proven_flaw"] for e in exports), ["coupon_misuse", "payment_skip"])
        self.assertEqual(len({e["issue_id"] for e in exports}), 2)
        report = self.report()
        self.assertIn("**2 confirmed finding(s)**", report)
        for export in exports:
            self.assertEqual(report.count(f"_Issue: `{export['issue_id']}`"), 1)

    def test_different_legs_fields_and_access_control_flaws_stay_apart(self):
        pairs = (
            (dict(leg="cross_identity", cls="idor", proof="Cross-identity (bob): same object"),
             dict(leg="access_bypass", cls="idor", proof="GET /x is denied but the same principal reads it")),
            (dict(leg="write_integrity", proof="Business-rule tampering: an update stored rating=9 (x)"),
             dict(leg="write_integrity", proof="Business-rule tampering: an update stored price=-1 (x)")),
            (dict(leg="write_integrity", cls="idor", proof="Forged authorship: 'a' created an object"),
             dict(leg="write_integrity", cls="idor", proof="Cross-identity write: 'a' created an object")),
            (dict(leg="graphql_authz", cls="idor",
                  proof="IDOR confirmed (GraphQL id swap): the id argument of order set to another account's id"),
             dict(leg="graphql_authz", cls="idor",
                  proof="IDOR confirmed (GraphQL id swap): the id argument of invoice set to another account's id")),
        )
        for first, second in pairs:
            with self.subTest(second=second["proof"]):
                temp_store(self)
                self.add(**first)
                self.add(**second)
                self.assertEqual(len(self.exports()), 2)

    def test_the_same_flaw_found_again_stays_one_issue_with_the_same_id(self):
        self.add(leg="business_flow", proof=COUPON)
        before = self.exports()[0]["issue_id"]
        self.add(leg="business_flow", proof=COUPON.replace("200", "201").replace("10.", "25."), run="r2")
        self.add(leg="business_flow", proof=SKIP)          # another flaw appears: the first keeps its id
        self.assertEqual(sorted(e["instances_count"] for e in self.exports()), [1, 2])
        self.assertIn(before, {e["issue_id"] for e in self.exports()})

    def test_two_ways_of_proving_the_usual_flaw_are_one_issue_with_its_old_id(self):
        self.add(leg="cross_identity", cls="idor", method="GET", path="/o/1", proof="Cross-identity (bob): same")
        self.add(leg="idor_read", cls="idor", method="GET", path="/o/2",
                 proof="IDOR confirmed: changing the path id '2' returned another account's protected object")
        [issue] = self.exports()
        self.assertEqual((issue["version"], issue["instances_count"]), (2, 2))
        self.assertNotIn("previous_issue_id", issue)
        self.assertEqual(issue["issue_id"], issues._short(2, BASE, "/o/{id}", "GET", "idor", "", "read", ""))

    def test_a_query_id_proof_and_an_unnamed_one_are_one_issue_two_ids_are_two(self):
        ids = "IDOR confirmed: changing the query id '{}' returned another account's protected object"
        self.add(leg="idor_read", cls="idor", method="GET", proof=ids.format("user"))
        self.add(leg="cross_identity", cls="idor", method="GET", proof="Cross-identity (bob): same")
        self.assertEqual(len(self.exports()), 1)
        self.add(leg="idor_read", cls="idor", method="GET", proof=ids.format("order"))
        self.assertEqual(len(self.exports()), 3)

    def test_a_guess_joins_the_only_proven_flaw_and_never_one_of_two(self):
        self.add(leg="business_flow", proof=COUPON)
        self.add(severity="critical")
        [issue] = self.exports()
        self.assertEqual((issue["severity"], issue["instances_count"]), ("medium", 2))
        self.add(leg="business_flow", proof=SKIP)
        self.assertEqual(sorted(e["evidence_state"] for e in self.exports()), ["candidate", "confirmed", "confirmed"])

    def test_an_id_from_before_the_flaw_was_part_of_it_still_finds_its_issue(self):
        self.add(leg="business_flow", proof=COUPON)
        self.add(leg="csrf", cls="csrf", proof="p")
        flaw = next(e for e in self.exports() if e["vulnerability_class"] == "business_logic")
        other = next(e for e in self.exports() if e["vulnerability_class"] == "csrf")
        old = flaw["previous_issue_id"]
        self.assertEqual(old, issues._short(2, BASE, "/checkout", "POST", "business_logic", "", "write", ""))
        self.assertEqual(issue_retest.find_issue(BASE, old).issue_id, flaw["issue_id"])
        for source, target, kept in ((old, other["issue_id"], other), (other["issue_id"], old, flaw)):
            with self.subTest(kept=kept["vulnerability_class"]):
                store.record_issue_merge(store.host_of(BASE), source, target)
                [merged] = self.exports()
                self.assertEqual((merged["issue_id"], merged["instances_count"]), (kept["issue_id"], 2))
                store.remove_issue_merge(store.host_of(BASE), source)
        self.add(leg="business_flow", proof=SKIP)
        self.assertIsNone(issue_retest.find_issue(BASE, old))       # two issues had it: never a guess


if __name__ == "__main__":
    unittest.main()
