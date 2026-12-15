"""Refactor item 2 (batch H): one way of saying a result is "confirmed".

Each test reproduces a place where two representations of "confirmed" could
disagree about the same result -- a result one path reads as confirmed and
another does not -- and pins the single rule (evidence.status_confirms) that now
derives the others.
"""
from __future__ import annotations

import unittest
from dataclasses import replace

from harness import evidence, identity_compare
from harness.evidence import Verdict
from harness.models import ValidationReport, ValidationSubmission
from harness.validators.base import ValidationResult


def _result(status, **kw):
    return ValidationResult("sqlmap", status, "sql injection", **kw)


class RuleTests(unittest.TestCase):
    def test_only_the_confirmed_status_confirms(self):
        for status in ("confirmed", "Confirmed", " confirmed "):
            self.assertTrue(evidence.status_confirms(status), status)
        for status in ("not_confirmed", "supported", "observed", "skipped", "error",
                       "inconclusive", "blocked", "safe", "", None):
            self.assertFalse(evidence.status_confirms(status), status)

    def test_the_verdict_agrees_with_the_rule(self):
        for status in ("confirmed", "not_confirmed", "skipped", "error", "inconclusive"):
            verdict = Verdict.from_validation(status, evidence.status_confirms(status))
            self.assertEqual(verdict == Verdict.CONFIRMED, evidence.status_confirms(status))
            self.assertEqual(verdict.confirms, evidence.status_confirms(status))


class ValidationResultTests(unittest.TestCase):
    """D1: ValidationResult carried `status` and `confirmed` as two free fields.
    Slice 4: the flag is no longer a constructor argument at all."""

    def test_confirmed_status_reads_confirmed(self):
        # Before: confirmed defaulted to False, so status "confirmed" alone was a
        # result the coverage cell read as CONFIRMED and the orchestrator as not.
        self.assertTrue(_result("confirmed").confirmed)
        self.assertFalse(_result("not_confirmed").confirmed)

    def test_the_flag_is_not_a_constructor_argument(self):
        with self.assertRaises(TypeError):
            _result("not_confirmed", confirmed=True)
        with self.assertRaises(TypeError):
            _result("confirmed", confirmed=True)
        # The fifth positional argument is the summary now.
        self.assertEqual(ValidationResult("v", "skipped", "x", 0.0, "why").summary, "why")

    def test_the_flag_is_read_only_and_follows_status(self):
        res = _result("confirmed")
        with self.assertRaises(AttributeError):
            res.confirmed = False
        res.confirmed = True  # agreeing write: a no-op
        demoted = replace(res, status="skipped")
        self.assertEqual((demoted.status, demoted.confirmed), ("skipped", False))
        self.assertTrue(replace(demoted, status="confirmed").confirmed)
        with self.assertRaises(TypeError):
            replace(res, confirmed=False)  # init=False: never set through replace either
        res.status = "skipped"  # assigning the status re-derives the flag
        self.assertFalse(res.confirmed)

    def test_unconfirmed_copy_keeps_no_confirmed_status(self):
        res = _result("confirmed")
        copy = res.unconfirmed_copy()
        self.assertEqual((copy.status, copy.confirmed), ("inconclusive", False))
        self.assertEqual((res.status, res.confirmed), ("confirmed", True), "original untouched")
        negative = _result("not_confirmed", control_outcome="control_held").unconfirmed_copy()
        self.assertEqual(negative.status, "not_confirmed", "only a confirmed status changes")


class CoveredCopyTests(unittest.TestCase):
    """D2: the execution registry's covered copy cleared `confirmed` but kept
    status "confirmed"; ValidationReport then said status=confirmed,
    confirmed=false, and the proof built from it was INCONCLUSIVE."""

    def test_covered_copy_of_a_confirmed_result_is_not_confirmed_anywhere(self):
        from harness.execution_registry import ExecutionRegistry, _Stored
        stored = _Stored(result=_result("confirmed"), case_ref="case-a",
                         sent_count=3)
        copy = ExecutionRegistry._covered_copy(stored, "case-b")
        self.assertFalse(copy.confirmed)
        self.assertFalse(evidence.status_confirms(copy.status))
        self.assertEqual(copy.covered_by, "case-a")
        report = ValidationReport(validator=copy.validator, status=copy.status,
                                  finding_class=copy.finding_class, confirmed=copy.confirmed)
        self.assertEqual(report.status == "confirmed", report.confirmed)
        self.assertTrue(stored.result.confirmed, "the stored proof's result is untouched")


class ValidationReportTests(unittest.TestCase):
    """D3: the API's ValidationReport took both fields as given."""

    def test_report_derives_the_flag_and_refuses_a_contradiction(self):
        self.assertTrue(ValidationReport(validator="v", status="confirmed",
                                         finding_class="x").confirmed)
        with self.assertRaises(ValueError):
            ValidationReport(validator="v", status="error", finding_class="x", confirmed=True)
        with self.assertRaises(ValueError):
            ValidationReport(validator="v", status="confirmed", finding_class="x",
                             confirmed=False)

    def test_report_json_is_unchanged_for_agreeing_results(self):
        dumped = ValidationReport(validator="v", status="confirmed", finding_class="x",
                                  confirmed=True).model_dump()
        self.assertIs(dumped["confirmed"], True)
        self.assertEqual(list(dumped)[:5],
                         ["validator", "status", "finding_class", "confidence", "confirmed"])


class PlaneSubmissionTests(unittest.TestCase):
    """D4: POST /validation-results refused confirmed=true with another status,
    but stored status "confirmed" with confirmed=false: the plan read confirmed
    (test_plans.status) while the coverage-by-category report read the run's
    confirmed=0 and did not."""

    def _refusal(self, status, confirmed):
        from harness import store
        sub = ValidationSubmission(plan_id="p", status=status, confirmed=confirmed,
                                   executor="burp:cross_identity_compare",
                                   source_exchange_hash="h")
        return store._submission_content_refusal(("h", "proposed", "cross_identity_compare",
                                                  "burp"), sub)

    def test_both_directions_of_a_contradiction_are_refused(self):
        self.assertEqual(self._refusal("rejected", True), "confirmed_status_invalid")
        self.assertEqual(self._refusal("confirmed", False), "confirmed_status_invalid")

    def test_agreeing_submissions_still_pass(self):
        self.assertEqual(self._refusal("confirmed", True), "")
        self.assertEqual(self._refusal("rejected", False), "")
        self.assertEqual(self._refusal("supported", False), "")


class IdentityCompareTests(unittest.TestCase):
    """D5: identity_compare.Evidence carried a verdict and a separate bool."""

    def test_evidence_flag_follows_the_verdict(self):
        V = identity_compare.Verdict
        self.assertTrue(identity_compare.Evidence(V.CONFIRMED, 0.9, True, "s", "d").confirmed)
        for verdict in (V.SUPPORTED, V.REJECTED, V.INCONCLUSIVE, V.INVALID):
            with self.assertRaises(ValueError):
                identity_compare.Evidence(verdict, 0.5, True, "s", "d")
        with self.assertRaises(ValueError):
            identity_compare.Evidence(V.CONFIRMED, 0.9, False, "s", "d")

    def test_plane_verdicts_map_onto_the_proof_verdict(self):
        V = identity_compare.Verdict
        self.assertEqual(evidence.verdict_of_plane(V.CONFIRMED.value), Verdict.CONFIRMED)
        for verdict in (V.SUPPORTED, V.REJECTED, V.INCONCLUSIVE, V.INVALID):
            self.assertEqual(evidence.verdict_of_plane(verdict.value), Verdict.INCONCLUSIVE,
                             verdict)


class ConfirmFindingTests(unittest.TestCase):
    """Slice 2: one writer sets a finding's confirmed flag with its proof."""

    def _finding(self):
        from harness.models import Finding
        return Finding(vulnerability_class="sql injection", confidence=0.4, summary="s",
                       evidence="e", suggested_test="t", basis="derived")

    def test_confirming_proof_sets_the_flag_leg_and_case_together(self):
        from harness.confirmation_gate import confirm_finding
        from harness.evidence import ProofRecord, TestCaseRef
        case = TestCaseRef.make(run_id="r", request_template_id="/a", check_id="sqli")
        proof = ProofRecord.from_validation_result(case=case, validator="sqlmap",
                                                   status="confirmed", confirmed=True)
        for target in (self._finding(), {"vulnerability_class": "sql injection"}):
            confirm_finding(target, proof, leg="sqlmap")
            get = target.get if isinstance(target, dict) else lambda k: getattr(target, k)
            self.assertEqual((get("confirmed"), get("confirmed_by_leg"), get("proof_id"),
                              get("case_id")), (True, "sqlmap", proof.proof_id, case.case_id))

    def test_control_a_non_confirming_proof_is_refused(self):
        from harness.confirmation_gate import confirm_finding
        from harness.evidence import ProofRecord, TestCaseRef
        case = TestCaseRef.make(run_id="r", request_template_id="/a", check_id="sqli")
        proof = ProofRecord.from_validation_result(case=case, validator="sqlmap",
                                                   status="skipped", confirmed=False)
        finding = self._finding()
        with self.assertRaises(ValueError):
            confirm_finding(finding, proof, leg="sqlmap")
        self.assertFalse(finding.confirmed)
        self.assertEqual(finding.proof_id, "")


class CellStatusTests(unittest.TestCase):
    """Slice 3: one status word -> cell status map for legs, cases and events."""

    def test_leg_and_case_paths_read_the_one_map(self):
        from harness import coverage_tracker_tables as tables
        from harness.coverage_model_cells import RESULT_CELL_STATUS
        self.assertIs(tables._LEG_STATUS, RESULT_CELL_STATUS)
        self.assertIs(tables._CASE_STATUS, RESULT_CELL_STATUS)

    def test_a_confirming_status_is_a_confirmed_cell_in_every_table(self):
        from harness.coverage_model import CellStatus
        from harness.coverage_model_cells import EVENT_CELL_STATUS, cell_status_of
        for status in ("confirmed", " Confirmed "):
            self.assertEqual(cell_status_of(status), CellStatus.CONFIRMED)
            self.assertEqual(cell_status_of(status, EVENT_CELL_STATUS, None), CellStatus.CONFIRMED)
        self.assertEqual(cell_status_of("safe"), CellStatus.NOT_DETECTED)
        self.assertEqual(cell_status_of("supported"), CellStatus.INCONCLUSIVE)
        # Events keep their own subset: a blocked event is not recorded.
        self.assertIsNone(cell_status_of("blocked", EVENT_CELL_STATUS, None))
        self.assertEqual(cell_status_of("detected", EVENT_CELL_STATUS, None), CellStatus.DETECTED)


class ToolReportedLifecycleTests(unittest.TestCase):
    """D6: a tool-reported confirmation (sqlmap's unreproduced injection) read
    CONFIRMED in the findings API lifecycle_state and the report's Lifecycle line,
    while the report's headline, the issue export and SARIF called it not
    reproduced / unverified. It is now SUSPECTED everywhere."""

    _ROW = {"vulnerability_class": "sql injection", "confirmed": True,
            "review_verdict": "validator-confirmed", "evidence_source": "tool_reported"}

    def test_tool_reported_row_is_not_lifecycle_confirmed(self):
        from harness.confirmation_gate import (STATE_CONFIRMED, STATE_SUSPECTED,
                                               finding_lifecycle_state, lifecycle_counts,
                                               lifecycle_state)
        self.assertEqual(lifecycle_counts([self._ROW])[STATE_CONFIRMED], 0)
        self.assertEqual(finding_lifecycle_state(self._ROW), STATE_SUSPECTED)
        self.assertEqual(lifecycle_state(True, "validator-confirmed", "tool_reported"),
                         STATE_SUSPECTED)

    def test_control_the_harness_own_proof_stays_confirmed(self):
        from harness.confirmation_gate import STATE_CONFIRMED, finding_lifecycle_state
        own = {**self._ROW, "evidence_source": ""}
        self.assertEqual(finding_lifecycle_state(own), STATE_CONFIRMED)
        self.assertEqual(finding_lifecycle_state({k: v for k, v in own.items()
                                                  if k != "evidence_source"}), STATE_CONFIRMED)


if __name__ == "__main__":
    unittest.main()
