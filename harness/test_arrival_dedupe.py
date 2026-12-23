"""Arrival dedupe: an exact duplicate candidate is folded before validation spend.

Caller level, through Orchestrator._validate_findings with a counting stub validator
(temp store, no model or network). The negative controls: the same class and
endpoint with another parameter or another identity, and an input-bearing class
naming no parameter, are each validated, never folded.
"""
import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from harness import arrival_dedupe
from harness.models import AgentReport, Finding, HttpExchange
from harness.run_context import RunContext
from harness.testing_fixtures.fake_store import temp_store
from harness.validators.base import ValidationResult


class _CountingValidator:
    version = ""

    def __init__(self, name="stub"):
        self.name = name
        self.calls = []

    def plan(self, finding, exchange):
        return None

    async def validate(self, finding, exchange):
        self.calls.append(finding.finding_id)
        return ValidationResult(validator=self.name, status="not_confirmed",
                                finding_class=finding.vulnerability_class, summary="no")


def _finding(cls="sqli", name="q", principal="", finding_id=""):
    return Finding(vulnerability_class=cls, confidence=0.5, severity="medium",
                   summary="candidate", evidence="e", suggested_test="", basis="derived",
                   parameter_location="query" if name else "", parameter_name=name,
                   principal_id=principal, finding_id=finding_id)


def _exchange(url="http://shop.invalid/search?q=a"):
    return HttpExchange(url=url, method="GET", response_status=200, response_body="ok")


class ArrivalDedupeCallerTests(unittest.TestCase):
    def setUp(self):
        temp_store(self, loop_guard="")
        from harness.orchestrator import Orchestrator
        self.orch = Orchestrator({
            "ollama": {"base_url": "http://localhost:11434"},
            "coordinator": {"model": "llama3.1:8b"}, "agent_defaults": {"model": "gemma2:9b"},
            "agents": {}, "server": {"allowed_hosts": ["shop.invalid"]}})
        self.validator = _CountingValidator()

    def _run(self, calls):
        """Each item of `calls` is (exchange, [findings]), one _validate_findings call each, on one run."""
        async def go():
            async with RunContext.create(allowed_hosts=["shop.invalid"]) as run:
                for exchange, findings in calls:
                    reports = [AgentReport(agent="sqli", model="m", findings=[f]) for f in findings]
                    await self.orch._validate_findings(exchange, reports, run_context=run)
                return arrival_dedupe.state(run)
        with patch.object(self.orch.validator_registry, "for_finding", return_value=[self.validator]), \
                patch("harness.evidence_ledger.emit") as emit:
            state = asyncio.run(go())
        folds = [c for c in emit.call_args_list
                 if (c.kwargs.get("data") or {}).get("reason_code") == arrival_dedupe.FOLD_REASON_CODE]
        return state, folds

    def test_exact_duplicate_is_folded_counted_and_linked(self):
        a, b = _finding(finding_id="f-a"), _finding(finding_id="f-b")
        state, folds = self._run([(_exchange(), [a, b])])
        self.assertEqual(self.validator.calls, ["f-a"], "the duplicate was validated again")
        self.assertEqual(state["folded"], 1)
        self.assertEqual(state["folded_into"], {"f-a": ["f-b"]})
        self.assertEqual(len(folds), 1)
        self.assertEqual(folds[0].args[1], "f-b")
        self.assertEqual(folds[0].kwargs["data"]["folded_into"], "f-a")

    def test_duplicate_on_a_later_exchange_of_the_same_run_is_folded(self):
        state, _ = self._run([(_exchange("http://shop.invalid/search?q=a"), [_finding(finding_id="f-a")]),
                              (_exchange("http://shop.invalid/search?q=b"), [_finding(finding_id="f-c")])])
        self.assertEqual(self.validator.calls, ["f-a"])
        self.assertEqual(state["folded"], 1)

    def test_other_parameter_is_kept_and_validated(self):
        state, folds = self._run([(_exchange(), [_finding(name="q", finding_id="f-a"),
                                                 _finding(name="page", finding_id="f-b")])])
        self.assertEqual(self.validator.calls, ["f-a", "f-b"])
        self.assertEqual((state["folded"], folds), (0, []))

    def test_other_identity_is_kept_and_validated(self):
        state, _ = self._run([(_exchange(), [_finding(principal="alice", finding_id="f-a"),
                                             _finding(principal="bob", finding_id="f-b")])])
        self.assertEqual(self.validator.calls, ["f-a", "f-b"])
        self.assertEqual(state["folded"], 0)

    def test_input_bearing_class_without_a_parameter_is_never_folded(self):
        state, _ = self._run([(_exchange(), [_finding(name="", finding_id="f-a"),
                                             _finding(name="", finding_id="f-b")])])
        self.assertEqual(self.validator.calls, ["f-a", "f-b"])
        self.assertEqual(state["folded"], 0)

    def test_separate_runs_do_not_fold_into_each_other(self):
        self._run([(_exchange(), [_finding(finding_id="f-a")])])
        state, _ = self._run([(_exchange(), [_finding(finding_id="f-b")])])
        self.assertEqual(self.validator.calls, ["f-a", "f-b"])
        self.assertEqual(state["folded"], 0)


class FoldKeyTests(unittest.TestCase):
    def test_spaced_title_case_label_keys_like_its_canonical_class(self):
        ex = _exchange()
        self.assertEqual(arrival_dedupe.fold_key(_finding("Missing Headers", name=""), ex),
                         arrival_dedupe.fold_key(_finding("missing_headers", name=""), ex))

    def test_validator_restriction_is_part_of_the_key(self):
        ex, f = _exchange(), _finding()
        self.assertNotEqual(arrival_dedupe.fold_key(f, ex),
                            arrival_dedupe.fold_key(f, ex, only_validators={"sqlmap"}))

    def test_capture_principal_stands_in_for_a_missing_identity(self):
        ex, f = _exchange(), _finding()
        self.assertNotEqual(arrival_dedupe.fold_key(f, ex, principal="alice"),
                            arrival_dedupe.fold_key(f, ex, principal="bob"))


class ManifestTests(unittest.TestCase):
    def test_run_manifest_records_the_folded_count(self):
        from harness.run_manifest import RunManifest
        with tempfile.TemporaryDirectory() as tmp:
            manifest = RunManifest({"run_id": "r1", "started_at": 0.0}, Path(tmp))
            folds = arrival_dedupe.ArrivalFolds(primary={("k",): "f-a"}, folded={"f-a": ["f-b"]})
            manifest.finish("completed", result={"arrival_dedupe": folds.state()})
        self.assertEqual(manifest.data["arrival_dedupe"]["folded"], 1)
        self.assertEqual(manifest.data["arrival_dedupe"]["folded_into"], {"f-a": ["f-b"]})

    def test_a_run_with_no_folds_reports_zero(self):
        self.assertEqual(arrival_dedupe.state(object())["folded"], 0)


if __name__ == "__main__":
    unittest.main()
