"""Known-issue retest: the outcome lands on the same issue id.

A stub registry holds one stub validator (no model, no network); the store is a
temp store, so the recorded request and the retest record go through the real
store and evidence ledger. The controls: a validator that cannot reach the target
(raised, errored, or not confirmed without a held control) reads could_not_test,
never fixed; an out-of-scope, other-host, terms-refused or passive-default retest
sends nothing.
"""
import asyncio
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import httpx

from harness import engagement_terms, issue_retest, issues, store
from harness.models import HttpExchange
from harness.testing_fixtures.fake_store import temp_store
from harness.validators.base import ValidationResult

HOST = "shop.invalid"
URL = f"http://{HOST}/search?q=apple"


class _Validator:
    version = ""

    def __init__(self, outcome, *, active=False, name="stub_sqli"):
        self.name, self.active, self._outcome = name, active, outcome
        self.calls = 0

    async def validate(self, finding, exchange):
        self.calls += 1
        if isinstance(self._outcome, BaseException):
            raise self._outcome
        return self._outcome


def _result(status, control=""):
    return ValidationResult(validator="stub_sqli", status=status, finding_class="sqli",
                            summary=f"stub {status}", control_outcome=control)


def _member(run_id="run-1", finding_id="f-1", url=URL, **extra):
    return {"url": url, "method": "GET", "vulnerability_class": "sqli", "severity": "high",
            "confidence": 0.9, "summary": "boolean-based sqli", "evidence": "rows differ",
            "suggested_test": "", "basis": "derived", "confirmed": True, "validator": "stub_sqli",
            "finding_id": finding_id, "case_id": f"case-{finding_id}", "run_id": run_id,
            "parameter_location": "query", "parameter_name": "q", "principal_id": "alice",
            "exchange_id": "ex-1", **extra}


def _issue(member=None):
    grouped = issues.group_findings_into_issues([member or _member()])
    assert len(grouped) == 1
    return grouped[0]


def _loader(url=URL):
    def load(member, *, engagement_id=""):
        return HttpExchange(url=url, method="GET", response_status=200), ""
    return load


class RetestOutcomeTests(unittest.TestCase):
    def setUp(self):
        temp_store(self, loop_guard="")

    def _retest(self, validator, *, issue=None, allowed=(HOST,), active_enabled=True, load=None):
        registry = SimpleNamespace(validators={validator.name: validator}, active_enabled=active_enabled)
        return asyncio.run(issue_retest.retest_issue(
            issue or _issue(), registry=registry, allowed_hosts=list(allowed),
            load_request=load or _loader()))

    def test_still_present_maps_to_the_same_issue_id_across_runs(self):
        first = _issue(_member(run_id="run-1", finding_id="f-1"))
        record = self._retest(_Validator(_result("confirmed")), issue=first)
        self.assertEqual(record.outcome, issue_retest.STILL_PRESENT)
        self.assertEqual(record.issue_id, first.issue_id)
        issue_retest.record_retest(record)
        # A later run finds the bug again under another finding id: same issue id,
        # and the recorded retest is read back on it.
        later = _issue(_member(run_id="run-2", finding_id="f-9"))
        self.assertEqual(later.issue_id, first.issue_id)
        history = issue_retest.retest_history(later.issue_id)
        self.assertEqual([h["outcome"] for h in history], [issue_retest.STILL_PRESENT])
        self.assertEqual(history[0]["validator"], "stub_sqli")

    def test_fixed_target_reads_fixed(self):
        record = self._retest(_Validator(_result("not_confirmed", "control_held")))
        self.assertEqual(record.outcome, issue_retest.FIXED)

    def test_unreachable_target_reads_could_not_test_never_fixed(self):
        for outcome in (httpx.ConnectError("connection refused"), _result("error"),
                        _result("skipped"), _result("not_confirmed"),
                        _result("not_confirmed", "control_failed")):
            with self.subTest(outcome=outcome):
                record = self._retest(_Validator(outcome))
                self.assertEqual(record.outcome, issue_retest.COULD_NOT_TEST)
                self.assertTrue(record.reason)

    def test_out_of_scope_host_sends_nothing(self):
        validator = _Validator(_result("confirmed"))
        record = self._retest(validator, allowed=("other.invalid",))
        self.assertEqual(record.outcome, issue_retest.COULD_NOT_TEST)
        self.assertIn("out of scope", record.reason)
        self.assertEqual(validator.calls, 0)

    def test_recorded_request_on_another_host_sends_nothing(self):
        validator = _Validator(_result("confirmed"))
        record = self._retest(validator, allowed=(HOST, "other.invalid"),
                              load=_loader("http://other.invalid/search?q=apple"))
        self.assertEqual(record.outcome, issue_retest.COULD_NOT_TEST)
        self.assertEqual(validator.calls, 0)

    def test_engagement_terms_refusal_sends_nothing(self):
        validator = _Validator(_result("confirmed"))
        terms = engagement_terms.EngagementTerms.from_mapping({"excluded_hosts": [HOST]})
        token = engagement_terms.bind(terms)
        self.addCleanup(engagement_terms.unbind, token)
        record = self._retest(validator)
        self.assertEqual(record.outcome, issue_retest.COULD_NOT_TEST)
        self.assertEqual(validator.calls, 0)

    def test_active_validator_with_active_off_sends_nothing(self):
        validator = _Validator(_result("confirmed"), active=True)
        record = self._retest(validator, active_enabled=False)
        self.assertEqual(record.outcome, issue_retest.COULD_NOT_TEST)
        self.assertIn("passive default", record.reason)
        self.assertEqual(validator.calls, 0)

    def test_no_confirmed_member_or_validator_is_could_not_test(self):
        validator = _Validator(_result("confirmed"))
        for member in (_member(confirmed=False), _member(validator="")):
            with self.subTest(member=member):
                record = self._retest(validator, issue=_issue(member))
                self.assertEqual(record.outcome, issue_retest.COULD_NOT_TEST)
        self.assertEqual(validator.calls, 0)

    def test_disabled_validator_is_could_not_test(self):
        record = self._retest(_Validator(_result("confirmed"), name="other"))
        self.assertEqual(record.outcome, issue_retest.COULD_NOT_TEST)


class RecordedRequestTests(unittest.TestCase):
    def setUp(self):
        temp_store(self, loop_guard="")

    def test_loads_the_captured_exchange(self):
        captured = HttpExchange(url=URL, method="GET", response_status=200, response_body="ok",
                                capture_id="cap-1")
        recorded = store.record_observation(captured)
        exchange, why = issue_retest.recorded_exchange(_member(exchange_id=recorded["exchange_id"]))
        self.assertEqual(why, "")
        self.assertEqual((exchange.method, exchange.url), ("GET", URL))

    def test_no_capture_reads_could_not_test_with_why(self):
        for member in (_member(exchange_id=""), _member(exchange_id="never-recorded")):
            with self.subTest(member=member):
                exchange, why = issue_retest.recorded_exchange(member)
                self.assertIsNone(exchange)
                self.assertIn("no recorded request", why)


class CliTests(unittest.TestCase):
    def test_unknown_issue_reads_could_not_test(self):
        temp_store(self, loop_guard="")
        with patch("harness.config_model.load_config", side_effect=AssertionError("config given")), \
                patch("harness.global_throttle.configure"), patch("harness.engagement_terms.set_default"):
            out = asyncio.run(issue_retest.run_retest(URL, "no-such-issue", config={}))
        self.assertEqual(out["outcome"], issue_retest.COULD_NOT_TEST)


if __name__ == "__main__":
    unittest.main()
