"""Hermetic tests for P0.1-WIRE: the oracle gate wired into
ConfirmMixin._validate_findings, behind the default-off `oracle.enabled`
config flag.

No network, no model, no live target. Uses the same ScriptedValidator/
FakeRegistry pattern as test_oracle_framework.py, driven through the real
Orchestrator._validate_findings so the wiring itself (not just the oracle
framework in isolation) is exercised.
"""
from __future__ import annotations

import asyncio
import unittest
from unittest.mock import patch

from harness.models import AgentReport, Finding, HttpExchange
from harness.orchestrator_confirm import ConfirmMixin
from harness.validators.base import Validator, ValidationResult
from harness.testing_fixtures.fake_run import enclosed_case
from harness.config_model import attach_settings
from harness.testing_fixtures.fake_store import module_temp_store

# Tests here reach the store (ledger events, proof blobs) without a temp_store of their own.
setUpModule, tearDownModule = module_temp_store()

# An active leg sends only through a run; each test runs in one.
_RunCase = enclosed_case(['127.0.0.1'])


def _exchange():
    return HttpExchange(url="http://127.0.0.1/x?url=http://evil", method="GET")


def _report(cls="ssrf"):
    finding = Finding(vulnerability_class=cls, confidence=0.6, summary="s",
                       evidence="e", suggested_test="t", basis="derived")
    return AgentReport(agent="fake_agent", model="fake_model", findings=[finding])


def _sqli_report():
    return _report(cls="sqli")


def _sqli_exchange():
    # Carries the attack marker SqlmapWiringValidator.validate() looks for. The
    # real "sqlmap" negative-control builder (harness.negative_controls
    # ._benign_integer) replaces every query value with "1", so the benign
    # variant it builds from this exchange will NOT contain the marker.
    return HttpExchange(url="http://127.0.0.1/x?id=SQLI_PAYLOAD", method="GET")


class ConfirmingValidator(Validator):
    """Confirms once (the initial `_validate_findings` dispatch call), and
    tracks every subsequent call the oracle gate makes if it fires."""
    name = "ssrf"  # self-controlling per negative_controls.SELF_CONTROLLING
    finding_classes = {"ssrf"}
    active = True

    def __init__(self):
        self.calls = 0

    async def validate(self, finding, exchange):
        self.calls += 1
        return ValidationResult(
            "ssrf", "confirmed", "ssrf", confidence=0.9,
            summary="callback observed", evidence="oob hit")

    def plan(self, finding, exchange):
        return None


class NeverConfirmingValidator(Validator):
    name = "ssrf"
    finding_classes = {"ssrf"}
    active = True

    def __init__(self):
        self.calls = 0

    async def validate(self, finding, exchange):
        self.calls += 1
        return ValidationResult(
            "ssrf", "not_confirmed", "ssrf", confidence=0.0,
            summary="no callback")

    def plan(self, finding, exchange):
        return None


class SqlmapWiringValidator(Validator):
    """Caller-level fixture: named "sqlmap" so the real
    negative_controls.BUILDERS["sqlmap"] (_benign_integer) is the builder the
    oracle picks up, and "sqlmap" is NOT in negative_controls.SELF_CONTROLLING,
    so a benign-variant control IS required to reach VERIFIED -- unlike
    ConfirmingValidator above (name "ssrf", self-controlling).

    Confirms whenever the attack marker is present in the exchange URL (the
    original, vulnerable exchange, and every oracle reproduction of it, which
    reuse that same exchange); on the benign variant the real builder derives
    (marker replaced by a plain "1"), returns the scripted control result --
    this is how the skipped/error/blocked-control paths are exercised
    end-to-end through the real _validate_findings -> _oracle_gate wiring."""
    name = "sqlmap"
    finding_classes = {"sqli"}
    active = True
    ATTACK_MARKER = "SQLI_PAYLOAD"

    def __init__(self, control_result):
        self.calls = 0
        self._control_result = control_result

    async def validate(self, finding, exchange):
        self.calls += 1
        if self.ATTACK_MARKER in exchange.url:
            return ValidationResult(
                "sqlmap", "confirmed", "sqli", confidence=0.9,
                summary="boolean-based blind diff observed", evidence="TRUE/FALSE page diff")
        return self._control_result

    def plan(self, finding, exchange):
        return None


class FakeValidatorRegistry:
    """Minimal stand-in for validators.registry.ValidatorRegistry: only the
    surface `_validate_findings` and `OracleRegistry` actually use."""
    active_enabled = False

    def __init__(self, validator):
        self._validator = validator

    def for_finding(self, finding, exchange, agent=None, *, run_context=None):
        return [self._validator]

    def bind_run_context(self, validators, run_context):
        return validators


class Harness(ConfirmMixin):
    """Bare object exposing exactly the attributes ConfirmMixin's
    _validate_findings/_oracle_gate read, avoiding a full Orchestrator
    construction (which needs Ollama/agent-manager wiring irrelevant here)."""

    def __init__(self, validator, config):
        self.validator_registry = FakeValidatorRegistry(validator)
        attach_settings(self, config)
        self.allowed_hosts = ["127.0.0.1"]
        self.max_concurrent_validations = 6


def run(coro):
    return asyncio.run(coro)


def _patch_persistence():
    """_validate_findings persists proofs/plans/submissions to the real sqlite
    store; stub those out so the test is hermetic and fast."""
    return (
        patch("harness.orchestrator_confirm.store.persist_proof_record",
              return_value=(True, "")),
        patch("harness.orchestrator_confirm.store.persist_test_plans",
              return_value=None),
        patch("harness.orchestrator_confirm.store.persist_validation_submission",
              return_value=(True, "")),
    )


class TestOracleGateDisabledByDefault(_RunCase, unittest.TestCase):
    def test_disabled_sends_zero_extra_probes(self):
        """Negative control: with oracle.enabled unset (default false), the
        oracle must NEVER be invoked -- the validator sees exactly the ONE
        call _validate_findings itself makes, not the N reproduction calls
        an active oracle would add."""
        validator = self.leg(ConfirmingValidator())
        h = Harness(validator, config={})
        report = _report()
        p1, p2, p3 = _patch_persistence()
        with p1, p2, p3:
            reports, proofs = run(h._validate_findings(_exchange(), [report]))
        finding = report.findings[0]
        self.assertTrue(finding.confirmed)
        self.assertEqual(finding.verification_state, "candidate")
        self.assertFalse(finding.oracle_verified)
        # Exactly one call: _validate_findings' own dispatch. The oracle
        # gate, if it had fired, would add n_required (default 3) more.
        self.assertEqual(validator.calls, 1)

    def test_explicit_false_also_sends_zero_extra_probes(self):
        validator = self.leg(ConfirmingValidator())
        h = Harness(validator, config={"oracle": {"enabled": False}})
        report = _report()
        p1, p2, p3 = _patch_persistence()
        with p1, p2, p3:
            run(h._validate_findings(_exchange(), [report]))
        self.assertEqual(validator.calls, 1)
        self.assertEqual(report.findings[0].verification_state, "candidate")


class TestOracleGateEnabled(_RunCase, unittest.TestCase):
    def test_enabled_and_reproduces_promotes_to_verified(self):
        validator = self.leg(ConfirmingValidator())
        h = Harness(validator, config={"oracle": {"enabled": True, "n_required": 2}})
        report = _report()
        p1, p2, p3 = _patch_persistence()
        with p1, p2, p3:
            run(h._validate_findings(_exchange(), [report]))
        finding = report.findings[0]
        self.assertTrue(finding.confirmed)
        self.assertTrue(finding.oracle_verified)
        self.assertEqual(finding.verification_state, "verified")
        self.assertNotEqual(finding.oracle_capsule_id, "")
        # One dispatch call + n_required (2) reproduction calls.
        self.assertEqual(validator.calls, 3)

    def test_enabled_but_never_confirmed_stays_candidate_no_oracle_call(self):
        """Negative control: a finding that never gets past the initial
        dispatch (not_confirmed) must never reach the oracle gate at all --
        _oracle_gate is only invoked inside the `if result.confirmed:`
        branch."""
        validator = self.leg(NeverConfirmingValidator())
        h = Harness(validator, config={"oracle": {"enabled": True, "n_required": 3}})
        report = _report()
        p1, p2, p3 = _patch_persistence()
        with p1, p2, p3:
            run(h._validate_findings(_exchange(), [report]))
        finding = report.findings[0]
        self.assertFalse(finding.confirmed)
        self.assertEqual(finding.verification_state, "candidate")
        self.assertFalse(finding.oracle_verified)
        # Only the initial dispatch call -- the oracle gate never fired.
        self.assertEqual(validator.calls, 1)


class TestOracleGateNegativeControlTerminalStatuses(_RunCase, unittest.TestCase):
    """Caller-level: a failed/inconclusive negative
    control must not produce VERIFIED. Drives the REAL _validate_findings ->
    _oracle_gate -> OracleRegistry -> Oracle.run_negative_control path (no
    mocking of oracle_framework itself) with a validator whose control leg
    terminates in each status the real world can hand back."""

    def _run_with_control_status(self, status):
        control_result = ValidationResult(
            "sqlmap", status, "sqli", confidence=0.0,
            summary=f"control probe ended: {status}")
        validator = self.leg(SqlmapWiringValidator(control_result))
        h = Harness(validator, config={"oracle": {"enabled": True, "n_required": 2}})
        report = _sqli_report()
        p1, p2, p3 = _patch_persistence()
        with p1, p2, p3:
            run(h._validate_findings(_sqli_exchange(), [report]))
        return report.findings[0], validator

    def test_control_not_confirmed_promotes_to_verified(self):
        # Positive case: the control probe EXECUTED and cleanly declined to
        # confirm on the benign variant -- this is the only status that may
        # promote the finding to verified.
        finding, validator = self._run_with_control_status("not_confirmed")
        self.assertTrue(finding.confirmed)
        self.assertTrue(finding.oracle_verified)
        self.assertEqual(finding.verification_state, "verified")
        # One dispatch call + n_required (2) reproduction calls + 1 control call.
        self.assertEqual(validator.calls, 4)

    def test_control_skipped_stays_candidate_inconclusive(self):
        finding, validator = self._run_with_control_status("skipped")
        self.assertTrue(finding.confirmed)
        self.assertFalse(finding.oracle_verified)
        self.assertEqual(finding.verification_state, "candidate")
        self.assertIn("INCONCLUSIVE", finding.oracle_reason)
        self.assertEqual(validator.calls, 4)

    def test_control_error_stays_candidate_inconclusive(self):
        finding, validator = self._run_with_control_status("error")
        self.assertTrue(finding.confirmed)
        self.assertFalse(finding.oracle_verified)
        self.assertEqual(finding.verification_state, "candidate")
        self.assertIn("INCONCLUSIVE", finding.oracle_reason)
        self.assertEqual(validator.calls, 4)

    def test_control_blocked_stays_candidate_inconclusive(self):
        finding, validator = self._run_with_control_status("blocked")
        self.assertTrue(finding.confirmed)
        self.assertFalse(finding.oracle_verified)
        self.assertEqual(finding.verification_state, "candidate")
        self.assertIn("INCONCLUSIVE", finding.oracle_reason)
        self.assertEqual(validator.calls, 4)


if __name__ == "__main__":
    unittest.main()
