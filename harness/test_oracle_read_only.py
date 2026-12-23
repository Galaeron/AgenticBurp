"""VG-8: the read-only oracle re-runs only checks declared read-only."""
import unittest

from harness.config_model import attach_settings
from harness.test_default_history_caller import _config as _shipped_config
from harness.test_evidence_only_verdicts import _HTML, HOST, _Caller, _finding, _page, _serving
from harness.test_oracle_wiring import (ConfirmingValidator, Harness, _exchange,
                                        _patch_persistence, _report, _RunCase, run)
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators import effects as fx
from harness.validators.csp_validator import CspValidator

# A run here persists its ledger events; keep them out of the real store.
setUpModule, tearDownModule = module_temp_store()


# Test fakes: the base fake is named "ssrf" only so it needs no negative-control
# builder; the real SSRF check is not read-only.
class _ReadOnlyConfirming(ConfirmingValidator):
    effects = frozenset({fx.READS})


class _WritingConfirming(ConfirmingValidator):
    effects = frozenset({fx.READS, fx.WRITES})


def _confirm(validator, oracle_cfg):
    h = Harness(validator, config={"oracle": oracle_cfg})
    report = _report()
    p1, p2, p3 = _patch_persistence()
    with p1, p2, p3:
        run(h._validate_findings(_exchange(), [report]))
    return report.findings[0]


class ReadOnlyOracleTests(_RunCase, unittest.TestCase):
    _CFG = {"enabled": False, "read_only_default": True, "n_required": 2}

    def test_read_only_check_is_reproduced_and_verified(self):
        v = self.leg(_ReadOnlyConfirming())
        finding = _confirm(v, self._CFG)
        self.assertEqual(v.calls, 3)            # 1 dispatch + n_required (2)
        self.assertEqual(finding.verification_state, "verified")

    def test_writing_check_is_never_re_run(self):
        v = self.leg(_WritingConfirming())
        finding = _confirm(v, self._CFG)
        self.assertEqual(v.calls, 1)
        self.assertEqual(finding.verification_state, "candidate")

    def test_undeclared_effects_are_never_re_run(self):
        v = self.leg(ConfirmingValidator())                # effects not declared
        finding = _confirm(v, self._CFG)
        self.assertEqual(v.calls, 1)
        self.assertEqual(finding.verification_state, "candidate")

    def test_mode_off_is_the_old_behaviour(self):
        v = self.leg(_ReadOnlyConfirming())
        finding = _confirm(v, {"enabled": False, "read_only_default": False})
        self.assertEqual(v.calls, 1)
        self.assertEqual(finding.verification_state, "candidate")


# ------------------------------------------------ the shipped default (VG-8 step 6)
# unittest.TestCase is named explicitly so test_no_orphan_test_files sees a test case.
class ShippedReadOnlyDefaultTests(_Caller, unittest.TestCase):
    """The real Orchestrator, built from the committed harness/config.yaml (with
    validators.active_enabled on, as _CallerBase sets it), re-runs a read-only
    confirming check (csp: reads + uses_credentials) through the oracle. The live
    proof that such a re-run verifies a check with a negative control (JWT alg:none
    on Juice Shop) is in .test-work/fix-vg8-luhn-20261209/HANDOFF.md."""

    def test_shipped_config_turns_the_read_only_oracle_on(self):
        oracle = _shipped_config()["oracle"]
        self.assertIs(oracle.get("read_only_default"), True)
        self.assertIs(oracle.get("enabled"), False)       # the full oracle stays opt-in

    def _csp_finding(self, orch_cfg_edit=None):
        finding = _finding("csp")
        orch_factory = self._orch

        def orch(*args, **kwargs):
            o = orch_factory(*args, **kwargs)
            if orch_cfg_edit:
                orch_cfg_edit(o.config)
                attach_settings(o, o.config)
            return o
        self._orch = orch
        _reports, _proofs, target = self._dispatch(
            "csp", CspValidator(allowed_hosts=[HOST]), finding, _page(), _serving(_HTML))
        return finding, target

    def test_read_only_check_is_reproduced_under_the_shipped_config(self):
        finding, target = self._csp_finding()
        n_required = _shipped_config()["oracle"]["n_required"]
        self.assertEqual([r[0] for r in target.requests], ["GET"] * (1 + n_required))
        self.assertTrue(finding.oracle_reason.startswith("reproduced N-of-N"), finding.oracle_reason)
        # csp has no negative-control builder, so a reproduced claim stays a candidate.
        self.assertEqual(finding.verification_state, "candidate")

    def test_control_mode_off_sends_one_get_and_stays_a_candidate(self):
        finding, target = self._csp_finding(
            lambda cfg: cfg["oracle"].update(read_only_default=False))
        self.assertEqual([r[0] for r in target.requests], ["GET"])
        self.assertNotIn("reproduced", finding.oracle_reason)
        self.assertEqual(finding.verification_state, "candidate")
