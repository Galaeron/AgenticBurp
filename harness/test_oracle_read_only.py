"""VG-8: the read-only oracle re-runs only checks declared read-only."""
import unittest

from harness.test_oracle_wiring import (ConfirmingValidator, Harness, _exchange,
                                        _patch_persistence, _report, run)
from harness.validators import effects as fx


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


class ReadOnlyOracleTests(unittest.TestCase):
    _CFG = {"enabled": False, "read_only_default": True, "n_required": 2}

    def test_read_only_check_is_reproduced_and_verified(self):
        v = _ReadOnlyConfirming()
        finding = _confirm(v, self._CFG)
        self.assertEqual(v.calls, 3)            # 1 dispatch + n_required (2)
        self.assertEqual(finding.verification_state, "verified")

    def test_writing_check_is_never_re_run(self):
        v = _WritingConfirming()
        finding = _confirm(v, self._CFG)
        self.assertEqual(v.calls, 1)
        self.assertEqual(finding.verification_state, "candidate")

    def test_undeclared_effects_are_never_re_run(self):
        v = ConfirmingValidator()                # effects not declared
        finding = _confirm(v, self._CFG)
        self.assertEqual(v.calls, 1)
        self.assertEqual(finding.verification_state, "candidate")

    def test_mode_off_is_the_old_behaviour(self):
        v = _ReadOnlyConfirming()
        finding = _confirm(v, {"enabled": False, "read_only_default": False})
        self.assertEqual(v.calls, 1)
        self.assertEqual(finding.verification_state, "candidate")
