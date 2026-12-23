"""VG-3: a leg that passes its own self-test must not confirm on any other
leg's safe endpoint. Test-only; uses the owned loopback fixture."""
import logging
import unittest

from harness import leg_self_test as lst
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators.base import ValidationResult

# A run here persists its ledger events; keep them out of the real store.
setUpModule, tearDownModule = module_temp_store()

_MIN_EXECUTED = 8   # 17 executed refutations observed on 2026-12-07; about half


def _both(first, second):
    def run(base_url):
        for setup in (first, second):
            if setup:
                setup(base_url)
    return run


def cross_cases(own_cases, all_cases):
    return [own._replace(marker=f"{own.marker} @ {other.marker}",
                         build_neg=other.build_neg,
                         setup=_both(own.setup, other.setup))
            for own in own_cases for other in all_cases if other.marker != own.marker]


def false_positives(report):
    return sorted(m for m, v in report.items() if "returned 'confirmed'" in v["reason"])


def executed_refutations(report):
    return [m for m, v in report.items() if v["status"] == "live"]


class _AlwaysConfirms:
    """Defect injection: an oracle that confirms everything."""
    name = "always_confirms"

    async def validate(self, finding, exchange):
        return ValidationResult(self.name, "confirmed", "xss", confidence=0.9,
                                summary="planted defect")


class CrossNegativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._wz = logging.getLogger("werkzeug")
        cls._level = cls._wz.level
        cls._wz.setLevel(logging.ERROR)
        cls.cases = lst._default_cases()
        plain = {}
        lst.run_self_test(cases=cls.cases, report_out=plain)
        cls.live = [c for c in cls.cases if plain.get(c.marker, {}).get("status") == "live"]

    @classmethod
    def tearDownClass(cls):
        cls._wz.setLevel(cls._level)

    def test_some_legs_pass_their_own_self_test(self):
        self.assertTrue(self.live, "no leg passed its own self-test; the fixture did not run")

    def test_no_leg_confirms_on_another_legs_safe_endpoint(self):
        report = {}
        lst.run_self_test(cases=cross_cases(self.live, self.cases), report_out=report)
        self.assertEqual([], false_positives(report))
        self.assertGreaterEqual(len(executed_refutations(report)), _MIN_EXECUTED, report)

    def test_planted_always_confirming_leg_is_caught(self):
        # Negative control: the matrix must flag an oracle that confirms everything.
        first = self.cases[0]
        planted = first._replace(marker="planted", finding_class="xss",
                                 validator_factory=_AlwaysConfirms, setup=None,
                                 available=lambda: True)
        report = {}
        lst.run_self_test(cases=cross_cases([planted], self.cases), report_out=report)
        self.assertEqual(len(self.cases), len(false_positives(report)))
