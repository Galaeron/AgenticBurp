"""EngagementPolicy tests.

Covers three things:
1. Enumeration + safe defaults: on the committed harness/config.yaml, every
   active/engagement toggle the policy holds is OFF (negative control,
   mirrors test_config_schema's SafeDefaultGuardTests for this surface).
2. Parity: `EngagementPolicy.from_config` reads the exact same keys, exact
   same defaults, and exact same coercion that Orchestrator.__init__ used
   to apply inline -- for both an all-default config and one with several
   flags/values turned on.
3. Override precedence: the one per-request override in this area (the
   engagement driver's execute gate, orchestrator_chain.py) still ANDs the
   request's `execute` flag with the policy's `engagement_driver_execute`
   at the same point it always did -- a policy-off request can't execute,
   and a policy-on request still won't execute without asking.
"""
import unittest
from pathlib import Path

import yaml

from harness.engagement_policy import EngagementPolicy

_HARNESS = Path(__file__).resolve().parent


def _load_committed_config() -> dict:
    with open(_HARNESS / "config.yaml") as f:
        return yaml.safe_load(f) or {}



# Owner-approved default-on switches -> the off-by-default drive each refines.
# Owner decision: credential substitution for identity-bound
# coverage cells; it acts only inside the coverage drive (coverage_drive_legs).
_OWNER_DEFAULT_ON = {"coverage_identity_substitution": "engagement_coverage_drive"}

class EnumerationSafeDefaultsTests(unittest.TestCase):
    """Every active/engagement flag the policy tracks must enumerate to
    False on the clean, committed config.yaml -- explicit, one flag at a
    time, not just an aggregate check."""

    def setUp(self):
        self.policy = EngagementPolicy.from_config(_load_committed_config())

    def test_adaptive_respin_enabled_is_off(self):
        self.assertIs(self.policy.adaptive_respin_enabled, False)

    def test_iterative_agent_enabled_is_off(self):
        self.assertIs(self.policy.iterative_agent_enabled, False)

    def test_engagement_auto_escalate_is_off(self):
        self.assertIs(self.policy.engagement_auto_escalate, False)

    def test_engagement_driver_execute_is_off(self):
        self.assertIs(self.policy.engagement_driver_execute, False)

    def test_engagement_feature_crawl_is_off(self):
        self.assertIs(self.policy.engagement_feature_crawl, False)

    def test_engagement_coverage_drive_is_off(self):
        self.assertIs(self.policy.engagement_coverage_drive, False)

    def test_engagement_coverage_case_drive_is_off(self):
        self.assertIs(self.policy.engagement_coverage_case_drive, False)

    def test_active_flags_all_false(self):
        """Aggregate form of the above: every boolean toggle, enumerated in
        one call, is False -- so a new toggle added later without its own
        explicit test still gets caught here."""
        flags = self.policy.active_flags()
        self.assertTrue(flags, "active_flags() returned nothing to check")
        non_default = {name: value for name, value in flags.items()
                       if value is not False and name not in _OWNER_DEFAULT_ON}
        self.assertEqual(
            non_default, {},
            f"committed config.yaml has non-safe-default active/engagement flag(s): {non_default}",
        )

    def test_owner_default_on_switches_are_on(self):
        """The named exceptions above are on in the committed config, and each
        refines a drive that is itself off by default."""
        for name, drive in _OWNER_DEFAULT_ON.items():
            with self.subTest(name=name):
                self.assertIs(getattr(self.policy, name), True)
                self.assertIs(getattr(self.policy, drive), False)

    def test_as_dict_enumerates_every_field(self):
        """as_dict() must expose every declared field (numeric companions
        included), each explicitly, so 'what is actually on' is answerable
        by reading this one dict."""
        d = self.policy.as_dict()
        expected_fields = {
            "adaptive_respin_enabled", "adaptive_respin_max_rounds",
            "adaptive_respin_min_confidence", "iterative_agent_enabled",
            "iterative_agent_max_steps", "engagement_auto_escalate",
            "engagement_driver_execute", "engagement_max_escalations",
            "engagement_feature_crawl", "engagement_coverage_drive",
            "coverage_leg_budget", "engagement_coverage_case_drive",
            "coverage_case_budget", "coverage_parameter_field_cap", "capture_review_limit",
            "capture_review_seconds", "coverage_request_reserve",
            "investigation_seconds", "coverage_drive_seconds", "coverage_endpoint_check_share",
            "coverage_identity_substitution",
            "coverage_drive_workers",
        }
        self.assertEqual(set(d.keys()), expected_fields)


class ParityTests(unittest.TestCase):
    """Prove from_config's reads match the OLD inline reads Orchestrator.
    __init__ used to do, key-for-key, default-for-default, coercion-for-
    coercion. Each assertion re-implements the old inline expression
    independently (not by importing orchestrator's new thin aliases) so a
    regression in from_config can't hide behind both sides agreeing."""

    def _old_inline_reads(self, config: dict) -> dict:
        """Exact reproduction of the pre-refactor inline reads that lived
        in Orchestrator.__init__, for comparison."""
        respin_cfg = config.get("adaptive_respin", {}) or {}
        iter_cfg = config.get("iterative_agent", {}) or {}
        eng_cfg = config.get("engagement", {}) or {}
        return dict(
            adaptive_respin_enabled=bool(respin_cfg.get("enabled", False)),
            adaptive_respin_max_rounds=int(respin_cfg.get("max_rounds", 1)),
            adaptive_respin_min_confidence=float(
                respin_cfg.get("min_actionable_confidence", 0.4)),
            iterative_agent_enabled=bool(iter_cfg.get("enabled", False)),
            iterative_agent_max_steps=int(iter_cfg.get("max_steps", 250)),
            engagement_auto_escalate=bool(eng_cfg.get("auto_escalate", False)),
            engagement_driver_execute=bool(eng_cfg.get("driver_execute", False)),
            engagement_max_escalations=int(eng_cfg.get("max_auto_escalations", 10)),
            engagement_feature_crawl=bool(eng_cfg.get("feature_crawl", False)),
            engagement_coverage_drive=bool(eng_cfg.get("coverage_drive_legs", False)),
            coverage_leg_budget=int(eng_cfg.get("coverage_leg_budget", 80)),
            engagement_coverage_case_drive=bool(eng_cfg.get("coverage_drive_cases", False)),
            coverage_case_budget=int(eng_cfg.get("coverage_case_budget", 8)),
            # Added after the refactor: the former PER_PARAMETER_FIELD_CAP constant
            # (strictly an int, so no coercion to reproduce).
            coverage_parameter_field_cap=eng_cfg.get("coverage_parameter_field_cap", 6),
            # Added after the refactor: the former hard-coded 200-review cap,
            # and no review time bound unless configured.
            capture_review_limit=int(eng_cfg.get("capture_review_limit", 200)),
            capture_review_seconds=float(eng_cfg.get("capture_review_seconds", 0)),
            # Added after the refactor: stage reservations, none by default.
            coverage_request_reserve=int(eng_cfg.get("coverage_request_reserve", 0)),
            investigation_seconds=float(eng_cfg.get("investigation_seconds", 0)),
            coverage_drive_seconds=float(eng_cfg.get("coverage_drive_seconds", 0)),
            # Added after the refactor: the per-(endpoint, check) share of a
            # time-bound coverage drive.
            coverage_endpoint_check_share=float(eng_cfg.get("coverage_endpoint_check_share", 0.05)),
            # Owner decision: default on.
            coverage_identity_substitution=bool(eng_cfg.get("coverage_identity_substitution", True)),
            # Added after the refactor: coverage-drive cells in flight, one by default
            # (strictly an int, so no coercion to reproduce).
            coverage_drive_workers=eng_cfg.get("coverage_drive_workers", 1),
        )

    def test_parity_on_committed_config(self):
        config = _load_committed_config()
        policy = EngagementPolicy.from_config(config)
        self.assertEqual(policy.as_dict(), self._old_inline_reads(config))

    def test_parity_on_empty_config(self):
        """No keys present at all -- every default must match."""
        config = {}
        policy = EngagementPolicy.from_config(config)
        self.assertEqual(policy.as_dict(), self._old_inline_reads(config))

    def test_parity_with_flags_enabled(self):
        """A representative config with several flags/values turned on --
        proves from_config isn't just matching on the all-False path."""
        config = {
            "adaptive_respin": {
                "enabled": True, "max_rounds": 3, "min_actionable_confidence": 0.6,
            },
            "iterative_agent": {"enabled": True, "max_steps": 40},
            "engagement": {
                "auto_escalate": True,
                "driver_execute": True,
                "max_auto_escalations": 2,
                "feature_crawl": True,
                "coverage_drive_legs": True,
                "coverage_leg_budget": 5,
                "coverage_drive_cases": True,
                "coverage_case_budget": 3,
                "coverage_parameter_field_cap": 2,
                "capture_review_limit": 40,
                "capture_review_seconds": 1800,
                "coverage_request_reserve": 1500,
                "investigation_seconds": 3600,
                "coverage_drive_seconds": 900,
                "coverage_endpoint_check_share": 0.1,
                "coverage_drive_workers": 4,
            },
        }
        policy = EngagementPolicy.from_config(config)
        expected = self._old_inline_reads(config)
        self.assertEqual(policy.as_dict(), expected)
        # Spot-check a few explicitly too, so a future refactor of as_dict()
        # can't silently mask a field-level regression.
        self.assertTrue(policy.adaptive_respin_enabled)
        self.assertEqual(policy.adaptive_respin_max_rounds, 3)
        self.assertTrue(policy.engagement_driver_execute)
        self.assertEqual(policy.coverage_case_budget, 3)
        self.assertEqual(policy.capture_review_limit, 40)
        self.assertEqual(policy.capture_review_seconds, 1800.0)
        self.assertEqual(policy.coverage_request_reserve, 1500)
        self.assertEqual(policy.investigation_seconds, 3600.0)
        self.assertEqual(policy.coverage_drive_seconds, 900.0)

    def test_null_section_or_quoted_number_is_a_config_error(self):
        """G2: the policy is built from the strict typed config. A
        null section or a quoted number is a ConfigError (as at server startup),
        where the old `(config.get("engagement", {}) or {}).get(...)` reads
        silently fell back to defaults / coerced the string (negative control)."""
        from harness.config_model import ConfigError
        config = {"engagement": None, "adaptive_respin": None, "iterative_agent": None}
        self.assertFalse(self._old_inline_reads(config)["engagement_auto_escalate"])
        with self.assertRaises(ConfigError):
            EngagementPolicy.from_config(config)
        quoted = {"engagement": {"capture_review_limit": "40"}}
        self.assertEqual(self._old_inline_reads(quoted)["capture_review_limit"], 40)
        with self.assertRaises(ConfigError):
            EngagementPolicy.from_config(quoted)


class ParameterFieldCapTests(unittest.TestCase):
    """engagement.coverage_parameter_field_cap: the committed default keeps the
    former constant, and anything but a real nonnegative integer is refused."""

    def test_committed_default_is_the_former_constant(self):
        from harness.validators.injection_targets import PER_PARAMETER_FIELD_CAP
        committed = EngagementPolicy.from_config(_load_committed_config())
        self.assertEqual(committed.coverage_parameter_field_cap, PER_PARAMETER_FIELD_CAP)
        self.assertEqual(EngagementPolicy.from_config({}).coverage_parameter_field_cap,
                         PER_PARAMETER_FIELD_CAP)

    def test_nonnegative_integer_is_kept(self):
        for value in (0, 1, 12):
            policy = EngagementPolicy.from_config(
                {"engagement": {"coverage_parameter_field_cap": value}})
            self.assertEqual(policy.coverage_parameter_field_cap, value)

    def test_anything_else_is_refused(self):
        for value in (True, False, -1, 2.0, "3", None, [3]):
            with self.subTest(value=value), self.assertRaises(ValueError):
                EngagementPolicy.from_config({"engagement": {"coverage_parameter_field_cap": value}})


class CoverageDriveWorkersTests(unittest.TestCase):
    """engagement.coverage_drive_workers: the committed default drives one cell at
    a time (as before), and anything but a real integer >= 1 is refused."""

    def test_committed_default_is_one(self):
        self.assertEqual(EngagementPolicy.from_config(_load_committed_config()).coverage_drive_workers, 1)
        self.assertEqual(EngagementPolicy.from_config({}).coverage_drive_workers, 1)

    def test_integer_of_at_least_one_is_kept(self):
        for value in (1, 2, 16):
            policy = EngagementPolicy.from_config({"engagement": {"coverage_drive_workers": value}})
            self.assertEqual(policy.coverage_drive_workers, value)

    def test_anything_else_is_refused(self):
        for value in (True, False, 0, -1, 2.0, "3", None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                EngagementPolicy.from_config({"engagement": {"coverage_drive_workers": value}})


class OverridePrecedenceTests(unittest.TestCase):
    """The one per-request override touching this policy's fields: the
    engagement driver's execute gate. orchestrator_chain.py's plan_engagement
    is entered with `execute=` from the /engagement/{host}/run request body
    (server.py), and must AND it with the policy's engagement_driver_execute
    at that same call site -- so a request can ask to execute, but only a
    policy that also has it on will actually do so."""

    def test_driver_execute_gate_source(self):
        import inspect

        from harness import orchestrator_chain

        src = inspect.getsource(orchestrator_chain.ChainMixin.run_engagement)
        self.assertIn(
            "self.engagement_driver_execute", src,
            "run_engagement must still gate execution on the policy's "
            "engagement_driver_execute at the point of use",
        )

    def test_policy_off_means_orchestrator_alias_off(self):
        """The orchestrator's self.engagement_driver_execute (what the gate
        above actually reads) must reflect the policy, so flipping the
        policy off via config keeps the request-time gate closed regardless
        of what a request asks for."""
        from harness.orchestrator import Orchestrator

        config = _load_committed_config()
        policy = EngagementPolicy.from_config(config)
        self.assertFalse(policy.engagement_driver_execute)
        # Orchestrator._init_engagement_policy assigns: self.engagement_driver_execute =
        # self.engagement_policy.engagement_driver_execute -- verify that
        # wiring directly in source, without constructing a full
        # Orchestrator (which needs a live Ollama/store/config stack).
        import inspect
        init_src = inspect.getsource(Orchestrator._init_engagement_policy)
        self.assertIn(
            "self.engagement_driver_execute = self.engagement_policy.engagement_driver_execute",
            init_src,
        )


if __name__ == "__main__":
    unittest.main()
