"""Config schema validation + reproducibility fingerprint."""
import unittest
from pathlib import Path

import yaml

from harness import config_schema

_HARNESS = Path(__file__).resolve().parent


class ConfigValidationTests(unittest.TestCase):
    def test_committed_config_yaml_is_valid(self):
        with open(_HARNESS / "config.yaml") as f:
            cfg = yaml.safe_load(f) or {}
        result = config_schema.validate_config(cfg)
        self.assertTrue(result.ok, f"shipped config.yaml has validation errors: {result.errors}")

    def test_mutating_replay_without_active_is_an_error(self):
        cfg = {"validators": {"active_enabled": False, "allow_mutating_replay": True}}
        result = config_schema.validate_config(cfg)
        self.assertFalse(result.ok)
        self.assertTrue(any("allow_mutating_replay" in e for e in result.errors))

    def test_active_without_mutating_replay_is_a_warning(self):
        # The dangerous other direction, armed from the config file at startup:
        # valid (read-only active), so a warning not an error, but it must be
        # surfaced because mutating-proof validators silently skip.
        cfg = {"validators": {"active_enabled": True, "allow_mutating_replay": False},
               "server": {"allowed_hosts": ["localhost"]}}
        result = config_schema.validate_config(cfg)
        self.assertTrue(result.ok, result.errors)  # a heads-up, not a hard error
        self.assertTrue(
            any("allow_mutating_replay" in w and "active_enabled" in w for w in result.warnings),
            f"expected an active-without-mutating-replay warning; got {result.warnings}")

    def test_cloud_reasoning_without_model_is_an_error(self):
        cfg = {"coordinator": {"cloud_reasoning": True, "cloud_model": None}}
        result = config_schema.validate_config(cfg)
        self.assertFalse(result.ok)
        self.assertTrue(any("cloud_model" in e for e in result.errors))

    def test_invalid_fail_open_mode_is_an_error(self):
        cfg = {"coordinator": {"fail_open_mode": "everything"}}
        result = config_schema.validate_config(cfg)
        self.assertFalse(result.ok)
        self.assertTrue(any("fail_open_mode" in e for e in result.errors))

    def test_zero_concurrency_is_an_error(self):
        cfg = {"concurrency": {"max_parallel_agents": 0}}
        result = config_schema.validate_config(cfg)
        self.assertFalse(result.ok)

    def test_active_without_scope_is_a_warning_not_error(self):
        cfg = {"validators": {"active_enabled": True}, "server": {"allowed_hosts": []}}
        result = config_schema.validate_config(cfg)
        self.assertTrue(result.ok)  # coherent, just risky
        self.assertTrue(any("allowed_hosts" in w for w in result.warnings))

    def test_strict_raises_on_error(self):
        cfg = {"coordinator": {"fail_open_mode": "nope"}}
        with self.assertRaises(ValueError):
            config_schema.validate_config(cfg, strict=True)

    def test_type_error_in_known_knob_is_caught(self):
        cfg = {"concurrency": {"max_parallel_agents": "lots"}}
        result = config_schema.validate_config(cfg)
        self.assertFalse(result.ok)


class FingerprintTests(unittest.TestCase):
    def test_fingerprint_is_stable_and_order_independent(self):
        a = {"server": {"allowed_hosts": ["x", "y"]}, "validators": {"active_enabled": False}}
        b = {"validators": {"active_enabled": False}, "server": {"allowed_hosts": ["x", "y"]}}
        self.assertEqual(config_schema.config_fingerprint(a), config_schema.config_fingerprint(b))

    def test_fingerprint_changes_on_change(self):
        a = {"validators": {"active_enabled": False}}
        b = {"validators": {"active_enabled": True}}
        self.assertNotEqual(config_schema.config_fingerprint(a), config_schema.config_fingerprint(b))

    def test_fingerprint_and_dump_redact_secrets(self):
        cfg = {"server": {"auth_token": "SECRET123", "allowed_hosts": ["x"]}}
        dump = config_schema.redacted_effective_config(cfg)
        self.assertEqual(dump["server"]["auth_token"], "***")
        # a secret change must not change the fingerprint (redacted first)
        cfg2 = {"server": {"auth_token": "DIFFERENT", "allowed_hosts": ["x"]}}
        self.assertEqual(config_schema.config_fingerprint(cfg),
                         config_schema.config_fingerprint(cfg2))


class ValidatorFlagStrictnessTests(unittest.TestCase):
    """The safety flags are real booleans everywhere a validators section is
    read: a quoted "false" (truthy in Python) is refused, never coerced."""

    def test_validate_config_refuses_a_quoted_false(self):
        result = config_schema.validate_config({"validators": {"active_enabled": "false"}})
        self.assertFalse(result.ok)
        self.assertIn("active_enabled", "; ".join(result.errors))

    def test_validate_config_accepts_real_booleans(self):
        result = config_schema.validate_config(
            {"validators": {"active_enabled": False, "allow_mutating_replay": False}})
        self.assertTrue(result.ok, result.errors)

    def test_registry_and_factory_refuse_a_quoted_false(self):
        from harness.config_model import ConfigError
        from harness.safety_gate import reset_default_gate
        from harness.validators.factory import ValidatorFactory
        from harness.validators.registry import ValidatorRegistry
        self.addCleanup(reset_default_gate)
        for flag in ("active_enabled", "allow_mutating_replay"):
            with self.subTest(flag=flag):
                with self.assertRaises(ConfigError):
                    ValidatorRegistry({"validators": {flag: "false"}})
                with self.assertRaises(ConfigError):
                    ValidatorFactory({"validators": {flag: "false"}})
        # Control: the real booleans build, and read as given.
        registry = ValidatorRegistry({"validators": {"active_enabled": True,
                                                     "allow_mutating_replay": True}})
        self.assertTrue(registry.active_enabled)
        self.assertTrue(registry._allow_mutating_replay)
        self.assertFalse(ValidatorFactory({}).allow_mutating_replay)


class SafeDefaultGuardTests(unittest.TestCase):
    """CI guard against the COMMITTED harness/config.yaml drifting to an
    unsafe default. Unlike validate_config above (type/coherence checks, not
    opinionated about which side of a boolean is "safe"), this asserts the
    actual safe-side value for each flag that sends live traffic or widens
    scope by default. It must pass on the clean committed tree and fail the
    moment any one of these is flipped -- a real negative control per flag,
    not just a schema/type check.
    """

    # (dotted path, "is this cfg value the SAFE default?") pairs. Every flag
    # that must ship safe is covered.
    SAFE_CHECKS: list[tuple[str, "callable"]] = [
        ("server.allowed_hosts",
         lambda cfg: cfg.get("server", {}).get("allowed_hosts", []) == []),
        ("validators.active_enabled",
         lambda cfg: cfg.get("validators", {}).get("active_enabled", False) is False),
        ("validators.allow_mutating_replay",
         lambda cfg: cfg.get("validators", {}).get("allow_mutating_replay", False) is False),
        ("autonomous_discovery.enabled",
         lambda cfg: cfg.get("autonomous_discovery", {}).get("enabled", False) is False),
        ("oracle.enabled",
         lambda cfg: cfg.get("oracle", {}).get("enabled", False) is False),
        ("engagement.auto_escalate",
         lambda cfg: cfg.get("engagement", {}).get("auto_escalate", False) is False),
        ("engagement.driver_execute",
         lambda cfg: cfg.get("engagement", {}).get("driver_execute", False) is False),
        ("engagement.feature_crawl",
         lambda cfg: cfg.get("engagement", {}).get("feature_crawl", False) is False),
        ("engagement.coverage_drive_legs",
         lambda cfg: cfg.get("engagement", {}).get("coverage_drive_legs", False) is False),
        ("engagement.discovery_ffuf",
         lambda cfg: cfg.get("engagement", {}).get("discovery_ffuf", False) is False),
        # Recursive discovery below the first level: 0 (off) is the safe default.
        ("engagement.discovery_recursion_depth",
         lambda cfg: not cfg.get("engagement", {}).get("discovery_recursion_depth", 0)),
        # Discovery requests to state-changing addresses.
        ("engagement.discovery_state_changing",
         lambda cfg: cfg.get("engagement", {}).get("discovery_state_changing", False) is False),
        ("coordinator.cloud_primary",
         lambda cfg: cfg.get("coordinator", {}).get("cloud_primary", False) is False),
        ("coordinator.cloud_reasoning",
         lambda cfg: cfg.get("coordinator", {}).get("cloud_reasoning", False) is False),
        ("business_context.enabled",
         lambda cfg: cfg.get("business_context", {}).get("enabled", False) is False),
        ("driver_capture.enabled",
         lambda cfg: cfg.get("driver_capture", {}).get("enabled", False) is False),
        ("cross_site_poc.enabled",
         lambda cfg: cfg.get("cross_site_poc", {}).get("enabled", False) is False),
        # Ticket G: the experiment cycle creates objects on the target; its
        # separately-gated planner is an extra model call.
        ("engagement.experiments.enabled",
         lambda cfg: cfg.get("engagement", {}).get("experiments", {}).get("enabled", False) is False),
        ("engagement.experiments.planner",
         lambda cfg: cfg.get("engagement", {}).get("experiments", {}).get("planner", False) is False),
        # Retry rounds sweep the worklist again until the deadline.
        ("engagement.retry_rounds.enabled",
         lambda cfg: cfg.get("engagement", {}).get("retry_rounds", {}).get("enabled", False) is False),
        # Server-error leads dispatched to sqlmap / the nosql leg.
        ("engagement.server_errors.max_lead_confirmations",
         lambda cfg: not cfg.get("engagement", {}).get("server_errors", {}).get(
             "max_lead_confirmations", 0)),
        # Form templates (passive, but a new capture path) and their baseline submit
        # (a write); the browser file-input capture triggers an upload.
        ("engagement.form_templates.enabled",
         lambda cfg: cfg.get("engagement", {}).get("form_templates", {}).get("enabled", False) is False),
        ("engagement.form_templates.baseline",
         lambda cfg: cfg.get("engagement", {}).get("form_templates", {}).get("baseline", False) is False),
        # Hidden parameters, learned bodies (writes) and virtual hosts.
        *((f"engagement.hidden_inputs.{part}",
           lambda cfg, part=part: cfg.get("engagement", {}).get("hidden_inputs", {}).get(part, False) is False)
          for part in ("enabled", "bodies", "vhosts")),
        ("driver_capture.file_uploads",
         lambda cfg: cfg.get("driver_capture", {}).get("file_uploads", False) is False),
    ]

    def test_passive_privacy_guard(self):
        # Privacy is intentionally true in shipped defaults, but must be false in passive-only.
        self.assertIn("privacy.external_lookups", config_schema._PASSIVE_FORCE_OFF_KNOBS)
        cfg = self._load_committed_config()
        cfg["operating_profile"] = "passive-only"
        cfg["privacy"] = {"external_lookups": True}
        effective = config_schema.resolve_operating_profile(cfg, "passive-only")
        self.assertIs(effective["privacy"]["external_lookups"], False)

    def test_passive_only_forces_the_experiment_cycle_off(self):
        """Ticket G: GET reads are SAFE to the gate, so only these flags stop an
        enabled experiment cycle from sending reads under passive-only."""
        for knob in ("engagement.experiments.enabled", "engagement.experiments.planner"):
            self.assertIn(knob, config_schema._PASSIVE_FORCE_OFF_KNOBS)
        cfg = self._load_committed_config()
        cfg["engagement"]["experiments"].update(enabled=True, planner=True)
        effective = config_schema.resolve_operating_profile(cfg, "passive-only")
        self.assertIs(effective["engagement"]["experiments"]["enabled"], False)
        self.assertIs(effective["engagement"]["experiments"]["planner"], False)
        self.assertEqual(effective["engagement"]["experiments"]["max_runs"], 4)
        # Negative control: another profile leaves an explicitly enabled cycle alone.
        kept = config_schema.resolve_operating_profile(cfg, "workstation")
        self.assertIs(kept["engagement"]["experiments"]["enabled"], True)

    def test_passive_only_forces_the_form_and_upload_writes_off(self):
        """The form baseline submit and the browser file-input capture are writes:
        passive-only forces both off even when explicitly enabled; template mining
        itself (passive) is left as configured."""
        for knob in ("engagement.form_templates.baseline", "driver_capture.file_uploads"):
            self.assertIn(knob, config_schema._PASSIVE_FORCE_OFF_KNOBS)
        cfg = self._load_committed_config()
        cfg["engagement"]["form_templates"].update(enabled=True, baseline=True)
        cfg["driver_capture"].update(file_uploads=True)
        effective = config_schema.resolve_operating_profile(cfg, "passive-only")
        self.assertIs(effective["engagement"]["form_templates"]["baseline"], False)
        self.assertIs(effective["driver_capture"]["file_uploads"], False)
        self.assertIs(effective["engagement"]["form_templates"]["enabled"], True)
        # Negative control: another profile leaves the explicit switches alone.
        kept = config_schema.resolve_operating_profile(cfg, "workstation")
        self.assertIs(kept["engagement"]["form_templates"]["baseline"], True)
        self.assertIs(kept["driver_capture"]["file_uploads"], True)

    # Unsafe replacement value used to flip each flag for the negative control.
    UNSAFE_VALUES = {
        "server.allowed_hosts": ["evil.example.com"],
        "validators.active_enabled": True,
        "validators.allow_mutating_replay": True,
        "autonomous_discovery.enabled": True,
        "oracle.enabled": True,
        "engagement.auto_escalate": True,
        "engagement.driver_execute": True,
        "engagement.feature_crawl": True,
        "engagement.coverage_drive_legs": True,
        "engagement.discovery_ffuf": True,
        "engagement.discovery_recursion_depth": 2,
        "engagement.discovery_state_changing": True,
        "coordinator.cloud_primary": True,
        "coordinator.cloud_reasoning": True,
        "business_context.enabled": True,
        "driver_capture.enabled": True,
        "cross_site_poc.enabled": True,
        "engagement.experiments.enabled": True,
        "engagement.experiments.planner": True,
        "engagement.retry_rounds.enabled": True,
        "engagement.server_errors.max_lead_confirmations": 2,
        "engagement.form_templates.enabled": True,
        "engagement.form_templates.baseline": True,
        "engagement.hidden_inputs.enabled": True,
        "engagement.hidden_inputs.bodies": True,
        "engagement.hidden_inputs.vhosts": True,
        "driver_capture.file_uploads": True,
    }

    @staticmethod
    def _load_committed_config() -> dict:
        with open(_HARNESS / "config.yaml") as f:
            return yaml.safe_load(f) or {}

    @classmethod
    def _violations(cls, cfg: dict) -> list[str]:
        return [name for name, is_safe in cls.SAFE_CHECKS if not is_safe(cfg)]

    def test_committed_config_yaml_has_all_safe_defaults(self):
        """PASSES on the clean committed tree: every safety-critical flag in
        harness/config.yaml, as actually shipped, must be at its safe default."""
        cfg = self._load_committed_config()
        violations = self._violations(cfg)
        self.assertEqual(
            violations, [],
            f"harness/config.yaml has unsafe default(s) for: {violations} -- "
            "committed config must only move toward safer defaults; put live "
            "overrides in the git-ignored harness/config.local.yaml instead.",
        )

    def test_each_flag_flip_is_caught_by_the_guard(self):
        """Negative control: mutate a COPY of the real committed config, one
        flag at a time, to its unsafe value and assert the guard catches it.
        This must genuinely fail (not vacuously pass) for every flag listed."""
        for name, _ in self.SAFE_CHECKS:
            with self.subTest(flag=name):
                cfg = self._load_committed_config()
                *parents, key = name.split(".")
                node = cfg
                for part in parents:
                    node = node.setdefault(part, {})
                node[key] = self.UNSAFE_VALUES[name]
                violations = self._violations(cfg)
                self.assertIn(
                    name, violations,
                    f"flipping {name} to an unsafe value was not caught by the guard",
                )


if __name__ == "__main__":
    unittest.main()
