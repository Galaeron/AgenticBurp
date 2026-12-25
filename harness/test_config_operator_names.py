"""A settings mistake that would drop a safeguard stops the load instead.

A key written twice in config.yaml or config.local.yaml (PyYAML keeps the last and drops
the first), and a validator, agent, check, run phase or category name that no registry
holds. Each is driven through the server's own loader and entry point. Controls: valid
overlays, anchors and merge keys, and every registered name still load as before.
"""
from __future__ import annotations

import contextlib
import io
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from harness import config_model, config_names, config_yaml, server, tool_runner_sandbox
from harness.config_model import ConfigError
from harness.unsafe_agent import approvals


class _Overlay(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.local = self.folder / "config.local.yaml"

    def load(self, text: str):
        self.local.write_text(text, encoding="utf-8")
        with patch.object(server, "LOCAL_CONFIG_PATH", self.local):
            return server.load_typed_config()

    def refused(self, text: str) -> str:
        with self.assertRaises(ConfigError) as caught:
            self.load(text)
        return str(caught.exception)


class RepeatedKeyTests(_Overlay):
    def test_repeated_sections_are_refused_with_the_file_and_both_lines(self):
        said = self.refused("throttle: {max_requests_per_second: 5}\n"
                            "engagement_terms: {excluded_hosts: [x.example]}\n"
                            "throttle: {adaptive: {enabled: true}}\n"
                            "engagement_terms: {daily_hours: '09:00-18:00'}\n")
        self.assertIn("config.local.yaml", said)
        self.assertRegex(said, r"throttle: .*lines 1 and 3")
        self.assertRegex(said, r"engagement_terms: .*lines 2 and 4")

    def test_the_server_does_not_start_on_one(self):
        self.local.write_text("throttle: {max_requests_per_second: 5}\nthrottle: {}\n", encoding="utf-8")
        with (patch.object(server, "LOCAL_CONFIG_PATH", self.local), patch("uvicorn.run") as served,
              contextlib.redirect_stderr(io.StringIO()) as err):
            self.assertEqual(server.main(), 2)
        served.assert_not_called()
        self.assertRegex(err.getvalue(), r"throttle: .*lines 1 and 2")

    def test_a_repeat_at_any_depth_is_named_by_its_path(self):
        said = self.refused("validators:\n  csrf:\n    enabled: false\n    enabled: true\n")
        self.assertRegex(said, r"validators\.csrf\.enabled: .*lines 3 and 4")
        said = self.refused("engagement:\n  access_expectations:\n    - route: /a\n      route: /b\n")
        self.assertRegex(said, r"engagement\.access_expectations\[0\]\.route: .*lines 3 and 4")

    def test_every_line_of_a_key_given_three_times_is_named(self):
        self.assertRegex(self.refused("oracle: {}\noracle: {}\noracle: {}\n"), r"oracle: .*lines 1, 2 and 3")

    def test_two_spellings_of_one_key_are_a_repeat(self):
        self.assertRegex(self.refused("throttle: {}\n\"throttle\": {}\n"), r"throttle: .*lines 1 and 2")

    def test_config_yaml_itself_is_read_the_same_way(self):
        shipped = config_model.CONFIG_PATH.read_text(encoding="utf-8")
        copy = self.folder / "config.yaml"
        copy.write_text(shipped + "\nthrottle: {}\n", encoding="utf-8")
        for read in (lambda: config_model.load_config(copy, self.local),
                     lambda: config_model.build_config({}, config_path=copy),
                     lambda: config_model.config_model(copy)):
            with self.assertRaises(ConfigError) as caught:
                read()
            self.assertRegex(str(caught.exception), r"(?s)config\.yaml.*throttle: .*lines \d+ and \d+")

    def test_control_a_valid_overlay_loads_and_merges_as_before(self):
        text = ("throttle: {max_requests_per_second: 5, adaptive: {enabled: true}}\n"
                "engagement_terms: {excluded_hosts: [x.example], daily_hours: '09:00-18:00'}\n")
        loaded = self.load(text)
        expected = config_model.deep_merge(config_model.shipped_config(), yaml.safe_load(text))
        self.assertEqual(loaded.data, expected)
        self.assertEqual(loaded.typed.engagement_terms.excluded_hosts, ["x.example"])
        self.assertIn("throttle.max_requests_per_second", loaded.explicit_keys)

    def test_control_anchors_and_merge_keys_still_work(self):
        text = ("agents:\n  sqli: &base {enabled: true, temperature: 0.2}\n"
                "  xss: &mid\n    <<: *base\n    temperature: 0.3\n"
                "  idor:\n    <<: *mid\n    enabled: false\n"
                "  ssrf: *mid\n  csrf:\n    <<: [*mid, *base]\n")
        loaded = self.load(text)
        self.assertEqual(config_yaml.load(text), yaml.safe_load(text))
        self.assertEqual(loaded.data["agents"]["idor"], {"enabled": False, "temperature": 0.3})
        self.assertEqual(loaded.data["agents"]["csrf"], {"enabled": True, "temperature": 0.3})

    def test_two_merge_entries_are_a_repeat(self):
        self.assertRegex(self.refused("agents:\n  sqli: &a {enabled: true}\n  xss: &b {enabled: false}\n"
                                      "  idor:\n    <<: *a\n    <<: *b\n"), r"agents\.idor\.<<: .*lines 5 and 6")

    def test_control_the_shipped_file_reads_as_safe_load_reads_it(self):
        text = config_model.CONFIG_PATH.read_text(encoding="utf-8")
        self.assertEqual(config_yaml.load(text), yaml.safe_load(text))


class OtherOperatorFilesTests(_Overlay):
    def test_an_approvals_file_with_a_repeated_key_is_refused(self):
        path = self.folder / "approvals.yaml"
        path.write_text("rules: []\nrules: []\n", encoding="utf-8")
        with self.assertRaisesRegex(approvals.ApprovalsError, "lines 1 and 2"):
            approvals.RuleSet.load(path)
        path.write_text("rules: []\n", encoding="utf-8")
        self.assertEqual(approvals.RuleSet.load(path).rules, ())

    def test_the_forced_egress_switch_counts_an_ambiguous_file_as_on(self):
        with patch.object(tool_runner_sandbox, "_local_config_path", lambda: self.local):
            self.local.write_text("unsafe_mode: {enabled: true}\nunsafe_mode: {}\n", encoding="utf-8")
            self.assertTrue(tool_runner_sandbox.local_switch_on())
            self.local.write_text("unsafe_mode: {enabled: false}\n", encoding="utf-8")
            self.assertFalse(tool_runner_sandbox.local_switch_on())


class UnknownNameTests(_Overlay):
    def test_a_misspelt_name_is_refused_with_the_closest_real_one(self):
        for text, path, meant in (
                ("validators: {slqmap: {enabled: false}}", "validators.slqmap", "sqlmap"),
                ("validators: {csrff: {enabled: false}}", "validators.csrff", "csrf"),
                ("agents: {sqlii: {enabled: false}}", "agents.sqlii", "sqli"),
                ("validators: {mutating_ceiling_by_check: {second_order_plnt: 1}}",
                 "validators.mutating_ceiling_by_check.second_order_plnt", "second_order_plant"),
                ("validators: {mutating_ceiling_by_check: {race_condition: 1}}",
                 "validators.mutating_ceiling_by_check.race_condition", "race_condition_validator"),
                ("engagement: {phase_slices: {capture_reviw: 1}}",
                 "engagement.phase_slices.capture_reviw", "capture_review"),
                ("autonomous_discovery: {trigger_categories: [sqlli]}",
                 "autonomous_discovery.trigger_categories", "sqli")):
            with self.subTest(text=text):
                said = self.refused(text)
                self.assertIn(path + ":", said)
                self.assertIn(f"did you mean {meant!r}?", said)

    def test_a_name_close_to_nothing_lists_the_known_ones(self):
        said = self.refused("agents: {zzzzzz: {enabled: false}}")
        self.assertRegex(said, r"agents\.zzzzzz: .*known: .*sqli")

    def test_a_near_miss_of_a_key_the_validator_reads_is_refused(self):
        self.assertIn("did you mean 'enabled'?", self.refused("validators: {csrf: {enabeld: false}}"))
        self.assertIn("did you mean 'burst_size'?",
                      self.refused("validators: {race_condition: {burst_sise: 2}}"))

    def test_control_a_key_only_another_module_reads_still_loads(self):
        # The engagement legs read it from the factory; the registry does not.
        loaded = self.load("validators: {idor_read: {candidate_ids: ['7']}}")
        self.assertEqual(loaded.data["validators"]["idor_read"], {"candidate_ids": ["7"]})

    def test_a_config_built_in_code_warns_instead(self):
        with self.assertLogs("harness.config_model", "WARNING") as logged:
            built = config_model.build_config({"validators": {"slqmap": {"enabled": False}}})
        self.assertIn("did you mean 'sqlmap'?", logged.output[0])
        self.assertIn("did you mean 'sqlmap'?", " ".join(built.warnings))
        with self.assertNoLogs("harness.config_model", "WARNING"):
            config_model.build_config({"validators": {"sqlmap": {"enabled": False}}})

    def test_control_every_registered_name_loads(self):
        from harness.agents.plugin import get_plugin_system
        from harness.run_queue import PHASES
        from harness.validators.factory import SPECS
        agents = [*get_plugin_system().list_agents(), *config_model.REMOVED_AGENTS]
        loaded = self.load(yaml.safe_dump({
            "validators": {**{leg: {"enabled": False} for leg in SPECS},
                           "mutating_ceiling_by_check": {n: 1 for n in config_names.check_names()}},
            "agents": {name: {"enabled": False} for name in agents},
            "engagement": {"phase_slices": {phase: 1 for phase in PHASES}}}))
        self.assertIs(loaded.data["validators"]["cors"]["enabled"], False)

    def test_check_names_hold_every_name_a_send_can_be_charged_under(self):
        names = config_names.check_names()
        # A validator's own name, a literal, a constant (its own module's and an imported
        # one), a conditional argument.
        for name in ("cors_validator", "nosql", "second_order_plant", "engagement_execute", "sqlmap_tool",
                     "sqlmap_technique_probe", "form_baseline", "file_upload_capture",
                     "cross_account_experiment", "browser_stored_experiment"):
            self.assertIn(name, names)

    def test_every_ceiling_the_documentation_names_is_one_the_gate_reads(self):
        root = config_model.HARNESS_DIR.parent
        named = set()
        for path in ("harness/config.yaml", "docs/USER_MANUAL.md"):
            text = (root / path).read_text(encoding="utf-8")
            named |= {a or b for a, b in re.findall(
                r"mutating_ceiling_by_check(?:: ?\{(\w+):|\.(\w+))", text)}
        self.assertGreater(len(named), 5)
        self.assertEqual(named - config_names.check_names(), set())


if __name__ == "__main__":
    unittest.main()
