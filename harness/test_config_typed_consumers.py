"""Consumers read the typed config, defaults live once.

How a typed config is made (the only ways): the server's startup load
(config_model.load_config) and config_model.build_config(dict), which merges a
possibly partial dict over config.yaml's shipped values and parses it strictly.
Each test pairs the typed read with the old dict read it replaced: the dict read
silently returned its inline default for a misspelt or wrong-typed key; the typed
read (or the build) fails.
"""
from __future__ import annotations

import copy
import unittest

from harness import config_model
from harness.config_model import ConfigError, build_config, typed_section


class BuildConfigTests(unittest.TestCase):
    def test_partial_dict_is_merged_over_the_shipped_values(self):
        shipped = config_model.shipped_config()
        partial = {"server": {"port": 9999}}
        before = copy.deepcopy(partial)
        loaded = build_config(partial)
        self.assertEqual(loaded.typed.server.port, 9999)
        self.assertEqual(loaded.typed.server.host, shipped["server"]["host"])
        self.assertEqual(loaded.data["validators"], shipped["validators"])
        self.assertEqual(partial, before, "build_config must not change its argument")

    def test_no_argument_is_config_yaml(self):
        self.assertEqual(build_config().data, config_model.shipped_config())

    def test_loaded_config_is_returned_as_is(self):
        loaded = build_config({"server": {"port": 1}})
        self.assertIs(build_config(loaded), loaded)

    def test_unknown_key_and_wrong_type_raise(self):
        with self.assertRaises(ConfigError) as ctx:
            build_config({"server": {"prot": 1}})
        self.assertIn("server.prot: unknown key", str(ctx.exception))
        with self.assertRaises(ConfigError) as ctx:
            build_config({"server": {"port": "8787"}})
        self.assertIn("server.port", str(ctx.exception))
        with self.assertRaises(ConfigError):
            build_config(["not", "a", "mapping"])  # type: ignore[arg-type]

    def test_misspelt_read_fails_where_the_dict_read_defaulted(self):
        loaded = build_config()
        # Negative control: the old dict read hid the typo behind its default.
        old = (loaded.data.get("server", {}) or {}).get("prot", 8787)
        self.assertEqual(old, 8787)
        with self.assertRaises(AttributeError):
            loaded.typed.server.prot  # noqa: B018 -- the read itself is the test

    def test_defaulted_keys_have_one_default_and_can_be_set(self):
        typed = build_config().typed
        self.assertEqual(typed.runs.request_timeout_seconds, 15.0)
        self.assertEqual(typed.coordinator.provider, "ollama")
        self.assertEqual(build_config({"runs": {"request_timeout_seconds": 3}})
                         .typed.runs.request_timeout_seconds, 3)
        with self.assertRaises(ConfigError):
            build_config({"runs": {"request_timeout_seconds": "3"}})


    def test_every_operating_profile_resolves_to_a_valid_typed_config(self):
        # The Orchestrator re-parses the profile's output; passive-only forces two
        # integer knobs off as 0 (== False), not as a boolean the model refuses.
        from harness import config_schema
        for name in config_schema.OPERATING_PROFILES:
            with self.subTest(profile=name):
                resolved = config_schema.resolve_operating_profile(build_config().data, name)
                typed = config_model.parse_config(resolved)
                if name == "passive-only":
                    self.assertEqual(typed.engagement.discovery_recursion_depth, 0)

    def test_keys_consumers_read_are_declared(self):
        # Before G2 each of these was read with an inline default but refused as an
        # unknown key by the strict model, so an operator could not set it.
        loaded = build_config({
            "ollama": {"api": "openai", "max_output_tokens": 512, "reasoning_effort": "low"},
            "analyze": {"max_requests": 3},
            "runs": {"max_requests": None},
            "validators": {"max_mutating_requests_per_finding": 2,
                           "auth_sequence": {"enabled": False},
                           "cross_identity": {"delete_restore_method": "PUT"}},
            "engagement": {"capture_review_seconds": 1.5, "coverage_drive_cases": True},
            "github_advisories": {"offline": True, "snapshot_path": "x.json"},
            "coordinator": {"seed": 0, "max_body_chars": 100}})
        typed = loaded.typed
        self.assertEqual(typed.analyze.max_requests, 3)
        self.assertIsNone(typed.runs.max_requests)
        self.assertFalse(typed.validators.auth_sequence.enabled)
        self.assertEqual(typed.engagement.capture_review_seconds, 1.5)
        self.assertIsNone(build_config().typed.analyze)  # unset section


class OrchestratorSettingsTests(unittest.TestCase):
    def test_orchestrator_dict_config_is_validated(self):
        from harness.orchestrator import Orchestrator
        orch = Orchestrator({"server": {"max_body_chars": 123}})
        self.assertEqual(orch.settings.server.max_body_chars, 123)
        self.assertEqual(orch.max_body_chars, 123)
        self.assertEqual(orch.config["server"]["max_body_chars"], 123)
        # Negative control: a typo used to construct fine and read the default.
        with self.assertRaises(ConfigError):
            Orchestrator({"server": {"max_body_char": 123}})

    def test_orchestrator_uses_a_loaded_config_as_is(self):
        from harness.orchestrator import Orchestrator
        loaded = build_config()
        orch = Orchestrator(loaded)
        self.assertIs(orch.config, loaded.data)
        self.assertIs(orch.settings, loaded.typed)

    def test_orchestrator_knobs_come_from_the_typed_config(self):
        from harness.orchestrator import Orchestrator
        shipped = config_model.shipped_config()
        orch = Orchestrator({})
        # One place for defaults: an omitted key takes config.yaml's value (the
        # old inline default for ollama.timeout_seconds was 120, config.yaml 240).
        self.assertEqual(orch.ollama.timeout_seconds, shipped["ollama"]["timeout_seconds"])
        self.assertEqual(orch.max_concurrent_validations,
                         shipped["concurrency"]["max_concurrent_validations"])
        self.assertEqual(orch.engagement_policy.coverage_case_budget, 8)
        # Negative control: the quoted "false" was truthy for the old dict read.
        self.assertTrue({"enabled": "false"}.get("enabled", True))
        with self.assertRaises(ConfigError):
            Orchestrator({"github_advisories": {"enabled": "false"}})

    def test_cloud_reasoning_toggle_keeps_settings_in_step(self):
        from harness.orchestrator import Orchestrator
        orch = Orchestrator(build_config())
        orch.set_cloud_reasoning(True)
        self.assertTrue(orch.settings.coordinator.cloud_reasoning)
        self.assertTrue(orch.config["coordinator"]["cloud_reasoning"])


class ServerSettingsTests(unittest.TestCase):
    def _srv(self, cfg):
        from harness.server import create_app
        return create_app(cfg, publish_token=lambda token: False,
                          dependency_lock={}).state.harness_server

    def test_server_and_orchestrator_share_one_loaded_config(self):
        srv = self._srv({"server": {"enable_wipe_endpoint": True}})
        self.assertIs(srv.orchestrator.config, srv.config)
        self.assertIs(srv.orchestrator.settings, srv.settings)
        self.assertTrue(srv._WIPE_ENDPOINT_ENABLED)

    def test_wrong_typed_server_flag_refuses(self):
        # Negative control: bool("false") is True -- the old dict read turned a
        # quoted "false" into an ENABLED wipe endpoint.
        self.assertTrue(bool({"enable_wipe_endpoint": "false"}.get("enable_wipe_endpoint", False)))
        with self.assertRaises(ConfigError):
            self._srv({"server": {"enable_wipe_endpoint": "false"}})


class ModelConsumerTests(unittest.TestCase):
    """The model-side consumers (agents, prompt budget, provider, backend,
    egress, business context, callback listener) parse a dict strictly."""

    def test_prompt_budget_misspelt_key_fails(self):
        from harness import prompt_budget
        cfg = {"prompt_budget": {"unknown_context_token": 512}}
        # Negative control: the dict read ignored the typo and used 4096.
        self.assertIsNone(cfg["prompt_budget"].get("unknown_context_tokens"))
        with self.assertRaises(ConfigError):
            prompt_budget.for_run(cfg)
        self.assertEqual(prompt_budget.for_run(
            {"prompt_budget": {"unknown_context_tokens": 512}}).fallback_tokens, 512)

    def test_agent_manager_wrong_typed_concurrency_fails(self):
        from unittest.mock import MagicMock

        from harness.agent_manager import AgentManager
        with self.assertRaises(ConfigError):
            AgentManager({"concurrency": {"max_parallel_agents": "2"}}, MagicMock())
        with self.assertRaises(ConfigError):
            AgentManager({"agents": {"sqli": {"enabeld": False}}}, MagicMock())
        manager = AgentManager(build_config({"agents": {"sqli": {"enabled": False}}}), MagicMock())
        self.assertNotIn("sqli", manager.agents)
        with self.assertRaises(ConfigError):
            manager.register_agent("extra", MagicMock(), {"temprature": 0.5})

    def test_provider_misspelt_key_fails_instead_of_falling_back_to_ollama(self):
        from harness import llm_provider
        role = {"provdier": "openai"}
        # Negative control: the dict read missed the typo and built Ollama.
        self.assertEqual(role.get("provider", "ollama"), "ollama")
        with self.assertRaises(ConfigError):
            llm_provider.build_provider(role, ollama_client=object())
        typed = typed_section("coordinator", {"provider": "openai", "base_url": "http://x"})
        self.assertEqual(llm_provider.provider_diagnostics(typed)["provider"], "openai")

    def test_backend_options_misspelt_key_fails(self):
        from harness.ollama_client import backend_options
        with self.assertRaises(ConfigError):
            backend_options({"max_output_token": 64})
        options = backend_options(typed_section("ollama", {"max_output_tokens": 64}))
        self.assertEqual(options["max_output_tokens"], 64)
        self.assertEqual(options["rate_limit"],
                         config_model.shipped_config()["ollama"]["rate_limit"])

    def test_business_context_quoted_false_fails(self):
        from harness import business_context_agent
        cfg = {"business_context": {"enabled": "false"}}
        # Negative control: bool("false") is True -- the dict read turned it on.
        self.assertTrue(bool(cfg["business_context"]["enabled"]))
        with self.assertRaises(ConfigError):
            business_context_agent.enabled(cfg)
        self.assertFalse(business_context_agent.enabled(build_config().typed))

    def test_collaborator_section_is_settable_and_strict(self):
        from harness.collaborator import Settings
        loaded = Settings.load({"collaborator": {"port": 8999}}, environ={})
        self.assertEqual((loaded.port, loaded.bind_host), (8999, "127.0.0.1"))
        with self.assertRaises(ConfigError):
            Settings.load({"collaborator": {"prot": 8999}}, environ={})
        # The environment still overrides the config.
        self.assertEqual(Settings.load({"collaborator": {"port": 8999}},
                                       environ={"AGENTICVIBE_OOB_PORT": "9001"}).port, 9001)

    def test_max_precondition_legs_takes_a_word_or_a_number(self):
        from harness import worklist_investigator
        resolve = worklist_investigator.resolve_precondition_legs
        for value, expected in (("auto", 24), ("unlimited", None), (3, 3), (0, 0)):
            with self.subTest(value=value):
                typed = build_config({"engagement": {"max_precondition_legs": value}}).typed
                self.assertEqual(resolve(typed.engagement.max_precondition_legs,
                                         time_boxed=False), expected)
        for bad in (True, 2.5, ["auto"]):
            with self.subTest(bad=bad), self.assertRaises(ConfigError):
                build_config({"engagement": {"max_precondition_legs": bad}})


class RunAndReportConsumerTests(unittest.TestCase):
    """Run-queue, re-crawl, transport-policy, report and retention consumers
    parse a dict strictly; each case's dict read used to default silently."""

    def test_run_queue_reads_fail_on_typos_and_wrong_types(self):
        from harness import run_queue
        from harness.route_feed import RecrawlConfig
        cases = [
            lambda: run_queue.RetryRoundsConfig.from_config(
                {"engagement": {"retry_rounds": {"enabeld": True}}}),
            lambda: run_queue.FinalPassConfig.from_config(
                {"engagement": {"final_pass": {"enabled": "true"}}}),
            lambda: run_queue.RunQueue.from_config(
                {"engagement": {"phase_slices": {"endpoint": "0.5"}}}, None),
            lambda: run_queue.review_idle_seconds(
                {"engagement": {"review_on_idle_seconds": "30"}}),
            lambda: run_queue.review_overlap_enabled({"engagement": {"review_overlap": "no"}}),
            lambda: RecrawlConfig.from_config({"engagement": {"recrawl": {"max_round": 5}}}),
        ]
        # Negative control: the retry-rounds dict read missed the typo (off).
        self.assertFalse({"enabeld": True}.get("enabled", False))
        for i, case in enumerate(cases):
            with self.subTest(case=i), self.assertRaises(ConfigError):
                case()
        typed = build_config({"engagement": {"recrawl": {"enabled": True, "max_rounds": 5},
                                             "review_on_idle_seconds": 2.5}}).typed
        self.assertEqual(RecrawlConfig.from_config(typed).max_rounds, 5)
        self.assertEqual(run_queue.review_idle_seconds(typed), 2.5)

    def test_transport_policies_are_settable_and_strict(self):
        from harness.target_request_policy import TargetRequestPolicy
        from harness.tls_policy import TLSPolicy
        policy = TargetRequestPolicy.from_config(
            {"transport": {"captured_only": True, "excluded_path_prefixes": ["/admin/"]}})
        self.assertEqual((policy.captured_only, policy.excluded_path_prefixes), (True, ("/admin",)))
        with self.assertRaises(ConfigError):
            TargetRequestPolicy.from_config({"transport": {"captured_onyl": True}})
        with self.assertRaises(ConfigError):
            TLSPolicy.from_config({"transport": {"tls": {"verify": False}}})
        # Read by the run context and ownership, refused by the strict parse
        # before they were declared: now settable, with the readers' defaults.
        from harness import self_ownership
        typed = build_config().typed
        self.assertEqual((typed.security.pin_connect_address,
                          typed.authz.self_observed_ownership), (True, False))
        self.assertTrue(self_ownership.enabled(
            build_config({"authz": {"self_observed_ownership": True}}).typed))

    def test_report_and_retention_reads_fail_on_typos(self):
        from harness import access_matrix, app_map, store_maintenance, writeups
        cases = [
            lambda: access_matrix.report_section("h", config={"access_matrix": {"report_sections": True}}),
            lambda: app_map.report_section("h", config={"app_map": {"report_section": "true"}}),
            lambda: writeups.settings({"writeups": {"model_phrase": True}}),
            lambda: store_maintenance.engagement_retention_days({"store": {"engagement_retention_days": "1"}}),
        ]
        for i, case in enumerate(cases):
            with self.subTest(case=i), self.assertRaises(ConfigError):
                case()
        self.assertEqual(store_maintenance.engagement_retention_days(
            {"store": {"engagement_retention_days": 1.5}}), 1.5)
        self.assertEqual(app_map.report_section("h", config=build_config().typed), "")


class OwnershipAndExperimentConsumerTests(unittest.TestCase):
    """The authz ownership loader and the experiment cycle's reads of a run's
    config parse the section strictly; each dict read used to default silently."""

    def test_ownership_loader_fails_on_a_misspelt_or_wrong_typed_section(self):
        from harness import ownership_declarations as od
        identities = [{"name": "alice"}]
        # Negative control: the dict read missed the typo (no owners declared).
        self.assertEqual({"owner": {"app.test": []}}.get("owners", {}), {})
        for authz in ({"owner": {"app.test": []}}, {"owners": ["app.test"]},
                      {"owners": {"app.test": "alice"}}):
            with self.subTest(authz=authz), self.assertRaises(ConfigError):
                od.load_ownership({"authz": authz}, "https://app.test", identities)
        entry = {"path": "/notes/{id}", "owner": "alice"}
        for config in ({"authz": {"owners": {"app.test": [entry]}}},
                       build_config({"authz": {"owners": {"app.test": [entry]}}}).typed):
            with self.subTest(form=type(config).__name__):
                ledger = od.load_ownership(config, "https://app.test", identities)
                self.assertTrue(ledger._patterns)
        # A run's snapshot carries derived keys: only its authz section is parsed.
        self.assertIsNone(od.configured_owners({"transport_tls_provenance": {}}))

    def test_experiment_reads_of_the_run_config_are_strict(self):
        from types import SimpleNamespace
        from harness import experiment
        binding = {"mechanism": experiment.BROWSER_HASH, "hypothesis_id": "h1"}
        no_hypotheses = SimpleNamespace(chaining_hypotheses=[])
        plan = SimpleNamespace(hypothesis_id="h1", kind=experiment.BROWSER_HASH)
        # A valid run snapshot (with a derived key) is read: the cycle reaches its
        # own checks (a blocked plan, an unavailable private binding).
        run = SimpleNamespace(config={"engagement": {"browser_bindings": [binding]},
                                      "transport_tls_provenance": {}})
        self.assertEqual(experiment.translate_browser("h1", no_hypotheses, run).status, "blocked")
        with self.assertRaisesRegex(ValueError, "declared browser binding unavailable"):
            experiment._browser_private_binding(
                plan, SimpleNamespace(config={"engagement": {"browser_bindings": []}}))
        for config in ({"engagement": {"browser_binding": [binding]}},
                       {"engagement": {"browser_bindings": binding}}):
            run = SimpleNamespace(config=config)
            with self.subTest(config=config):
                with self.assertRaises(ConfigError):
                    experiment.translate_browser("h1", no_hypotheses, run)
                with self.assertRaises(ConfigError):
                    experiment._browser_private_binding(plan, run)
        self.assertIsNone(config_model.section_of({"transport_tls_provenance": {}}, "authz").owners)
        with self.assertRaises(ConfigError):
            config_model.section_of({"authz": {"owner": {}}}, "authz")


class RunBudgetAndResumeConsumerTests(unittest.TestCase):
    """The retry budget, the cross-site PoC self-test gate, sqlmap's per-family
    share and the resume context key read the typed config."""

    def test_retry_budget_is_strict_and_matches_config_yaml(self):
        from harness.resource_governor import VulnBudgetPolicy
        self.assertEqual(VulnBudgetPolicy.from_config(None), VulnBudgetPolicy())
        self.assertEqual(VulnBudgetPolicy.from_config(build_config().typed.retry_budget),
                         VulnBudgetPolicy())
        # Negative control: the dict read took the quoted number as a count.
        self.assertEqual(int({"max_retries": "5"}.get("max_retries", 2)), 5)
        for section in ({"max_retries": "5"}, {"max_retrys": 5}, {"stop_on_found": "no"}):
            with self.subTest(section=section), self.assertRaises(ConfigError):
                VulnBudgetPolicy.from_config(section)

    def test_cross_site_poc_gate_reads_the_typed_config_and_fails_safe(self):
        from unittest import mock
        from harness import leg_self_test
        on = build_config({"cross_site_poc": {"enabled": True}})
        with mock.patch.object(config_model, "load_config", return_value=on):
            self.assertTrue(leg_self_test._cross_site_poc_enabled())
        with mock.patch.object(config_model, "load_config", return_value=build_config()):
            self.assertFalse(leg_self_test._cross_site_poc_enabled())
        bad = ConfigError(["cross_site_poc.enabled: wrong type"])
        with mock.patch.object(config_model, "load_config", side_effect=bad):
            self.assertFalse(leg_self_test._cross_site_poc_enabled())

    def test_sqlmap_family_seconds_is_strict(self):
        from types import SimpleNamespace
        from harness import sqlmap_targeting as st

        def run(validators):
            return SimpleNamespace(config={"validators": validators})
        self.assertEqual(st.configured_family_seconds(run({"sqlmap": {"endpoint_family_seconds": 60}})), 60.0)
        self.assertEqual(st.configured_family_seconds(run({}), 30), 30.0)
        self.assertEqual(st.configured_family_seconds(None), st.DEFAULT_ENDPOINT_FAMILY_SECONDS)
        self.assertEqual(st.configured_family_seconds(SimpleNamespace(config=build_config().typed)),
                         st.DEFAULT_ENDPOINT_FAMILY_SECONDS)
        # Negative control: the dict read missed the typo and used the default.
        self.assertIsNone({"endpoint_family_secs": 60}.get("endpoint_family_seconds"))
        for validators in ({"sqlmap": {"endpoint_family_secs": 60}},
                           {"sqlmap": {"endpoint_family_seconds": "60"}},
                           {"max_burst_sise": 1}):
            with self.subTest(validators=validators), self.assertRaises(ConfigError):
                st.configured_family_seconds(run(validators))

    def test_resume_context_key_is_one_key_per_config(self):
        from harness.coverage_tracker import resume_context_key
        loaded = build_config({"server": {"port": 8788}})
        key = resume_context_key(loaded)
        self.assertEqual(resume_context_key({"server": {"port": 8788}}), key)
        self.assertEqual(resume_context_key(copy.deepcopy(loaded.data)), key)
        self.assertEqual(resume_context_key(loaded.typed), key)
        self.assertNotEqual(resume_context_key(None), key)
        with self.assertRaises(ConfigError):
            resume_context_key({"server": {"prot": 8788}})


class RunSnapshotSectionConsumerTests(unittest.TestCase):
    """Readers handed a run's config snapshot parse only their own section."""

    def test_section_reads_are_strict_and_accept_a_run_snapshot(self):
        from harness import scanner_overlap
        from harness.session_freshness import FreshnessConfig
        snapshot = {"transport_tls_provenance": {"source": "default"},
                    "reporting": {"scanner_overlap_appendix": True},
                    "transport": {"session_freshness": {"enabled": True, "window": 0}}}
        self.assertTrue(scanner_overlap.enabled(snapshot))
        fresh = FreshnessConfig.from_config(snapshot)
        self.assertEqual((fresh.enabled, fresh.window, fresh.min_denials), (True, 1, 6))
        self.assertFalse(scanner_overlap.enabled(build_config().typed))
        self.assertFalse(FreshnessConfig.from_config(None).enabled)
        # Negative control: the dict read took the quoted "false" as on.
        self.assertTrue(bool({"scanner_overlap_appendix": "false"}.get("scanner_overlap_appendix")))
        cases = [
            lambda: scanner_overlap.enabled({"reporting": {"scanner_overlap_appendix": "false"}}),
            lambda: scanner_overlap.enabled({"reporting": {"scanner_overlap_apendix": True}}),
            lambda: FreshnessConfig.from_config({"transport": {"session_freshness": {"enabeld": True}}}),
            lambda: FreshnessConfig.from_config({"transport": {"session_freshness": {"window": "20"}}}),
            lambda: FreshnessConfig.from_config({"transport": {"session_freshness": True}}),
        ]
        for i, case in enumerate(cases):
            with self.subTest(case=i), self.assertRaises(ConfigError):
                case()


if __name__ == "__main__":
    unittest.main()
