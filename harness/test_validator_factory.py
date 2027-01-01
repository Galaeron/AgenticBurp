"""One validator factory, and the engagement-path defect it fixes.

Before the factory, investigate_engagement built its legs by hand: the
deserialization OOB leg got no collaborator (its beacon pointed at the shared
default listener, not the configured one), and ssrf, xxe, open_redirect,
sequence, deserialization_oob, auth_sequence, client_trust and reset_token got
no run (outside an entered run they sent on the no-run path) and none of their
configured settings.
"""
from __future__ import annotations

import types
import unittest

from harness.orchestrator_chain_legs import ENGAGEMENT_LEGS, build_engagement_validators
from harness.validators.factory import SPECS, ValidatorFactory, build_validator


def _engagement(config, collaborator):
    orch = types.SimpleNamespace(config=config, allowed_hosts=["127.0.0.1"],
                                 validator_registry=types.SimpleNamespace(collaborator=collaborator))
    run = types.SimpleNamespace(config=config, name="the-run")
    ns = types.SimpleNamespace(run_context=run, ownership=None, roles=[], _all_captured=[],
                               state=types.SimpleNamespace(endpoints=[]),
                               stop_on_confirm=False, objective_class="")
    legs = build_engagement_validators(
        orch, run_context=ns.run_context, ownership=ns.ownership, roles=ns.roles,
        all_captured=ns._all_captured, state=ns.state, stop_on_confirm=ns.stop_on_confirm,
        objective_class=ns.objective_class)
    return legs, run


class EngagementLegsFromFactoryTest(unittest.TestCase):
    def setUp(self):
        self.collab = object()   # the registry's configured listener
        self.config = {"server": {"allowed_hosts": ["127.0.0.1"]},
                       "validators": {"ssrf": {"timeout": 3.0}, "open_redirect": {"timeout": 4.0},
                                      "reset_token": {"samples": 9}}}
        self.ns, self.run = _engagement(self.config, self.collab)

    def test_deserialization_oob_uses_the_configured_collaborator(self):
        self.assertIs(self.ns._deser._collab, self.collab)
        for attr in ("_ssrf", "_xxe", "_cmdi"):
            self.assertIs(getattr(self.ns, attr)._collab, self.collab, attr)

    def test_every_leg_is_bound_to_the_engagement_run(self):
        attrs = {a for a, *_ in ENGAGEMENT_LEGS.values()} | {
            "_xval", "_idor_read", "_auth", "_wi", "_sxss"}
        for attr in sorted(attrs):
            self.assertIs(getattr(self.ns, attr).run_context, self.run, attr)

    def test_legs_read_their_config_sections(self):
        self.assertEqual(self.ns._ssrf.timeout, 3.0)
        self.assertEqual(self.ns._redir.timeout, 4.0)
        self.assertEqual(self.ns._reset.samples, 9)

    def test_negative_control_hand_built_leg_misses_both(self):
        """What the old hand-built line produced: the assertions above would fail."""
        from harness.validators.deserialization_oob_validator import DeserializationOobValidator
        old = DeserializationOobValidator(allowed_hosts=["127.0.0.1"])
        self.assertIsNot(old._collab, self.collab)
        self.assertIsNone(old.run_context)


class FactoryTest(unittest.TestCase):
    def test_registry_builds_every_default_on_leg_through_the_factory(self):
        from harness.validators.registry import ValidatorRegistry
        reg = ValidatorRegistry({"server": {"allowed_hosts": ["127.0.0.1"]},
                                 "validators": {"ssrf": {"timeout": 2.5}}})
        self.assertIsInstance(reg.factory, ValidatorFactory)
        # Off unless switched on: config.yaml ships them disabled or the factory defaults them off.
        opt_in = {"cross_identity", "authz_reads", "graphql_authz", "query_injection",
                  "identity_drift", "uniqueness_race", "one_time_credential", "workflow_misuse",
                  "optimistic_lock", "jndi_injection", "prompt_canary", "public_backends", "platform_packs",
                  "service_exposure", "leaked_key", "assistant_instructions", "assistant_tools", "mcp_server", "setting_audit",
                  "browser_messages", "client_injection", "code_eval", "argument_option", "page_directives",
                  "type_confusion", "repeated_parameters", "browser_isolation", "oauth_flow", "reset_flow",
                  "session_puzzling", "parallel_sessions", "computable_ids", "lookalike_name", "captcha_bypass",
                  "passkey", "password_checks",
                  "mail_header", "mail_command", "export_formula", "format_string", "padding_oracle", "weak_cipher", "pseudo_headers", "parser_disagreement",
                  "upload_photo",
                  "upload_two_kinds",
                  "upload_active", "upload_tools", "remote_include",
                  "reach_metadata", "reach_services", "reach_protocols", "reach_filter",
                  "soap_action", "xml_value", "stream_event",
                  "upload_settings", "upload_archive", "upload_race",
                  "desync_http2", "desync_length", "request_capture",
                  "browser_storage"}
        self.assertEqual(list(reg.validators), [n for n in SPECS if n not in opt_in])
        self.assertEqual(reg.validators["ssrf"].timeout, 2.5)
        self.assertIs(reg.validators["ssrf"]._collab, reg.collaborator)

    def test_disabled_and_opt_in(self):
        from harness.validators.registry import ValidatorRegistry
        reg = ValidatorRegistry({"validators": {"csrf": {"enabled": False},
                                                "cross_identity": {"enabled": True}}})
        self.assertNotIn("csrf", reg.validators)
        self.assertIn("cross_identity", reg.validators)

    def test_build_validator_takes_the_runs_config(self):
        run = types.SimpleNamespace(config={"server": {"allowed_hosts": ["h.test"]},
                                            "validators": {"write_integrity": {
                                                "restore_routes": ["DELETE /x/{id}"]}}})
        leg = build_validator("write_integrity", run_context=run, allow_writes=True)
        self.assertIs(leg.run_context, run)
        self.assertEqual(list(leg.restore_routes), ["DELETE /x/{id}"])

    def test_collaborator_none_means_the_shared_listener(self):
        leg = build_validator("ssrf", collaborator=None)
        self.assertIsNone(leg._collab)


if __name__ == "__main__":
    unittest.main()
