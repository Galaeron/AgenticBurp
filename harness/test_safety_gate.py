import unittest
from harness.safety_gate import (
    SafetyGate, SafetyGateConfig, ActionRiskTier, GatedAsyncClient,
    SafetyGateBlocked, HARD_MAX_BURST_SIZE, get_default_gate, reset_default_gate,
    gate_scope, run_gate,
)


class TestSafetyGateConfigFromDict(unittest.TestCase):
    """Config validation parsed a typed view but `from_dict` re-read the
    ORIGINAL untyped dict with Python's naive bool(value) -- where bool("false")
    is True, since any nonempty string is truthy. A quoted `active_enabled:
    "false"` in config.local.yaml was therefore interpreted as enabled. The
    policy is now read from the strictly typed `validators` section: only a real
    boolean is a safety flag, any string is refused."""

    def test_quoted_flag_strings_are_refused_not_read_as_enabled(self):
        from harness.config_model import ConfigError
        self.assertTrue(bool("false"))  # negative control: the old naive read
        for value in ("false", "true", "no", "yes", "0", "1", "disabled"):
            for flag in ("active_enabled", "allow_mutating_replay"):
                with self.subTest(flag=flag, value=value), self.assertRaises(ConfigError):
                    SafetyGateConfig.from_dict({flag: value})

    def test_real_booleans_pass_through_unchanged(self):
        cfg = SafetyGateConfig.from_dict({"active_enabled": True, "allow_mutating_replay": False})
        self.assertTrue(cfg.active_enabled)
        self.assertFalse(cfg.allow_mutating_replay)

    def test_missing_flags_default_to_disabled(self):
        cfg = SafetyGateConfig.from_dict({})
        self.assertFalse(cfg.active_enabled)
        self.assertFalse(cfg.allow_mutating_replay)
        self.assertEqual((cfg.max_burst_size, cfg.max_mutating_requests_per_finding), (1, 1))

    def test_ambiguous_string_value_raises_instead_of_guessing(self):
        with self.assertRaises(ValueError):
            SafetyGateConfig.from_dict({"active_enabled": "disabled"})

    def test_misspelt_or_wrong_typed_policy_keys_raise(self):
        from harness.config_model import ConfigError
        self.assertEqual({"max_burst_sise": 5}.get("max_burst_size", 1), 1)  # negative control
        for cfg in ({"max_burst_sise": 5}, {"max_burst_size": "5"},
                    {"mutating_ceiling_by_check": {"second_order_plant": "2"}},
                    {"active_enabeld": True}):
            with self.subTest(cfg=cfg), self.assertRaises(ConfigError):
                SafetyGateConfig.from_dict(cfg)

    def test_numeric_thresholds_come_from_the_section(self):
        cfg = SafetyGateConfig.from_dict({"max_burst_size": 5, "max_mutating_requests_per_finding": 3,
                                          "allowed_hosts": ["x.example"]})
        self.assertEqual(cfg.max_burst_size, 5)
        self.assertEqual(cfg.max_mutating_requests_per_finding, 3)
        self.assertEqual(cfg.allowed_hosts, frozenset({"x.example"}))

    def test_live_policy_with_active_off_and_mutating_on_is_a_policy_not_an_error(self):
        # A run's gate takes the registry's live active_enabled: an operator who
        # turns active testing off keeps allow_mutating_replay on. The config FILE
        # refuses that combination; the gate policy is built and refuses sends.
        from harness.config_model import ConfigError, build_config
        with self.assertRaises(ConfigError):
            build_config({"validators": {"active_enabled": False, "allow_mutating_replay": True}})
        cfg = SafetyGateConfig.from_dict({"active_enabled": False, "allow_mutating_replay": True,
                                          "allowed_hosts": ["x.example"]})
        self.assertFalse(SafetyGate(cfg).authorize(validator_name="v", method="POST",
                                                   url="https://x.example/a", finding_id="f").allowed)

    def test_typed_section_gives_the_same_policy(self):
        from harness.config_model import build_config
        typed = build_config({"validators": {"active_enabled": True, "max_burst_size": 2}}).typed
        self.assertEqual(SafetyGateConfig.from_settings(typed.validators, allowed_hosts=["x.example"]),
                         SafetyGateConfig.from_dict({"active_enabled": True, "max_burst_size": 2,
                                                     "allowed_hosts": ["x.example"]}))


class TestSafetyGateClassification(unittest.TestCase):
    def setUp(self):
        self.gate = SafetyGate(SafetyGateConfig())

    def test_get_is_safe(self):
        self.assertEqual(self.gate.classify("GET"), ActionRiskTier.SAFE)

    def test_head_options_trace_are_safe(self):
        for m in ("HEAD", "OPTIONS", "TRACE"):
            self.assertEqual(self.gate.classify(m), ActionRiskTier.SAFE, m)

    def test_post_put_patch_delete_are_mutating(self):
        for m in ("POST", "PUT", "PATCH", "DELETE"):
            self.assertEqual(self.gate.classify(m), ActionRiskTier.MUTATING, m)

    def test_case_insensitive_method(self):
        self.assertEqual(self.gate.classify("get"), ActionRiskTier.SAFE)
        self.assertEqual(self.gate.classify("Post"), ActionRiskTier.MUTATING)

    def test_unrecognized_method_fails_closed_as_mutating(self):
        # Fail-closed: an unknown/malformed method string must never be
        # treated as safe by default.
        self.assertEqual(self.gate.classify("FROBNICATE"), ActionRiskTier.MUTATING)
        self.assertEqual(self.gate.classify(""), ActionRiskTier.MUTATING)
        self.assertEqual(self.gate.classify(None), ActionRiskTier.MUTATING)


class TestHardDenyPatterns(unittest.TestCase):
    def setUp(self):
        # Scope is seeded explicitly (this class tests hard-deny, not scope; the
        # fail-closed empty-scope behaviour is covered by TestScopeLockGating).
        self.gate = SafetyGate(SafetyGateConfig(active_enabled=True, allow_mutating_replay=True,
                                                max_burst_size=99, allowed_hosts={"example.com"}))

    def test_drop_table_in_body_is_hard_denied(self):
        tier = self.gate.classify("GET", body="'; DROP TABLE users; --")
        self.assertEqual(tier, ActionRiskTier.HARD_DENIED)

    def test_drop_table_denied_even_when_everything_else_authorized(self):
        # This is the critical property: even with active_enabled AND
        # allow_mutating_replay both True, a hard-denied pattern still blocks.
        decision = self.gate.authorize(validator_name="test", method="POST",
                                        url="https://example.com/x", body="DROP TABLE users")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.tier, ActionRiskTier.HARD_DENIED)

    def test_delete_from_without_where_is_denied(self):
        tier = self.gate.classify("POST", body="DELETE FROM users")
        self.assertEqual(tier, ActionRiskTier.HARD_DENIED)

    def test_delete_from_with_where_is_not_denied_by_this_pattern(self):
        # A scoped DELETE (with a WHERE clause) is not what this specific
        # hard-deny pattern targets -- it's the unscoped, whole-table form
        # that's denied. (It may still require normal mutating-method
        # authorization -- this test only checks it isn't HARD_DENIED.)
        tier = self.gate.classify("POST", body="DELETE FROM sessions WHERE id = 5")
        self.assertNotEqual(tier, ActionRiskTier.HARD_DENIED)

    def test_update_set_without_where_is_denied(self):
        tier = self.gate.classify("POST", body="UPDATE users SET is_admin = 1")
        self.assertEqual(tier, ActionRiskTier.HARD_DENIED)

    def test_rm_rf_is_denied(self):
        tier = self.gate.classify("POST", body="cmd=rm -rf /var/www")
        self.assertEqual(tier, ActionRiskTier.HARD_DENIED)

    def test_benign_body_is_not_denied(self):
        tier = self.gate.classify("POST", body='{"name": "test product", "price": 9.99}')
        self.assertNotEqual(tier, ActionRiskTier.HARD_DENIED)

    def test_deny_pattern_checked_in_url_too(self):
        tier = self.gate.classify("GET", url="https://example.com/exec?cmd=rm -rf /")
        self.assertEqual(tier, ActionRiskTier.HARD_DENIED)

    def test_plus_encoded_space_does_not_evade_the_url_check(self):
        """
        Regression test for a real gap found while building
        safety_proxy_addon.py: a destructive pattern with its spaces
        encoded as '+' (the application/x-www-form-urlencoded space
        convention, extremely common in real query strings) previously
        classified as SAFE, because the hard-deny regexes only matched
        literal whitespace. The target server decodes '+' back to a
        space before acting on it regardless of what this gate saw, so
        this was a real evasion, not a theoretical one.
        """
        tier = self.gate.classify("GET", url="https://example.com/exec?cmd=rm+-rf+/")
        self.assertEqual(tier, ActionRiskTier.HARD_DENIED)

    def test_percent_encoded_space_does_not_evade_the_url_check(self):
        tier = self.gate.classify("GET", url="https://example.com/exec?cmd=rm%20-rf%20/")
        self.assertEqual(tier, ActionRiskTier.HARD_DENIED)

    def test_percent_encoded_space_does_not_evade_the_body_check(self):
        tier = self.gate.classify("POST", body="cmd=DROP%20TABLE%20users")
        self.assertEqual(tier, ActionRiskTier.HARD_DENIED)

    def test_plus_in_legitimate_content_is_not_a_false_positive(self):
        """
        The fix must not turn '+' or '%XX' appearing in ordinary,
        non-destructive content into a false hard-deny -- only content
        that decodes to an actual hard-deny pattern should trip this.
        """
        tier = self.gate.classify("GET", url="https://example.com/products?category=drop+shipping")
        self.assertNotEqual(tier, ActionRiskTier.HARD_DENIED)

    def test_raw_unencoded_pattern_is_still_denied_after_the_fix(self):
        # Guards against a fix that only checks the decoded form and
        # accidentally stops checking the raw form.
        tier = self.gate.classify("POST", body="'; DROP TABLE users; --")
        self.assertEqual(tier, ActionRiskTier.HARD_DENIED)


class TestMutatingMethodGating(unittest.TestCase):
    def test_mutating_denied_when_active_testing_disabled(self):
        gate = SafetyGate(SafetyGateConfig(active_enabled=False))
        decision = gate.authorize(validator_name="t", method="POST", url="https://x.example/")
        self.assertFalse(decision.allowed)
        self.assertIn("active", decision.reason.lower())

    def test_mutating_denied_when_active_enabled_but_mutating_replay_off(self):
        # This is the core new protection: active_enabled alone is NOT
        # enough to authorize a mutating replay -- a second, separate
        # flag is required.
        gate = SafetyGate(SafetyGateConfig(active_enabled=True, allow_mutating_replay=False,
                                           allowed_hosts={"x.example"}))
        decision = gate.authorize(validator_name="t", method="DELETE", url="https://x.example/")
        self.assertFalse(decision.allowed)
        self.assertIn("allow_mutating_replay", decision.reason)

    def test_mutating_allowed_when_both_flags_on(self):
        gate = SafetyGate(SafetyGateConfig(active_enabled=True, allow_mutating_replay=True,
                                           allowed_hosts={"x.example"}))
        decision = gate.authorize(validator_name="t", method="POST", url="https://x.example/")
        self.assertTrue(decision.allowed)

    def test_safe_method_allowed_even_with_everything_off(self):
        gate = SafetyGate(SafetyGateConfig(active_enabled=False, allow_mutating_replay=False))
        decision = gate.authorize(validator_name="t", method="GET", url="https://x.example/")
        self.assertTrue(decision.allowed)


class TestScopeLockGating(unittest.TestCase):
    """The fail-closed scope lock itself (safety item #12). The method/burst/
    ceiling tests above seed a host explicitly so they can reach the logic they
    test; these keep the scope BEHAVIOUR covered, so seeding scope elsewhere can
    never let the lock silently regress into a no-op."""

    def test_empty_scope_in_active_mode_refuses(self):
        # The exact condition the other tests must seed around: active mode with
        # no declared scope fails closed, before any method/ceiling logic runs.
        gate = SafetyGate(SafetyGateConfig(active_enabled=True, allow_mutating_replay=True))
        decision = gate.authorize(validator_name="t", method="POST", url="https://x.example/")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.tier, ActionRiskTier.OUT_OF_SCOPE)

    def test_in_scope_host_is_allowed(self):
        gate = SafetyGate(SafetyGateConfig(active_enabled=True, allow_mutating_replay=True,
                                           allowed_hosts={"x.example"}))
        self.assertTrue(gate.authorize(validator_name="t", method="POST",
                                       url="https://x.example/").allowed)

    def test_a_different_host_is_still_refused_with_a_scope_set(self):
        # Proves scope seeding authorizes ONLY the seeded host, not everything --
        # so a seeded test can't accidentally disable scope matching.
        gate = SafetyGate(SafetyGateConfig(active_enabled=True, allow_mutating_replay=True,
                                           allowed_hosts={"x.example"}))
        decision = gate.authorize(validator_name="t", method="POST", url="https://evil.example/")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.tier, ActionRiskTier.OUT_OF_SCOPE)

    def test_empty_scope_in_passive_mode_is_allowed_backcompat(self):
        # active_enabled=False keeps standalone/passive compatibility: no scope
        # required when not in active mode (the fail-closed rule is active-only).
        gate = SafetyGate(SafetyGateConfig(active_enabled=False))
        self.assertTrue(gate.authorize(validator_name="t", method="GET",
                                       url="https://anything.example/").allowed)


class TestBurstCeilings(unittest.TestCase):
    def test_burst_capped_by_hard_ceiling_regardless_of_config(self):
        # Config asks for far more than the hard ceiling allows.
        gate = SafetyGate(SafetyGateConfig(active_enabled=True, allow_mutating_replay=True,
                                            max_burst_size=999999, allowed_hosts={"x.example"}))
        decision = gate.authorize_burst(validator_name="race", method="POST", url="https://x.example/",
                                         requested_burst_size=999999)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.allowed_burst_size, HARD_MAX_BURST_SIZE)
        self.assertLessEqual(decision.allowed_burst_size, HARD_MAX_BURST_SIZE)

    def test_burst_capped_by_config_when_stricter_than_hard_ceiling(self):
        gate = SafetyGate(SafetyGateConfig(active_enabled=True, allow_mutating_replay=True,
                                            max_burst_size=3, allowed_hosts={"x.example"}))
        decision = gate.authorize_burst(validator_name="race", method="POST", url="https://x.example/",
                                         requested_burst_size=12)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.allowed_burst_size, 3)

    def test_burst_capped_by_validators_own_request_when_smallest(self):
        gate = SafetyGate(SafetyGateConfig(active_enabled=True, allow_mutating_replay=True,
                                            max_burst_size=50, allowed_hosts={"x.example"}))
        decision = gate.authorize_burst(validator_name="race", method="POST", url="https://x.example/",
                                         requested_burst_size=5)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.allowed_burst_size, 5)

    def test_burst_denied_entirely_if_mutating_replay_off(self):
        gate = SafetyGate(SafetyGateConfig(active_enabled=True, allow_mutating_replay=False,
                                            max_burst_size=50, allowed_hosts={"x.example"}))
        decision = gate.authorize_burst(validator_name="race", method="POST", url="https://x.example/",
                                         requested_burst_size=12)
        self.assertFalse(decision.allowed)

    def test_hard_deny_pattern_blocks_burst_too(self):
        gate = SafetyGate(SafetyGateConfig(active_enabled=True, allow_mutating_replay=True,
                                            max_burst_size=50, allowed_hosts={"x.example"}))
        decision = gate.authorize_burst(validator_name="race", method="POST", url="https://x.example/",
                                         requested_burst_size=12, body="DROP TABLE orders")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.tier, ActionRiskTier.HARD_DENIED)

    def test_zero_or_negative_burst_size_disables_burst(self):
        gate = SafetyGate(SafetyGateConfig(active_enabled=True, allow_mutating_replay=True, max_burst_size=0,
                                           allowed_hosts={"x.example"}))
        decision = gate.authorize_burst(validator_name="race", method="POST", url="https://x.example/",
                                         requested_burst_size=12)
        self.assertFalse(decision.allowed)


class TestAuditLog(unittest.TestCase):
    def test_every_decision_is_logged_allowed_and_denied(self):
        gate = SafetyGate(SafetyGateConfig(active_enabled=False))
        gate.authorize(validator_name="v1", method="GET", url="https://a.example/")
        gate.authorize(validator_name="v2", method="POST", url="https://b.example/")
        self.assertEqual(len(gate.audit_log), 2)
        self.assertTrue(gate.audit_log[0].allowed)
        self.assertFalse(gate.audit_log[1].allowed)

    def test_audit_entries_have_validator_name_and_url(self):
        gate = SafetyGate(SafetyGateConfig())
        gate.authorize(validator_name="my_validator", method="GET", url="https://example.com/path")
        entry = gate.audit_log[0]
        self.assertEqual(entry.validator_name, "my_validator")
        self.assertEqual(entry.url, "https://example.com/path")
        self.assertEqual(entry.method, "GET")


class TestGatedAsyncClient(unittest.IsolatedAsyncioTestCase):
    async def test_denied_request_raises_and_never_reaches_httpx(self):
        gate = SafetyGate(SafetyGateConfig(active_enabled=False))
        async with GatedAsyncClient(gate, "test_validator") as client:
            with self.assertRaises(SafetyGateBlocked):
                await client.request("DELETE", "https://example.com/account")

    async def test_denied_request_is_audited(self):
        gate = SafetyGate(SafetyGateConfig(active_enabled=False))
        async with GatedAsyncClient(gate, "test_validator") as client:
            try:
                await client.request("POST", "https://example.com/x")
            except SafetyGateBlocked:
                pass
        self.assertEqual(len(gate.audit_log), 1)
        self.assertFalse(gate.audit_log[0].allowed)

    async def test_hard_denied_body_raises_even_with_everything_else_on(self):
        gate = SafetyGate(SafetyGateConfig(active_enabled=True, allow_mutating_replay=True,
                                           allowed_hosts={"example.com"}))
        async with GatedAsyncClient(gate, "test_validator") as client:
            with self.assertRaises(SafetyGateBlocked) as ctx:
                await client.request("POST", "https://example.com/x", content="DROP TABLE users")
            self.assertEqual(ctx.exception.decision.tier, ActionRiskTier.HARD_DENIED)


class TestDefaultGateSingleton(unittest.TestCase):
    def setUp(self):
        reset_default_gate()

    def tearDown(self):
        reset_default_gate()

    def test_get_default_gate_is_a_singleton(self):
        g1 = get_default_gate({"active_enabled": True})
        g2 = get_default_gate({"active_enabled": False})  # ignored on second call
        self.assertIs(g1, g2)
        self.assertTrue(g1.config.active_enabled)

    def test_reset_default_gate_allows_reinitialization(self):
        g1 = get_default_gate({"active_enabled": True})
        reset_default_gate()
        g2 = get_default_gate({"active_enabled": False})
        self.assertIsNot(g1, g2)
        self.assertFalse(g2.config.active_enabled)


# Validator source files verified to route any mutating-capable live send
# through the SafetyGate (GatedAsyncClient / authorize_burst) or sqlmap's own
# gate call. Shared by the exchange.method check and the hardcoded-mutating-
# method-literal check below. Membership here is a claim that the file's
# mutating sends are gate-routed -- most are re-verified in
# test_the_gate_routed_exceptions_actually_route_through_the_gate.
_GATE_ROUTED_EXCEPTIONS = {
    "api_security_validator.py", "race_condition_validator.py", "sqlmap.py",
    # sqlmap_probes.py: sqlmap.py's boolean and technique probes (SqlmapProbes, the
    # validator's base class); each probe send goes through run_context.executor()
    # after gate.classify / mutating_headroom -- verified below.
    "sqlmap_probes.py",
    # Their literal "POST" bursts are authorized by authorize_burst and sent through the
    # run's gate-routed execute / execute_burst -- verified below.
    "uniqueness_race_validator.py", "one_time_credential_validator.py",
    # ssrf/xxe replay the request as a live (possibly mutating) send but
    # route it through GatedAsyncClient -- verified in
    # test_the_gate_routed_exceptions_actually_route_through_the_gate.
    "ssrf_validator.py", "xxe_validator.py",
    # command_injection/ssti replay the captured method for their
    # injection payload but likewise route through GatedAsyncClient.
    "command_injection_validator.py", "ssti_validator.py",
    # timing_case (proof by delay) replays the captured method through the run's
    # TargetTransport only, after gate.classify / mutating_headroom -- verified below.
    "timing_case.py",
    # execution_proof and java_object_proof (one call to our own listener) replay the captured
    # method through the run's TargetTransport only, and need allow_mutating_replay for a GET
    # too -- verified below.
    "execution_proof.py", "java_object_proof.py",
    # path_traversal/open_redirect replay the captured method for their
    # file-read / redirect-follow probe, gate-routed.
    "path_traversal_validator.py", "open_redirect_validator.py",
    # sequence replays the captured mutating method for its write step
    # (bracketed by GET reads), gate-routed.
    "sequence_validator.py",
    # deserialization_oob replays the captured method carrying the pickle
    # beacon, gate-routed + self-gated on allow_mutating_replay.
    "deserialization_oob_validator.py",
    # jndi_injection replays the captured method carrying a DNS-only lookup,
    # only through the run executor.
    "jndi_injection_validator.py",
    # auth_sequence replays the captured auth method (login/register) for
    # its multi-request flow, gate-routed + self-gated.
    "auth_sequence_validator.py",
    # stored_xss replays the captured write method to plant the payload,
    # gate-routed + self-gated on allow_mutating_replay.
    "stored_xss_validator.py",
    # verb_tamper sends alternate safe methods + override headers, gate-routed.
    "verb_tamper_validator.py",
    # csrf replays the mutating request without the CSRF token, gate-routed
    # + self-gated on allow_mutating_replay.
    "csrf_validator.py",
    # file_upload sends a POST upload, gate-routed + self-gated.
    "file_upload_validator.py",
    # rate_limit replays the captured auth method N times via authorize_burst.
    "rate_limit_validator.py",
    # toctou fires a concurrent burst of the captured mutating method via
    # authorize_burst.
    "toctou_validator.py",
    # reset_token hardcodes method="POST" for its reset trigger but sends it
    # through GatedAsyncClient (self-gated on allow_mutating_replay) -- it
    # matches the mutating-method-literal check below, not the exchange.method
    # one, and is verified gate-routed there.
    "reset_token_validator.py",
    # client_trust replays the captured write method with a tampered value field
    # (price/amount) through GatedAsyncClient, self-gated on allow_mutating_replay.
    "client_trust_validator.py",
    # write_integrity replays the captured create/update method (and DELETEs what
    # it created) only through the run executor, which applies the SafetyGate to
    # every send; it preflights each write with gate.authorize and is self-gated
    # on allow_mutating_replay.
    "write_integrity_validator.py",
    # business_flow replays the run's captured cart/settlement/coupon/2FA
    # writes only through the run executor (the SafetyGate authorizes every send),
    # needs allow_mutating_replay plus an explicit per-check ceiling, and its one
    # send helper refuses DELETE.
    "business_flow_validator.py",
    # business_flow_mfa: the 2FA-disable methods of the same validator, split off as a mixin. They
    # send only through business_flow_validator's own `_send`; the module holds no client.
    "business_flow_mfa.py",
    # encoding_parity holds the retry of a refused write for sequence, write_integrity and
    # client_trust: it sends only through the owning check's own send (the run executor via
    # write_integrity's _send, client_trust's write(), sequence's GatedAsyncClient), preflights
    # each extra body with gate.authorize, opens no client and holds no httpx.
    "encoding_parity.py",
    # graphql_authz (graphql-authz-20261201) sends a captured GraphQL query in its own
    # form (POST or GET) only through the run's transport, whose gate classifies every
    # POST MUTATING unless validators.graphql_authz.query_as_read admits a parsed
    # query-only document; each document it builds is checked query-only first.
    "graphql_authz_validator.py",
}


def _readiness_method_guard_lines(source):
    """Exempt metadata only if every use of its local value is a comparison."""
    import ast
    tree = ast.parse(source)
    normalization = ast.dump(ast.parse('(exchange.method or "GET").upper()', mode='eval').body)
    safe = set()
    for function in ast.walk(tree):
        if not isinstance(function, ast.FunctionDef) or function.name != 'capability_for_check':
            continue
        parents = {child: parent for parent in ast.walk(function) for child in ast.iter_child_nodes(parent)}
        for assignment in ast.walk(function):
            if not isinstance(assignment, ast.Assign) or len(assignment.targets) != 1:
                continue
            target = assignment.targets[0]
            if not isinstance(target, ast.Name):
                continue
            if ast.dump(assignment.value) != normalization:
                continue
            attributes = [node for node in ast.walk(assignment.value)
                          if isinstance(node, ast.Attribute) and node.attr == 'method'
                          and isinstance(node.value, ast.Name) and node.value.id == 'exchange']
            if len(attributes) != 1:
                continue
            on_line = [node for node in ast.walk(tree) if isinstance(node, ast.Attribute)
                       and node.attr == 'method' and isinstance(node.value, ast.Name)
                       and node.value.id == 'exchange' and node.lineno == attributes[0].lineno]
            if len(on_line) != 1:
                continue
            uses = [node for node in ast.walk(function) if isinstance(node, ast.Name)
                    and node.id == target.id and isinstance(node.ctx, ast.Load)]
            writes = [node for node in ast.walk(function) if isinstance(node, ast.Name)
                      and node.id == target.id and isinstance(node.ctx, ast.Store)]
            if len(writes) == 1 and uses and all(isinstance(parents.get(node), ast.Compare) for node in uses):
                safe.add(attributes[0].lineno)
    return safe


class TestNoValidatorBypassesTheGate(unittest.TestCase):
    """
    These tests read the actual validator source files and fail the
    build if a validator sends a live mutating-capable request without
    going through this module. This is what makes the gate an
    enforced control rather than a convention a future edit could
    quietly stop following.
    """

    def _validator_files(self):
        import pathlib
        here = pathlib.Path(__file__).parent
        return sorted((here / "validators").glob("*.py"))

    def test_no_validator_passes_exchange_method_directly_to_a_live_send(self):
        """
        Every validator that used to reuse the captured exchange's
        method for a live request has been fixed to either hardcode a
        safe method or route through the gate. This test greps for the
        dangerous pattern reappearing and fails loudly if it does --
        a future edit that adds `exchange.method` back into a live
        `client.request(`/`client.get(`/etc. call, outside of the two
        gate-routed exceptions, should break this test.
        """
        import re
        # Files allowed to reference exchange.method for a live send,
        # because they route it through SafetyGate first (shared module set).
        gate_routed_exceptions = _GATE_ROUTED_EXCEPTIONS
        # Files whose exchange.method reference is provably not a live
        # send at all -- verified by reading the code, not assumed.
        inert_usage_exceptions = {
            # endpoint.methods.add(exchange.method): records the observed
            # method into an attack-surface-map data structure for
            # reporting. Never passed to a network call.
            "recon_validator.py",
            # _raw_request() builds descriptive text written to a
            # (deleted-on-exit) temp file for audit purposes; that text
            # is never passed to sqlmap's actual invocation, which uses
            # -u/--data/-H instead (see the comment above cmd = [...]
            # explaining why -r <file> is deliberately not used). The
            # mutating-method sqlmap.py:114-115 case is covered by
            # gate_routed_exceptions above, not this one.
            "sqlmap.py",
            # sqlmap_policy.py (sqlmap.py's policy helpers). create_endpoint_reason
            # reads the captured method only to name a request ceiling and a reason string. The
            # module holds no gate call, client or sqlmap launch (harness/test_validator_split.py
            # pins that for every sibling), so the method is never sent from there.
            "sqlmap_policy.py",
            # The only exchange.method reference is a DEFENSIVE GUARD:
            #   if (exchange.method or "GET").upper() != "GET": return skipped
            # i.e. it refuses to proceed for anything but GET. The validator's
            # own live send (_probe) hardcodes client.get(); the captured method
            # is never passed to a request. This is the opposite of the danger
            # this test guards against.
            "cross_identity_validator.py",
            # The same guard; the desync checks build each request themselves.
            "desync_leg.py",
            # Its only exchange.method reference is the GET guard of candidates().
            "padding_oracle_validator.py",
            "weak_cipher_validator.py",
            "pseudo_headers_validator.py",
            # The same guard, for anything but a GET and a POST its capture shows to be a search; the method itself goes
            # out through probe_leg's gated sender and wire_raw only.
            "parser_disagreement_validator.py",
            # request_inputs reads and rewrites a captured body. Its only exchange.method
            # reference is the GET/HEAD guard of untested_inputs; it holds no client.
            "request_inputs.py",
            # Same defensive-guard shape: the only exchange.method reference is
            # `if (exchange.method or "GET").upper() != "GET": return skipped`, and
            # the live send (_probe) hardcodes client.get(). Never sent.
            "jwt_forge_validator.py",
            # idor_read is GET-only: its exchange.method references are two defensive
            # `!= "GET": return skipped` guards plus two evidence f-strings; the only
            # live send hardcodes client.request("GET", ...). The captured method is
            # never sent.
            "idor_read_validator.py",
            # nosql's only exchange.method reference is a defensive `!= "POST": skip`
            # guard; its live sends go through the gate-routed RunContext transport
            # (transport.send) with the form's own/ hardcoded method, never exchange.method.
            "nosql_validator.py",
            # Passive coverage legs: the method appears only in a HEAD skip guard and in
            # summary text. Neither validator holds a client or sends anything.
            "security_headers_validator.py",
            "error_handling_validator.py",
            "content_exposure_validator.py",
            # Client-route candidates for the browser XSS legs: exchange.method is the
            # key of a ClientRouteMap lookup (which page route issued this API call).
            # The module holds no client and sends nothing; its candidates are page
            # URLs the browser loads by GET navigation.
            "route_candidates.py",
            # challenge_echo: exchange.method appears only in a GET-only
            # shape guard and as the route key that pairs captures. Its opt-in live
            # sends (challenge GETs hardcoded; the captured submission's own method)
            # go through the gate-routed RunContext executor, never a raw client.
            "challenge_echo_validator.py",
            # password_change_session: the captured change-password
            # flow is resent with its own method (and restored) through the run's
            # gate-routed transport (send_creds), charged to the check's mutating
            # ceiling; it holds no raw client.
            # reset_flow sends the captured change of the account page through the run's transport (probe_leg.Sender).
            "reset_flow.py",
            "password_change_validator.py",
            # prototype_pollution (WSTG-INJT-22): the captured JSON write is resent
            # with its own method (control, then probe and revert per shape) through the run's
            # gate-routed transport, charged to the check's mutating ceiling; it
            # holds no raw client.
            "prototype_pollution_validator.py",
            # authz_reads: its only exchange.method reference
            # is the GET-only guard in candidate_shape; every send hardcodes "GET"
            # through the run's gate-routed transport. No raw client.
            "authz_reads_validator.py",
            # one_time_credential: its exchange.method references
            # are POST-only shape guards; every login, second-factor submission and refresh is
            # a POST through the run's gate-routed transport (execute / execute_burst), charged
            # to the check's mutating ceiling and authorize_burst. No raw client.
            "one_time_credential_validator.py",
            # uniqueness_race: its exchange.method reference is the
            # POST-create shape guard; its creates hardcode "POST" (and deletes "DELETE")
            # through the run's gate-routed transport and authorize_burst. No raw client.
            "uniqueness_race_validator.py",
            # query_injection (WSTG-INJT-06/-09, AV-QLI-01): the captured GET/HEAD
            # (or a POST search, only under allow_mutating_replay and the check's
            # mutating ceiling) is resent with its own method through the run's
            # gate-routed executor; PUT/PATCH/DELETE are refused. No raw client.
            "query_injection_validator.py",
            # value_probe (code_eval, argument_option, page_directives): the captured GET, or a
            # POST, PUT or PATCH only under allow_mutating_replay and the check's own mutating
            # ceiling, is resent with its own method through the run's gate-routed
            # executor; HEAD and DELETE are refused. No raw client.
            "value_probe.py",
            # optimistic_lock: the captured PUT/PATCH is
            # resent with its own method (positive control, stale write, optional
            # no-token write, restore) through the run's gate-routed executor, charged
            # to the check's mutating ceiling and preflighted; it holds no raw client.
            "optimistic_lock_validator.py",
            # access_bypass: the only reference is a `!= "GET": skipped` guard; its
            # TypedRequest hardcodes GET.
            "access_bypass_validator.py",
            # prompt_canary: the only reference is a `!= "POST": skipped` guard; its
            # TypedRequest hardcodes POST through the run's gate-routed executor.
            "prompt_canary_validator.py",
            # assistant_talk.py and assistant_tools_validator.py: the method in guards (only GET and POST are asked, only a
            # captured GET is read), in a key and in a text; probe_leg's sender or a hardcoded GET does the sends, through the gate.
            "assistant_talk.py", "assistant_tools_validator.py",
            # inband_injection resends the captured method only through the gate-routed
            # RunContext executor, after checking the check's mutating headroom
            # (test_inband_injection.test_write_needs_the_ceiling_and_never_widens);
            # it holds no raw client.
            "inband_injection_validator.py",
            # graphql_authz_shape.py: is_candidate-style parsing passes the captured method to
            # graphql_document.parse_request (where the document sits). Pure functions: no
            # client, gate call or transport.
            "graphql_authz_shape.py",
            # readiness.py: ReadinessQuery.method upper-cases the
            # captured method once for the classes' readiness shape comparisons
            # (capability_for_check performs no I/O). The module holds no client,
            # gate call or transport, so the method is never sent from there.
            "readiness.py",
            # write_integrity_support.py: _is_create and chain_routes read the
            # captured method to classify a capture (a create, a write the chain
            # routes to this leg). The module holds no client, gate call or
            # transport, so the method is never sent from there.
            "write_integrity_support.py",
            # cross_identity_verdicts.py: _bfla_match and _write_judgement pass the
            # validated exchange's method to _ownership_decision, a lookup in the
            # declared ownership (which methods a principal may use on the object).
            # The module holds no client, gate call or transport, so the method is
            # never sent from there.
            "cross_identity_verdicts.py",
            # auth_sequence_checks.py: which checks a capture calls for (a POST/PUT guard) and the
            # redacted record of a capture that was read, not sent. Verified to send nothing in
            # test_the_split_off_mixins_hold_no_sender_of_their_own.
            "auth_sequence_checks.py",
            # public_backend_known.py: which held captures were reads, and self_ownership's
            # record of them. Pure: no client, gate call or transport.
            "public_backend_known.py",
            # browser_messages_validator.py: the only exchange.method reference is a DEFENSIVE
            # GUARD, `(exchange.method or "GET").upper() != "GET"`: anything but a captured GET is
            # skipped. The page is opened by the browser driver, which only navigates with GET.
            "browser_messages_validator.py",
            # browser_isolation_validator.py: the same guard, for the same reason.
            "browser_isolation_validator.py",
            # browser_storage_validator.py: the same guard. Its login and logout go out through the run's
            # transport and the gate under the check's own mutating ceiling, never with the capture's method.
            "browser_storage_validator.py",
            # probe_inputs.py: which captured methods are reads (not_a_search, a guard) and keys of
            # inputs already asked. Pure: no client, gate send or transport.
            "probe_inputs.py",
            # probe_leg.py: resends the captured GET/HEAD, or a POST its capture shows to be a search
            # (only under allow_mutating_replay and the check's own mutating ceiling), through the
            # run's gate-routed executor; other methods are refused first. No raw client.
            "probe_leg.py",
            # type_confusion_validator.py: the reference is a `== "POST"` guard for the declared
            # login of an owned identity, which is sent through probe_leg's sender.
            "type_confusion_validator.py",
            # oauth_known.py: a `== "POST"` guard that tells a captured token request; it sends nothing.
            "oauth_known.py",
            # reset_known.py and reset_flow_validator.py: method names in guards and texts; reset_flow.py sends.
            "reset_known.py", "reset_flow_validator.py",
            # The checks of validators.session_identity: guards that tell which captured request is a create, a
            # registration, a first step or a passkey login; made_objects.py and run_visitor.py do the sends,
            # through probe_leg's sender with a method of their own.
            "made_objects.py", "run_visitor.py", "session_puzzling_validator.py", "computable_ids_validator.py",
            "lookalike_name_validator.py", "captcha_bypass_validator.py", "passkey_validator.py",
            # A login is only repeated where it is a POST; a logout goes out the way the page or a capture shows it.
            "password_checks_validator.py",
            # P14: the method in the test of the capture's shape; probe_leg.Sender and the run's transport send.
            "export_formula_validator.py", "mail_header_validator.py",
            # P25: which capture is a SOAP call (a POST) or a write with free text; probe_leg.Sender and value_probe send.
            "soap_action_validator.py", "xml_value_validator.py",
            # P27: which captured request is an upload or its DELETE (guards), and the check's own upload and removal,
            # sent through run_visitor.PlacedSender and the run's transport.
            "upload_leg.py",
        }

        violations = []
        for path in self._validator_files():
            if path.name == "__init__.py":
                continue
            text = path.read_text()
            readiness_guard_lines = _readiness_method_guard_lines(text) if path.name == 'registry.py' else set()
            # Matches e.g. "exchange.method, exchange.url" or
            # "method=exchange.method" appearing anywhere near a live
            # send call. Deliberately broad/simple (a real security
            # control should be easy to verify by inspection, not
            # itself be a fragile piece of clever parsing).
            for match in re.finditer(r'exchange\.method', text):
                line_no = text[:match.start()].count("\n") + 1
                line = text.splitlines()[line_no - 1]
                if line_no in readiness_guard_lines:
                    continue  # metadata comparison only; sender/alias mutations are rejected
                if "target_method=" in line:
                    continue  # metadata field only, not a live send -- harmless
                if path.name in gate_routed_exceptions:
                    continue  # verified gate-routed above; test_the_two/three_exceptions checks this
                if path.name in inert_usage_exceptions:
                    continue  # verified never sent, per the comments above
                violations.append(f"{path.name}:{line_no}: {line.strip()}")

        self.assertEqual(violations, [],
                          "Found validator(s) using exchange.method outside the two "
                          "gate-routed exceptions -- this is the exact pattern that let "
                          "13 validators blindly replay a captured mutating method:\n" +
                          "\n".join(violations))

    def test_readiness_metadata_exemption_rejects_sender_and_alias_mutants(self):
        source = ('def capability_for_check(exchange):\n'
                  '    method = (exchange.method or "GET").upper()\n'
                  '    return method != "GET"\n')
        self.assertEqual(_readiness_method_guard_lines(source), {2})
        for mutant in (source + '    client.request(method, "https://example.invalid")\n',
                       source + '    alias = method\n',
                       source.replace('(exchange.method or "GET").upper()', 'sender(exchange.method)'),
                       source.replace('.upper()\n', '.upper(); sender(exchange.method)\n'),
                       source.replace('capability_for_check', 'send_request')):
            with self.subTest(mutant=mutant):
                self.assertEqual(_readiness_method_guard_lines(mutant), set())

    def test_no_validator_hardcodes_a_mutating_method_for_an_ungated_send(self):
        """
        The exchange.method grep above is blind to a HARDCODED mutating
        method: a literal `method="POST"` for a live send sails straight
        past it, so a CORS preflight-bypass POST sent through a raw client
        would ship an ungated state-changing request to the target unnoticed.
        This flags any hardcoded POST/PUT/PATCH/DELETE in a validator outside
        the set of files verified to route such sends through the SafetyGate
        (a raw-httpx cors_validator.py, for one, would be the violation).
        """
        import re
        pat = re.compile(r'method\s*=\s*["\'](POST|PUT|PATCH|DELETE)', re.IGNORECASE)
        violations = []
        for path in self._validator_files():
            if path.name == "__init__.py" or path.name in _GATE_ROUTED_EXCEPTIONS:
                continue
            text = path.read_text()
            for match in pat.finditer(text):
                line_no = text[:match.start()].count("\n") + 1
                violations.append(f"{path.name}:{line_no}: {text.splitlines()[line_no - 1].strip()}")
        self.assertEqual(
            violations, [],
            "Found validator(s) hardcoding a mutating HTTP method for a live send outside "
            "the gate-routed allowlist. A literal method=\"POST\"/\"PUT\"/\"PATCH\"/\"DELETE\" "
            "must either be sent through GatedAsyncClient/authorize_burst (then added to "
            "_GATE_ROUTED_EXCEPTIONS with a note) or replaced with a safe read-only probe:\n" +
            "\n".join(violations))

    def test_the_gate_routed_exceptions_actually_route_through_the_gate(self):
        import pathlib
        here = pathlib.Path(__file__).parent
        api_sec = (here / "validators" / "api_security_validator.py").read_text()
        race = (here / "validators" / "race_condition_validator.py").read_text()
        sqlmap_src = (here / "validators" / "sqlmap.py").read_text()

        proof = (here / "validators" / "execution_proof.py").read_text(encoding="utf-8")
        self.assertIn("self.run.target_transport().execute(", proof)
        self.assertIn("gate.config.allow_mutating_replay", proof)
        self.assertIn("gate.mutating_headroom(", proof)
        objects = (here / "validators" / "java_object_proof.py").read_text(encoding="utf-8")
        for name, text in (("execution_proof", proof), ("java_object_proof", objects)):
            for raw in ("httpx", "GatedAsyncClient", "urlopen", "import requests"):
                self.assertNotIn(raw, text, f"{name} must not hold a client")
        self.assertNotIn(".execute(", objects, "java_object_proof sends through execution_proof only")

        timing = (here / "validators" / "timing_case.py").read_text(encoding="utf-8")
        for needed in ("self.run.target_transport().execute(", "self.run.gate.classify(",
                       "self.run.gate.mutating_headroom(", "gate.config.allow_mutating_replay"):
            self.assertIn(needed, timing)
        for sender in ("httpx", "GatedAsyncClient", "open_connection", "import socket", "urllib.request"):
            self.assertNotIn(sender, timing)

        self.assertIn("GatedAsyncClient", api_sec,
                       "api_security_validator.py uses exchange.method but doesn't import GatedAsyncClient")
        self.assertIn("self.run_context.gate, self.get_name()", api_sec)

        self.assertIn("authorize_burst", race,
                       "race_condition_validator.py uses exchange.method but doesn't call authorize_burst")
        self.assertIn("self.run_context.gate", race)

        rate = (here / "validators" / "rate_limit_validator.py").read_text()
        self.assertIn("authorize_burst", rate,
                       "rate_limit_validator.py replays the captured method but doesn't call authorize_burst")
        self.assertIn("self.run_context.gate", rate)

        toctou = (here / "validators" / "toctou_validator.py").read_text()
        self.assertIn("authorize_burst", toctou,
                       "toctou_validator.py fires a burst but doesn't call authorize_burst")
        self.assertIn("self.run_context.gate", toctou)

        self.assertIn("self.run_context.gate", sqlmap_src,
                       "sqlmap.py uses exchange.method for --method but doesn't call the safety gate")
        self.assertIn(".authorize(", sqlmap_src)

        graphql = (here / "validators" / "graphql_authz_validator.py").read_text()
        self.assertIn("target_transport().send(", graphql)
        self.assertIn("query_only_body", graphql)
        self.assertIn("allow_mutating_replay", graphql)
        self.assertNotIn("httpx", graphql)

        write = (here / "validators" / "write_integrity_validator.py").read_text()
        self.assertIn("executor().execute(", write,
                      "write_integrity_validator.py writes but not through the run executor")
        self.assertIn("gate.authorize(", write)
        self.assertIn("allow_mutating_replay", write)
        self.assertNotIn("httpx", write, "write_integrity_validator.py must not hold a raw client")

        parity = (here / "validators" / "encoding_parity.py").read_text()
        self.assertIn("gate.authorize(", parity, "encoding_parity preflights its extra bodies")
        self.assertIn("v._send(", parity, "encoding_parity sends through write_integrity's own executor send")
        self.assertNotIn("httpx", parity, "encoding_parity must not hold a raw client")
        self.assertNotIn("GatedAsyncClient(", parity, "encoding_parity must not open a client")

        for name in ("uniqueness_race_validator.py", "one_time_credential_validator.py"):
            burst = (here / "validators" / name).read_text()
            self.assertIn("gate.authorize_burst(", burst, name)
            self.assertIn("executor()", burst, name)
            for raw in ("httpx.AsyncClient(", "httpx.Client(", "httpx.request(", "httpx.post("):
                self.assertNotIn(raw, burst, name)

        jndi = (here / "validators" / "jndi_injection_validator.py").read_text()
        self.assertIn("self.run_context.executor().execute(", jndi)
        self.assertNotIn("GatedAsyncClient(", jndi, "jndi_injection sends only through its run")

        probes = (here / "validators" / "sqlmap_probes.py").read_text()
        self.assertIn("run_context.executor().execute(", probes,
                      "sqlmap_probes.py sends but not through the run executor")
        self.assertIn("gate.classify(", probes)
        # httpx only for its error types: no raw client is built there.
        for raw in ("httpx.AsyncClient(", "httpx.Client(", "httpx.request(", "httpx.get(", "httpx.post("):
            self.assertNotIn(raw, probes, "sqlmap_probes.py must not hold a raw client")

        flows = (here / "validators" / "business_flow_validator.py").read_text()
        self.assertIn("executor().execute(", flows,
                      "business_flow_validator.py writes but not through the run executor")
        self.assertIn("allow_mutating_replay", flows)
        self.assertIn("mutating_ceiling_by_check", flows)
        self.assertIn('if method == "DELETE":', flows, "business_flow must refuse DELETE")
        self.assertNotIn("httpx", flows, "business_flow_validator.py must not hold a raw client")

        for name in ("ssrf_validator.py", "xxe_validator.py",
                     "command_injection_validator.py", "ssti_validator.py",
                     "path_traversal_validator.py", "open_redirect_validator.py",
                     "sequence_validator.py", "deserialization_oob_validator.py",
                     "auth_sequence_validator.py", "stored_xss_validator.py",
                     # client_trust replays the captured write with a tampered value
                     # field through the gate; verify it too routes through it.
                     "client_trust_validator.py",
                     # reset_token hardcodes method="POST" (mutating-literal
                     # check), so verify it too routes through the gate.
                     "reset_token_validator.py"):
            src = (here / "validators" / name).read_text()
            self.assertIn("GatedAsyncClient", src,
                          f"{name} replays exchange.method but doesn't route through GatedAsyncClient")
            # Each leg sends under its run: a client carrying the run's gate, or the
            # run's own executor.
            self.assertRegex(src, r"GatedAsyncClient\(self\.run_context\.gate|"
                                  r"run_context=self\.run_context|"
                                  r"self\.run_context\.executor\(\)\.execute\(", name)

    def test_the_split_off_mixins_hold_no_sender_of_their_own(self):
        import pathlib
        folder = pathlib.Path(__file__).parent / "validators"
        senders = r"httpx|Client\(|executor\(|transport\(|\.execute\(|\.request\(|authorize_burst"
        checks = (folder / "auth_sequence_checks.py").read_text()
        mfa = (folder / "business_flow_mfa.py").read_text()
        self.assertNotRegex(checks, senders)
        self.assertNotRegex(checks, r"_send\(", "auth_sequence_checks.py plans and records; it sends nothing")
        self.assertNotRegex(mfa, senders)
        self.assertIn("self._send(case, ", mfa, "the 2FA writes go through business_flow_validator's _send")
        # Control: the same pattern sees the send in the validator the mixin was split from.
        self.assertRegex((folder / "business_flow_validator.py").read_text(), senders)

    def test_sqlmap_command_never_contains_destructive_flags(self):
        import pathlib
        here = pathlib.Path(__file__).parent
        sqlmap_src = (here / "validators" / "sqlmap.py").read_text()
        for flag in ("--dump", "--os-shell", "--os-pwn", "--os-cmd", "--sql-shell",
                     "--file-write", "--reg-add", "--reg-del", "--privesc"):
            # The flag must not appear anywhere in the source as a
            # string literal that could end up in cmd -- the only
            # acceptable appearance is inside the _DENIED_SQLMAP_FLAGS
            # tuple itself (the denylist), not as something actually added to cmd.
            for line_no, line in enumerate(sqlmap_src.splitlines(), start=1):
                if flag in line and "_DENIED_SQLMAP_FLAGS" not in sqlmap_src.splitlines()[
                        max(0, line_no - 5):line_no][0] and "cmd +=" in line:
                    self.fail(f"sqlmap.py line {line_no} adds denied flag {flag} to cmd: {line.strip()}")

    def test_sqlmap_hard_ceiling_is_not_a_strippable_assert(self):
        # The risk/level ceilings and the denied-flag guard are SAFETY invariants,
        # so they must be `if ... raise`, never `assert` -- `python -O` strips
        # assert statements, which would silently remove the guard. Enforce both
        # the presence of the runtime guard AND the absence of the assert form.
        import pathlib
        here = pathlib.Path(__file__).parent
        sqlmap_src = (here / "validators" / "sqlmap.py").read_text()
        self.assertIn("if self.risk > 2:", sqlmap_src)
        self.assertIn("if self.level > 2:", sqlmap_src)
        self.assertNotIn("assert self.risk", sqlmap_src,
                         "sqlmap risk ceiling must not be an assert (stripped under python -O)")
        self.assertNotIn("assert self.level", sqlmap_src,
                         "sqlmap level ceiling must not be an assert (stripped under python -O)")
        self.assertNotIn("assert denied not in cmd", sqlmap_src,
                         "sqlmap denied-flag guard must not be an assert (stripped under python -O)")


class PerFindingMutationCeilingTests(unittest.TestCase):
    """max_mutating_requests_per_finding must actually be ENFORCED: counted per
    finding, so N separate POSTs for one finding cannot all pass under a
    configured ceiling of one."""

    def _gate(self, ceiling=1):
        return SafetyGate(SafetyGateConfig(active_enabled=True, allow_mutating_replay=True,
                                           max_burst_size=99,
                                           max_mutating_requests_per_finding=ceiling,
                                           allowed_hosts={"x.example", "x"}))

    def test_third_post_denied_with_ceiling_of_one(self):
        gate = self._gate(ceiling=1)
        d1 = gate.authorize(validator_name="seq", method="POST", url="https://x.example/a",
                            finding_id="F1")
        d2 = gate.authorize(validator_name="seq", method="POST", url="https://x.example/a",
                            finding_id="F1")
        self.assertTrue(d1.allowed)
        self.assertFalse(d2.allowed)                     # ceiling of 1 reached
        self.assertIn("ceiling", d2.reason.lower())

    def test_ceiling_of_three_allows_three_denies_fourth(self):
        gate = self._gate(ceiling=3)
        allowed = [gate.authorize(validator_name="seq", method="POST",
                                  url="https://x.example/a", finding_id="F1").allowed
                   for _ in range(4)]
        self.assertEqual(allowed, [True, True, True, False])

    def test_sequence_gets_two_writes_by_default_and_none_without_the_write_switch(self):
        for writes, extra, expected in ((True, {}, 2), (True, {"mutating_ceiling_by_check": {"sequence": 1}}, 1),
                                        (False, {}, 0)):
            with self.subTest(writes=writes, extra=extra):
                gate = SafetyGate(SafetyGateConfig.from_dict(
                    {"active_enabled": True, "allow_mutating_replay": writes, "allowed_hosts": ["t.test"], **extra}))
                sent = [gate.authorize(validator_name="sequence", method="PUT", url="https://t.test/1", body="{}",
                                       finding_id="f").allowed for _ in range(3)]
                self.assertEqual(sum(sent), expected)

    def test_second_order_plant_gets_two_writes_per_case_by_default(self):
        # Owner-approved 2026-10-17: the second-order SQLi pair needs a TRUE and a
        # FALSE plant under one case reference; a third write is still refused.
        gate = self._gate(ceiling=1)
        allowed = [gate.authorize(validator_name="second_order_plant", method="POST",
                                  url="https://x.example/a", finding_id="case").allowed
                   for _ in range(3)]
        self.assertEqual(allowed, [True, True, False])

    def test_other_checks_keep_the_global_ceiling(self):
        gate = self._gate(ceiling=1)
        allowed = [gate.authorize(validator_name="second_order_read", method="POST",
                                  url="https://x.example/a", finding_id="case").allowed
                   for _ in range(2)]
        self.assertEqual(allowed, [True, False])

    def test_operator_can_lower_a_per_check_allowance(self):
        cfg = SafetyGateConfig.from_dict({"active_enabled": True, "allow_mutating_replay": True,
                                          "allowed_hosts": ["x.example"],
                                          "mutating_ceiling_by_check": {"second_order_plant": 1}})
        gate = SafetyGate(cfg)
        allowed = [gate.authorize(validator_name="second_order_plant", method="POST",
                                  url="https://x.example/a", finding_id="case").allowed
                   for _ in range(2)]
        self.assertEqual(allowed, [True, False])

    def test_per_check_allowance_is_capped_by_the_hard_ceiling(self):
        from harness.safety_gate import HARD_MAX_MUTATING_REQUESTS_PER_FINDING
        cfg = SafetyGateConfig.from_dict({"active_enabled": True, "allow_mutating_replay": True,
                                          "mutating_ceiling_by_check": {"second_order_plant": 10_000}})
        self.assertEqual(SafetyGate(cfg)._mutating_ceiling("second_order_plant"),
                         HARD_MAX_MUTATING_REQUESTS_PER_FINDING)

    def test_per_check_allowance_still_needs_mutating_replay(self):
        gate = SafetyGate(SafetyGateConfig(active_enabled=True, allow_mutating_replay=False))
        self.assertFalse(gate.authorize(validator_name="second_order_plant", method="POST",
                                        url="https://x.example/a", finding_id="case").allowed)

    def test_no_finding_id_is_not_counted_backcompat(self):
        # Existing callers that pass no finding_id keep the old behaviour.
        gate = self._gate(ceiling=1)
        for _ in range(5):
            self.assertTrue(gate.authorize(validator_name="seq", method="POST",
                                           url="https://x.example/a").allowed)

    def test_distinct_findings_have_independent_budgets(self):
        gate = self._gate(ceiling=1)
        self.assertTrue(gate.authorize(validator_name="s", method="POST",
                                       url="https://x/a", finding_id="F1").allowed)
        self.assertTrue(gate.authorize(validator_name="s", method="POST",
                                       url="https://x/a", finding_id="F2").allowed)

    def test_burst_reserves_whole_burst_against_finding(self):
        gate = self._gate(ceiling=3)
        first = gate.authorize_burst(validator_name="race", method="POST",
                                     url="https://x/a", requested_burst_size=3, finding_id="F1")
        self.assertTrue(first.allowed)
        self.assertEqual(first.allowed_burst_size, 3)
        # budget now exhausted -> a second mutating send for F1 is denied
        second = gate.authorize(validator_name="race", method="POST",
                                url="https://x/a", finding_id="F1")
        self.assertFalse(second.allowed)

    def test_reset_finding_budget_clears(self):
        gate = self._gate(ceiling=1)
        self.assertTrue(gate.authorize(validator_name="s", method="POST",
                                       url="https://x/a", finding_id="F1").allowed)
        self.assertFalse(gate.authorize(validator_name="s", method="POST",
                                        url="https://x/a", finding_id="F1").allowed)
        gate.reset_finding_budget("F1")
        self.assertTrue(gate.authorize(validator_name="s", method="POST",
                                       url="https://x/a", finding_id="F1").allowed)

    def test_safe_methods_never_counted(self):
        gate = self._gate(ceiling=1)
        for _ in range(10):
            self.assertTrue(gate.authorize(validator_name="s", method="GET",
                                           url="https://x/a", finding_id="F1").allowed)


class TestRunGate(unittest.IsolatedAsyncioTestCase):
    """A caller with a run reads that run's gate (run_gate); get_default_gate() is
    only the process-wide fallback and never finds an entered run on its own, so
    one invocation's policy cannot leak into a caller that was not given it."""

    def setUp(self):
        reset_default_gate()

    def tearDown(self):
        reset_default_gate()

    @staticmethod
    def _run(**gate_config):
        from harness.run_context import RunContext
        return RunContext.create(allowed_hosts=["127.0.0.1", "x"], config={},
                                 gate_config={"allowed_hosts": ["127.0.0.1", "x"], **gate_config})

    async def test_run_gate_is_the_runs_own_policy(self):
        get_default_gate({"active_enabled": False})
        async with self._run(active_enabled=True, allow_mutating_replay=True) as run:
            self.assertIs(run_gate(run), run.gate)
            self.assertTrue(run_gate(run).authorize(
                validator_name="sqlmap", method="POST", url="http://127.0.0.1:5002/api/login").allowed)

    async def test_an_entered_run_is_not_the_default_gate(self):
        # Negative control: inside an entered active run, the fallback stays the
        # safe default and still refuses the write the run's own gate admits.
        default_gate = get_default_gate({"active_enabled": False})
        async with self._run(active_enabled=True, allow_mutating_replay=True) as run:
            self.assertIs(get_default_gate(), default_gate)
            self.assertIsNot(get_default_gate(), run.gate)
            self.assertFalse(get_default_gate().authorize(
                validator_name="sqlmap", method="POST", url="http://x/login").allowed)

    def test_no_run_reads_the_fallback(self):
        fallback = SafetyGate(SafetyGateConfig(active_enabled=True, allow_mutating_replay=True))
        with gate_scope(fallback):
            self.assertIs(run_gate(None), fallback)
        self.assertIsNot(run_gate(None), fallback)

    async def test_active_run_without_allow_mutating_replay_still_denies_mutation(self):
        # active_enabled alone is not enough: the stricter opt-in
        # (allow_mutating_replay) must still be honored inside an active run.
        async with self._run(active_enabled=True, allow_mutating_replay=False) as run:
            decision = run_gate(run).authorize(
                validator_name="sqlmap", method="POST", url="http://x/login")
            self.assertFalse(decision.allowed)


if __name__ == "__main__":
    unittest.main()



