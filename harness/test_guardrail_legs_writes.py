"""G2a (guardrail-visibility-20261202): the write, burst and identity legs name the
guardrail behind their own refusals.

Caller level: each leg's `validate` runs inside a RunContext (its gate is the
ambient one) against an owned 127.0.0.1 recorder. With the leg's guardrail off,
the result carries `guardrail` with the code and setting, and the recorder saw
nothing; with that gate on (the negative control) the same refusal is not met and
no guardrail of that kind is set. A partial run (race_condition's burst, which the
gate clamps below 2 copies and the leg still sends) keeps its verdict and carries
the guardrail. The
ledger test follows a leg's guardrail skip into the coverage row and the run
handoff's `untested.guardrails`.
"""
from __future__ import annotations

import asyncio
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from harness.models import Finding, HttpExchange

_ON = {"active_enabled": True, "allow_mutating_replay": True, "max_burst_size": 6}


class _Recorder:
    """An owned 127.0.0.1 server that answers 200 {} and records every request."""

    def __init__(self):
        self.received: list[tuple[str, str]] = []
        rec = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _serve(self):
                n = int(self.headers.get("Content-Length") or 0)
                if n:
                    self.rfile.read(n)
                rec.received.append((self.command, self.path))
                data = b"{}"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _serve

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def _ex(origin, method, path, body=None, *, auth="Bearer a", status=200, answer=None):
    headers = {"Content-Type": "application/json"}
    if auth:
        headers["Authorization"] = auth
    return HttpExchange(url=origin + path, method=method, request_headers=headers,
                        request_body=json.dumps(body) if isinstance(body, dict) else (body or ""),
                        response_status=status, response_headers={"Content-Type": "application/json"},
                        response_body=json.dumps(answer if answer is not None else {}))


def _finding(cls):
    return Finding(vulnerability_class=cls, severity="high", confidence=0.6, summary=cls,
                   evidence="", suggested_test="", basis="derived")


def _gql(enabled: bool) -> dict:
    from harness.validators.graphql_authz_validator import settings
    return {**settings({}), "enabled": enabled}


def _v(module, cls, **kw):
    import importlib
    mod = importlib.import_module(f"harness.validators.{module}")
    return getattr(mod, cls)(**kw)


# (name, factory(run) -> validator, finding class, exchange(origin), gate config, code, setting)
def _cases():
    H = ["127.0.0.1"]
    return [
        ("auth_sequence", lambda run: _v("auth_sequence_validator", "AuthSequenceValidator", allowed_hosts=H),
         "session_fixation", lambda o: _ex(o, "POST", "/login", {"email": "a@x.test", "password": "p"}),
         {"allow_mutating_replay": False}, "mutating_replay_off", "validators.allow_mutating_replay"),
        ("business_flow", lambda run: _v("business_flow_validator", "BusinessFlowValidator", allowed_hosts=H,
                                         run_context=run, allow_writes=True),
         "payment_tamper", lambda o: _ex(o, "POST", "/api/checkout", {"paymentId": 1, "deliveryId": 1}),
         {"mutating_ceiling_by_check": {}}, "ceiling_missing",
         "validators.mutating_ceiling_by_check.business_flow"),
        ("client_trust", lambda run: _v("client_trust_validator", "ClientTrustValidator", allowed_hosts=H),
         "business_logic", lambda o: _ex(o, "POST", "/api/basket/items", {"productId": 1, "price": 10}),
         {"allow_mutating_replay": False}, "mutating_replay_off", "validators.allow_mutating_replay"),
        ("cross_identity (write)", lambda run: _v("cross_identity_validator", "CrossIdentityValidator",
                                                  allowed_hosts=H, run_context=run, allow_writes=False),
         "idor", lambda o: _ex(o, "PUT", "/api/users/7", {"name": "x"}),
         {"allow_mutating_replay": False}, "mutating_replay_off", "validators.allow_mutating_replay"),
        ("graphql_authz", lambda run: _v("graphql_authz_validator", "GraphQLAuthzValidator", allowed_hosts=H,
                                         run_context=run, config=_gql(False)),
         "idor", lambda o: _ex(o, "POST", "/graphql", {"query": "query { user(id: 2) { email } }"}),
         {}, "check_disabled", "validators.graphql_authz.enabled"),
        ("identity_drift", lambda run: _v("identity_drift_validator", "IdentityDriftValidator",
                                          allowed_hosts=H, run_context=run),
         "identity_drift", lambda o: _ex(o, "POST", "/api/register", {"email": "a@x.test", "password": "p"}),
         {"active_enabled": False}, "active_disabled", "validators.active_enabled"),
        ("one_time_credential", lambda run: _v("one_time_credential_validator", "OneTimeCredentialValidator",
                                               allowed_hosts=H, run_context=run),
         "otp_reuse", lambda o: _ex(o, "POST", "/api/2fa/verify", {"code": "123456"}),
         {"allow_mutating_replay": False}, "mutating_replay_off", "validators.allow_mutating_replay"),
        ("optimistic_lock", lambda run: _v("optimistic_lock_validator", "OptimisticLockValidator",
                                           allowed_hosts=H, run_context=run),
         "lost update", lambda o: HttpExchange(
             url=o + "/api/docs/1", method="PUT",
             request_headers={"Content-Type": "application/json", "If-Match": '"v1"',
                              "Authorization": "Bearer a"},
             request_body=json.dumps({"title": "t"}), response_status=200),
         {"mutating_ceiling_by_check": {"optimistic_lock": 2}}, "ceiling_too_low",
         "validators.mutating_ceiling_by_check.optimistic_lock"),
        ("password_change_session", lambda run: _v("password_change_validator",
                                                   "PasswordChangeSessionValidator", allowed_hosts=H,
                                                   run_context=run),
         "session_management", lambda o: _ex(o, "POST", "/api/change-password",
                                              {"current_password": "a", "new_password": "b"}),
         {"allow_mutating_replay": False}, "mutating_replay_off", "validators.allow_mutating_replay"),
        ("prototype_pollution", lambda run: _v("prototype_pollution_validator",
                                               "PrototypePollutionValidator", allowed_hosts=H,
                                               run_context=run),
         "prototype_pollution", lambda o: _ex(o, "PUT", "/api/profile", {"name": "x"}),
         {"allow_mutating_replay": False}, "mutating_replay_off", "validators.allow_mutating_replay"),
        ("race_condition", lambda run: _v("race_condition_validator", "RaceConditionValidator",
                                          run_context=run),
         "race_condition", lambda o: _ex(o, "POST", "/api/redeem", {"code": "X"}, auth=None),
         {"allow_mutating_replay": False}, "mutating_replay_off", "validators.allow_mutating_replay"),
        ("rate_limit", lambda run: _v("rate_limit_validator", "RateLimitValidator", allowed_hosts=H,
                                      run_context=run),
         "rate_limit", lambda o: _ex(o, "POST", "/api/search", {"q": "x"}),
         {"max_burst_size": 1}, "burst_limit", "validators.max_burst_size"),
        ("sequence", lambda run: _v("sequence_validator", "SequenceValidator", allowed_hosts=H),
         "mass_assignment", lambda o: _ex(o, "PUT", "/api/users/7", ""),   # body built from the read
         {"mutating_ceiling_by_check": {"sequence": 1}}, "ceiling_too_low",
         "validators.mutating_ceiling_by_check.sequence"),
        ("toctou", lambda run: _v("toctou_validator", "ToctouValidator", allowed_hosts=H, run_context=run),
         "toctou", lambda o: _ex(o, "PUT", "/api/users/7", {"name": "x"}, auth=None, answer={"name": "x"}),
         {"max_burst_size": 1}, "burst_limit", "validators.max_burst_size"),
        ("uniqueness_race", lambda run: _v("uniqueness_race_validator", "UniquenessRaceValidator",
                                           allowed_hosts=H, run_context=run, allow_writes=True),
         "uniqueness_race", lambda o: _ex(o, "POST", "/api/users", {"email": "a@x.test", "name": "n"}),
         {"active_enabled": False}, "active_disabled", "validators.active_enabled"),
        ("write_integrity", lambda run: _v("write_integrity_validator", "WriteIntegrityValidator",
                                           allowed_hosts=H, run_context=run, allow_writes=False),
         "mass_assignment_create", lambda o: _ex(o, "POST", "/api/items", {"name": "x"}),
         {"allow_mutating_replay": False}, "mutating_replay_off", "validators.allow_mutating_replay"),
    ]


async def _run_leg(factory, finding, exchange, gate):
    from harness.run_context import RunContext
    run = RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=50, gate_config={**_ON, **gate})
    try:
        async with run:
            leg = factory(run)
            leg.run_context = run
            return await leg.validate(finding, exchange)
    finally:
        await run.aclose()


class GuardrailLegTests(unittest.TestCase):
    def setUp(self):
        from harness.safety_gate import reset_default_gate
        reset_default_gate()
        self.app = _Recorder()
        self.addCleanup(self.app.close)

    def test_each_leg_names_its_guardrail_and_sends_nothing(self):
        for name, factory, cls, exchange, gate, code, setting in _cases():
            with self.subTest(leg=name):
                self.app.received.clear()
                res = asyncio.run(_run_leg(factory, _finding(cls), exchange(self.app.origin), gate))
                self.assertIsNotNone(res.guardrail, f"{name}: {res.status} {res.summary}")
                self.assertEqual((res.guardrail["code"], res.guardrail["setting"]), (code, setting),
                                 res.summary)
                self.assertIn("config.local.yaml", res.guardrail["unlock"])
                self.assertNotEqual(res.control_outcome, "control_held")
                self.assertFalse(res.confirmed)
                sent = self.app.received
                if name == "toctou":   # it reads the object back before it authorizes the burst
                    sent = [r for r in sent if r[0] != "GET"]
                self.assertEqual(sent, [], f"{name} sent while held")

    def test_negative_control_the_open_gate_sets_no_such_guardrail(self):
        """With the setting that held each leg turned on, that guardrail is not met."""
        opened = {"allow_mutating_replay": True, "active_enabled": True, "max_burst_size": 6}
        for name, factory, cls, exchange, gate, code, setting in _cases():
            if name == "graphql_authz":
                continue   # its enable switch is the leg's own config (below)
            open_gate = {k: opened.get(k, v) for k, v in gate.items()}
            if "mutating_ceiling_by_check" in gate:
                open_gate["mutating_ceiling_by_check"] = {
                    k: 20 for k in (gate["mutating_ceiling_by_check"] or {name.split()[0]: 0})}
            with self.subTest(leg=name):
                self.app.received.clear()
                if name in ("business_flow", "write_integrity", "cross_identity (write)"):
                    # allow_writes is frozen at construction: build the leg with it on.
                    fac = _open_factory(name)
                else:
                    fac = factory
                res = asyncio.run(_run_leg(fac, _finding(cls), exchange(self.app.origin), open_gate))
                g = res.guardrail or {}
                self.assertFalse(g.get("code") == code and g.get("setting") == setting,
                                 f"{name}: {res.status} {res.summary} {g}")

    def test_graphql_enabled_negative_control(self):
        factory = lambda run: _v("graphql_authz_validator", "GraphQLAuthzValidator",  # noqa: E731
                                 allowed_hosts=["127.0.0.1"], run_context=run, config=_gql(True))
        res = asyncio.run(_run_leg(factory, _finding("idor"), _ex(
            self.app.origin, "POST", "/graphql", {"query": "query { user(id: 2) { email } }"}), {}))
        self.assertNotEqual((res.guardrail or {}).get("code"), "check_disabled", res.summary)

    def test_scope_refusal_names_the_scope(self):
        res = asyncio.run(_run_leg(
            lambda run: _v("password_change_validator", "PasswordChangeSessionValidator",
                           allowed_hosts=["example.invalid"], run_context=run),
            _finding("session_management"),
            _ex(self.app.origin, "POST", "/api/change-password", {"current_password": "a",
                                                                   "new_password": "b"}), {}))
        self.assertEqual(res.guardrail["code"], "scope")
        self.assertEqual(self.app.received, [])

    def test_workflow_misuse_report_carries_the_guardrail(self):
        from harness.validators import workflow_misuse_validator as wm
        self.assertEqual(wm.gate_guardrail(None, False)["setting"], "validators.workflow_misuse.enabled")

        class _Cfg:
            active_enabled, allow_mutating_replay, mutating_ceiling_by_check = True, False, {}

        class _Run:
            gate = type("G", (), {"config": _Cfg()})()
        self.assertEqual(wm.gate_guardrail(_Run(), True)["code"], "mutating_replay_off")
        _Cfg.allow_mutating_replay = True
        self.assertEqual(wm.gate_guardrail(_Run(), True)["code"], "ceiling_missing")
        _Cfg.mutating_ceiling_by_check = {"workflow_misuse": 9}
        self.assertIsNone(wm.gate_guardrail(_Run(), True))   # negative control: every gate open


def _open_factory(name):
    H = ["127.0.0.1"]
    if name == "business_flow":
        return lambda run: _v("business_flow_validator", "BusinessFlowValidator", allowed_hosts=H,
                              run_context=run, allow_writes=True)
    if name == "write_integrity":
        return lambda run: _v("write_integrity_validator", "WriteIntegrityValidator", allowed_hosts=H,
                              run_context=run, allow_writes=True)
    return lambda run: _v("cross_identity_validator", "CrossIdentityValidator", allowed_hosts=H,
                          run_context=run, allow_writes=True)


class PartialRunTests(unittest.TestCase):
    """A partial run keeps its verdict and carries the guardrail that held the rest."""

    def test_attach_keeps_the_verdict_and_names_the_held_part(self):
        from harness import guardrails
        from harness.validators.base import ValidationResult
        from harness.validators.send_failures import attach_guardrail
        res = ValidationResult("business_flow", "inconclusive", "payment_tamper", summary="Ran two.",
                               control_outcome="inconclusive")
        g = guardrails.make("ceiling_reached", check="business_flow", required=3)
        attach_guardrail(res, g, "the remaining tamper variants")
        self.assertEqual((res.status, res.control_outcome), ("inconclusive", "inconclusive"))
        self.assertEqual(res.guardrail["code"], "ceiling_reached")
        self.assertTrue(res.summary.startswith("Ran two."))
        self.assertIn("Not tested: the remaining tamper variants", res.summary)
        # A confirmed result keeps its summary; a second guardrail does not replace the first.
        ok = ValidationResult("business_flow", "confirmed", "payment_tamper", summary="Hit.")
        attach_guardrail(ok, g, "x")
        attach_guardrail(ok, guardrails.make("burst_limit"), "y")
        self.assertEqual((ok.summary, ok.guardrail["code"]), ("Hit.", "ceiling_reached"))
        # Negative control: no guardrail, nothing changes.
        plain = ValidationResult("business_flow", "not_confirmed", "x", summary="s")
        attach_guardrail(plain, None, "z")
        self.assertIsNone(plain.guardrail)
        self.assertEqual(plain.summary, "s")

    def test_race_condition_clamped_burst_keeps_its_verdict_and_carries_burst_limit(self):
        """Caller level: the gate allows 1 copy of a 2+ burst. The leg still sends what it
        sent before (no behaviour change) and its result carries burst_limit."""
        from harness.safety_gate import reset_default_gate
        reset_default_gate()
        app = _Recorder()
        self.addCleanup(app.close)
        factory = lambda run: _v("race_condition_validator", "RaceConditionValidator",  # noqa: E731
                                 run_context=run)
        ex = _ex(app.origin, "POST", "/api/redeem", {"code": "X"}, auth=None)
        clamped = asyncio.run(_run_leg(factory, _finding("race_condition"), ex, {"max_burst_size": 1}))
        sent_clamped = len(app.received)
        self.assertEqual(clamped.guardrail["code"], "burst_limit", clamped.summary)
        self.assertNotEqual(clamped.control_outcome, "control_held")
        app.received.clear()
        full = asyncio.run(_run_leg(factory, _finding("race_condition"), ex, {}))
        self.assertIsNone(full.guardrail, full.summary)   # negative control
        self.assertGreater(len(app.received), sent_clamped)
        self.assertGreaterEqual(sent_clamped, 1)          # the clamped burst still ran

    def test_send_failures_carries_a_refusal_guardrail(self):
        from harness import guardrails
        from harness.safety_gate import AuthorizationDecision, SafetyGateBlocked
        from harness.validators.send_failures import SendFailures
        f = SendFailures(attempted=1)
        decision = AuthorizationDecision(allowed=False, tier=None, reason="mutating off",
                                         guardrail_code="mutating_replay_off",
                                         setting="validators.allow_mutating_replay")
        f.exception("POST /x", SafetyGateBlocked(decision))
        res = f.result("v", "fc", "Check")
        self.assertEqual(res.status, "blocked")
        self.assertEqual(res.guardrail["code"], "mutating_replay_off")
        g = SendFailures(attempted=1)
        g.exception("POST /x", TimeoutError())
        self.assertIsNone(g.result("v", "fc", "Check").guardrail)   # negative control
        self.assertTrue(guardrails.CODES)


class LedgerTests(unittest.TestCase):
    """A G2a leg's own guardrail refusal (a real leg, held by its ceiling entry) reaches
    the coverage row's `guardrail` and the run handoff's `untested.guardrails`, not
    `leg_precondition_unmet` alone."""

    def _drive(self, run_leg):
        from types import SimpleNamespace
        from unittest.mock import AsyncMock, patch
        import httpx
        from harness.coverage_tracker import build_coverage_driven
        state = SimpleNamespace(endpoints={"POST /search": SimpleNamespace(
            path="/search", method="POST", access={}, reachable_roles=[], object_scoped=False,
            findings=[], template=None)})
        with patch.object(httpx.AsyncClient, "request",
                          AsyncMock(side_effect=AssertionError("unexpected network"))):
            return asyncio.run(build_coverage_driven(state, ["anonymous"], run_leg,
                                                     driveable={"sqlmap"}, budget=4))

    def test_leg_guardrail_reaches_the_ledger_row_and_the_handoff(self):
        from harness import run_handoff
        from harness.run_context import RunContext
        from harness.validators.base import ValidationResult
        app = _Recorder()
        self.addCleanup(app.close)
        ex = _ex(app.origin, "POST", "/api/checkout", {"paymentId": 1, "deliveryId": 1})

        def leg_with(gate):
            async def run_leg(*_a):
                return await _run_leg(
                    lambda run: _v("business_flow_validator", "BusinessFlowValidator",
                                   allowed_hosts=["127.0.0.1"], run_context=run, allow_writes=True),
                    _finding("payment_tamper"), ex, gate)
            return run_leg

        async def plain(*_a):   # negative control: a precondition, not a guardrail
            return ValidationResult("business_flow", "skipped", "payment_tamper", summary="no shape")
        for run_leg, expected in ((leg_with({"mutating_ceiling_by_check": {}}), "ceiling_missing"),
                                  (plain, None)):
            with self.subTest(expected=expected):
                ledger = self._drive(run_leg)["phase_ledger"]
                rows = [r for r in ledger["cells"] if r["attempted"]]
                self.assertTrue(rows)
                for row in rows:
                    self.assertEqual(row["terminal_reason"], "leg_precondition_unmet")
                    self.assertEqual((row["guardrail"] or {}).get("code"), expected)
                setting = "validators.mutating_ceiling_by_check.business_flow"
                groups = [g for g in ledger["guardrails"] if g["setting"] == setting]
                self.assertEqual(bool(groups), expected is not None)
                rc = RunContext.create(run_id="g2a-ledger", allowed_hosts=["127.0.0.1"],
                                       max_requests=5, gate_config=_ON, config={})
                handoff = run_handoff.attach(rc, host="127.0.0.1", base_url=app.origin)
                handoff.finish("completed", {"coverage": {"phase_ledger": ledger}})
                untested = handoff.snapshot()["untested"]["guardrails"]
                self.assertEqual(any(g["setting"] == setting and g["code"] == "ceiling_missing"
                                     for g in untested), expected is not None, untested)
                asyncio.run(rc.aclose())
        self.assertEqual(app.received, [])


if __name__ == "__main__":
    unittest.main()
