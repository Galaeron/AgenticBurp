"""G1 (guardrail-visibility-20261202): the tester can tell "not tested because of a
guardrail" apart from not applicable, a missing capture or "not registered".

Caller-level: readiness through ValidatorRegistry.capability_for_check, the coverage
ledger through build_coverage_driven, send-time refusals through the run transport
into the run handoff, the run-start preflight on the committed config, and the
Markdown report through generate_report_for_host. Each has a negative control.
Offline: 127.0.0.1 fixtures only.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import shutil
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx
import yaml

from harness import guardrails, run_handoff
from harness.validators.send_failures import guardrail_skip
from harness.coverage_model import CHECKS_BY_ID
from harness.models import HttpExchange
from harness.run_context import RunContext, TypedRequest
from harness.testing_fixtures.fake_store import module_temp_store

# A run here persists its ledger events; keep them out of the real store.
setUpModule, tearDownModule = module_temp_store()

ROOT = Path(__file__).resolve().parent


def _registry(*, validators=(), disabled=(), active=True, enabled=True):
    from harness.validators.registry import ValidatorRegistry
    registry = ValidatorRegistry.__new__(ValidatorRegistry)
    registry.enabled, registry.active_enabled = enabled, active
    registry._disabled_capabilities = set(disabled)
    registry.validators = {name: SimpleNamespace(active=True) for name in validators}
    return registry


def _ctx(*, mutating=True, ceilings=None, in_scope=True, per_finding=1):
    config = SimpleNamespace(allow_mutating_replay=mutating, mutating_ceiling_by_check=ceilings or {},
                             max_mutating_requests_per_finding=per_finding)
    return SimpleNamespace(scope=SimpleNamespace(in_scope=lambda _u: in_scope),
                           gate=SimpleNamespace(config=config,
                                                mutating_headroom=lambda _f, leg: (
                                                    0, 0, min((ceilings or {}).get(leg, per_finding), 20))))


TRUST = HttpExchange(url="http://fixture.invalid/api/membership", method="POST",
                     request_body='{"paymentMode": "wallet"}')
LOCKED = HttpExchange(url="http://fixture.invalid/api/docs/7", method="PUT",
                      request_headers={"Content-Type": "application/json", "If-Match": '"v2"'},
                      request_body='{"title": "Plan"}')


class ReadinessGuardrailTests(unittest.TestCase):
    def decide(self, check, exchange, registry, ctx):
        return registry.capability_for_check(CHECKS_BY_ID[check], exchange, run_context=ctx)

    def test_each_gate_off_names_its_code_and_setting(self):
        cases = [
            ("active off", "WSTG-BUSL-02", TRUST, _registry(validators=["client_trust"], active=False),
             _ctx(), ("disabled", "active_disabled"), "active_disabled", "validators.active_enabled"),
            ("leg off in config", "WSTG-BUSL-02", TRUST, _registry(disabled=["client_trust"]),
             _ctx(), ("disabled", "validator_unavailable"), "check_disabled",
             "validators.client_trust.enabled"),
            ("validators off", "WSTG-BUSL-02", TRUST, _registry(validators=["client_trust"], enabled=False),
             _ctx(), ("disabled", "validator_unavailable"), "check_disabled", "validators.enabled"),
            ("mutating off", "WSTG-BUSL-02", TRUST, _registry(validators=["client_trust"]),
             _ctx(mutating=False), ("policy_denied", "mutating_policy_denied"), "mutating_replay_off",
             "validators.allow_mutating_replay"),
            ("ceiling missing", "AV-BUSL-LOCK-01", LOCKED, _registry(validators=["optimistic_lock"]),
             _ctx(), ("policy_denied", "mutating_policy_denied"), "ceiling_missing",
             "validators.mutating_ceiling_by_check.optimistic_lock"),
            ("ceiling too low", "AV-BUSL-LOCK-01", LOCKED, _registry(validators=["optimistic_lock"]),
             _ctx(ceilings={"optimistic_lock": 2}), ("policy_denied", "mutating_policy_denied"),
             "ceiling_too_low", "validators.mutating_ceiling_by_check.optimistic_lock"),
            ("scope", "WSTG-BUSL-02", TRUST, _registry(validators=["client_trust"]),
             _ctx(in_scope=False), ("policy_denied", "scope_rejected"), "scope", "validators.allowed_hosts"),
        ]
        for name, check, exchange, registry, ctx, pinned, code, setting in cases:
            with self.subTest(name):
                got = self.decide(check, exchange, registry, ctx)
                # Existing status and reason codes are unchanged (tests pin them).
                self.assertEqual((got["status"], got["reason_code"]), pinned)
                self.assertEqual((got["guardrail"]["code"], got["guardrail"]["setting"]), (code, setting))
                self.assertIn("config.local.yaml", got["guardrail"]["unlock"])
        too_low = self.decide("AV-BUSL-LOCK-01", LOCKED, _registry(validators=["optimistic_lock"]),
                              _ctx(ceilings={"optimistic_lock": 2}))
        self.assertEqual(too_low["guardrail"]["required"], 3)

    def test_negative_controls_carry_no_guardrail(self):
        registry = _registry(validators=["optimistic_lock", "client_trust"])
        # Not applicable: no version token on the capture.
        bare = HttpExchange(url="http://fixture.invalid/api/docs/7", method="PUT",
                            request_headers={"Content-Type": "application/json"},
                            request_body='{"title": "Plan"}')
        na = self.decide("AV-BUSL-LOCK-01", bare, registry, _ctx())
        self.assertEqual((na["status"], na["reason_code"]), ("unsupported", "protocol_inapplicable"))
        self.assertNotIn("guardrail", na)
        # Missing capture.
        missing = self.decide("WSTG-BUSL-02", None, registry, _ctx())
        self.assertEqual(missing["reason_code"], "missing_capture")
        self.assertNotIn("guardrail", missing)
        ready = self.decide("WSTG-BUSL-02", TRUST, registry, _ctx())
        self.assertEqual(ready["status"], "ready")
        self.assertNotIn("guardrail", ready)

    def test_off_in_config_vs_not_registered(self):
        off = self.decide("WSTG-BUSL-02", TRUST, _registry(disabled=["client_trust"]), _ctx())
        absent = self.decide("WSTG-BUSL-02", TRUST, _registry(), _ctx())
        self.assertEqual((off["status"], off["reason_code"]), (absent["status"], absent["reason_code"]))
        self.assertEqual(off["guardrail"]["code"], "check_disabled")
        self.assertIsNone(absent["guardrail"])   # not built or registered: not a guardrail

    def test_graphql_post_names_the_owner_flag(self):
        reason = ("a POSTed GraphQL query needs validators.graphql_authz.query_as_read "
                  "or allow_mutating_replay")
        got = guardrails.from_readiness({"status": "policy_denied", "reason_code": "mutating_policy_denied",
                                         "reason": reason}, "graphql_authz",
                                        gate_config=SimpleNamespace(allow_mutating_replay=False))
        self.assertEqual((got.code, got.setting), ("owner_flag", "validators.graphql_authz.query_as_read"))


# --------------------------------------------------------------------------- ledger

class LedgerGuardrailTests(unittest.TestCase):
    def _state(self):
        return SimpleNamespace(endpoints={"POST /search": SimpleNamespace(
            path="/search", method="POST", access={}, reachable_roles=[], object_scoped=False,
            findings=[], template=None)})

    def _drive(self, run_leg, readiness=None, driveable=("sqlmap",)):
        from harness.coverage_tracker import build_coverage_driven
        with patch.object(httpx.AsyncClient, "request",
                          AsyncMock(side_effect=AssertionError("unexpected network"))):
            return asyncio.run(build_coverage_driven(self._state(), ["anonymous"], run_leg,
                                                     driveable=set(driveable), budget=4,
                                                     readiness=readiness))

    def test_readiness_guardrail_reaches_rows_and_grouped_summary(self):
        registry = _registry(disabled=["sqlmap"])
        exchange = HttpExchange(url="http://shop.invalid/search", method="POST", request_body="q=1")

        def readiness(identity, method, path, check):
            return registry.capability_for_check(check, exchange, run_context=_ctx())

        async def run_leg(*_a):
            raise AssertionError("a held cell is never dispatched")
        ledger = self._drive(run_leg, readiness)["phase_ledger"]
        held = [r for r in ledger["cells"] if r["guardrail"]]
        self.assertTrue(held)
        for row in held:
            self.assertEqual(row["confirmation"], "sqlmap")
            self.assertEqual(row["terminal_reason"], "validator_unavailable")   # unchanged
            self.assertEqual(row["guardrail"]["setting"], "validators.sqlmap.enabled")
        # Negative control: other families are not registered -> not a guardrail.
        others = [r for r in ledger["cells"] if r["confirmation"] not in ("sqlmap",)
                  and r["readiness"].get("status") == "disabled"]
        self.assertTrue(others)
        self.assertTrue(all(r["guardrail"] is None for r in others))
        group, = [g for g in ledger["guardrails"] if g["setting"] == "validators.sqlmap.enabled"]
        self.assertEqual(group["code"], "check_disabled")
        self.assertEqual(group["cells"], len(held))
        self.assertEqual(group["examples"], ["POST /search"])
        self.assertTrue(group["consequence"] and group["unlock"])

    def test_leg_refusal_guardrail_rides_under_leg_precondition_unmet(self):
        from harness.validators.base import ValidationResult

        async def held(*_a):
            return guardrail_skip("sqlmap", "sqli", guardrails.make("mutating_replay_off"))

        async def plain(*_a):
            return ValidationResult("sqlmap", "skipped", "sqli", summary="no parameter")
        for run_leg, expected in ((held, "mutating_replay_off"), (plain, None)):
            with self.subTest(expected=expected):
                rows = [r for r in self._drive(run_leg)["phase_ledger"]["cells"] if r["attempted"]]
                self.assertTrue(rows)
                for row in rows:
                    self.assertEqual(row["terminal_reason"], "leg_precondition_unmet")
                    self.assertEqual((row["guardrail"] or {}).get("code"), expected)
                    self.assertFalse(row["conclusive"])


class SkipHelperTests(unittest.TestCase):
    def test_skip_is_untested_never_a_negative(self):
        res = guardrail_skip("optimistic_lock", "lost update",
                              guardrails.make("ceiling_missing", check="optimistic_lock", required=3))
        self.assertEqual((res.status, res.confirmed, res.control_outcome), ("skipped", False, ""))
        self.assertIn("not tested", res.summary)
        self.assertIn("validators.mutating_ceiling_by_check.optimistic_lock", res.summary)
        self.assertEqual(res.guardrail["required"], 3)

    def test_burst_clamped_below_a_race(self):
        from harness.safety_gate import ActionRiskTier, AuthorizationDecision
        clamped = AuthorizationDecision(True, ActionRiskTier.MUTATING, "ok", allowed_burst_size=1)
        self.assertEqual(guardrails.burst_clamped(clamped, 10).code, "burst_limit")
        wide = AuthorizationDecision(True, ActionRiskTier.MUTATING, "ok", allowed_burst_size=5)
        self.assertIsNone(guardrails.burst_clamped(wide, 10))


# --------------------------------------------------------------------------- send time

class _Ok(BaseHTTPRequestHandler):
    hits = 0

    def _answer(self):
        type(self).hits += 1
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")
    do_GET = do_POST = _answer

    def log_message(self, *a):
        pass


class SendTimeGuardrailTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Ok)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        _Ok.hits = 0

    def _run(self, gate_config, sends, *, burst=None):
        rc = RunContext.create(run_id="g1send", allowed_hosts=["127.0.0.1"], max_requests=50,
                               gate_config={"active_enabled": True, **gate_config}, config={})
        handoff = run_handoff.attach(rc, host="127.0.0.1", base_url=self.base)

        async def go():
            async with rc:
                for method, path, body, case in sends:
                    await rc.target_transport().execute(
                        TypedRequest(method, self.base + path, {}, body), capability="leg_x",
                        case_ref=case, max_redirects=0)
                if burst:
                    rc.gate.authorize_burst(validator_name="race_x", method="POST",
                                            url=self.base + "/race", requested_burst_size=burst)
            await rc.aclose()
        asyncio.run(go())
        return handoff.snapshot()["untested"]

    def test_gate_refusals_reach_the_handoff_grouped_by_setting(self):
        cases = [
            ("mutating off", {"allow_mutating_replay": False}, [("POST", "/a", "x=1", "")],
             None, "validators.allow_mutating_replay", "mutating_replay_off"),
            ("ceiling reached", {"allow_mutating_replay": True, "max_mutating_requests_per_finding": 1},
             [("POST", "/a", "x=1", "f1"), ("POST", "/a", "x=2", "f1")], None,
             "validators.max_mutating_requests_per_finding", "ceiling_reached"),
            ("hard deny", {}, [("GET", "/a?q=DROP%20TABLE%20users", None, "")], None, "", "hard_deny"),
            ("burst above max", {"allow_mutating_replay": True, "max_burst_size": 1}, [], 10,
             "validators.max_burst_size", "burst_limit"),
        ]
        for name, gate, sends, burst, setting, code in cases:
            with self.subTest(name):
                untested = self._run(gate, sends, burst=burst)
                group, = untested["guardrails"]
                self.assertEqual((group["setting"], group["code"]), (setting, code))
                self.assertEqual(group["sends"], 1)
                self.assertTrue(group["examples"])
                self.assertNotIn("DROP", json.dumps(group["examples"]))   # redacted path only
                self.assertEqual(group["unlockable"], bool(setting))

    def test_allowed_send_records_nothing(self):
        untested = self._run({"allow_mutating_replay": True},
                             [("GET", "/a", None, ""), ("POST", "/b", "x=1", "")])
        self.assertEqual(_Ok.hits, 2)
        self.assertEqual(untested["guardrails"], [])


# --------------------------------------------------------------------------- preflight

def _committed_config() -> dict:
    return yaml.safe_load((ROOT / "config.yaml").read_text(encoding="utf-8"))


class PreflightTests(unittest.TestCase):
    def setUp(self):
        from harness.safety_gate import reset_default_gate
        self.addCleanup(reset_default_gate)

    def test_committed_config_lists_off_by_default_legs_and_sends_nothing(self):
        from harness.orchestrator_chain_support import guardrail_preflight
        from harness.safety_gate import SafetyGateConfig
        from harness.validators.registry import ValidatorRegistry
        config = _committed_config()
        sends = AsyncMock(side_effect=AssertionError("preflight sent a request"))
        execute = AsyncMock(side_effect=AssertionError("preflight used the transport"))
        with patch.object(httpx.AsyncClient, "send", sends), \
                patch("harness.run_context.TargetTransport.execute", execute):
            registry = ValidatorRegistry(config)
            rc = RunContext.create(run_id="g1pre", allowed_hosts=["127.0.0.1"], config={},
                                   gate_config=config["validators"])
            handoff = run_handoff.attach(rc, host="127.0.0.1")
            with self.assertLogs("harness", level=logging.INFO) as logs:
                result = guardrail_preflight(SimpleNamespace(validator_registry=registry), rc)
        self.assertEqual((sends.await_count, execute.await_count), (0, 0))
        by_setting = {g["setting"]: g for g in result["groups"]}
        for leg in ("optimistic_lock", "identity_drift", "uniqueness_race", "one_time_credential",
                    "workflow_misuse", "authz_reads", "graphql_authz"):
            self.assertIn(leg, by_setting[f"validators.{leg}.enabled"]["checks"], leg)
            self.assertEqual(by_setting[f"validators.{leg}.enabled"]["code"], "check_disabled")
        self.assertIn("validators.active_enabled", by_setting)   # off in the committed config
        self.assertIn("sqlmap", by_setting["validators.active_enabled"]["checks"])
        self.assertIn("write_integrity", by_setting["validators.allow_mutating_replay"]["checks"])
        # Owner flag, off in the committed config: listed, the leg itself not held (safe methods run).
        flag = by_setting["validators.verb_tamper.try_mutating_methods"]
        self.assertEqual((flag["code"], flag["checks"]), ("owner_flag", ["verb_tamper (mutating methods)"]))
        self.assertNotIn("validators.oob_callbacks_enabled", by_setting)   # callbacks on by default
        self.assertEqual(result["count"], len(result["legs"]))
        line, = [r for r in logs.output if "guardrail preflight" in r]
        self.assertIn(f"{result['count']} check(s)", line)
        self.assertEqual(handoff.snapshot()["untested"]["guardrail_preflight"]["count"], result["count"])
        # Negative control: with everything allowed, the same legs are not held.
        open_cfg = SafetyGateConfig(active_enabled=True, allow_mutating_replay=True, max_burst_size=5,
                                    mutating_ceiling_by_check={leg: 10 for leg in guardrails.CEILING_LEGS},
                                    graphql_query_as_read=True)
        registry.active_enabled = True
        registry._disabled_capabilities = set()
        registry.validators["verb_tamper"].try_mutating_methods = True
        opened = registry.guardrail_preflight(open_cfg)
        self.assertEqual(opened["groups"], [])

    def test_owner_flag_and_ceilings_listed_when_leg_enabled(self):
        from harness.safety_gate import SafetyGateConfig
        got = guardrails.preflight(
            gate_config=SafetyGateConfig(active_enabled=True, allow_mutating_replay=True,
                                         mutating_ceiling_by_check={"optimistic_lock": 2}),
            active_enabled=True, disabled={},
            registered={"optimistic_lock": SimpleNamespace(active=True),
                        "business_flow": SimpleNamespace(active=True)})
        codes = {(g["code"], g["setting"]) for g in got["groups"]}
        self.assertIn(("ceiling_too_low", "validators.mutating_ceiling_by_check.optimistic_lock"), codes)
        self.assertIn(("ceiling_missing", "validators.mutating_ceiling_by_check.business_flow"), codes)
        flag = guardrails.preflight(gate_config=SafetyGateConfig(active_enabled=True),
                                    active_enabled=True, disabled={},
                                    registered={"graphql_authz": SimpleNamespace(active=True)})
        self.assertEqual([g["setting"] for g in flag["groups"]], ["validators.graphql_authz.query_as_read"])

    def test_callbacks_off_has_its_own_code(self):
        from harness.safety_gate import SafetyGateConfig
        legs = {leg: SimpleNamespace(active=True, oob_callbacks_enabled=False)
                for leg in ("ssrf", "jndi_injection", "xxe", "command_injection", "cors")}
        got = guardrails.preflight(gate_config=SafetyGateConfig(active_enabled=True,
                                                                allow_mutating_replay=True),
                                   active_enabled=True, disabled={}, registered=legs)
        group, = got["groups"]
        self.assertEqual((group["code"], group["setting"]),
                         ("callbacks_disabled", "validators.oob_callbacks_enabled"))
        self.assertEqual(sorted(group["checks"]), ["command_injection (callback cases)", "jndi_injection",
                                                   "ssrf", "xxe (callback cases)"])
        self.assertEqual(got["legs"], ["jndi_injection", "ssrf"])   # in-band cases of the others run
        self.assertIn("oob_callbacks_enabled: true", group["unlock"])
        # Negative control: callbacks on -> nothing listed.
        for v in legs.values():
            v.oob_callbacks_enabled = True
        self.assertEqual(guardrails.preflight(gate_config=SafetyGateConfig(active_enabled=True,
                                                                           allow_mutating_replay=True),
                                              active_enabled=True, disabled={},
                                              registered=legs)["groups"], [])

    def test_readiness_callbacks_off_is_a_guardrail_other_prerequisites_are_not(self):
        off = guardrails.from_readiness(
            {"status": "needs_prerequisite", "reason_code": "missing_callback_listener",
             "reason": "callback probes are disabled by policy (validators.oob_callbacks_enabled)"},
            "jndi_injection")
        self.assertEqual((off.code, off.setting), ("callbacks_disabled", "validators.oob_callbacks_enabled"))
        self.assertIsNone(guardrails.from_readiness(
            {"status": "needs_prerequisite", "reason_code": "missing_callback_listener",
             "reason": "no callback listener is configured"}, "jndi_injection"))

    def test_leg_constants_match_the_table(self):
        from harness.validators import (identity_drift_validator, optimistic_lock_validator,
                                        prototype_pollution_validator, saml_signature_validator)
        self.assertEqual(guardrails.CEILING_LEGS["optimistic_lock"][0], optimistic_lock_validator.WRITES_CORE)
        self.assertEqual(guardrails.CEILING_LEGS["identity_drift"][0], identity_drift_validator.MIN_CEILING)
        self.assertEqual(guardrails.CEILING_LEGS["prototype_pollution"][0],
                         prototype_pollution_validator.WRITES_NEEDED)
        self.assertEqual(guardrails.CEILING_LEGS["saml_signature"][0], saml_signature_validator.POSTS_NEEDED)
        from harness.validators import prompt_canary_validator
        self.assertEqual(guardrails.CEILING_LEGS["prompt_canary"][0], prompt_canary_validator.WRITES_CORE)
        from harness.validators import assistant_instructions_validator, assistant_tools_validator, mcp_server_validator
        for module in (assistant_instructions_validator, assistant_tools_validator, mcp_server_validator):
            self.assertEqual((module.WRITES, True), guardrails.CEILING_LEGS[module.LEG])
        from harness.safety_gate import HARD_MAX_MUTATING_REQUESTS_PER_FINDING
        self.assertEqual(guardrails.HARD_MAX_CEILING, HARD_MAX_MUTATING_REQUESTS_PER_FINDING)


# --------------------------------------------------------------------------- report

class ReportSectionTests(unittest.TestCase):
    def setUp(self):
        from harness import store
        self.out = Path(tempfile.mkdtemp(prefix="g1_report_"))
        tmp_db = Path(tempfile.mkdtemp(prefix="g1_db_"))
        orig = store._DB_PATH
        store._DB_PATH = tmp_db / "state.db"
        self.addCleanup(setattr, store, "_DB_PATH", orig)
        self.addCleanup(shutil.rmtree, self.out, True)
        self.addCleanup(shutil.rmtree, tmp_db, True)

    def _report(self, reporting=None):
        from harness import report_generator
        cfg = {"runs": {"output_dir": str(self.out)}, **({"reporting": reporting} if reporting else {})}
        return report_generator.generate_report_for_host("http://127.0.0.1:9/", config=cfg)

    def _record(self, guardrail=None):
        rc = RunContext.create(run_id="g1rep", allowed_hosts=["127.0.0.1"], config={})
        handoff = run_handoff.attach(rc, host="127.0.0.1", base_url="http://127.0.0.1:9", output_dir=self.out)
        if guardrail:
            handoff.note_send(method="POST", url="http://127.0.0.1:9/api/items?token=s3cret",
                              executed=False, outcome="blocked", capability="write_integrity",
                              guardrail=guardrail)
        handoff.persist()

    def test_present_by_default_with_heading_and_setting_line(self):
        self._record(guardrails.make("mutating_replay_off").to_dict())
        report = self._report()
        self.assertIn(guardrails.HEADING, report)
        self.assertIn("`validators.allow_mutating_replay` [mutating_replay_off]: write_integrity", report)
        self.assertIn("harness/config.local.yaml", report)
        self.assertNotIn("s3cret", report)
        off = self._report({"guardrail_section": False})
        self.assertNotIn(guardrails.HEADING, off)
        self.assertNotIn("Run handoff", report)   # reporting.handoff_section stays off

    def test_nothing_held_back_and_no_run(self):
        no_run = self._report()
        self.assertIn(guardrails.HEADING, no_run)
        self.assertIn("No run recorded", no_run)
        self._record()
        self.assertIn("Nothing held back", self._report())

    def test_committed_config_ships_the_section_on_and_handoff_off(self):
        reporting = _committed_config()["reporting"]
        self.assertIs(reporting["guardrail_section"], True)
        self.assertIs(reporting["handoff_section"], False)


# --------------------------------------------------------------------------- leads

class LeadTextTests(unittest.TestCase):
    def test_policy_blocked_lead_names_the_setting(self):
        from harness import leads
        finding = {"method": "POST", "url": "http://127.0.0.1:9/api/items",
                   "vulnerability_class": "sqli"}

        def facts(skip):
            got = leads._finding_facts(dict(finding), [], {"worklist_summary": {"skipped": [skip]}})
            return [f["fact"] for f in got if f["category"] == leads.OPERATOR_INPUT]
        held = facts({"method": "POST", "path": "/api/items", "reason": "policy_blocked",
                      "guardrail": guardrails.make("mutating_replay_off").to_dict()})
        self.assertEqual(len(held), 1)
        self.assertIn("not tested", held[0])
        self.assertIn("validators.allow_mutating_replay", held[0])
        plain = facts({"method": "POST", "path": "/api/items", "reason": "policy_blocked"})
        self.assertEqual(plain, ["worklist skipped: policy_blocked"])


# --------------------------------------------------------------------------- wording

class WordingTests(unittest.TestCase):
    BANNED = re.compile(r"not vulnerable|passed|negative result", re.IGNORECASE)

    def test_no_guardrail_line_reads_as_a_verdict(self):
        groups = guardrails.Groups()
        for code in guardrails.CODES:
            groups.add(guardrails.make(code, check="leg_x", required=3, reason="r"), check="leg_x",
                       example="GET /x", sends=1)
        lines = guardrails.render_lines(groups.as_list()) + guardrails.render_lines([])
        handoff = run_handoff.render_markdown({"handoff": {"run_id": "r", "status": "ok", "phases": {},
                                                           "untested": {"guardrails": groups.as_list()}},
                                               "changes": []})
        for line in lines + handoff.splitlines():
            text = line.replace("(not a negative result)", "")
            self.assertIsNone(self.BANNED.search(text), line)
        self.assertEqual(sum(guardrails.HEADING in l for l in handoff.splitlines()), 1)

    def test_handoff_lists_guardrails_before_other_untested_work(self):
        handoff = run_handoff.render_markdown({"handoff": {
            "run_id": "r", "status": "ok", "phases": {},
            "untested": {"guardrails": [dict(guardrails.make("active_disabled").to_dict(), checks=["sqlmap"],
                                             cells=1, sends=0, examples=[])],
                         "skipped_legs": [{"capability": "x", "reason": "y", "count": 1}]}},
            "changes": []})
        self.assertLess(handoff.index(guardrails.HEADING), handoff.index("Legs skipped"))
        self.assertLess(handoff.index(guardrails.HEADING), handoff.index("Latest run"))


if __name__ == "__main__":
    unittest.main()
