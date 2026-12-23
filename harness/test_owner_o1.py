"""O1 (owner answers 2026-12-02): guardrail follow-ups.

1. A guardrail group naming more than guardrails.COLLAPSE_CHECKS checks renders as a
   count (report section, run handoff, preflight INFO line); the JSON keeps the names.
2. validators.cross_identity.auto_arm: true keeps W-12's automatic arming; false holds
   it, the preflight lists it, and a held cross-user cell carries that guardrail.
3. credential_destination_blocked is the fixed `credential_policy` guardrail;
   credentials_require_session stays an error with no guardrail.
4. A workflow_misuse block a guardrail held reaches the job result's grouped guardrails.

Each has a negative control. Offline: 127.0.0.1 fixtures only.
"""
from __future__ import annotations

import asyncio
import logging
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx
import yaml

from harness import guardrails, identity_headers, run_handoff
from harness.coverage_model import CHECKS_BY_ID
from harness.models import Finding, HttpExchange
from harness.run_context import RunContext, TypedRequest

ROOT = Path(__file__).resolve().parent


def _committed_config() -> dict:
    return yaml.safe_load((ROOT / "config.yaml").read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- 1. collapse

class CollapseTests(unittest.TestCase):
    def setUp(self):
        from harness.safety_gate import reset_default_gate
        self.addCleanup(reset_default_gate)

    def test_committed_config_active_group_renders_a_count_and_json_keeps_names(self):
        from harness.orchestrator_chain_support import guardrail_preflight
        from harness.validators.registry import ValidatorRegistry
        config = _committed_config()
        self.assertFalse(config["validators"]["active_enabled"])
        registry = ValidatorRegistry(config)
        rc = RunContext.create(run_id="o1collapse", allowed_hosts=["127.0.0.1"], config={},
                               gate_config=config["validators"])
        handoff = run_handoff.attach(rc, host="127.0.0.1")
        with self.assertLogs("harness", level=logging.INFO) as logs:
            result = guardrail_preflight(SimpleNamespace(validator_registry=registry), rc)
        active, = [g for g in result["groups"] if g["setting"] == "validators.active_enabled"]
        n = len(active["checks"])
        self.assertGreater(n, guardrails.COLLAPSE_CHECKS)
        self.assertIn("sqlmap", active["checks"])          # the JSON keeps every name
        count = f"{n} checks (names in the JSON)"
        rendered = guardrails.render_lines(result["groups"])
        line, = [r for r in rendered if r.startswith("- `validators.active_enabled`")]
        self.assertTrue(line.startswith(f"- `validators.active_enabled` [active_disabled]: {count}. "
                                        "To allow: "), line)
        self.assertNotIn("sqlmap", line)
        # The INFO line: the existing wording, then the groups, this one as a count.
        info, = [r for r in logs.output if "guardrail preflight" in r]
        self.assertIn(f"{result['count']} check(s) will not be tested this run", info)
        self.assertIn(f"validators.active_enabled [active_disabled]: {count}", info)
        self.assertNotIn("sqlmap", info)
        # The handoff snapshot keeps the names; its Markdown renders the count.
        snap = handoff.snapshot()
        snap_active, = [g for g in snap["untested"]["guardrail_preflight"]["groups"]
                        if g["setting"] == "validators.active_enabled"]
        self.assertEqual(snap_active["checks"], active["checks"])
        merged, = [g for g in snap["untested"]["guardrails"]
                   if g["setting"] == "validators.active_enabled"]
        self.assertEqual(merged["checks"], active["checks"])
        markdown = run_handoff.render_markdown({"handoff": snap, "changes": []})
        self.assertIn(f"[active_disabled]: {count}", markdown)

    def test_small_group_still_lists_names_and_json_unchanged(self):
        groups = guardrails.Groups()
        for leg in ("csrf", "ssti", "xxe"):
            groups.add(guardrails.make("mutating_replay_off"), check=leg, cells=1)
        rows = groups.as_list()
        self.assertEqual(rows[0]["checks"], ["csrf", "ssti", "xxe"])
        line, = [r for r in guardrails.render_lines(rows) if r.startswith("- ")]
        self.assertIn("[mutating_replay_off]: csrf, ssti, xxe (3 cell(s))", line)
        # At the threshold the names are still listed; one past it, a count.
        at = {"setting": "x", "code": "check_disabled", "checks": [f"c{i}" for i in range(10)]}
        self.assertEqual(guardrails.checks_text(at), ", ".join(at["checks"]))
        past = dict(at, checks=at["checks"] + ["c10"])
        self.assertEqual(guardrails.checks_text(past), "11 checks (names in the JSON)")
        self.assertEqual(len(past["checks"]), 11)   # rendering never trims the dict


# --------------------------------------------------------------------------- 2. auto_arm

def _registry(*, auto_arm=None, enabled=False, active=True):
    from harness.validators.registry import ValidatorRegistry
    xid = {"enabled": enabled}
    if auto_arm is not None:
        xid["auto_arm"] = auto_arm
    return ValidatorRegistry({"validators": {"active_enabled": active, "cross_identity": xid},
                              "server": {"allowed_hosts": ["shop.test"]}})


def _idor():
    return Finding(vulnerability_class="idor", confidence=0.6, summary="maybe idor",
                   evidence="e", suggested_test="t", basis="derived")


OBJ = HttpExchange(url="https://shop.test/api/orders/1", method="GET")


class AutoArmTests(unittest.TestCase):
    def setUp(self):
        identity_headers.clear()
        self.addCleanup(identity_headers.clear)
        from harness.safety_gate import reset_default_gate
        self.addCleanup(reset_default_gate)

    def _names(self, reg):
        return {getattr(v, "name", "") for v in reg.for_finding(_idor(), OBJ)}

    def _identities(self):
        identity_headers.set_identity("shop.test", "alice", {"Cookie": "s=a"}, "user")
        identity_headers.set_identity("shop.test", "bob", {"Cookie": "s=b"}, "user")

    def test_committed_config_ships_auto_arm_true(self):
        self.assertIs(_committed_config()["validators"]["cross_identity"]["auto_arm"], True)
        self.assertIs(_committed_config()["validators"]["cross_identity"]["enabled"], False)

    def test_auto_arm_true_is_todays_behaviour(self):
        for auto_arm in (None, True):     # absent key == true
            with self.subTest(auto_arm=auto_arm):
                identity_headers.clear()
                reg = _registry(auto_arm=auto_arm)
                with self.assertLogs("harness.validators.registry", level=logging.WARNING) as logs:
                    self.assertNotIn("cross_identity", self._names(reg))
                self.assertIn("NO identities are registered", "\n".join(logs.output))
                self._identities()
                self.assertIn("cross_identity", self._names(reg))
                self.assertFalse(reg.cross_identity_enabled())
                pre = reg.guardrail_preflight()
                self.assertNotIn(guardrails.XID_AUTO_ARM, {g["setting"] for g in pre["groups"]})
                got = reg.capability_for_check(CHECKS_BY_ID["WSTG-ATHZ-04"], OBJ, validator=object())
                self.assertNotEqual(got["status"], "disabled")
                self.assertNotIn("guardrail", got)

    def test_auto_arm_false_does_not_arm_and_preflight_lists_it(self):
        reg = _registry(auto_arm=False)
        logger = logging.getLogger("harness.validators.registry")
        with patch.object(logger, "warning") as warning:
            self.assertNotIn("cross_identity", self._names(reg))   # no identities: no warning
            self._identities()
            self.assertNotIn("cross_identity", self._names(reg))   # identities: still not armed
        warning.assert_not_called()
        pre = reg.guardrail_preflight()
        group, = [g for g in pre["groups"] if g["setting"] == guardrails.XID_AUTO_ARM]
        self.assertEqual((group["code"], group["checks"]), ("check_disabled", ["cross_identity"]))
        self.assertIn("cross_identity", pre["legs"])
        # Passive run: the W-12 path would not arm anyway, so it is not listed.
        passive = _registry(auto_arm=False, active=False).guardrail_preflight()
        self.assertNotIn(guardrails.XID_AUTO_ARM, {g["setting"] for g in passive["groups"]})
        # Explicit registration is not held by auto_arm.
        explicit = _registry(auto_arm=False, enabled=True)
        self.assertIn("cross_identity", self._names(explicit))
        self.assertNotIn(guardrails.XID_AUTO_ARM,
                         {g["setting"] for g in explicit.guardrail_preflight()["groups"]})

    def test_held_cross_user_cell_carries_the_guardrail_and_sends_nothing(self):
        from harness.coverage_tracker import build_coverage_driven
        state = SimpleNamespace(endpoints={"GET /api/orders/{id}": SimpleNamespace(
            path="/api/orders/{id}", method="GET", access={}, reachable_roles=["alice", "bob"],
            object_scoped=True, findings=[], template=None)})
        sent = []

        async def run_leg(*args):
            sent.append(args)
            from harness.validators.base import ValidationResult
            return ValidationResult("cross_identity", "skipped", "idor", summary="control")

        def drive(reg):
            sent.clear()
            xval = object()   # the coverage drive's engagement-built leg

            def readiness(identity, method, path, check):
                return reg.capability_for_check(check, OBJ, validator=xval)
            with patch.object(httpx.AsyncClient, "request",
                              AsyncMock(side_effect=AssertionError("unexpected network"))):
                return asyncio.run(build_coverage_driven(
                    state, ["alice", "bob"], run_leg, driveable={"cross_identity"}, budget=8,
                    readiness=readiness))["phase_ledger"]

        held = drive(_registry(auto_arm=False))
        rows = [r for r in held["cells"] if r["confirmation"] == "cross_identity"]
        self.assertTrue(rows)
        for row in rows:
            self.assertEqual(row["terminal_reason"], "validator_unavailable")
            self.assertEqual((row["guardrail"]["code"], row["guardrail"]["setting"]),
                             ("check_disabled", guardrails.XID_AUTO_ARM))
        self.assertEqual(sent, [])
        group, = [g for g in held["guardrails"] if g["setting"] == guardrails.XID_AUTO_ARM]
        self.assertEqual(group["cells"], len(rows))
        # Negative control: auto_arm true, the same cells are not held by it.
        opened = drive(_registry(auto_arm=True))
        self.assertFalse([r for r in opened["cells"] if (r.get("guardrail") or {}).get("setting")
                          == guardrails.XID_AUTO_ARM])
        self.assertTrue(sent)


# --------------------------------------------------------------------------- 3. credentials

class _Ok(BaseHTTPRequestHandler):
    hits = 0

    def do_GET(self):
        type(self).hits += 1
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


class CredentialRefusalTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Ok)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        _Ok.hits = 0

    def _send(self, *, session_ref, headers):
        from harness.orchestrator_chain_support import EngagementRun, guardrail_result
        rc = RunContext.create(run_id="o1cred", allowed_hosts=["127.0.0.1"], max_requests=20,
                               gate_config={"active_enabled": True}, config={})
        rc.sessions.register("alice", "alice", {"Authorization": "Bearer a"},
                             allowed_origins=["http://other.invalid"])
        handoff = run_handoff.attach(rc, host="127.0.0.1", base_url=self.base)

        async def go():
            async with rc:
                return await rc.target_transport().execute(
                    TypedRequest("GET", self.base + "/me", headers, None), capability="leg_x",
                    session_ref=session_ref, max_redirects=0)
        outcome = asyncio.run(go())
        job = guardrail_result(EngagementRun(run_context=rc, coverage={}))
        return outcome, handoff.snapshot()["untested"]["guardrails"], job

    def test_destination_refusal_is_the_fixed_credential_policy_guardrail(self):
        outcome, untested, job = self._send(session_ref="alice", headers={})
        self.assertEqual((outcome.outcome, outcome.artifact.transport_outcome),
                         ("blocked", "credential_destination_blocked"))
        self.assertEqual(_Ok.hits, 0)
        g = guardrails.from_outcome(outcome)            # what a leg puts on its result
        self.assertEqual((g["code"], g["setting"], g["unlockable"]), ("credential_policy", "", False))
        self.assertEqual(g["consequence"], "a session's credentials are only sent to the origins "
                                           "it was registered for")
        self.assertEqual(g["unlock"], "no setting allows this")
        group, = untested
        self.assertEqual((group["code"], group["sends"], group["checks"]),
                         ("credential_policy", 1, ["leg_x"]))
        self.assertIn("credential_policy", {r["code"] for r in job["groups"]})
        line, = [r for r in guardrails.render_lines(untested) if r.startswith("- ")]
        self.assertTrue(line.startswith("- credential_policy (fixed) [credential_policy]: leg_x"), line)
        self.assertIn("Fixed: a session's credentials", line)
        # The ledger: a leg result carrying it lands on its cell, like hard_deny.
        from harness.coverage_tracker import build_coverage_driven
        state = SimpleNamespace(endpoints={"POST /search": SimpleNamespace(
            path="/search", method="POST", access={}, reachable_roles=[], object_scoped=False,
            findings=[], template=None)})

        async def run_leg(*_a):
            return guardrails.skip("sqlmap", "sqli", g)
        ledger = asyncio.run(build_coverage_driven(state, ["anonymous"], run_leg,
                                                   driveable={"sqlmap"}, budget=4))["phase_ledger"]
        rows = [r for r in ledger["cells"] if r["attempted"]]
        self.assertTrue(rows)
        self.assertTrue(all(r["guardrail"]["code"] == "credential_policy" for r in rows))
        self.assertIn("credential_policy", {r["code"] for r in ledger["guardrails"]})

    def test_credentials_without_session_stay_an_error_with_no_guardrail(self):
        outcome, untested, job = self._send(session_ref=None, headers={"Authorization": "Bearer x"})
        self.assertEqual((outcome.outcome, outcome.artifact.transport_outcome),
                         ("blocked", "credentials_require_session"))
        self.assertEqual(_Ok.hits, 0)
        self.assertIsNone(outcome.guardrail)
        self.assertIsNone(guardrails.from_outcome(outcome))
        self.assertEqual(untested, [])
        self.assertEqual(job["groups"], [])

    def test_own_origin_send_carries_nothing(self):
        from harness.orchestrator_chain_support import EngagementRun, guardrail_result
        rc = RunContext.create(run_id="o1ok", allowed_hosts=["127.0.0.1"], max_requests=20,
                               gate_config={"active_enabled": True}, config={})
        rc.sessions.register("alice", "alice", {"Authorization": "Bearer a"},
                             allowed_origins=[self.base])
        handoff = run_handoff.attach(rc, host="127.0.0.1", base_url=self.base)

        async def go():
            async with rc:
                return await rc.target_transport().execute(
                    TypedRequest("GET", self.base + "/me", {}, None), capability="leg_x",
                    session_ref="alice", max_redirects=0)
        outcome = asyncio.run(go())
        self.assertEqual((outcome.outcome, _Ok.hits), ("ok", 1))
        self.assertIsNone(outcome.guardrail)
        self.assertEqual(handoff.snapshot()["untested"]["guardrails"], [])
        self.assertEqual(guardrail_result(EngagementRun(run_context=rc, coverage={}))["groups"], [])


# --------------------------------------------------------------------------- 4. workflow_misuse

from harness import test_workflow_misuse as _twm  # noqa: E402  (its fixtures: shop, declaration)


class WorkflowMisuseJobResultTests(unittest.TestCase):
    """investigate_engagement: a misuse block a guardrail held is in the job result's
    grouped guardrails (no handoff attached, so it arrives by the result stage alone)."""

    def setUp(self):
        import shutil
        import tempfile
        from harness import store
        tmp = tempfile.mkdtemp(prefix="o1_wm_")
        self.addCleanup(shutil.rmtree, tmp, True)
        db = store._DB_PATH
        store._DB_PATH = Path(tmp) / "state.db"
        self.addCleanup(setattr, store, "_DB_PATH", db)

    def _investigate(self, shop_flaws, *, enabled):
        # As test_workflow_misuse.CallerLevelTests._investigate.
        import copy
        from harness.orchestrator import Orchestrator
        from harness.test_smoke_investigate import ROLES, _canned_engagement, _test_config
        shop = _twm.Shop(**shop_flaws)
        server, base = _twm._serve(shop)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        cfg = _test_config()
        cfg["server"]["allowed_hosts"] = ["127.0.0.1"]
        v = cfg["validators"]
        v["allow_mutating_replay"] = True
        v["mutating_ceiling_by_check"] = {"workflow_misuse": 5}
        v.setdefault("workflow_misuse", {})["enabled"] = enabled
        cfg["engagement"]["declared_workflows"] = [_twm.declaration(base)]
        orch = Orchestrator(cfg)
        orch.run_active_probe = AsyncMock(return_value={
            "iterative_result": {"stop_reason": "gave_up", "findings": []}, "integration": {}})
        ctx = _twm._context(base, run_id="o1-wm")
        ctx.config.update(copy.deepcopy(cfg))

        async def drive():
            try:
                return await orch.investigate_engagement(
                    base, ROLES, max_nodes=0, max_chain_rounds=0, run_context=ctx)
            finally:
                await ctx.aclose()
        with patch("harness.engagement_builder.build_engagement", side_effect=_canned_engagement):
            result = asyncio.run(drive())
        return shop, result

    def test_disabled_leg_reaches_the_job_result_groups(self):
        shop, result = self._investigate({"skip_pay": True}, enabled=False)
        misuse = result["workflows"][0]["misuse"]
        self.assertEqual(misuse["guardrail"]["setting"], "validators.workflow_misuse.enabled")
        group, = [g for g in result["guardrails"]["groups"] if "workflow_misuse" in g["checks"]]
        self.assertEqual((group["code"], group["setting"]),
                         ("check_disabled", "validators.workflow_misuse.enabled"))
        self.assertEqual((group["cells"], group["examples"]), (1, ["order"]))
        # Only the declared workflow itself ran (4 sends); no control or variant.
        self.assertEqual(len([h for h in shop.hits if h[1].startswith(("/orders", "/me"))]), 4)

    def test_open_gates_add_no_misuse_group(self):
        _shop, result = self._investigate({}, enabled=True)
        self.assertIsNone(result["workflows"][0]["misuse"]["guardrail"])
        self.assertEqual([g for g in result["guardrails"]["groups"]
                          if "workflow_misuse" in g["checks"]], [])


if __name__ == "__main__":
    unittest.main()
