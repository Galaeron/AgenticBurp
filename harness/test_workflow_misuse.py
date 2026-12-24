"""workflow-misuse-20261201: skip, repeat and switch-principal variants of a declared
workflow, judged on the operator's end_state and counter reads (AV-BUSL-WORKFLOW-01).

A 127.0.0.1 order shop (create -> pay -> confirm, a cancel cleanup, an order read, a
loyalty-points counter, two principals). Each confirmation has its negative control on
the correct shop; failed positive/prefix controls make the leg unavailable, never a
negative; every gate sends nothing when closed; no misuse block runs nothing new; the
cleanup runs after every case (asserted on the shop's own state). The caller-level test
drives investigate_engagement and reads the finding from its result.
"""
from __future__ import annotations

import asyncio
import copy
import json
import re
import shutil
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from harness import engagement_builder, store
from harness.run_context import RunContext
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators import workflow_misuse_validator as wm
from harness.workflow_engine import workflow_from_dict

# A run here persists its ledger events; keep them out of the real store.
setUpModule, tearDownModule = module_temp_store()

TOKENS = {"Bearer alice-token": "alice", "Bearer bob-token": "bob"}


class Shop:
    """The shop's state and its flaws (each a switch; all False is the correct shop)."""

    def __init__(self, *, skip_pay=False, repeat_confirm=False, foreign_confirm=False,
                 status_leak=False, confirm_noop=False, revert_unpaid=False):
        # revert_unpaid: a confirmed but unpaid order reads "confirmed" once, then reverts
        # to "created" (a late payment check undoing it): gone on a second read.
        self.flaws = dict(skip_pay=skip_pay, repeat_confirm=repeat_confirm,
                          foreign_confirm=foreign_confirm, status_leak=status_leak,
                          confirm_noop=confirm_noop, revert_unpaid=revert_unpaid)
        self.orders: dict[int, dict] = {}
        self.points: dict[str, int] = {"alice": 0, "bob": 0}
        self.hits: list[tuple[str, str, str]] = []
        self.lock = threading.Lock()

    def handle(self, method: str, path: str, user: str | None) -> tuple[int, dict]:
        with self.lock:
            self.hits.append((method, path, user or ""))
            if user is None:
                return 401, {"error": "login"}
            if method == "POST" and path == "/orders":
                oid = len(self.orders) + 1
                self.orders[oid] = {"id": oid, "owner": user, "status": "created",
                                    "paid": False, "awarded": 0}
                return 201, {"id": oid}
            if method == "GET" and path == "/me/points":
                return 200, {"points": self.points[user]}
            m = re.fullmatch(r"/orders/(\d+)(?:/(pay|confirm|cancel))?", path)
            if not m or int(m.group(1)) not in self.orders:
                return 404, {"error": "no such order"}
            order, action = self.orders[int(m.group(1))], m.group(2)
            if method == "GET" and action is None:
                if order["owner"] != user:
                    return 403, {"error": "not yours"}
                shown = dict(order)
                if self.flaws["status_leak"] and order["status"] != "cancelled":
                    shown["status"] = "confirmed"
                if self.flaws["revert_unpaid"] and order["status"] == "confirmed" \
                        and not order["paid"]:
                    order["status"] = "created"
                return 200, shown
            if method != "POST" or action is None:
                return 405, {"error": "method"}
            if action == "pay":
                if order["owner"] != user:
                    return 403, {"error": "not yours"}
                order["paid"], order["status"] = True, "paid"
                return 200, {"status": "paid"}
            if action == "cancel":
                if order["owner"] != user:
                    return 403, {"error": "not yours"}
                self.points[order["owner"]] -= order["awarded"]
                order["awarded"], order["status"] = 0, "cancelled"
                return 200, {"status": "cancelled"}
            # confirm
            if order["owner"] != user and not self.flaws["foreign_confirm"]:
                return 403, {"error": "not yours"}
            if not order["paid"] and not self.flaws["skip_pay"]:
                return 409, {"error": "unpaid"}
            if order["status"] == "confirmed" and not self.flaws["repeat_confirm"]:
                return 409, {"error": "already confirmed"}
            if self.flaws["confirm_noop"]:
                return 200, {"status": "accepted"}
            order["status"] = "confirmed"
            order["awarded"] += 10
            self.points[order["owner"]] += 10
            return 200, {"status": "confirmed"}

    def writes(self) -> int:
        return sum(1 for m, _p, _u in self.hits if m != "GET")


def _serve(shop: Shop):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _do(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            status, body = shop.handle(self.command, self.path,
                                       TOKENS.get(self.headers.get("Authorization", "")))
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = _do

    server = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def declaration(base: str, *, misuse=True, owner_bound=("confirm",), skippable=("pay",),
                once=True, cleanup=True) -> dict:
    steps = [
        {"id": "create", "method": "POST", "url_template": base + "/orders",
         "session_ref": "alice", "body_template": "{}",
         "extractors": [{"name": "order_id", "kind": "json_pointer", "expression": "/id"}]},
        {"id": "pay", "method": "POST", "url_template": base + "/orders/{{order_id}}/pay",
         "session_ref": "alice", "prerequisites": ["create"]},
        {"id": "confirm", "method": "POST",
         "url_template": base + "/orders/{{order_id}}/confirm",
         "session_ref": "alice", "prerequisites": ["pay"]},
    ]
    if cleanup:
        steps.append({"id": "cancel", "method": "POST", "cleanup": True,
                      "url_template": base + "/orders/{{order_id}}/cancel",
                      "session_ref": "alice", "prerequisites": ["create"]})
    wf = {"id": "order", "steps": steps}
    if misuse:
        block = {"end_state": {"url_template": base + "/orders/{{order_id}}",
                               "session_ref": "alice",
                               "assertions": [{"kind": "json_pointer", "expression": "/status",
                                               "expected": "confirmed"}]},
                 "skippable": list(skippable), "owner_bound": list(owner_bound),
                 "alternate_session_ref": "bob"}
        if once:
            block["once"] = [{"step": "confirm", "counter": {
                "url_template": base + "/me/points", "json_pointer": "/points"}}]
        wf["misuse"] = block
    return wf


def _context(base: str, *, active=True, writes=True, ceiling=5, run_id="wm"):
    gate = {"active_enabled": active, "allow_mutating_replay": writes}
    if ceiling is not None:
        gate["mutating_ceiling_by_check"] = {"workflow_misuse": ceiling}
    ctx = RunContext.create(run_id=run_id, allowed_hosts=["127.0.0.1"], gate_config=gate)
    ctx.sessions.register("alice", "alice", {"Authorization": "Bearer alice-token"},
                          allowed_origins=[base])
    ctx.sessions.register("bob", "bob", {"Authorization": "Bearer bob-token"},
                          allowed_origins=[base])
    return ctx


def _run(decl: dict, base: str, *, enabled=True, **ctx_kw) -> wm.MisuseReport:
    async def go():
        ctx = _context(base, **ctx_kw)
        try:
            return await wm.run_workflow_misuse(workflow_from_dict(decl), ctx, enabled=enabled)
        finally:
            await ctx.aclose()
    return asyncio.run(go())


def _verdicts(report) -> dict:
    return {v.kind: v for v in report.verdicts}


class _ShopTest(unittest.TestCase):
    def shop(self, **flaws) -> tuple[Shop, str]:
        shop = Shop(**flaws)
        server, base = _serve(shop)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return shop, base

    def assert_cleaned(self, shop: Shop):
        """Every order the leg created was cancelled and its points taken back."""
        self.assertTrue(shop.orders)
        self.assertEqual({o["status"] for o in shop.orders.values()}, {"cancelled"})
        self.assertEqual(shop.points, {"alice": 0, "bob": 0})


class VariantVerdictTests(_ShopTest):
    def test_vulnerable_shop_confirms_each_variant_on_its_own_object(self):
        shop, base = self.shop(skip_pay=True, repeat_confirm=True, foreign_confirm=True)
        report = _run(declaration(base), base)
        self.assertTrue(report.available, report.reason)
        got = _verdicts(report)
        self.assertEqual({k: v.verdict for k, v in got.items()},
                         {"skip": wm.CONFIRMED, "repeat": wm.CONFIRMED, "switch": wm.CONFIRMED})
        for v in got.values():
            self.assertTrue(v.result.confirmed)
            self.assertEqual(v.result.finding_class, "workflow_circumvention")
            self.assertTrue(v.summary.startswith("Workflow circumvention confirmed: "), v.summary)
            self.assertTrue(v.result.attack_artifact_id)
        self.assertIn("skipping the prerequisite step 'pay'", got["skip"].summary)
        self.assertIn("moved 0->10 on the first send and 10->20 on the repeat",
                      got["repeat"].summary)
        self.assertIn("another principal ('bob')", got["switch"].summary)
        # Five cases, five orders: no extracted value is reused across cases.
        self.assertEqual([c.label for c in report.cases],
                         ["control_normal", "control_prefix", "skip_pay", "repeat_confirm",
                          "switch_confirm"])
        self.assertEqual(len(shop.orders), 5)
        self.assertEqual(len({c.result.values["order_id"] for c in report.cases}), 5)
        # Sends and writes (HANDOFF): 5+4+5+8+6 sends, 4+3+3+5+4 writes. The confirmed
        # skip and switch each read end_state a second time (owner answer q14).
        self.assertEqual([(c.sends, c.writes) for c in report.cases],
                         [(5, 4), (4, 3), (5, 3), (8, 5), (6, 4)])
        self.assertEqual((report.sends, report.writes), (28, 19))
        self.assertEqual(len(shop.hits), 28)
        self.assertEqual(shop.writes(), 19)
        # The workflow's own cleanup ran after every case, controls included.
        self.assertEqual([c.result.cleanup_completed for c in report.cases], [["cancel"]] * 5)
        self.assertTrue(all(not c.left_in_place for c in report.cases))
        self.assert_cleaned(shop)

    def test_correct_shop_holds_every_control(self):
        shop, base = self.shop()
        report = _run(declaration(base), base)
        self.assertTrue(report.available, report.reason)
        got = _verdicts(report)
        self.assertEqual({k: v.verdict for k, v in got.items()},
                         {"skip": wm.HELD, "repeat": wm.HELD, "switch": wm.HELD})
        for v in got.values():
            self.assertFalse(v.result.confirmed)
            self.assertEqual(v.result.status, "not_confirmed")
            self.assertEqual(v.result.control_outcome, "control_held")
        self.assertIn("refused without 'pay' (HTTP 409)", got["skip"].summary)
        self.assertIn("refused (HTTP 409) and the counter stayed at 10", got["repeat"].summary)
        self.assertIn("'bob' was refused (HTTP 403)", got["switch"].summary)
        self.assert_cleaned(shop)

    def test_each_flaw_confirms_only_its_own_variant(self):
        for flaw, kind in (("skip_pay", "skip"), ("repeat_confirm", "repeat"),
                           ("foreign_confirm", "switch")):
            with self.subTest(flaw=flaw):
                shop, base = self.shop(**{flaw: True})
                got = _verdicts(_run(declaration(base), base))
                self.assertEqual({k for k, v in got.items() if v.verdict == wm.CONFIRMED}, {kind})
                self.assert_cleaned(shop)

    def test_two_xx_without_the_read_back_is_not_a_confirmation(self):
        # confirm answers 200 for an unpaid order but changes nothing: the skip's final step
        # is accepted, the end state does not hold. Not confirmed (held: no end state).
        shop, base = self.shop()
        shop.flaws["skip_pay"] = True

        real = shop.handle

        def handle(method, path, user):
            if method == "POST" and path.endswith("/confirm"):
                oid = int(path.split("/")[2])
                if not shop.orders.get(oid, {}).get("paid"):
                    with shop.lock:
                        shop.hits.append((method, path, user or ""))
                    return 200, {"status": "accepted"}
            return real(method, path, user)
        shop.handle = handle
        got = _verdicts(_run(declaration(base, once=False, owner_bound=()), base))
        self.assertEqual(got["skip"].verdict, wm.HELD)
        self.assertFalse(got["skip"].result.confirmed)
        self.assertIn("answered HTTP 200 without 'pay', but end_state does not hold",
                      got["skip"].summary)


class SecondReadTests(_ShopTest):
    """Owner answer 2026-12-02 (q14): end_state is read twice before a skip or switch
    confirms; the re-read is sent only when the first read held."""

    def _order_reads(self, shop, report, label):
        oid = next(c.result.values["order_id"] for c in report.cases if c.label == label)
        return [h for h in shop.hits if h[0] == "GET" and h[1] == f"/orders/{oid}"]

    def test_both_reads_hold_so_confirmed(self):
        shop, base = self.shop(skip_pay=True)
        report = _run(declaration(base, once=False, owner_bound=()), base)
        skip = _verdicts(report)["skip"]
        self.assertEqual(skip.verdict, wm.CONFIRMED, skip.summary)
        self.assertIn("A second end-state read held too.", skip.summary)
        self.assertEqual(len(self._order_reads(shop, report, "skip_pay")), 2)
        self.assertEqual(len(skip.result.control_artifact_ids), 3)
        self.assert_cleaned(shop)

    def test_state_gone_on_the_second_read_is_inconclusive(self):
        shop, base = self.shop(skip_pay=True, revert_unpaid=True)
        report = _run(declaration(base, once=False, owner_bound=()), base)
        skip = _verdicts(report)["skip"]
        self.assertEqual(skip.verdict, wm.INCONCLUSIVE, skip.summary)
        self.assertFalse(skip.result.confirmed)
        self.assertEqual(skip.result.control_outcome, "inconclusive")
        self.assertIn("end_state held on the first read but was gone on a second read",
                      skip.summary)
        self.assertEqual(len(self._order_reads(shop, report, "skip_pay")), 2)
        self.assertEqual(list(wm.finding_records(report)), [])
        self.assert_cleaned(shop)

    def test_switch_gone_on_the_second_read_is_inconclusive(self):
        shop, base = self.shop(foreign_confirm=True)
        real = shop.handle
        reads: dict[str, int] = {}

        def handle(method, path, user):
            status, body = real(method, path, user)
            if method == "GET" and status == 200 and body.get("status") == "confirmed":
                reads[path] = reads.get(path, 0) + 1
                if reads[path] == 2 and shop.orders[body["id"]].get("switched"):
                    return 200, dict(body, status="created")
            if method == "POST" and path.endswith("/confirm") and user == "bob":
                shop.orders[int(path.split("/")[2])]["switched"] = True
            return status, body
        shop.handle = handle
        report = _run(declaration(base, once=False, skippable=()), base)
        switch = _verdicts(report)["switch"]
        self.assertEqual(switch.verdict, wm.INCONCLUSIVE, switch.summary)
        self.assertIn("was gone on a second read", switch.summary)

    def test_no_second_read_when_the_first_does_not_hold(self):
        # Negative control: a held skip sends no re-read (as before).
        shop, base = self.shop()
        report = _run(declaration(base, once=False, owner_bound=()), base)
        self.assertEqual(_verdicts(report)["skip"].verdict, wm.HELD)
        self.assertEqual([(c.sends, c.writes) for c in report.cases if c.label == "skip_pay"],
                         [(4, 3)])
        self.assertEqual(len(self._order_reads(shop, report, "skip_pay")), 1)


class DeclaredImpactTests(_ShopTest):
    """Owner answers 2026-12-02 (q13) and 2026-12-24 (1, 2): a declared `impact` (payment,
    refund, privilege) scores a confirmed skip, repeat or switch of that step C:L/I:H, 7.1;
    without it the vector is unchanged."""

    @staticmethod
    def _vector(report):
        from harness import cvss_profiles
        (finding, result, _ex), = [r for r in wm.finding_records(report)
                                   if r[1].validator == wm.LEG]
        row = dict(finding, proof_observed_result=result.summary, principal_id="alice",
                   method="POST")
        return cvss_profiles.derive(row, confirmed=True)

    def test_declared_payment_skip_scores_7_1(self):
        shop, base = self.shop(skip_pay=True)
        decl = declaration(base, once=False, owner_bound=())
        decl["misuse"]["impact"] = {"pay": "payment"}
        report = _run(decl, base)
        skip = _verdicts(report)["skip"]
        self.assertEqual(skip.verdict, wm.CONFIRMED, skip.summary)
        self.assertIn("The operator declares the skipped step 'pay' a payment", skip.summary)
        derived = self._vector(report)
        self.assertEqual(derived.facts, ("workflow_step_skipped", "workflow_declared_impact"))
        self.assertEqual(derived.vector.string, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N")
        self.assertEqual(derived.basis["I"], "proof:workflow_declared_impact")
        self.assertEqual(derived.basis["C"], "proof:workflow_declared_impact")
        self.assertEqual(derived.score, 7.1)

    def test_without_the_declaration_scoring_is_unchanged(self):
        shop, base = self.shop(skip_pay=True)
        report = _run(declaration(base, once=False, owner_bound=()), base)
        skip = _verdicts(report)["skip"]
        self.assertEqual(skip.verdict, wm.CONFIRMED, skip.summary)
        self.assertNotIn("a payment", skip.summary)
        derived = self._vector(report)
        self.assertEqual(derived.facts, ("workflow_step_skipped",))
        self.assertEqual(derived.vector.string, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N")
        self.assertEqual(derived.score, 4.3)

    def test_a_declared_repeat_and_switch_score_7_1(self):
        for flaw, kind, action, impact, words in (
                ("repeat_confirm", "repeat", "repeated", "refund", "a refund"),
                ("foreign_confirm", "switch", "switched", "privilege", "a privilege change")):
            for declared in (True, False):     # False: the negative control
                with self.subTest(kind=kind, declared=declared):
                    shop, base = self.shop(**{flaw: True})
                    decl = declaration(base, skippable=(), once=kind == "repeat",
                                       owner_bound=("confirm",) if kind == "switch" else ())
                    if declared:
                        decl["misuse"]["impact"] = {"confirm": impact}
                    report = _run(decl, base)
                    got = _verdicts(report)[kind]
                    self.assertEqual(got.verdict, wm.CONFIRMED, got.summary)
                    clause = f"The operator declares the {action} step 'confirm' {words}"
                    derived = self._vector(report)
                    (self.assertIn if declared else self.assertNotIn)(clause, got.summary)
                    self.assertEqual("workflow_declared_impact" in derived.facts, declared)
                    self.assertEqual(derived.score, 7.1 if declared else 4.3)

    def test_a_held_skip_of_a_declared_payment_names_no_fact(self):
        shop, base = self.shop()
        decl = declaration(base, once=False, owner_bound=())
        decl["misuse"]["impact"] = {"pay": "payment"}
        report = _run(decl, base)
        self.assertEqual(_verdicts(report)["skip"].verdict, wm.HELD)
        self.assertEqual(list(wm.finding_records(report)), [])

    def test_impact_schema(self):
        decl = declaration("http://127.0.0.1:1")
        decl["misuse"]["impact"] = {"pay": "payment"}
        self.assertEqual(workflow_from_dict(decl).misuse.impact_of("pay"), "payment")
        self.assertIsNotNone(workflow_from_dict(copy.deepcopy(decl)).misuse)
        for bad, why in (({"pay": "discount"}, "must be one of"), ({"nope": "payment"},
                                                                 "unknown or cleanup"),
                         (["pay"], "must map step ids")):
            with self.subTest(impact=bad), self.assertRaisesRegex(ValueError, why):
                d = copy.deepcopy(decl)
                d["misuse"]["impact"] = bad
                workflow_from_dict(d)


class NonFinalOwnerBoundTests(_ShopTest):
    def test_switch_on_a_non_final_step_needs_the_skip_control_to_hold(self):
        # pay is owner-bound and not final: the end state can show who paid only when the
        # flow without pay stays short of it (the skip variant of pay, reused here).
        shop, base = self.shop()
        got = _verdicts(_run(declaration(base, owner_bound=("pay",), once=False), base))
        self.assertEqual(got["skip"].verdict, wm.HELD)
        self.assertEqual(got["switch"].verdict, wm.HELD)
        self.assertIn("'bob' was refused (HTTP 403)", got["switch"].summary)
        shop, base = self.shop(skip_pay=True)
        got = _verdicts(_run(declaration(base, owner_bound=("pay",), once=False), base))
        self.assertEqual(got["skip"].verdict, wm.CONFIRMED)
        self.assertEqual(got["switch"].verdict, wm.INCONCLUSIVE)
        self.assertIn("did not stay short of end_state", got["switch"].summary)
        self.assert_cleaned(shop)


class ControlTests(_ShopTest):
    def test_prefix_control_failure_makes_the_leg_unavailable(self):
        shop, base = self.shop(status_leak=True, skip_pay=True)
        report = _run(declaration(base), base)
        self.assertFalse(report.available)
        self.assertIn("prefix control failed: end_state already holds before the final step",
                      report.reason)
        self.assertEqual(report.verdicts, [])        # unavailable, never a negative
        self.assertEqual([c.label for c in report.cases], ["control_normal", "control_prefix"])
        self.assertEqual({o["status"] for o in shop.orders.values()}, {"cancelled"})

    def test_normal_run_that_misses_the_end_state_makes_the_leg_unavailable(self):
        shop, base = self.shop(confirm_noop=True)
        report = _run(declaration(base), base)
        self.assertFalse(report.available)
        self.assertIn("positive control failed: end_state did not hold", report.reason)
        self.assertEqual(report.verdicts, [])
        self.assertEqual([c.label for c in report.cases], ["control_normal"])

    def test_no_cleanup_step_names_the_objects_left_in_place(self):
        shop, base = self.shop(skip_pay=True)
        with self.assertLogs("harness.run_changes", level="ERROR") as logs:
            report = _run(declaration(base, cleanup=False, once=False, owner_bound=()), base)
        self.assertTrue(any("LEFT IN PLACE" in line for line in logs.output))
        self.assertTrue(report.available, report.reason)
        for case in report.cases:
            self.assertTrue(case.left_in_place, case.label)
            self.assertIn("LEFT IN PLACE", case.left_in_place[0])
            self.assertIn("order_id=", case.left_in_place[0])
        self.assertIn("LEFT IN PLACE", _verdicts(report)["skip"].summary)
        self.assertNotIn("cancelled", {o["status"] for o in shop.orders.values()})


class GateTests(_ShopTest):
    def test_each_closed_gate_sends_nothing(self):
        cases = (
            ("active_enabled", dict(active=False), "validators.active_enabled is off"),
            ("allow_mutating_replay", dict(writes=False), "allow_mutating_replay is off"),
            ("ceiling", dict(ceiling=None), "mutating_ceiling_by_check.workflow_misuse"),
            ("enabled", dict(enabled=False), "validators.workflow_misuse.enabled is off"),
        )
        for name, kw, why in cases:
            with self.subTest(gate=name):
                shop, base = self.shop(skip_pay=True)
                report = _run(declaration(base), base, **kw)
                self.assertFalse(report.available)
                self.assertIn(why, report.reason)
                self.assertIn("nothing was sent", report.reason)
                self.assertEqual(shop.hits, [])
                self.assertEqual(report.cases, [])

    def test_a_ceiling_below_one_case_sends_nothing(self):
        shop, base = self.shop(skip_pay=True)
        report = _run(declaration(base), base, ceiling=3)
        self.assertFalse(report.available)
        self.assertIn("up to 4 writes", report.reason)
        self.assertEqual(shop.hits, [])

    def test_a_ceiling_that_pays_the_controls_but_not_the_repeat(self):
        shop, base = self.shop(repeat_confirm=True)
        report = _run(declaration(base, owner_bound=()), base, ceiling=4)
        got = _verdicts(report)
        self.assertEqual(got["repeat"].verdict, wm.NOT_RUN)
        self.assertIn("up to 5 writes", got["repeat"].summary)
        self.assertNotIn("repeat_confirm", [c.label for c in report.cases if c.sends])


class NoMisuseBlockTests(_ShopTest):
    def test_no_misuse_block_runs_nothing_new(self):
        shop, base = self.shop(skip_pay=True)
        decl = declaration(base, misuse=False)

        async def go():
            ctx = _context(base)
            try:
                reports = await wm.run_declared_misuse([decl], ctx, {
                    "validators": {"workflow_misuse": {"enabled": True}}})
                executed = await engagement_builder.execute_declared_workflows([decl], ctx)
                return reports, executed
            finally:
                await ctx.aclose()
        reports, executed = asyncio.run(go())
        self.assertEqual(reports, [])
        self.assertTrue(executed[0].complete)
        self.assertEqual([p for _m, p, _u in shop.hits],
                         ["/orders", "/orders/1/pay", "/orders/1/confirm", "/orders/1/cancel"])

    def test_declared_workflow_with_a_misuse_block_runs_as_before(self):
        shop, base = self.shop()

        async def go():
            ctx = _context(base)
            try:
                return await engagement_builder.execute_declared_workflows([declaration(base)], ctx)
            finally:
                await ctx.aclose()
        executed = asyncio.run(go())
        self.assertTrue(executed[0].complete)
        self.assertEqual(len(shop.hits), 4)


class SchemaTests(unittest.TestCase):
    def test_engine_parses_the_block_and_rejects_bad_references(self):
        wf = workflow_from_dict(declaration("http://127.0.0.1:1"))
        self.assertEqual(wf.misuse.skippable, ("pay",))
        self.assertEqual(wf.misuse.once[0].counter.json_pointer, "/points")
        bad = (
            (dict(skippable=("nope",)), "unknown or cleanup step"),
            (dict(skippable=("confirm",)), "final step"),
            (dict(skippable=("cancel",)), "unknown or cleanup step"),
            (dict(skippable=(), owner_bound=(), once=False), "names no skippable"),
        )
        for kw, why in bad:
            with self.subTest(kw=kw), self.assertRaisesRegex(ValueError, why):
                workflow_from_dict(declaration("http://127.0.0.1:1", **kw))
        decl = declaration("http://127.0.0.1:1")
        decl["misuse"]["end_state"]["method"] = "POST"
        with self.assertRaisesRegex(ValueError, "must be a GET"):
            workflow_from_dict(decl)
        decl = declaration("http://127.0.0.1:1")
        decl["misuse"]["alternate_session_ref"] = "alice"
        with self.assertRaisesRegex(ValueError, "own session"):
            workflow_from_dict(decl)

    def test_strict_schema_accepts_the_block_and_rejects_unknown_fields(self):
        decl = declaration("http://127.0.0.1:1")
        self.assertIsNotNone(workflow_from_dict(copy.deepcopy(decl)).misuse)
        for where in ("misuse", "end_state", "once", "counter"):
            with self.subTest(where=where):
                d = copy.deepcopy(decl)
                target = {"misuse": d["misuse"], "end_state": d["misuse"]["end_state"],
                          "once": d["misuse"]["once"][0],
                          "counter": d["misuse"]["once"][0]["counter"]}[where]
                target["surprise"] = 1
                with self.assertRaisesRegex(ValueError, "unknown field"):
                    workflow_from_dict(d)


class CallerLevelTests(_ShopTest):
    """investigate_engagement runs the misuse block after the declared workflows and files
    the confirmation as a finding whose class and leg the harness set."""

    def setUp(self):
        self._tmp = tempfile.mkdtemp(prefix="wm_caller_")
        self._db = store._DB_PATH
        store._DB_PATH = Path(self._tmp) / "state.db"

    def tearDown(self):
        store._DB_PATH = self._db
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _investigate(self, shop_flaws, *, enabled=True):
        from harness.orchestrator import Orchestrator
        from harness.test_smoke_investigate import ROLES, _canned_engagement, _test_config
        shop, base = self.shop(**shop_flaws)
        cfg = _test_config()
        cfg["server"]["allowed_hosts"] = ["127.0.0.1"]
        v = cfg["validators"]
        v["allow_mutating_replay"] = True
        v["mutating_ceiling_by_check"] = {"workflow_misuse": 5}
        v.setdefault("workflow_misuse", {})["enabled"] = enabled
        cfg["engagement"]["declared_workflows"] = [declaration(base)]
        orch = Orchestrator(cfg)
        orch.run_active_probe = AsyncMock(return_value={
            "iterative_result": {"stop_reason": "gave_up", "findings": []}, "integration": {}})
        ctx = _context(base, run_id="wm-caller")
        ctx.config.update(copy.deepcopy(cfg))

        async def drive():
            try:
                return await orch.investigate_engagement(
                    base, ROLES, max_nodes=0, max_chain_rounds=0, run_context=ctx)
            finally:
                await ctx.aclose()
        with patch("harness.engagement_builder.build_engagement",
                   side_effect=_canned_engagement):
            result = asyncio.run(drive())
        return shop, result

    def test_confirmation_reaches_the_engagement_result(self):
        shop, result = self._investigate({"skip_pay": True})
        self.assertEqual(result["errors"] and [e for e in result["errors"]
                                               if e.get("phase") == "workflow_misuse"], [])
        misuse = result["workflows"][0]["misuse"]
        self.assertTrue(misuse["available"], misuse["reason"])
        self.assertEqual({v["kind"]: v["verdict"] for v in misuse["verdicts"]},
                         {"skip": "confirmed", "repeat": "held", "switch": "held"})
        found = [f for f in result["findings"]
                 if f.get("vulnerability_class") == "workflow_circumvention"]
        self.assertEqual(len(found), 1)
        self.assertTrue(found[0]["confirmed"])
        self.assertEqual(found[0]["confirmed_by_leg"], "workflow_misuse")
        self.assertTrue(found[0].get("proof_id"))
        self.assertTrue(found[0]["url"].endswith("/confirm"), found[0])
        self.assertEqual({o["status"] for o in shop.orders.values()}, {"cancelled"})

    def test_correct_shop_files_no_finding_and_disabled_leg_sends_no_variant(self):
        _shop, result = self._investigate({})
        self.assertEqual([f for f in result["findings"]
                          if f.get("vulnerability_class") == "workflow_circumvention"], [])
        shop, result = self._investigate({"skip_pay": True}, enabled=False)
        self.assertFalse(result["workflows"][0]["misuse"]["available"])
        # Only the declared workflow itself ran (4 sends); no control or variant.
        self.assertEqual(len([h for h in shop.hits if h[1].startswith(("/orders", "/me"))]), 4)


if __name__ == "__main__":
    unittest.main()
