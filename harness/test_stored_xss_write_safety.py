"""The stored-XSS leg writes one harmless field, within the finding's write ceiling, and
says what became of it, through the orchestrator's validation step.

The loopback site keeps one profile (PUT /profile as JSON, or a CSRF-bound edit form) and
a list of comments (POST). A recording driver stands in for the browser: it fetches the
page and "runs" a payload by logging the product its alert() computes.
"""
import asyncio
import html
import json
import re
import unittest
from urllib.parse import parse_qsl, urlencode, urlsplit

import httpx

from harness import global_throttle, run_handoff
from harness.browser_driver import ExecutionObservation
from harness.models import AgentReport, Finding, HttpExchange
from harness.orchestrator import Orchestrator
from harness.run_context import RunContext
from harness.safety_gate import GatedAsyncClient, SafetyGate, SafetyGateBlocked, SafetyGateConfig
from harness.test_engagement_transport_callers import _config
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp

setUpModule, tearDownModule = module_temp_store()

PROFILE = {"name": "Ann Lee", "email": "ann@example.test", "password": "pw-one", "bio": "hello there"}
JSON = {"Content-Type": "application/json"}
FORM = {"Content-Type": "application/x-www-form-urlencoded"}


class _Driver:
    stop = None      # the caller's task, cancelled while the page loads

    async def visit(self, url, **_kw):
        if self.stop is not None:
            self.stop.cancel()
            await asyncio.sleep(30)
        async with httpx.AsyncClient() as c:
            text = (await c.get(url)).text
        ran = [str(int(a) * int(b)) for a, b in re.findall(r"<svg/onload=alert\((\d+)\*(\d+)\)", text)]
        return ExecutionObservation(url=url, console=ran[:1])


class StoredXssWriteSafetyTests(unittest.TestCase):
    def setUp(self):
        global_throttle.configure(0)
        self.profile, self.comments = dict(PROFILE), []
        self.raw, self.writes, self.accept = False, [], 99

    def app(self, method, raw, headers, body):
        path, shown = urlsplit(raw).path, (lambda s: s) if self.raw else html.escape
        if method == "GET":
            if path == "/edit":
                fields = "".join(f'<input type="text" name="{k}" value="{html.escape(self.profile[k])}">'
                                 for k in ("name", "email", "bio"))
                return 200, {}, (f'<form method="POST" action="/save"><input type="hidden" name="csrf" value="t1">'
                                 f'{fields}</form><p>{shown(self.profile["bio"])}</p>')
            if path == "/talk":
                return 200, {}, ('<form method="POST" action="/comment"><textarea name="comment"></textarea></form>'
                                 + "".join(f"<p>{shown(c)}</p>" for c in self.comments))
            return 200, {}, f"<p>{shown(self.profile['bio'])}</p>" + "".join(f"<p>{shown(c)}</p>" for c in self.comments)
        self.writes.append((path, body))
        if len(self.writes) > self.accept:
            return 409, {}, "conflict"
        if path == "/profile":
            self.profile = json.loads(body)
            return 200, JSON, "{}"
        doc = json.loads(body) if "json" in headers["content-type"] else dict(parse_qsl(body, keep_blank_values=True))
        if path == "/save":
            doc.pop("csrf")
            self.profile.update(doc)
            return 302, {"Location": "/edit"}, ""
        self.comments.append(doc["comment"])
        return 201, JSON, json.dumps({"id": len(self.comments)})

    def drive(self, method="PUT", path="/profile", body=None, headers=JSON, *, ceiling=None, cancel=False):
        cfg = _config(mutating=True)
        orch = Orchestrator(cfg)
        orch.allowed_hosts = ["127.0.0.1"]
        leg = orch.validator_registry.validators["stored_xss"]
        orch.validator_registry.validators = {"stored_xss": leg}
        driver = leg._driver = _Driver()
        gate = {"active_enabled": True, "allow_mutating_replay": True}
        if ceiling is not None:
            gate["mutating_ceiling_by_check"] = {"stored_xss": ceiling}

        async def go(base):
            driver.stop = asyncio.current_task() if cancel else None
            async with RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=200, gate_config=gate) as run:
                self.changes = run.change_log
                finding = Finding(vulnerability_class="stored xss", confidence=0.5, severity="high", summary="s",
                                  evidence="e", suggested_test="t", basis="derived")
                sent = {k: v.replace("BASE", base) for k, v in headers.items()}
                capture = HttpExchange(url=base + path, method=method, request_headers=sent,
                                       request_body=json.dumps(PROFILE) if body is None else body,
                                       response_status=200, response_body="{}")
                reports, _proofs = await orch._validate_findings(
                    capture, [AgentReport(agent="a", model="fake", findings=[finding])], run_context=run)
                return reports

        with LoopbackApp(self.app) as target:
            reports = asyncio.run(go(target.base))
        self.assertEqual(len(reports), 1, "the validator was not dispatched")
        return reports[0]

    def restore_states(self):
        return [e["restore_status"] for e in self.changes.entries()]

    def rendered_log(self):
        return run_handoff.render_markdown({"handoff": None, "changes": self.changes.entries()})

    def assert_only_bio_changed(self):
        self.assertEqual({k: v for k, v in self.profile.items() if k != "bio"},
                         {k: v for k, v in PROFILE.items() if k != "bio"})

    # -- the default ceiling of 1: one plant, left in place and said so ------------
    def test_the_default_ceiling_allows_one_plant_reported_as_not_restored(self):
        report = self.drive()
        self.assertEqual(len(self.writes), 1)
        self.assert_only_bio_changed()
        self.assertIn("alert(", self.profile["bio"])
        self.assertEqual((report.status, report.control_outcome), ("not_confirmed", "partial_coverage"), report.summary)
        for text in (report.summary, self.rendered_log()):
            self.assertIn("NOT RESTORED: field 'bio' of the object at PUT /profile", text)
            self.assertIn("original value is in the captured request; put it back by hand", text)
            self.assertNotIn(PROFILE["bio"], text)

    def test_one_plant_still_confirms_a_vulnerable_page(self):
        self.raw = True
        report = self.drive()
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertEqual(len(self.writes), 1)
        self.assertIn("NOT RESTORED", report.summary)

    # -- room for a restore ---------------------------------------------------------
    def test_a_ceiling_of_two_restores_the_field(self):
        for raw, status in ((True, "confirmed"), (False, "not_confirmed")):
            with self.subTest(status=status):
                self.setUp()
                self.raw = raw
                report = self.drive(ceiling=2)
                self.assertEqual(report.status, status, report.summary)
                self.assertEqual(len(self.writes), 2)
                self.assertEqual(self.profile, PROFILE)
                self.assertIn("Field 'bio' of the object at PUT /profile was overwritten and restored", report.summary)
                self.assertEqual(self.restore_states(), ["restored", "restore_send"])

    def test_a_larger_ceiling_tries_every_shape_in_the_one_field_and_restores(self):
        report = self.drive(ceiling=10)
        self.assertEqual(len(self.writes), 4)
        self.assertTrue(all({k: v for k, v in json.loads(b).items() if k != "bio"}
                            == {k: v for k, v in PROFILE.items() if k != "bio"} for _p, b in self.writes))
        self.assertEqual(self.profile, PROFILE)
        self.assertEqual((report.status, report.control_outcome), ("not_confirmed", ""), report.summary)

    def test_a_refused_restore_is_reported_as_failed(self):
        self.accept = 1
        report = self.drive(ceiling=2)
        self.assertIn("alert(", self.profile["bio"])
        self.assertIn("RESTORE FAILED: field 'bio'", report.summary)
        self.assertIn("HTTP 409", report.summary)
        self.assertEqual(self.restore_states(), ["restore_failed"])
        self.assertIn("RESTORE FAILED: field 'bio'", self.rendered_log())

    def test_a_check_stopped_after_the_plant_still_restores(self):
        self.raw = True
        with self.assertRaises(asyncio.CancelledError):
            self.drive(ceiling=2, cancel=True)
        self.assertEqual(len(self.writes), 2)
        self.assertEqual(self.profile, PROFILE)

    # -- what is never written --------------------------------------------------------
    def test_a_write_with_no_harmless_field_is_not_sent(self):
        report = self.drive(body=json.dumps({k: PROFILE[k] for k in ("name", "email", "password")}), ceiling=10)
        self.assertEqual(self.writes, [])
        self.assertEqual(report.status, "skipped", report.summary)
        self.assertIn("no harmless text field", report.summary)

    def test_a_ceiling_of_zero_sends_nothing_and_is_not_a_negative(self):
        report = self.drive(ceiling=0)
        self.assertEqual(self.writes, [])
        self.assertEqual(report.status, "blocked", report.summary)

    # -- objects a POST creates, and forms --------------------------------------------
    def test_created_objects_are_left_and_named(self):
        self.raw = True
        report = self.drive("POST", "/comment", json.dumps({"comment": "nice"}), ceiling=10)
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertEqual(len(self.comments), 1, "a restore would only add another comment")
        self.assertIn("NOT RESTORED: POST /comment created 1 object(s)", report.summary)
        self.assertIn("delete them by hand", report.summary)

    def test_an_edit_form_keeps_its_other_fields_and_is_restored(self):
        self.raw = True
        self.profile["name"] = "Ann Smith"      # changed since the capture: the form's value wins
        before = dict(self.profile)
        body = urlencode({"csrf": "old", "name": "Ann Lee", "email": "old@example.test", "bio": "old bio"})
        report = self.drive("POST", "/save", body, {**FORM, "Referer": "BASE/edit"}, ceiling=2)
        self.assertEqual(report.status, "confirmed", report.summary)
        planted = dict(parse_qsl(self.writes[0][1]))
        self.assertEqual((planted["csrf"], planted["name"], planted["email"]), ("t1", "Ann Smith", "ann@example.test"))
        self.assertIn("alert(", planted["bio"])
        self.assertEqual(self.profile, before)
        self.assertIn("overwritten and restored", report.summary)

    def test_a_new_entry_form_is_not_sent_again(self):
        report = self.drive("POST", "/comment", "comment=nice", {**FORM, "Referer": "BASE/talk"}, ceiling=2)
        self.assertEqual(len(self.comments), 1)
        self.assertIn("NOT RESTORED: POST /comment created 1 object(s)", report.summary)


class GatedClientCaseRefTests(unittest.TestCase):
    """`case_ref` makes a finding's write ceiling apply to a gated client's sends, and
    never admits one the gate refuses without it."""

    def sends(self, *, case_ref, mutating=True, in_run=True, count=3):
        config = {"active_enabled": True, "allow_mutating_replay": mutating}

        async def go(base):
            async with RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=20, gate_config=config) as run:
                gate = run.gate if in_run else SafetyGate(SafetyGateConfig(allowed_hosts=["127.0.0.1"], **config))
                out = []
                async with GatedAsyncClient(gate, "stored_xss", run_context=run if in_run else None) as client:
                    for _ in range(count):
                        try:
                            out.append((await client.request("PUT", base + "/x", content="{}",
                                                             case_ref=case_ref)).status_code)
                        except SafetyGateBlocked:
                            out.append("refused")
                    out.append((await client.request("GET", base + "/x", case_ref=case_ref)).status_code)
                return out
        global_throttle.configure(0)
        with LoopbackApp(lambda *_a: (200, {}, "ok")) as target:
            return asyncio.run(go(target.base))

    def test_the_ceiling_applies_with_a_case_ref_only(self):
        for in_run in (True, False):
            with self.subTest(in_run=in_run):
                self.assertEqual(self.sends(case_ref="f-1", in_run=in_run), [200, "refused", "refused", 200])
                self.assertEqual(self.sends(case_ref="", in_run=in_run), [200, 200, 200, 200])

    def test_a_case_ref_never_admits_a_refused_write(self):
        for in_run in (True, False):
            with self.subTest(in_run=in_run):
                self.assertEqual(self.sends(case_ref="f-1", mutating=False, in_run=in_run),
                                 ["refused", "refused", "refused", 200])


if __name__ == "__main__":
    unittest.main()
