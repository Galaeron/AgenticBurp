"""The unsafe agent's server routes: admission, what a request may set, the
approver's actor, and one run driven start -> status -> approval answer ->
steer -> pause -> resume -> cancel.

Refusals: unsafe mode off, an acknowledgement not valid yet, another target
than the acknowledged one, no token; each refused run sends nothing to the
target. A body cannot name a host, scope, phase or actor (unknown keys are
refused) and its limits cannot pass the agent's caps. Negative controls: the
same start with the acknowledged target and valid limits is admitted; an
approver that records no answerer keeps its own name in the gate log.

Fakes and loopback only: a scripted fake model, an owned 127.0.0.1 target, a
temporary store and output folder; nothing leaves the process's host.
"""
from __future__ import annotations

import asyncio
import datetime as _dt
import json
import shutil
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from harness import api_contract
from harness import server_routes_unsafe_agent as routes
from harness.testing_fixtures.fake_store import temp_store
from harness.testing_fixtures.server_app import auth_client, make_app, server_of, set_section
from harness.unsafe_agent import approvals
from harness.unsafe_agent.executor import TOOLS
from harness.unsafe_agent.gates import Limits, ToolGate
from harness.unsafe_agent.loop import ModelReply
from harness.unsafe_agent.traffic import TrafficLog, stored_doc

PREFIX = routes.PREFIX


class _Handler(BaseHTTPRequestHandler):
    hits: list[str] = []

    def _answer(self):
        type(self).hits.append(f"{self.command} {self.path}")
        data = b"<p>item</p>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = _answer  # noqa: N815 - http.server's names

    def log_message(self, *args):
        pass


def _day(offset: int) -> str:
    return (_dt.datetime.now(_dt.timezone.utc).date() + _dt.timedelta(days=offset)).isoformat()


def _config(*, enabled=True, start=-1, target="127.0.0.1") -> dict:
    cfg: dict = {"validators": {"active_enabled": True}}
    if enabled:
        cfg["unsafe_mode"] = {"enabled": True}
        cfg["engagement_terms"] = {"target": target, "operator": "Synthetic Operator",
                                   "start": _day(start), "end": _day(30)}
    return cfg


class ScriptedModel:
    """Replays the capture, enters the active phase, asks to POST (a
    confirmation), then waits between turns on the test's go-ahead."""
    name = "local-fake-model"

    def __init__(self, ref: str):
        self.ref = ref
        self.calls = 0
        self.prompts: list[str] = []
        self.go = threading.Event()

    async def complete(self, system: str, user: str) -> ModelReply:
        self.calls += 1
        self.prompts.append(user)
        script = [{"tool": "http_send", "args": {"base_ref": self.ref}},
                  {"tool": "advance_phase", "args": {}},
                  {"tool": "http_send", "args": {"base_ref": self.ref, "method": "POST"}}]
        if self.calls <= len(script):
            return ModelReply(data=script[self.calls - 1], tokens=10)
        while not self.go.is_set():
            await asyncio.sleep(0.02)
        self.go.clear()
        return ModelReply(data={"tool": "search_traffic", "args": {"pattern": f"p{self.calls}"}},
                          tokens=10)

    def saw_note(self, text: str) -> bool:
        return any(text in p for p in self.prompts)


class _Fixture(unittest.TestCase):
    config: dict = _config()

    @classmethod
    def setUpClass(cls):
        cls.site = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=cls.site.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.site.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.site.shutdown()
        cls.site.server_close()

    def setUp(self):
        _Handler.hits = []
        temp_store(self)
        out = tempfile.mkdtemp(prefix="unsafe_route_")
        self.addCleanup(shutil.rmtree, out, True)
        self.out = Path(out)
        self.app = make_app(self.config)
        self.srv = server_of(self.app)
        set_section(self.srv, "runs", {"output_dir": out})
        self.capture = {"method": "GET", "url": self.base + "/item?id=1", "response_status": 200,
                        "response_body": "<p>item</p>"}
        self.model = ScriptedModel(TrafficLog().add(stored_doc(source="captured", **self.capture)))
        patcher = mock.patch.object(routes, "model_for", lambda srv, name: self.model)
        patcher.start()
        self.addCleanup(patcher.stop)

    def start_body(self, **over) -> dict:
        body = {"target_url": self.base + "/", "exchanges": [self.capture],
                "model": "local-fake-model", "limits": {"max_sends": 20}}
        body.update(over)
        return body

    def wait_for(self, client, run_id: str, check, what: str, timeout: float = 20.0) -> dict:
        deadline = time.monotonic() + timeout
        view: dict = {}
        while time.monotonic() < deadline:
            view = client.get(f"{PREFIX}/{run_id}").json()
            if check(view):
                return view
            time.sleep(0.05)
        self.fail(f"timed out waiting for {what}: {view}")


class AdmissionTests(_Fixture):
    config = _config(enabled=False)

    def test_unsafe_mode_off_refuses_start_and_sends_nothing(self):
        with auth_client(self.app) as client:
            r = client.post(PREFIX, json=self.start_body())
        self.assertEqual(r.status_code, 403, r.text)
        self.assertIn("unsafe mode is off", r.json()["detail"])
        self.assertEqual(_Handler.hits, [])
        self.assertEqual(routes.runs_of(self.srv), {})

    def test_every_run_route_is_refused_when_unsafe_mode_is_off(self):
        run = routes.AgentRun(run_id="r1", target_url=self.base + "/", mode="single",
                              model="m", limits=Limits(), approver=approvals.QueueApprover(),
                              steer=None, handle=None, status="done")
        routes.runs_of(self.srv)["r1"] = run
        calls = [("get", f"{PREFIX}/r1", None), ("get", f"{PREFIX}/r1/approvals", None),
                 ("post", f"{PREFIX}/r1/approvals/1", {"approved": True}),
                 ("post", f"{PREFIX}/r1/steer", {"note": "x"}), ("post", f"{PREFIX}/r1/pause", None),
                 ("post", f"{PREFIX}/r1/resume", None), ("post", f"{PREFIX}/r1/cancel", None)]
        with auth_client(self.app) as client:
            for method, path, body in calls:
                with self.subTest(path=path, method=method):
                    r = getattr(client, method)(path, **({"json": body} if body else {}))
                    self.assertEqual(r.status_code, 403, r.text)
                    self.assertIn("unsafe mode is off", r.json()["detail"])


class AcknowledgementTests(_Fixture):
    config = _config(start=1)   # the acknowledged window starts tomorrow

    def test_acknowledgement_not_valid_now_refuses(self):
        with auth_client(self.app) as client:
            r = client.post(PREFIX, json=self.start_body())
        self.assertEqual(r.status_code, 403, r.text)
        self.assertIn("not yet valid", r.json()["detail"])
        self.assertEqual(_Handler.hits, [])


class StartInputTests(_Fixture):
    def test_another_target_than_the_acknowledged_is_refused(self):
        port = self.site.server_address[1]
        with auth_client(self.app) as client:
            r = client.post(PREFIX, json=self.start_body(target_url=f"http://localhost:{port}/"))
        self.assertEqual(r.status_code, 403, r.text)
        self.assertIn("not the acknowledged target", r.json()["detail"])
        self.assertEqual(_Handler.hits, [])

    def test_no_token_is_401_before_any_admission(self):
        with auth_client(self.app, authorized=False) as client:
            self.assertEqual(client.post(PREFIX, json=self.start_body()).status_code, 401)
            self.assertEqual(client.get(f"{PREFIX}/x").status_code, 401)

    def test_a_body_cannot_set_host_scope_phase_or_budgets_past_the_caps(self):
        bad = [{"host": "evil.test"}, {"allowed_hosts": ["evil.test"]}, {"phase": "active"},
               {"actor": "someone"}, {"limits": {"max_sends": Limits().max_sends + 1}},
               {"limits": {"max_turns": Limits().max_turns + 1}},
               {"limits": {"wall_clock_seconds": Limits().wall_clock_seconds * 2}},
               {"limits": {"wrap_up_turns": 0}}, {"limits": {"max_tokens": 0}},
               {"limits": {"max_sends": -1}}, {"mode": "swarm"},
               {"capture_run_id": "abc"},   # two capture sources
               {"exchanges": []},           # no capture source
               {"exchanges": [dict(self.capture, url="http://other.test/x")]}]
        with auth_client(self.app) as client:
            for extra in bad:
                with self.subTest(extra=extra):
                    r = client.post(PREFIX, json=self.start_body(**extra))
                    self.assertEqual(r.status_code, 422, r.text)
        self.assertEqual(routes.runs_of(self.srv), {})
        self.assertEqual(_Handler.hits, [])

    def test_limits_at_or_below_the_caps_are_kept(self):
        caps = Limits()
        self.assertEqual(routes.limits_of({"max_sends": caps.max_sends}), caps)
        lowered = routes.limits_of({"max_turns": 5, "recon_steps": 2})
        self.assertEqual((lowered.max_turns, lowered.recon_steps, lowered.max_sends),
                         (5, 2, caps.max_sends))

    def test_a_cloud_model_is_refused(self):
        with auth_client(self.app) as client:
            r = client.post(PREFIX, json=self.start_body(model="gpt-oss:120b-cloud"))
        self.assertEqual(r.status_code, 403, r.text)
        self.assertIn("cloud model", r.json()["detail"])


class ActorTests(unittest.TestCase):
    def test_the_answering_actor_is_logged_not_the_approvers_default(self):
        async def scenario(approver):
            gate = ToolGate(known=TOOLS, approver=approver)
            ask = asyncio.ensure_future(gate.decide("http_send", {"method": "POST"}, agent="a"))
            while not approver.pending():
                await asyncio.sleep(0)
            approver.answer(approver.pending()[0]["request_id"], True, actor="api:caller")
            return await ask, gate.log[-1]["actor"]
        self.assertEqual(asyncio.run(scenario(approvals.QueueApprover())), ("", "api:caller"))

    def test_negative_control_an_approver_without_answerers_keeps_its_name(self):
        class Plain:
            actor = "operator:plain"

            async def ask(self, request):
                return True
        gate = ToolGate(known=TOOLS, approver=Plain())
        self.assertEqual(asyncio.run(gate.decide("http_send", {"method": "POST"}, agent="a")), "")
        self.assertEqual(gate.log[-1]["actor"], "operator:plain")


class FlowTests(_Fixture):
    def test_start_status_answer_steer_pause_resume_cancel(self):
        token = self.srv._mutation_token()
        with auth_client(self.app) as client:
            r = client.post(PREFIX, json=self.start_body())
            self.assertEqual(r.status_code, 200, r.text)
            run_id = r.json()["run_id"]
            view = self.wait_for(client, run_id, lambda v: v["pending_approvals"] == 1,
                                 "the POST confirmation")
            self.assertEqual((view["status"], view["phase"], view["unsafe_mode"]),
                             ("running", "active", True))
            self.assertEqual(view["budgets"]["sends"][1], 20)
            self.assertEqual(_Handler.hits, ["GET /item?id=1"])
            pending = client.get(f"{PREFIX}/{run_id}/approvals").json()["pending"]
            self.assertEqual(pending[0]["summary"], "http_send POST /item")
            self.assertEqual(client.post(f"{PREFIX}/{run_id}/approvals/{pending[0]['request_id']}",
                                         json={"approved": True, "actor": "mallory"}).status_code, 422)
            r = client.post(f"{PREFIX}/{run_id}/approvals/{pending[0]['request_id']}",
                            json={"approved": True})
            self.assertEqual(r.status_code, 200, r.text)
            actor = r.json()["actor"]
            self.assertIn(routes.actor_of(self.srv, f"Bearer {token}"), actor)
            self.assertNotIn("mallory", actor)
            self.assertEqual(client.post(f"{PREFIX}/{run_id}/approvals/{pending[0]['request_id']}",
                                         json={"approved": True}).status_code, 404)
            self.wait_for(client, run_id, lambda v: self.model.calls >= 4, "the fourth turn")
            r = client.post(f"{PREFIX}/{run_id}/steer", json={"note": "look at the id parameter"})
            self.assertEqual(r.json()["pending_notes"], 1)
            self.model.go.set()
            self.wait_for(client, run_id, lambda v: self.model.calls >= 5, "the fifth turn")
            self.assertTrue(self.model.saw_note("look at the id parameter"))
            r = client.post(f"{PREFIX}/{run_id}/pause")
            self.assertEqual(r.status_code, 200, r.text)
            self.model.go.set()
            view = self.wait_for(client, run_id, lambda v: v["status"] == "paused", "the pause")
            self.assertEqual(view["pause"]["cause"], "operator_paused")
            self.assertTrue(Path(view["pause_file"]).is_file())
            run = routes.runs_of(self.srv)[run_id]
            answered = [e for e in run.result["tool_gate"] if e["answer"] == "yes"]
            self.assertEqual([e["actor"] for e in answered], [actor])
            calls = self.model.calls
            r = client.post(f"{PREFIX}/{run_id}/resume", json={})
            self.assertEqual(r.status_code, 200, r.text)
            view = self.wait_for(client, run_id, lambda v: self.model.calls > calls, "the resumed turn")
            self.assertEqual(view["status"], "running")
            self.assertEqual(view["budgets"]["sends"][1], 20)   # the saved limits
            hits = list(_Handler.hits)
            r = client.post(f"{PREFIX}/{run_id}/cancel")
            self.assertEqual(r.status_code, 200, r.text)
            view = self.wait_for(client, run_id, lambda v: v["status"] == "cancelled", "the cancel")
            self.assertEqual(len(view["agent_run_ids"]), 2)
            self.assertEqual(_Handler.hits, hits)
            self.assertEqual(client.post(f"{PREFIX}/{run_id}/steer", json={"note": "x"}).status_code, 409)
        index = (self.out / "unsafe_runs.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertTrue(any(json.loads(line)["kind"] == "unsafe_agent" for line in index))

    def test_a_live_run_is_cancelled_when_its_admission_lapses(self):
        with auth_client(self.app) as client:
            run_id = client.post(PREFIX, json=self.start_body()).json()["run_id"]
            self.wait_for(client, run_id, lambda v: v["pending_approvals"] == 1, "the confirmation")
            with mock.patch.object(routes, "_refusal", lambda srv, url: "refused: lapsed"):
                r = client.get(f"{PREFIX}/{run_id}")
            self.assertEqual((r.status_code, r.json()["detail"]), (403, "refused: lapsed"))
            self.wait_for(client, run_id, lambda v: v["status"] == "cancelled", "the cancel")

    def test_a_second_run_waits_for_the_first(self):
        with auth_client(self.app) as client:
            first = client.post(PREFIX, json=self.start_body()).json()["run_id"]
            self.assertEqual(client.post(PREFIX, json=self.start_body()).status_code, 409)
            client.post(f"{PREFIX}/{first}/cancel")
            self.wait_for(client, first, lambda v: v["status"] == "cancelled", "the cancel")


class ContractTests(unittest.TestCase):
    def test_the_committed_openapi_document_is_current(self):
        committed = api_contract.CONTRACT_PATH.read_text(encoding="utf-8")
        self.assertEqual(api_contract.stale_reason(committed, api_contract.render(
            api_contract.build_openapi())), "")


if __name__ == "__main__":
    unittest.main()
