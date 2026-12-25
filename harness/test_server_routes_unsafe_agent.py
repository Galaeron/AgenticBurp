"""The unsafe agent's server routes: admission, what a request may set, the
approver's actor, and one run driven start -> status -> approval answer ->
steer -> pause -> resume -> cancel.

Refusals: unsafe mode off, an acknowledgement not valid yet, another target
than the acknowledged one, no token; each refused run sends nothing to the
target. A body cannot name a host, scope, phase or actor (unknown keys are
refused) and its limits must be above zero (there is no upper bound). The
server's limits: the configured `unsafe_agent.limits`, changed at run time by
POST /settings for the next run (logged, copied into live runs), and a start
body's own limits over them. Negative controls: the same start with the
acknowledged target and valid limits is admitted; an approver that records no
answerer keeps its own name in the gate log.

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
    def setUp(self):
        # The acknowledged window starts tomorrow, dated per test (not at import,
        # which a run crossing midnight would turn into today).
        self.config = _config(start=1)
        super().setUp()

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

    def test_auto_starts_without_a_capture_and_the_agent_reaches_the_target(self):
        async def crawl_then_finish(system, user):
            self.model.calls += 1
            steps = [{"tool": "crawl", "args": {}},
                     {"tool": "start_agent", "args": {"name": "one", "task": "report"}},
                     {"tool": "wait_agents", "args": {"seconds": 10}}]
            main = "You are agent." in user
            data = steps.pop(self.main_turns) if main and self.main_turns < 3 else {"tool": "finish", "args": {}}
            self.main_turns += main
            return ModelReply(data=data, tokens=1)
        self.main_turns = 0
        self.model.complete = crawl_then_finish
        with auth_client(self.app) as client:
            r = client.post(PREFIX, json=self.start_body(exchanges=[], mode="auto"))
            self.assertEqual(r.status_code, 200, r.text)
            view = self.wait_for(client, r.json()["run_id"], lambda v: v["status"] != "running", "the end")
        self.assertEqual((view["status"], view["error"]), ("done", ""))
        self.assertIn("GET /", _Handler.hits)
        self.assertEqual([(a["agent"], a["status"]) for a in view["agents"]], [("one", "finished")])

    def test_no_token_is_401_before_any_admission(self):
        with auth_client(self.app, authorized=False) as client:
            self.assertEqual(client.post(PREFIX, json=self.start_body()).status_code, 401)
            self.assertEqual(client.get(f"{PREFIX}/x").status_code, 401)

    def test_a_body_cannot_set_host_scope_phase_or_bad_budgets(self):
        bad = [{"host": "evil.test"}, {"allowed_hosts": ["evil.test"]}, {"phase": "active"},
               {"actor": "someone"}, {"limits": {"max_turns": 2.5}},
               {"limits": {"max_sends": "100"}}, {"limits": {"max_sends": True}},
               {"limits": {"wrap_up_turns": 0}}, {"limits": {"max_tokens": 0}},
               {"limits": {"max_sends": -1}}, {"limits": {"wall_clock_seconds": -0.5}},
               {"mode": "swarm"},
               {"capture_run_id": "abc"},   # two capture sources
               {"exchanges": [dict(self.capture, url="http://other.test/x")]}]
        with auth_client(self.app) as client:
            for extra in bad:
                with self.subTest(extra=extra):
                    r = client.post(PREFIX, json=self.start_body(**extra))
                    self.assertEqual(r.status_code, 422, r.text)
        self.assertEqual(routes.runs_of(self.srv), {})
        self.assertEqual(_Handler.hits, [])

    def test_a_run_sets_its_own_limits_over_the_servers_with_no_upper_bound(self):
        defaults = Limits()
        self.assertEqual(routes.limits_of(self.srv, {}), defaults)
        lowered = routes.limits_of(self.srv, {"max_turns": 5, "recon_steps": 2})
        self.assertEqual((lowered.max_turns, lowered.recon_steps, lowered.max_sends),
                         (5, 2, defaults.max_sends))
        raised = routes.limits_of(self.srv, {"max_sends": 10**9, "wall_clock_seconds": 86400 * 30,
                                             "max_turns": 40.0})
        self.assertEqual((raised.max_sends, raised.wall_clock_seconds, raised.max_turns),
                         (10**9, 86400.0 * 30, 40))
        self.assertIsInstance(raised.max_turns, int)

    def test_a_cloud_model_is_refused(self):
        with auth_client(self.app) as client:
            r = client.post(PREFIX, json=self.start_body(model="gpt-oss:120b-cloud"))
        self.assertEqual(r.status_code, 403, r.text)
        self.assertIn("cloud model", r.json()["detail"])

    def test_the_route_follows_the_cloud_switch(self):
        from fastapi import HTTPException
        with self.assertRaises(HTTPException) as refused:  # control: the switch is off by default
            routes._model_name(self.srv, "gpt-oss:120b-cloud")
        self.assertEqual(refused.exception.status_code, 403)
        set_section(self.srv, "ollama", {"allow_cloud_models": True})
        self.assertEqual(routes._model_name(self.srv, "gpt-oss:120b-cloud"), "gpt-oss:120b-cloud")


    def test_the_supervisors_model_passes_the_same_check(self):
        named = {"enabled": True, "model": "gpt-oss:120b-cloud"}
        set_section(self.srv, "unsafe_agent", {"supervisor": named})
        with auth_client(self.app) as client:
            r = client.post(PREFIX, json=self.start_body())
        self.assertEqual(r.status_code, 403, r.text)
        self.assertIn("cloud model", r.json()["detail"])
        # Control: the same name while the supervisor is off refuses nothing.
        set_section(self.srv, "unsafe_agent", {"supervisor": {**named, "enabled": False}})
        self.assertEqual(routes._model_name(self.srv, "local-fake-model"), "local-fake-model")

    def test_the_view_carries_the_supervisors_reviews_live_and_after(self):
        live, done = {"reviews": [{"agent": "live"}]}, {"reviews": [{"agent": "done"}]}
        handle = mock.Mock(snapshot=lambda: {"agent_run_id": "a", "supervisor": live})
        run = routes.AgentRun(run_id="r1", target_url=self.base + "/", mode="single", model="m",
                              limits=Limits(), approver=approvals.QueueApprover(), steer=None, handle=handle)
        self.assertEqual(routes.view(run)["supervisor"], live)
        run.result = {"supervisor": done}
        self.assertEqual(routes.view(run)["supervisor"], done)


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
            self.assertEqual(pending[0]["summary"], "http_send POST /item?id=1")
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


class LimitDefaultsTests(unittest.TestCase):
    def test_the_defaults_are_todays_values_and_equal_the_dataclass(self):
        from harness import config_model
        configured = Limits.from_settings(config_model.build_config({}))
        self.assertEqual(configured, Limits())
        self.assertEqual((configured.max_turns, configured.max_tokens, configured.max_sends,
                          configured.wall_clock_seconds, configured.recon_steps),
                         (40, 400_000, 500, 1800.0, 12))

    def test_the_config_refuses_zero_and_negative_but_takes_any_large_value(self):
        from harness import config_model
        for bad in ({"max_sends": 0}, {"max_turns": -1}, {"wall_clock_seconds": 0.0},
                    {"wall_clock_seconds": float("nan")}, {"max_tokens": 1.5}, {"bogus": 1}):
            with self.subTest(bad=bad), self.assertRaises(config_model.ConfigError):
                config_model.build_config({"unsafe_agent": {"limits": bad}})
        big = config_model.build_config({"unsafe_agent": {"limits": {
            "max_sends": 10**12, "wall_clock_seconds": 10**9}}})
        limits = Limits.from_settings(big)
        self.assertEqual((limits.max_sends, limits.wall_clock_seconds), (10**12, 10**9))

    def test_a_run_mapping_is_laid_over_the_configured_limits(self):
        cfg = {"unsafe_agent": {"limits": {"max_sends": 77}}}
        self.assertEqual(Limits.from_settings(cfg, {"max_turns": 3}).max_sends, 77)
        self.assertEqual(Limits.from_settings(cfg, {"max_sends": 9}).max_sends, 9)
        for bad in ({"max_sends": 0}, {"recon_steps": -2}, {"nope": 1}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                Limits.from_settings(cfg, bad)


class ConfiguredLimitsTests(_Fixture):
    config = {**_config(), "unsafe_agent": {"limits": {"max_sends": 77, "max_turns": 9}}}

    def test_the_configured_limits_are_reported_and_used(self):
        with auth_client(self.app) as client:
            state = client.get("/settings").json()["unsafe_agent"]
        self.assertEqual(state["limits"]["max_sends"], 77)
        self.assertEqual(state["configured"], state["limits"])
        self.assertEqual(state["changes"], [])
        self.assertEqual((routes.limits_of(self.srv, {}).max_sends,
                          routes.limits_of(self.srv, {}).max_turns), (77, 9))


class SettingsLimitsTests(_Fixture):
    def test_post_settings_refuses_zero_negative_and_unknown_with_422(self):
        bad = [{"max_sends": 0}, {"max_turns": -3}, {"wall_clock_seconds": 0},
               {"max_tokens": 1.5}, {"max_sends": "10"}, {"wrap_up_turns": 1}, {"bogus": 1}]
        with auth_client(self.app) as client:
            for limits in bad:
                with self.subTest(limits=limits):
                    r = client.post("/settings", json={"unsafe_agent": {"limits": limits}})
                    self.assertEqual(r.status_code, 422, r.text)
            state = client.get("/settings").json()["unsafe_agent"]
        self.assertEqual(state["limits"], state["configured"])
        self.assertEqual(state["changes"], [])

    def test_post_settings_without_auth_is_refused(self):
        with auth_client(self.app, authorized=False) as client:
            r = client.post("/settings", json={"unsafe_agent": {"limits": {"max_sends": 5}}})
        self.assertEqual(r.status_code, 401)
        self.assertEqual(routes.limit_settings(self.srv).values, {})

    def test_a_change_is_logged_copied_into_the_live_run_and_used_by_the_next(self):
        big = 5_000_000   # no upper bound
        with auth_client(self.app) as client:
            first = client.post(PREFIX, json=self.start_body()).json()["run_id"]
            self.wait_for(client, first, lambda v: v["pending_approvals"] == 1, "the confirmation")
            with self.assertLogs("harness.server", "INFO") as logs:
                r = client.post("/settings", json={"unsafe_agent": {"limits": {
                    "max_sends": big, "wall_clock_seconds": 7200}}})
            self.assertEqual(r.status_code, 200, r.text)
            self.assertIn("changed by settings", "\n".join(logs.output))
            changed = r.json()["unsafe_agent"]
            self.assertEqual((changed["limits"]["max_sends"], changed["limits"]["wall_clock_seconds"]),
                             (big, 7200.0))
            self.assertEqual(changed["configured"]["max_sends"], 500)
            event = changed["changes"][-1]
            self.assertEqual((event["source"], event["limits"], event["previous"]),
                             ("settings", {"max_sends": big, "wall_clock_seconds": 7200.0},
                              {"max_sends": 500, "wall_clock_seconds": 1800.0}))
            live = client.get(f"{PREFIX}/{first}").json()
            self.assertEqual(live["limit_changes"], [event])
            self.assertEqual(live["limits"]["max_sends"], 20)   # a live run keeps its limits
            self.assertEqual(live["budgets"]["sends"][1], 20)
            self.assertEqual(client.get("/settings").json()["unsafe_agent"]["limits"]["max_sends"], big)
            # Setting the same value again changes nothing and logs nothing.
            client.post("/settings", json={"unsafe_agent": {"limits": {"max_sends": big}}})
            self.assertEqual(len(client.get("/settings").json()["unsafe_agent"]["changes"]), 1)
            client.post(f"{PREFIX}/{first}/cancel")
            self.wait_for(client, first, lambda v: v["status"] == "cancelled", "the cancel")
            second = client.post(PREFIX, json=self.start_body(limits={})).json()
            self.assertEqual((second["limits"]["max_sends"], second["limits"]["wall_clock_seconds"]),
                             (big, 7200.0))
            self.assertEqual(second["limit_changes"], [])
            own = routes.limits_of(self.srv, {"max_sends": 3})
            self.assertEqual((own.max_sends, own.wall_clock_seconds), (3, 7200.0))
            client.post(f"{PREFIX}/{second['run_id']}/cancel")
            self.wait_for(client, second["run_id"], lambda v: v["status"] == "cancelled", "the cancel")


class ContractTests(unittest.TestCase):
    def test_the_committed_openapi_document_is_current(self):
        committed = api_contract.CONTRACT_PATH.read_text(encoding="utf-8")
        self.assertEqual(api_contract.stale_reason(committed, api_contract.render(
            api_contract.build_openapi())), "")


if __name__ == "__main__":
    unittest.main()
