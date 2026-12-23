"""Mode `auto` of the unsafe agent: an agent that starts others, end to end.

A scripted model drives `run_unsafe_agent` against a loopback site. The agents share
the run's one gate: its send budget, its phase and the operator's answers hold for
every one of them. Refused: agents nested too deep or over the run's limit, a finish
while an agent still works, a message to one that ended. A sub-agent cannot take the
name of the harness or the operator. A paused run keeps its notes, coverage and steps.
"""
from __future__ import annotations

import asyncio
import json
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from harness import lead_proof
from harness.run_context import RunContext
from harness.unsafe_agent import operations
from harness.unsafe_agent.agents import MAX_DEPTH, AgentPool
from harness.unsafe_agent.loop import ModelReply
from harness.unsafe_agent.memory import Memory
from harness.unsafe_agent.run import run_unsafe_agent
from harness.test_unsafe_agent_gate import _config, _Handler

FINISH = {"tool": "finish", "args": {"summary": "done"}}


class _Model:
    """Answers each agent from its own script, keyed by the agent's name."""
    name = "local-fake-model"

    def __init__(self, **scripts):
        self.scripts = {k: list(v) for k, v in scripts.items()}
        self.prompts: dict[str, list[str]] = {}

    async def complete(self, system: str, user: str) -> ModelReply:
        agent = user.split("You are ", 1)[1].split(".", 1)[0]
        self.prompts.setdefault(agent, []).append(user)
        await asyncio.sleep(0)
        script = self.scripts.get(agent.replace("-", "_"), [])
        return ModelReply(data=json.loads(json.dumps(script.pop(0) if script else FINISH)), tokens=5)


def start(name: str, task: str = "look at /item") -> dict:
    return {"tool": "start_agent", "args": {"name": name, "task": task}}


def send(q: str, **args) -> dict:
    return {"tool": "http_send", "args": {"path": "/item", "query": {"q": q}, **args}}


WAIT = {"tool": "wait_agents", "args": {"seconds": 20}}
ACTIVE = {"tool": "advance_phase", "args": {}}


class AutoRunTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        _Handler.hits = []

    async def auto(self, model, **over):
        loaded = _config()
        rc = RunContext.create(allowed_hosts=["127.0.0.1"], config=loaded.data,
                               gate_config=loaded.data["validators"])
        rc.pacing_exempt = True   # loopback fixture: no pacing between its sends
        self.addAsyncCleanup(rc.aclose)
        if "resume" not in over:
            over.setdefault("limits", {"max_turns": 200, "wrap_up_turns": 0, "wrap_up_seconds": 0})
        return await run_unsafe_agent(loaded, target_url=self.base + "/", captured=[], model=model,
                                      run_context=rc, mode="auto", **over)

    def reasons(self, result, agent: str) -> str:
        return "\n".join(d["reason"] for d in result.decisions if d["agent"] == agent)

    async def test_agents_share_one_send_budget_and_report_back(self):
        sends = [send(w) for w in ("alpha", "beta", "gamma", "delta")]
        model = _Model(agent=[ACTIVE, start("one"), start("two"), WAIT, WAIT, FINISH], one=sends, two=sends)
        result = await self.auto(model, limits={"max_turns": 200, "wrap_up_turns": 0,
                                                "wrap_up_seconds": 0, "max_sends": 5})
        self.assertEqual((len(_Handler.hits), result.budgets["sends"]), (5, [5, 5]))
        self.assertIn("send budget spent", self.reasons(result, "one") + self.reasons(result, "two"))
        rows = {r["agent"]: r for r in result.agents[1:]}
        self.assertEqual({n: r["status"] for n, r in rows.items()}, {"one": "finished", "two": "finished"})
        self.assertIn("one finished: done", "\n".join(model.prompts["agent"]))
        self.assertEqual(result.stop_reason, "finished")

    async def test_a_sub_agents_write_needs_the_operators_answer(self):
        for approver, approved in ((None, False), (lambda tool, args: True, True)):
            with self.subTest(approved=approved):
                _Handler.hits = []
                model = _Model(agent=[ACTIVE, start("one"), WAIT, FINISH],
                               one=[send("x", method="DELETE")])
                result = await self.auto(model, approver=approver)
                reasons = self.reasons(result, "one")
                self.assertEqual("needs the operator's confirmation" in reasons, not approved)
                self.assertEqual([r["agent"] for r in result.tool_gate_log], ["one"])

    async def test_a_sub_agent_is_held_to_the_phase_and_the_target(self):
        model = _Model(agent=[start("one"), WAIT, FINISH],
                       one=[send("x"), {"tool": "http_send", "args": {"path": "//evil.test/"}},
                            {"tool": "crawl", "args": {"path": "http://evil.test/"}}])
        result = await self.auto(model)
        self.assertIn("in the recon phase", self.reasons(result, "one"))
        self.assertEqual(_Handler.hits, [])

    async def test_depth_and_early_finish_are_refused(self):
        model = _Model(agent=[start("one"), FINISH, WAIT, FINISH],
                       one=[start("two"), WAIT], two=[start("three")])
        result = await self.auto(model)
        self.assertIn("your agents still work: one", self.reasons(result, "agent"))
        self.assertIn(f"at most {MAX_DEPTH} levels deep", self.reasons(result, "two"))
        self.assertEqual([r["agent"] for r in result.agents[1:]], ["one", "two"])

    async def test_a_sub_agent_cannot_pass_as_the_harness(self):
        row = {"tool": "coverage", "args": {"endpoint": "GET /item", "class": "sqli",
                                            "outcome": "clean", "detail": "looked fine"}}
        model = _Model(agent=[start("harness"), start("Operator"), start("agent"), WAIT, WAIT, WAIT],
                       harness_2=[row])
        result = await self.auto(model)
        self.assertEqual({r["agent"] for r in result.agents[1:]}, {"harness-2", "operator-2", "agent-2"})
        self.assertEqual([c["by"] for c in result.notebook["coverage"]], ["harness-2"])

    async def test_a_paused_run_keeps_the_notebook_and_steps(self):
        note = {"tool": "note", "args": {"text": "the q parameter is reflected"}}
        with tempfile.TemporaryDirectory() as d:
            handle = operations.RunHandle()
            model = _Model(agent=[note, ACTIVE, start("one"), WAIT], one=[send("x")])
            answer = model.complete

            async def then_pause(system, user):
                if "You are one." in user and len(model.prompts.get("one", ())) == 1:
                    handle.request_pause()
                return await answer(system, user)
            model.complete = then_pause
            first = await self.auto(model, handle=handle, pause_dir=d)
            self.assertEqual(first.paused["cause"], operations.OPERATOR_PAUSED)
            state = operations.load_pause(Path(first.paused["state_file"]))
        again = _Model(agent=[FINISH])
        second = await self.auto(again, resume=state)
        self.assertEqual(second.notebook["notes"][0]["text"], "the q parameter is reflected")
        self.assertIn("start_agent", again.prompts["agent"][0])
        self.assertGreaterEqual(second.budgets["sends"][0], 1)      # the spent budget carried over
        self.assertIsNone(second.paused)

    async def test_a_cancelled_run_leaves_no_agent_working(self):
        started = asyncio.Event()

        class Stuck(_Model):
            async def complete(self, system, user):
                if "You are one." in user:
                    started.set()
                    await asyncio.sleep(60)
                return await super().complete(system, user)
        task = asyncio.ensure_future(self.auto(Stuck(agent=[start("one"), WAIT])))
        await asyncio.wait_for(started.wait(), 10)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await asyncio.wait_for(task, 10)
        others = [t for t in asyncio.all_tasks() if "AgentPool._run" in repr(t) and not t.done()]
        self.assertEqual(others, [])


class PoolTests(unittest.IsolatedAsyncioTestCase):
    async def test_the_run_limit_and_a_loop_that_cannot_be_built(self):
        def broken(*_args):
            raise OSError("no guide")
        pool = AgentPool(broken, max_agents=1)
        self.assertIn("refused", pool.start({"task": " "}, parent="agent", depth=0))
        pool.start({"task": "t", "name": "one"}, parent="agent", depth=0)
        self.assertIn("limit of 1 agents", pool.start({"task": "t"}, parent="agent", depth=0)["refused"])
        await pool.close()
        self.assertEqual(pool.agents["one"].status, "stopped")      # not "running" for ever
        self.assertIn("failed (OSError)", pool.take("agent")[0]["message"])
        self.assertIn("has ended", pool.message({"agent": "one", "message": "hi"}, sender="agent")["refused"])
        self.assertIn("no agent named", pool.message({"agent": "x", "message": "hi"}, sender="agent")["refused"])


class MemoryTests(unittest.TestCase):
    def test_the_steps_shown_stay_within_the_size_and_the_newest_stay(self):
        memory = Memory(chars=4000)
        for i in range(200):
            memory.record("http_send", {"path": f"/p{i}"}, {"status": 200, "body": "x" * 500})
        text = memory.render()
        self.assertLessEqual(len(text), 4200)
        self.assertIn("/p199", text)
        self.assertIn("earlier steps left out", text)
        self.assertNotIn('"/p0"', text)


class IdentityProofTests(unittest.TestCase):
    """A lead whose only change is who sent it: the control puts that back."""

    def _pair(self):
        doc = {"method": "GET", "url": "https://h/orders/7", "request_headers": {}, "request_body": ""}
        return lead_proof._request_of({**doc, "identity": "alice"}), lead_proof._request_of({**doc, "identity": "bob"})

    def test_the_control_restores_the_identity_alone(self):
        from harness import leads
        baseline, proof = self._pair()
        lead = leads.Lead.from_model({"vulnerability_class": "idor", "url": "https://h/orders/7",
                                      "parameter_location": "identity"})
        parts, why = lead_proof.mutated_parts(lead, baseline, proof)
        self.assertEqual((parts, why), ([("identity", "")], ""))
        control = lead_proof.control_request(baseline, proof, parts)
        self.assertEqual(control["identity"], "alice")
        self.assertEqual({**control, "identity": "bob"}, proof)
        baseline.pop("identity")        # captured without one: the control sends none
        self.assertNotIn("identity", lead_proof.control_request(baseline, proof, parts))


if __name__ == "__main__":
    unittest.main()
