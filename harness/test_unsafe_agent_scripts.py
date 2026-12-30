"""Scripts an agent writes (P49): run as bash is, on practice targets only, and proving nothing by what they print."""
import json
import unittest
from pathlib import Path
from unittest import mock

from harness import planted_secrets
from harness.config_model import build_config
from harness.run_context import RunContext
from harness.target_request_policy import TargetRequestPolicy
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.unsafe_agent import loop, precondition, shell, toolbox, tools_script
from harness.unsafe_agent.executor import TOOLS, Executor
from harness.unsafe_agent.gates import ACTIVE, Budgets, Limits, PhaseGate, ToolGate
from harness.unsafe_agent.traffic import TrafficLog, stored_doc

setUpModule, tearDownModule = module_temp_store()


class _Launcher:
    def __init__(self, printed="out", code=0):
        self.printed, self.code, self.calls = printed, code, []

    def __call__(self, argv, **kw):
        self.calls.append((list(argv), kw))
        return shell.Launch(self.code, self.printed, "", [{"method": "GET", "decision": "allowed", "reason": "in_scope"}])


class _Case(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.value = "HPS" + "ab" * 16
        self.app = LoopbackApp(self._answer)
        self.app.__enter__()
        self.addCleanup(self.app.__exit__, None, None, None)

    def _answer(self, method, path, headers, body):
        if path.startswith("/public"):
            return 200, {}, self.value
        return 200, {}, self.value if ".." in path else "ordinary"

    def executor(self, launcher, *, practice=True, on=True, tools=True, approver=None, rules=None):
        config = build_config({"unsafe_agent": {"scripts": on}, "validators": {"active_enabled": True},
                               "engagement": {"practice_targets": ["127.0.0.1"] if practice else []}})
        run = RunContext.create(allowed_hosts=["127.0.0.1"], config=config.data, max_requests=50,
                                gate_config=config.typed.validators)
        run.planted = planted_secrets.Watch([planted_secrets.Planted("ps-1", self.value, "127.0.0.1", "file", "/f", "path_traversal")])
        target = precondition.PinnedTarget.from_url(self.app.base)
        traffic = TrafficLog()
        self.ref = traffic.add(stored_doc(method="GET", url=self.app.base + "/read?f=a", response_status=200,
                                          response_body="ordinary", source="captured"))
        shell_tools = shell.AgentShell(target=target, run_id=run.run_id, audit=lambda e: None, launcher=launcher,
                                       check=lambda: "", policy=TargetRequestPolicy()) if tools else None
        ex = Executor(target=target, transport=run.target_transport(), traffic=traffic, budgets=Budgets(limits=Limits()),
                      phase_gate=PhaseGate(active_enabled=True), tool_gate=ToolGate(known=TOOLS, approver=approver),
                      shell=shell_tools, run_context=run, run_id=run.run_id)
        ex.phase.phase = ACTIVE
        ex.scripts = tools_script.of(config, ex)
        return ex


class WhereItRunsTests(_Case):
    async def test_off_elsewhere_or_without_the_shell_there_is_no_tool(self):
        for kw in ({"on": False}, {"practice": False}, {"tools": False}):
            launcher = _Launcher()
            ex = self.executor(launcher, **kw)
            self.assertIsNone(ex.scripts, kw)
            result = (await ex.execute("script", {"code": "print(1)"})).result
            self.assertIn("no scripts", result["refused"])
            self.assertEqual((launcher.calls, self.app.sent), ([], []))
        self.assertFalse(getattr(build_config({}).typed.unsafe_agent, "scripts"))

    def test_the_prompt_names_it_only_when_it_is_there(self):
        self.assertNotIn("- script ", toolbox.help_text(pool=True))
        self.assertIn("- script ", toolbox.help_text(pool=False, script=True))
        self.assertIn("script=ex.scripts is not None", Path(loop.__file__).read_text(encoding="utf-8"))

    async def test_the_practice_target_is_asked_before_every_script(self):
        launcher = _Launcher()
        ex = self.executor(launcher)
        ex.run_context.config["engagement"]["practice_targets"] = []
        self.assertIn("refused", (await ex.execute("script", {"code": "print(1)"})).result)
        self.assertEqual(launcher.calls, [])

    async def test_it_is_the_bash_command_every_gate_reads(self):
        launcher, asked = _Launcher(), []
        ex = self.executor(launcher)
        real = ex.tool_gate.decide

        async def decide(tool, args, **kw):
            asked.append((tool, args))
            return await real(tool, args, **kw)
        code = "import os\nprint('x' * 5000)\n" + "# line\n" * 1500      # longer than a bash command may be
        with mock.patch.object(ex.tool_gate, "decide", decide):
            await ex.execute("script", {"code": code})
        self.assertEqual(asked[0][0], "bash")
        self.assertIn(code, asked[0][1]["command"])
        argv, kw = launcher.calls[0]
        self.assertEqual((argv[:2], kw["allow_writes"], kw["image"]), (["bash", "-c"], False, shell.AGENT_IMAGE))
        with mock.patch.object(ex.tool_gate, "decide", mock.AsyncMock(return_value="refused: the operator said no")):
            result = (await ex.execute("script", {"code": code, "writes": True})).result
        self.assertEqual(result, {"refused": "refused: the operator said no"})
        self.assertEqual(len(launcher.calls), 1)

    async def test_an_old_image_without_python_is_named(self):
        ex = self.executor(_Launcher("", code=127))
        self.assertIn("build it again", (await ex.execute("script", {"code": "print(1)"})).result["problem"])
        self.assertNotIn("problem", (await ex.execute("script", {"code": "x", "language": "sh"})).result)

    async def test_a_code_it_cannot_take(self):
        ex = self.executor(_Launcher())
        for args in ({}, {"code": " "}, {"code": "x" * 40_001}, {"code": "x", "language": "perl"}, {"code": "a\x00b"}):
            self.assertIn("refused", (await ex.execute("script", args)).result, str(args)[:40])


class WhatItProvesTests(_Case):
    async def _script(self, printed, **args):
        ex = self.executor(_Launcher(printed))
        outcome = await ex.execute("script", {"code": "print('hello')", **args})
        return ex, outcome.result

    async def test_what_it_prints_proves_nothing(self):
        ex, result = await self._script(f"exploited! {self.value} confirmed root", base_ref="")
        self.assertEqual((result["harness_decided"], ex.leads), ([], []))
        self.assertIn("proves nothing", result["note"])
        self.assertEqual(self.app.sent, [])

    async def test_a_planted_secret_the_harness_reads_itself_is_proof_and_all_is_kept(self):
        printed = 'exploited\nREPLAY {"path": "/read", "query": {"f": "../f"}}\nREPLAY no json\nREPLAY [1]'
        ex = self.executor(_Launcher(printed))
        result = (await ex.execute("script", {"code": "print('hello')", "base_ref": self.ref})).result
        self.assertEqual([(d["proven"], d["why"]) for d in result["harness_decided"]], [(True, "")])
        self.assertEqual([lead.vulnerability_class for lead in ex.leads if lead.proven], ["path_traversal"])
        kept = ex.scripts.kept[0]
        self.assertEqual((kept["code"], len(kept["replays"]), kept["sends"]), ("print('hello')", 1, 1))
        self.assertGreater(len(self.app.sent), 3)       # the replay, the controls and the repeat
        json.dumps(kept)

    async def test_a_public_page_or_no_control_proves_nothing(self):
        for printed, base, why in (('REPLAY {"path": "/public"}', True, "an ordinary page shows it"),
                                   ('REPLAY {"path": "/read", "query": {"f": "../f"}}', False, "no control")):
            ex = self.executor(_Launcher(printed))
            result = (await ex.execute("script", {"code": "x", **({"base_ref": self.ref} if base else {})})).result
            self.assertEqual([d["proven"] for d in result["harness_decided"]], [False])
            self.assertIn(why, result["harness_decided"][0]["why"])
            self.assertFalse([lead for lead in ex.leads if lead.proven])

    async def test_a_replay_elsewhere_or_a_write_goes_through_the_gate(self):
        ex, result = await self._script('REPLAY {"path": "http://example.org/x"}\nREPLAY {"method": "DELETE", "path": "/read"}')
        self.assertTrue(all(r["refused"] for r in result["replays"]), result["replays"])
        self.assertEqual(self.app.sent, [])


if __name__ == "__main__":
    unittest.main()
