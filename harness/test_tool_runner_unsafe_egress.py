"""Unsafe mode forces the tool egress proxy, at the tool_runner seam every caller uses.

Docker never runs: the proxy's docker steps (`subprocess.run`), the tool launch
(`run_process`) and the host process start (`subprocess.Popen`) are faked. Unsafe mode
is on when the (temporary) config.local.yaml turns the switch on, or inside an
unsafe-agent scope; each forced case has a control with unsafe mode off."""
from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import yaml

from harness import tool_runner as tr
from harness import tool_runner_sandbox as sb
from harness.testing_fixtures.process_state import keep_sandbox_settings
from harness.test_tool_runner_sandbox import _ALIAS, _FakeDocker, _result, _value
from harness.unsafe_agent.admission import Step
from harness.unsafe_agent.executor import Executor
from harness.unsafe_agent.operations import SANDBOX_UNAVAILABLE

_IMAGE = "harness/ffuf:2.1.0"


class _LocalConfig(unittest.TestCase):
    """A temporary config.local.yaml stands in for harness/config.local.yaml."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.local = self.tmp / "config.local.yaml"
        patcher = patch.object(sb, "_local_config_path", return_value=self.local)
        patcher.start()
        self.addCleanup(patcher.stop)
        keep_sandbox_settings(self)   # the settings this test found, restored at the end
        sb.configure(enabled=False, log_dir=self.tmp)   # the shipped setting: proxy off

    def unsafe(self, enabled=True, **extra):
        self.local.write_text(yaml.safe_dump({"unsafe_mode": {"enabled": enabled}, **extra}),
                              encoding="utf-8")

    def run_tool(self, docker: _FakeDocker, launched: list, egress=None, receipt=None):
        def fake_launch(cmd, **kw):
            launched.append(cmd)
            return _result(cmd)
        receipt = {} if receipt is None else receipt
        with patch.object(tr, "run_process", side_effect=fake_launch), \
                patch.object(sb.subprocess, "run", side_effect=docker), \
                patch.object(tr, "_force_remove", return_value=True):
            out = tr.run(_IMAGE, ["-u", f"http://{_ALIAS}:41234/FUZZ"], timeout=5,
                         egress=egress, receipt=receipt, category="content_discovery")
        return out, receipt


class SwitchDetectionTest(_LocalConfig):
    def test_no_local_config_is_not_forced(self):
        self.assertFalse(sb.unsafe_mode_forced())

    def test_switch_on_forces_even_with_an_expired_acknowledgement(self):
        self.unsafe(engagement_terms={"target": "t.example", "operator": "o",
                                      "start": "2020-01-01", "end": "2020-01-02"})
        self.assertTrue(sb.unsafe_mode_forced())

    def test_switch_off_or_absent_section_is_not_forced(self):
        self.unsafe(enabled=False)
        self.assertFalse(sb.unsafe_mode_forced())
        self.local.write_text(yaml.safe_dump({"server": {"port": 1}}), encoding="utf-8")
        self.assertFalse(sb.unsafe_mode_forced())

    def test_unparseable_local_config_fails_closed(self):
        self.local.write_text("unsafe_mode: [unclosed", encoding="utf-8")
        self.assertTrue(sb.unsafe_mode_forced())

    def test_scope_forces_without_the_file(self):
        with sb.unsafe_scope():
            self.assertTrue(sb.unsafe_mode_forced())
        self.assertFalse(sb.unsafe_mode_forced())


class ForcedProxyTest(_LocalConfig):
    def setUp(self):
        super().setUp()
        self.egress = tr.EgressPolicy(allowed_hosts=(_ALIAS,))

    def test_unsafe_on_with_setting_false_uses_the_proxy(self):
        self.unsafe()
        docker, launched = _FakeDocker(), []
        out, receipt = self.run_tool(docker, launched, egress=self.egress)
        self.assertEqual(out[0], 0)
        (cmd,) = launched
        self.assertTrue(_value(cmd, "--network")[0].startswith("harness_egress_"))
        self.assertNotIn("--add-host", cmd)
        self.assertTrue(receipt["egress_confinement"]["destinations_enforced"])
        self.assertIs(receipt["egress_proxy"]["forced_by_unsafe_mode"], True)
        self.assertIn("network create", [" ".join(s[1:3]) for s in docker.steps])

    def test_unsafe_on_proxy_setup_fails_tool_not_launched_named_reason(self):
        self.unsafe()
        docker, launched = _FakeDocker(fail_step="run -d"), []
        receipt: dict = {}
        with self.assertRaises(sb.EgressProxyUnavailable) as ctx:
            self.run_tool(docker, launched, egress=self.egress, receipt=receipt)
        self.assertEqual(launched, [])
        self.assertTrue(str(ctx.exception).startswith(sb.FORCED_PREFIX), str(ctx.exception))
        self.assertIn("egress proxy step failed", str(ctx.exception))
        self.assertEqual(receipt["outcome"], "egress_proxy_unavailable")
        self.assertTrue(receipt["egress_proxy_forced_by_unsafe_mode"])
        self.assertIn("network rm", [" ".join(s[1:3]) for s in docker.steps])

    def test_unsafe_on_run_without_egress_policy_is_refused(self):
        self.unsafe()
        docker, launched = _FakeDocker(), []
        with self.assertRaises(sb.EgressProxyUnavailable) as ctx:
            self.run_tool(docker, launched, egress=None)
        self.assertEqual((launched, docker.steps), ([], []))
        self.assertIn("no egress policy", str(ctx.exception))

    def test_broker_path_is_forced_too(self):
        self.unsafe()
        docker, launched = _FakeDocker(), []
        broker = tr.ToolBroker(image=_IMAGE, timeout=5, egress=self.egress,
                               category="content_discovery")
        receipt: dict = {}
        with patch.object(tr, "run_process", side_effect=lambda cmd, **kw: (launched.append(cmd),
                                                                           _result(cmd))[1]), \
                patch.object(sb.subprocess, "run", side_effect=docker), \
                patch.object(tr, "_force_remove", return_value=True):
            broker.run(["-u", f"http://{_ALIAS}:41234/FUZZ"], receipt=receipt)
        self.assertTrue(receipt["egress_proxy"]["forced_by_unsafe_mode"])

    # -- controls: unsafe mode off keeps today's behaviour both ways --

    def test_control_unsafe_off_setting_false_is_todays_launch(self):
        self.unsafe(enabled=False)
        docker, launched = _FakeDocker(), []
        _, receipt = self.run_tool(docker, launched, egress=self.egress)
        (cmd,) = launched
        self.assertEqual(_value(cmd, "--network"), ["bridge"])
        self.assertNotIn("egress_proxy", receipt)
        self.assertEqual(docker.steps, [])
        # and a run without a policy still launches
        launched.clear()
        self.run_tool(docker, launched, egress=None)
        self.assertEqual(len(launched), 1)

    def test_control_unsafe_off_setting_true_failure_is_not_marked_forced(self):
        sb.configure(enabled=True, log_dir=self.tmp)
        docker, launched = _FakeDocker(fail_step="run -d"), []
        receipt: dict = {}
        with self.assertRaises(sb.EgressProxyUnavailable) as ctx:
            self.run_tool(docker, launched, egress=self.egress, receipt=receipt)
        self.assertFalse(str(ctx.exception).startswith(sb.FORCED_PREFIX))
        self.assertFalse(receipt["egress_proxy_forced_by_unsafe_mode"])
        self.assertEqual(launched, [])

    def test_network_none_stays_unproxied_in_unsafe_mode(self):
        self.unsafe()
        docker, launched = _FakeDocker(), []
        self.run_tool(docker, launched, egress=tr.EgressPolicy(network="none"))
        self.assertEqual(docker.steps, [])
        self.assertEqual(_value(launched[0], "--network"), ["none"])


class _PopenStarted(Exception):
    pass


class HostBinaryTest(_LocalConfig):
    """sqlmap's validator runs the host `sqlmap` through run_process when it has no
    container image or Docker is unavailable: that path is refused in unsafe mode."""

    def start(self, argv):
        with patch.object(tr.subprocess, "Popen", side_effect=_PopenStarted):
            tr.run_process(argv, timeout=5, category="sql_injection", phase="exploitation")

    def test_host_program_is_refused_in_unsafe_mode(self):
        self.unsafe()
        with self.assertRaises(sb.HostToolRefused) as ctx:
            self.start(["sqlmap", "-u", "http://127.0.0.1:1/?id=1", "--batch"])
        self.assertIn("no tool runs as a host process", str(ctx.exception))
        self.assertIsInstance(ctx.exception, sb.EgressProxyUnavailable)   # pauses an agent run

    def test_docker_run_off_the_proxy_network_is_refused_in_unsafe_mode(self):
        self.unsafe()
        with self.assertRaises(sb.HostToolRefused):
            self.start([tr.DOCKER, "run", "--rm", "--network", "bridge", _IMAGE])
        for network in ("none", "harness_egress_abc123"):
            with self.assertRaises(_PopenStarted):
                self.start([tr.DOCKER, "run", "--rm", "--network", network, _IMAGE])

    def test_control_host_program_runs_when_unsafe_off(self):
        with self.assertRaises(_PopenStarted):
            self.start(["sqlmap", "-u", "http://127.0.0.1:1/?id=1", "--batch"])


class AgentPauseTest(_LocalConfig):
    """lead proofs run in an unsafe scope: a refused tool pauses the run even though the
    validator turned the exception into its own error result (as sqlmap's does)."""

    def executor(self, prove_tool):
        ns = SimpleNamespace(leads=["lead-a", "lead-b"], proof_send=None, paused=None,
                             approve_proof_sends=None, proof_step=lambda lead: Step(),
                             tool_gate=SimpleNamespace(approver=None),
                             traffic=SimpleNamespace(fetch_blob=None, add=lambda exchange: None))
        ns.pause = lambda cause, detail="": Executor.pause(ns, cause, detail)
        calls = []

        async def prove(lead, **kw):
            calls.append(lead)
            try:   # what a validator does with a tool failure
                await tr.call_cancellable(prove_tool)
            except Exception as exc:  # noqa: BLE001 - the validator boundary under test
                return f"{lead}: error ({exc})"
            return f"{lead}: proved"
        return ns, prove, calls

    def _prove_all(self, ns, prove):
        with patch("harness.lead_proof.prove", side_effect=prove):
            return asyncio.run(Executor.prove_all(ns))

    def test_sandbox_refusal_during_proofs_pauses_and_proves_nothing(self):
        docker = _FakeDocker(fail_step="run -d")

        def tool(cancel=None):
            with patch.object(sb.subprocess, "run", side_effect=docker), \
                    patch.object(tr, "run_process", side_effect=AssertionError("launched")):
                tr.run(_IMAGE, ["-u", f"http://{_ALIAS}:1/"],
                       egress=tr.EgressPolicy(allowed_hosts=(_ALIAS,)), cancel=cancel)
        ns, prove, calls = self.executor(tool)
        proven = self._prove_all(ns, prove)
        self.assertEqual(ns.paused.cause, SANDBOX_UNAVAILABLE)
        self.assertTrue(ns.paused.detail.startswith(sb.FORCED_PREFIX), ns.paused.detail)
        self.assertEqual(proven, ["lead-a", "lead-b"])   # left as unproved leads
        self.assertEqual(calls, ["lead-a"])               # no further proof attempted

    def test_host_binary_in_a_proof_pauses(self):
        def tool(cancel=None):
            with patch.object(tr.subprocess, "Popen", side_effect=AssertionError("started")):
                tr.run_process(["sqlmap", "--batch"], timeout=5, cancel=cancel)
        ns, prove, _ = self.executor(tool)
        self._prove_all(ns, prove)
        self.assertEqual(ns.paused.cause, SANDBOX_UNAVAILABLE)

    def test_control_a_clean_proof_does_not_pause(self):
        ns, prove, calls = self.executor(lambda cancel=None: None)
        proven = self._prove_all(ns, prove)
        self.assertIsNone(ns.paused)
        self.assertEqual(proven, ["lead-a: proved", "lead-b: proved"])
        self.assertEqual(ns.leads, proven)


if __name__ == "__main__":
    unittest.main()
