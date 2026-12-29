"""The unsafe agent's bash and browser tools (unsafe_agent.shell), with fakes for the
container and the proxy, and the egress proxy's agent-shell mode driven in-process.

No Docker is needed. LiveAgentShellTest runs the real sandbox and is skipped unless
HARNESS_LIVE_AGENT_SHELL=1 (the owner runs it after building the images and the
live egress proof)."""
from __future__ import annotations

import asyncio
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness import config_model, egress_proxy as ep, tool_runner, tool_runner_sandbox as sb
from harness.target_request_policy import TargetRequestPolicy
from harness.testing_fixtures.process_state import sandbox_log_dir
from harness.unsafe_agent import approvals, precondition, shell
from harness.unsafe_agent.executor import TOOLS, Executor, StepContext
from harness.unsafe_agent.gates import ACTIVE, Budgets, Limits, PhaseGate, ToolGate
from harness.unsafe_agent.traffic import TrafficLog, stored_doc

TARGET = "http://shop.test:8080/"


# -- fakes -------------------------------------------------------------------

class FakeLauncher:
    """Stands in for launch_in_sandbox: records each call and answers with the
    proxy decisions a real run would have logged."""

    def __init__(self, *, allowed=("GET",), refused=(), stdout="out", stderr="",
                 raises: Exception | None = None):
        self.calls: list[dict] = []
        self.allowed, self.refused = list(allowed), list(refused)
        self.stdout, self.stderr, self.raises = stdout, stderr, raises

    def __call__(self, argv, **kw):
        self.calls.append({"argv": list(argv), **kw})
        if self.raises is not None:
            raise self.raises
        decisions = [{"method": m, "decision": "allowed", "reason": "in_scope"}
                     for m in self.allowed][: kw["max_requests"]]
        decisions += [{"method": m, "decision": "refused", "reason": r}
                      for m, r in self.refused]
        return shell.Launch(0, self.stdout, self.stderr, decisions)


def _shell(launcher=None, check=lambda: "", target=TARGET):
    audit: list[dict] = []
    tools = shell.AgentShell(target=precondition.PinnedTarget.from_url(target), run_id="run-1",
                             marker=("X-Harness-Run", "run-1"), audit=audit.append,
                             launcher=launcher or FakeLauncher(), check=check,
                             policy=TargetRequestPolicy())
    return tools, audit


def _executor(tools=None, *, approver=None, limits=None, active=True):
    log = TrafficLog()
    log.add(stored_doc(method="GET", url="http://shop.test:8080/items", response_status=200,
                       response_body="items", source="captured"))
    ex = Executor(target=precondition.PinnedTarget.from_url(TARGET), transport=None,
                  traffic=log, budgets=Budgets(limits=limits or Limits()),
                  phase_gate=PhaseGate(active_enabled=True),
                  tool_gate=ToolGate(known=TOOLS, approver=approver), shell=tools)
    if active:
        ex.phase.phase = ACTIVE
    return ex


def run(coro):
    return asyncio.run(coro)


# -- refusals ----------------------------------------------------------------

class RefusalTests(unittest.TestCase):
    def test_setting_is_off_by_default(self):
        loaded = config_model.build_config({})
        self.assertFalse(shell.setting_on(loaded))
        self.assertTrue(shell.setting_on(config_model.build_config(
            {"unsafe_agent": {"shell_tools": True}})))

    def test_refused_when_off(self):
        ex = _executor(None)
        out = run(ex.execute("bash", {"command": "curl -s http://x/"}))
        self.assertIn("unsafe_agent.shell_tools is false", out.result["refused"])
        out = run(ex.execute("browser", {"path": "/"}))
        self.assertIn("refused", out.result)

    def test_refused_without_proof_record_names_the_command(self):
        launcher = FakeLauncher()
        with tempfile.TemporaryDirectory() as d:
            record = Path(d) / "egress-proof.json"
            tools, _ = _shell(launcher, check=lambda: shell.environment_problem(
                tools.target, proof_problem=lambda: sb.proof_problem(path=record,
                                                                     image_id=lambda: "sha"),
                docker_ok=lambda: (True, ""), image_ok=lambda image: True))
            out = run(_executor(tools).execute("bash", {"command": "id"}))
        self.assertIn("no live egress proof is recorded", out.result["refused"])
        self.assertIn(sb.PROOF_COMMAND, out.result["refused"])
        self.assertEqual(launcher.calls, [])

    def test_refused_without_sandbox(self):
        ok = dict(proof_problem=lambda: "", image_ok=lambda image: True)
        target = precondition.PinnedTarget.from_url(TARGET)
        self.assertIn("Docker is not available", shell.environment_problem(
            target, docker_ok=lambda: (False, "daemon down"), **ok))
        self.assertIn("harness/agent-shell:1 is not built", shell.environment_problem(
            target, proof_problem=lambda: "", docker_ok=lambda: (True, ""),
            image_ok=lambda image: image != shell.AGENT_IMAGE))
        self.assertIn("plain http target", shell.environment_problem(
            precondition.PinnedTarget.from_url("https://shop.test/"),
            docker_ok=lambda: (True, ""), **ok))
        self.assertEqual(shell.environment_problem(target, docker_ok=lambda: (True, ""), **ok),
                         "")

    def test_refused_when_the_proxy_cannot_be_set_up(self):
        launcher = FakeLauncher(raises=sb.EgressProxyUnavailable("egress network step failed"))
        tools, audit = _shell(launcher)
        ex = _executor(tools)
        out = run(ex.execute("bash", {"command": "id"}))
        self.assertIn("no sandbox: egress network step failed", out.result["refused"])
        self.assertEqual(ex.budgets.sends, 0)          # the reservation is given back
        self.assertIsNone(ex.paused)
        self.assertIn("refused", audit[-1])

    def test_a_cleanup_failure_pauses_the_run(self):
        tools, _ = _shell(FakeLauncher(raises=tool_runner.ToolCleanupFailed("container x")))
        ex = _executor(tools)
        run(ex.execute("bash", {"command": "id"}))
        self.assertEqual(ex.paused.cause, "sandbox_unavailable")

    def test_refused_in_recon_phase(self):
        launcher = FakeLauncher()
        tools, _ = _shell(launcher)
        out = run(_executor(tools, active=False).execute("bash", {"command": "id"}))
        self.assertIn("recon phase", out.result["refused"])
        self.assertEqual(launcher.calls, [])

    def test_bad_calls_refused(self):
        launcher = FakeLauncher()
        tools, _ = _shell(launcher)
        ex = _executor(tools)
        self.assertIn("refused", run(ex.execute("bash", {"command": "  "})).result)
        self.assertIn("refused", run(ex.execute("browser", {"path": "//evil.test/"})).result)
        self.assertIn("refused", run(ex.execute("browser",
                                                {"path": "http://evil.test/"})).result)
        self.assertEqual(launcher.calls, [])

    def test_https_target_refused_at_each_call(self):
        tools, _ = _shell(target="https://shop.test/", check=None)
        self.assertIn("plain http target", tools.refusal())


# -- sends, writes, audit, caps ----------------------------------------------

class CommandTests(unittest.TestCase):
    def test_a_commands_traffic_is_counted(self):
        launcher = FakeLauncher(allowed=("GET", "GET", "HEAD"),
                                refused=[("GET", "out_of_scope")])
        tools, _ = _shell(launcher)
        ex = _executor(tools, limits=Limits(max_sends=40))
        out = run(ex.execute("bash", {"command": "curl -s http://shop.test:8080/"}))
        self.assertEqual(out.result["sends"], 3)
        self.assertEqual(ex.budgets.sends, 3)
        self.assertEqual(out.result["refused_requests"], {"out_of_scope": 1})
        call = launcher.calls[0]
        self.assertEqual(call["max_requests"], 40)          # min(remaining, per-command cap)
        self.assertFalse(call["allow_writes"])
        self.assertEqual((call["host"], call["port"]), ("shop.test", 8080))
        self.assertEqual(call["marker"], ("X-Harness-Run", "run-1"))
        self.assertEqual(call["argv"], ["bash", "-c", "curl -s http://shop.test:8080/"])

    def test_the_proxy_cap_is_the_remaining_budget(self):
        launcher = FakeLauncher(allowed=("GET",) * 10)
        tools, _ = _shell(launcher)
        ex = _executor(tools, limits=Limits(max_sends=500))
        ex.budgets.sends = 496
        out = run(ex.execute("bash", {"command": "for i in 1 2 3 4 5 6; do curl x; done"}))
        self.assertEqual(launcher.calls[0]["max_requests"], 4)
        self.assertEqual(out.result["sends"], 4)
        self.assertEqual(ex.budgets.sends, 500)
        out = run(ex.execute("bash", {"command": "curl x"}))
        self.assertIn("send budget spent", out.result["refused"])
        self.assertEqual(len(launcher.calls), 1)

    def test_per_command_cap(self):
        launcher = FakeLauncher()
        tools, _ = _shell(launcher)
        run(_executor(tools).execute("bash", {"command": "id"}))
        self.assertEqual(launcher.calls[0]["max_requests"], shell.PER_COMMAND_SENDS)

    def test_a_write_is_held_for_approval(self):
        launcher = FakeLauncher(allowed=("POST",))
        tools, _ = _shell(launcher)
        approver = approvals.QueueApprover(timeout=5)
        ex = _executor(tools, approver=approver)

        async def scenario():
            step = asyncio.create_task(ex.execute(
                "bash", {"command": "curl -X POST -d a=1 http://shop.test:8080/cart",
                         "writes": True}, StepContext(agent="agent")))
            for _ in range(100):
                if approver.pending():
                    break
                await asyncio.sleep(0.01)
            (pending,) = approver.pending()
            self.assertEqual(launcher.calls, [])           # held: nothing ran yet
            self.assertIn("bash curl -X POST", pending["summary"])
            approver.answer(pending["request_id"], True, actor="operator:test")
            return await step

        out = run(scenario())
        self.assertEqual(out.result["writes"], 1)
        self.assertTrue(launcher.calls[0]["allow_writes"])
        self.assertEqual(ex.tool_gate.log[-1]["actor"], "operator:test")

    def test_a_write_without_approver_is_refused_and_nothing_runs(self):
        launcher = FakeLauncher()
        tools, _ = _shell(launcher)
        ex = _executor(tools)
        out = run(ex.execute("bash", {"command": "curl -X DELETE x", "writes": True}))
        self.assertIn("needs the operator's confirmation", out.result["refused"])
        self.assertEqual(launcher.calls, [])
        declined = _executor(tools, approver=lambda tool, args: False)
        out = run(declined.execute("bash", {"command": "curl -X DELETE x", "writes": True}))
        self.assertIn("declined", out.result["refused"])
        self.assertEqual(launcher.calls, [])

    def test_writes_refused_by_the_proxy_are_reported(self):
        launcher = FakeLauncher(allowed=(), refused=[("POST", "write_needs_approval")])
        tools, _ = _shell(launcher)
        out = run(_executor(tools).execute("bash", {"command": "curl -X POST x"}))
        self.assertEqual(out.result["refused_requests"], {"write_needs_approval": 1})
        self.assertIn("writes were refused", out.result["note"])
        self.assertFalse(launcher.calls[0]["allow_writes"])

    def test_an_operator_rule_can_deny_a_command(self):
        launcher = FakeLauncher()
        tools, _ = _shell(launcher)
        ex = _executor(tools)
        ex.tool_gate.rules = approvals.RuleSet.from_mapping(
            {"rules": [{"tool": "bash", "argv_prefix": ["rm"], "decision": "deny"}]})
        out = run(ex.execute("bash", {"command": "rm -rf /tmp/x"}))
        self.assertIn("denies this call", out.result["refused"])
        self.assertEqual(launcher.calls, [])

    def test_the_browser_never_gets_writes(self):
        launcher = FakeLauncher()
        tools, _ = _shell(launcher)
        out = run(_executor(tools).execute("browser", {"path": "/login", "writes": True}))
        self.assertNotIn("refused", out.result)
        call = launcher.calls[0]
        self.assertFalse(call["allow_writes"])
        argv = call["argv_for"]("http://egress-proxy:3128")
        self.assertEqual(argv[0], "chromium")
        self.assertIn("--proxy-server=http://egress-proxy:3128", argv)
        self.assertEqual(argv[-1], "http://shop.test:8080/login")

    def test_loopback_target_is_reached_through_the_host_alias(self):
        launcher = FakeLauncher()
        tools, _ = _shell(launcher, target="http://127.0.0.1:3000/")
        run(_executor_for(tools).execute("browser", {"path": "/"}))
        call = launcher.calls[0]
        self.assertEqual((call["host"], call["port"]), (tool_runner._HOST_ALIAS, 3000))
        self.assertIn(f"http://{tool_runner._HOST_ALIAS}:3000", tools.prompt())

    def test_audit_entry_per_command(self):
        launcher = FakeLauncher(allowed=("GET",), stdout="line one\nline two\n")
        tools, audit = _shell(launcher)
        ex = _executor(tools)
        run(ex.execute("bash", {"command": "curl -s http://shop.test:8080/"}))
        run(ex.execute("bash", {"command": "curl -X PUT x", "writes": True}))   # gate refuses
        entry = audit[0]
        self.assertEqual(entry["command"], "curl -s http://shop.test:8080/")
        self.assertEqual((entry["exit_code"], entry["sends"], entry["stdout_bytes"]), (0, 1, 18))
        self.assertEqual(entry["output_head"], "line one\nline two\n")
        self.assertEqual(len(entry["stdout_sha256"]), 64)
        self.assertEqual(len(audit), 1)     # the gate's refusal is in the gate log instead
        self.assertEqual(ex.tool_gate.log[-1]["tool"], "bash")

    def test_output_caps(self):
        big = "x" * (shell.MODEL_OUTPUT_CHARS * 3)
        launcher = FakeLauncher(stdout=big, stderr=big)
        tools, audit = _shell(launcher)
        out = run(_executor(tools).execute("bash", {"command": "yes"}))
        self.assertEqual(len(out.result["stdout"]), shell.MODEL_OUTPUT_CHARS)
        self.assertEqual(len(out.result["stderr"]), shell.MODEL_OUTPUT_CHARS // 4)
        self.assertTrue(out.result["truncated"])
        self.assertEqual(audit[-1]["stdout_bytes"], len(big))
        self.assertEqual(launcher.calls[0]["timeout"], shell.COMMAND_TIMEOUT)
        self.assertIn("refused", run(_executor(tools).execute(
            "bash", {"command": "x" * (shell.MAX_COMMAND_CHARS + 1)})).result)

    def test_prompt_lists_the_tools_only_when_on(self):
        tools, _ = _shell()
        self.assertIn("bash {\"command\"", tools.prompt())
        self.assertIn("http://shop.test:8080", tools.prompt())


def _executor_for(tools):
    ex = Executor(target=tools.target, transport=None, traffic=TrafficLog(),
                  budgets=Budgets(), phase_gate=PhaseGate(active_enabled=True),
                  tool_gate=ToolGate(known=TOOLS), shell=tools)
    ex.phase.phase = ACTIVE
    return ex


# -- the sandbox launch, with fake docker ------------------------------------

class LaunchTests(unittest.TestCase):
    def setUp(self):
        # The launch writes the proxy's decision lines to the sandbox log folder, a
        # process-wide setting an earlier Orchestrator may have pointed at
        # harness/run-output: these tests write to a folder of their own.
        self.log_dir = sandbox_log_dir(self)

    def _launch(self, ready: dict, rc=0):
        argvs: list[list[str]] = []

        def fake_up(net):
            net.ready = ready
            net._created += ["network", "proxy"]
            return net

        def fake_down(net):
            net.decisions = [{"method": "GET", "decision": "allowed"}]
            net._created.clear()

        def fake_process(cmd, **kw):
            argvs.append(list(cmd))
            return tool_runner.ProcessResult(cmd, rc, "hello", "", "exit", "not_needed", "job")

        with mock.patch.object(sb.ProxyNetwork, "up", fake_up), \
                mock.patch.object(sb.ProxyNetwork, "down", fake_down), \
                mock.patch.object(tool_runner, "run_process", fake_process):
            result = shell.launch_in_sandbox(
                ["bash", "-c", "id"], image=shell.AGENT_IMAGE, host="shop.test", port=8080,
                run_id="run-1", tool_tag="agent_bash:agent", marker=("X-Harness-Run", "run-1"),
                max_requests=5, allow_writes=False, policy=TargetRequestPolicy(),
                origin="http://shop.test:8080")
        return result, argvs

    def test_container_is_confined(self):
        result, argvs = self._launch({"pins": {"shop.test": "10.0.0.5"}, "pin_refusals": {},
                                      "agent_policy": ep.AGENT_POLICY})
        (cmd,) = argvs
        self.assertEqual(result.stdout, "hello")
        self.assertEqual(result.decisions, [{"method": "GET", "decision": "allowed"}])
        joined = " ".join(cmd)
        for flag in ("--read-only", "--cap-drop ALL", "--security-opt no-new-privileges",
                     "--user 1000:1000", "--pids-limit"):
            self.assertIn(flag, joined)
        net = cmd[cmd.index("--network") + 1]
        self.assertTrue(net.startswith("harness_egress_"))
        self.assertIn("HTTP_PROXY=http://egress-proxy:3128", cmd)
        self.assertNotIn("--add-host", cmd)
        self.assertFalse(any(t in ("-v", "--volume", "--mount", "--privileged") for t in cmd))
        self.assertNotIn("docker.sock", joined)
        self.assertEqual(cmd[cmd.index(shell.AGENT_IMAGE) + 1:], ["bash", "-c", "id"])
        (log,) = self.log_dir.glob("*.egress.jsonl")
        self.assertEqual(log.name, "run-1.egress.jsonl")

    def test_a_proxy_that_does_not_pin_the_host_refuses(self):
        for ready in ({}, {"pins": {}, "pin_refusals": {"shop.test": "link-local"}},
                      {"pins": {"shop.test": "10.0.0.5"}, "pin_refusals": {}}):     # an old image
            with self.assertRaises(sb.EgressProxyUnavailable):
                self._launch(ready)

    def test_proxy_config_carries_the_agent_policy(self):
        net = sb.ProxyNetwork(docker="docker", destinations=[("shop.test", 8080)],
                              run_id="r", tool_tag="t", agent={"max_requests": 3,
                                                               "allow_writes": False})
        config = json.loads(net.proxy_config())
        self.assertEqual(config["agent"], {"max_requests": 3, "allow_writes": False})
        self.assertNotIn("agent", json.loads(sb.ProxyNetwork(
            docker="docker", destinations=[], run_id="r", tool_tag="t").proxy_config()))
        ready = sb._ready_state(json.dumps({"decision": "ready", "reason": json.dumps(
            {"pins": {"shop.test": "10.0.0.5"}, "pin_refusals": {}})}))
        net.ready = ready
        self.assertEqual(net.pin_problem("shop.test"), "")
        self.assertIn("did not pin", net.pin_problem("other.test"))


# -- the proof record ----------------------------------------------------------

class ProofRecordTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = Path(self.dir.name) / "egress-proof.json"
        self.checks = {"in_scope_passes": True, **{c: True for c in sb.AGENT_SHELL_CHECKS}}

    def tearDown(self):
        self.dir.cleanup()

    def _problem(self, image="sha256:abc"):
        return sb.proof_problem(path=self.path, image_id=lambda: image)

    def test_missing_record(self):
        self.assertIn("no live egress proof", self._problem())

    def test_passing_record_on_this_machine_for_this_image(self):
        sb.write_proof_record(self.checks, image_id="sha256:abc", path=self.path)
        self.assertEqual(self._problem(), "")

    def test_failed_or_partial_record(self):
        sb.write_proof_record({**self.checks, "metadata_refused": False},
                              image_id="sha256:abc", path=self.path)
        self.assertIn("did not pass", self._problem())
        sb.write_proof_record({"in_scope_passes": True}, image_id="sha256:abc", path=self.path)
        self.assertIn("agent-shell checks", self._problem())

    def test_other_machine_or_image(self):
        sb.write_proof_record(self.checks, image_id="sha256:abc", path=self.path)
        self.assertIn("changed since", self._problem(image="sha256:def"))
        self.assertIn("not installed", self._problem(image=""))
        record = json.loads(self.path.read_text(encoding="utf-8"))
        record["machine"] = "elsewhere"
        self.path.write_text(json.dumps(record), encoding="utf-8")
        self.assertIn("another machine", self._problem())

    def test_unreadable_record(self):
        self.path.write_text("{not json", encoding="utf-8")
        self.assertIn("cannot be read", self._problem())


# -- the proxy's agent-shell mode, in-process -----------------------------------

class _Upstream:
    """A loopback server recording each request (head and body)."""

    def __init__(self):
        self.requests: list[bytes] = []

    async def start(self):
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def _handle(self, reader, writer):
        try:
            while True:
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 2)
                size = ep.body_length(head) if b"chunked" not in head.lower() else 0
                body = await reader.readexactly(size) if size else b""
                self.requests.append(head + body)
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                await writer.drain()
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError, ValueError):
            pass
        finally:
            writer.close()

    async def close(self):
        self.server.close()
        await self.server.wait_closed()


async def _send(port: int, raw: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(raw)
    await writer.drain()
    data = await asyncio.wait_for(reader.read(), 5)
    writer.close()
    return data


class AgentProxyModeTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.upstream = await _Upstream().start()

    async def asyncTearDown(self):
        await self.upstream.close()

    async def _proxy(self, max_requests=5, allow_writes=False):
        self.sink = io.StringIO()
        allowlist = ep.Allowlist.from_destinations([("shop.test", self.upstream.port)],
                                                   resolver=lambda host: "127.0.0.1")
        proxy = await ep.EgressProxy(
            allowlist, ep.DecisionLog(self.sink), bind_host="127.0.0.1", port=0,
            marker=("X-Harness-Run", "run-1"),
            agent=ep.AgentPolicy(max_requests, allow_writes)).start()
        self.addAsyncCleanup(proxy.close)
        return proxy

    async def _ruled(self, raw: bytes, *, rules=(), approved=False) -> bytes:
        """The proxy's answer to `raw` ({u}: a page of the target, {o}: its origin)."""
        proxy = await self._proxy()
        proxy.agent = ep.AgentPolicy(5, rules=tuple(rules), approved=approved)
        origin = f"http://shop.test:{self.upstream.port}".encode()
        return await _send(proxy.port, raw.replace(b"{u}", origin + b"/p").replace(b"{o}", origin))

    def _req(self, method="GET", body=b"", extra=""):
        return (f"{method} http://shop.test:{self.upstream.port}/p HTTP/1.1\r\n"
                f"Host: shop.test\r\n{extra}"
                + (f"Content-Length: {len(body)}\r\n" if body else "") + "\r\n").encode() + body

    def _decisions(self):
        return [json.loads(x) for x in self.sink.getvalue().splitlines()]

    async def test_get_passes_with_the_runs_marker_only(self):
        proxy = await self._proxy()
        answer = await _send(proxy.port, self._req(extra="X-Harness-Run: forged\r\n"))
        self.assertIn(b"200 OK", answer)
        (sent,) = self.upstream.requests
        self.assertIn(b"X-Harness-Run: run-1", sent)
        self.assertNotIn(b"forged", sent)

    async def test_write_refused_without_approval(self):
        proxy = await self._proxy()
        answer = await _send(proxy.port, self._req("POST", b"a=1"))
        self.assertIn(b"403", answer)
        self.assertEqual(self.upstream.requests, [])
        self.assertEqual(self._decisions()[-1]["reason"], "write_needs_approval")

    async def test_write_passes_with_approval_and_its_body(self):
        proxy = await self._proxy(allow_writes=True)
        answer = await _send(proxy.port, self._req("POST", b"a=1"))
        self.assertIn(b"200 OK", answer)
        self.assertTrue(self.upstream.requests[0].endswith(b"\r\n\r\na=1"))
        self.assertEqual(self._decisions()[-1]["method"], "POST")

    async def test_tunnel_refused(self):
        proxy = await self._proxy()
        answer = await _send(proxy.port,
                             f"CONNECT shop.test:{self.upstream.port} HTTP/1.1\r\n\r\n".encode())
        self.assertIn(b"403", answer)
        self.assertTrue(self._decisions()[-1]["reason"].startswith("tunnel_refused"))

    async def test_budget_cap(self):
        proxy = await self._proxy(max_requests=2)
        codes = [await _send(proxy.port, self._req()) for _ in range(3)]
        self.assertEqual([b"200 OK" in c for c in codes], [True, True, False])
        self.assertEqual(len(self.upstream.requests), 2)
        self.assertEqual(self._decisions()[-1]["reason"], "send_budget_spent")

    async def test_one_request_per_connection(self):
        proxy = await self._proxy()
        smuggled = self._req() + b"DELETE /admin HTTP/1.1\r\nHost: shop.test\r\n\r\n"
        await _send(proxy.port, smuggled)
        await asyncio.sleep(0.1)
        self.assertEqual(len(self.upstream.requests), 1)
        self.assertNotIn(b"DELETE", b"".join(self.upstream.requests))

    async def test_an_override_is_the_write_it_asks_for(self):
        for raw in (b"GET {u}?_method=DELETE HTTP/1.1\r\nHost: x\r\n\r\n",
                    b"GET {u} HTTP/1.1\r\nHost: x\r\nX-HTTP-Method-Override : delete\r\n\r\n",
                    b"GET {u} HTTP/1.1\r\nHost: x\r\nContent-Length: 14\r\n\r\n_method=DELETE"):
            with self.subTest(raw=raw):
                self.assertIn(b"403", (await self._ruled(raw)).split(b"\r\n")[0])
        self.assertIn(b"400", (await self._ruled(
            b"GET {u} HTTP/1.1\r\nHost: x\r\nA: b\nX-HTTP-Method: DELETE\r\n\r\n")).split(b"\r\n")[0])
        self.assertEqual(self.upstream.requests, [])

    async def test_the_operators_path_rules_hold(self):
        deny = [{"method": "*", "path_prefix": "/admin", "decision": "deny"}]
        ask = [{"method": "*", "path_prefix": "/admin", "decision": "confirm"}]
        for path in (b"/admin/x", b"/%61dmin", b"/a/..;/admin"):
            raw = b"GET {o}" + path + b" HTTP/1.1\r\nHost: x\r\n\r\n"
            with self.subTest(path=path):
                self.assertIn(b"403", (await self._ruled(raw, rules=deny)).split(b"\r\n")[0])
                self.assertIn(b"403", (await self._ruled(raw, rules=ask)).split(b"\r\n")[0])
        self.assertEqual(self.upstream.requests, [])
        ok = b"GET {o}/admin/x HTTP/1.1\r\nHost: x\r\n\r\n"
        await self._ruled(ok, rules=ask, approved=True)     # controls: approved, or another path
        await self._ruled(ok.replace(b"/admin", b"/about"), rules=deny)
        self.assertEqual(len(self.upstream.requests), 2)

    async def test_chunked_body_refused(self):
        proxy = await self._proxy(allow_writes=True)
        answer = await _send(proxy.port, self._req(
            "POST", extra="Transfer-Encoding: chunked\r\n") + b"3\r\na=1\r\n0\r\n\r\n")
        self.assertIn(b"400", answer)
        self.assertEqual(self.upstream.requests, [])

    async def test_without_agent_mode_nothing_changes(self):
        sink = io.StringIO()
        allowlist = ep.Allowlist.from_destinations([("shop.test", self.upstream.port)],
                                                   resolver=lambda host: "127.0.0.1")
        proxy = await ep.EgressProxy(allowlist, ep.DecisionLog(sink), bind_host="127.0.0.1",
                                     port=0).start()
        self.addAsyncCleanup(proxy.close)
        answer = await _send(proxy.port, self._req("POST", b"a=1"))
        self.assertIn(b"200 OK", answer)


# -- live (owner) ----------------------------------------------------------------

@unittest.skipUnless(os.environ.get("HARNESS_LIVE_AGENT_SHELL") == "1",
                     "live: set HARNESS_LIVE_AGENT_SHELL=1 with Docker, harness/agent-shell:1, "
                     "harness/egress-proxy:1 and a passing live egress proof")
class LiveAgentShellTest(unittest.TestCase):
    """The real sandbox against a loopback server: a GET is counted and marked, a
    POST is refused without approval, a host off the pin is refused."""

    def test_live_command(self):
        import http.server
        import threading
        seen: list[tuple[str, str]] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _answer(self):
                seen.append((self.command, self.headers.get("X-Harness-Run", "")))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            do_GET = do_POST = _answer

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        port = server.server_address[1]
        tools = shell.AgentShell(target=precondition.PinnedTarget.from_url(
            f"http://127.0.0.1:{port}/"), run_id="live-1", marker=("X-Harness-Run", "live-1"),
            audit=lambda entry: None, policy=TargetRequestPolicy())
        self.assertEqual(tools.refusal(), "")
        alias = f"http://{tool_runner._HOST_ALIAS}:{port}"
        ex = _executor_for(tools)
        out = run(ex.execute("bash", {"command": (
            f"curl -s -o /dev/null -w '%{{http_code}} ' {alias}/a; "
            f"curl -s -o /dev/null -w '%{{http_code}} ' -X POST -d a=1 {alias}/b; "
            "curl -s -o /dev/null -w '%{http_code}' http://example.com/")}))
        self.assertEqual(out.result["stdout"].split(), ["200", "403", "403"])
        self.assertEqual(out.result["sends"], 1)
        self.assertEqual(seen, [("GET", "live-1")])


if __name__ == "__main__":
    unittest.main()
