"""Every way an unsafe agent run can reach the network passes its admission step.

Two halves. The table names each function of the harness that opens a channel to a
target, and how the step stands in front of it; a scan of the production code must
find exactly the functions of the table, so a new channel fails here until someone
says how it is admitted. Then each kind of channel is driven at a loopback server
with a step that refuses: nothing arrives. The control is the same drive with a step
that admits: every channel arrives, so the refusal is what stopped it.
"""
from __future__ import annotations

import ast
import asyncio
import contextlib
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from harness import admitted_socket, browser_driver, transport_burst, wire_raw
from harness.run_context import RunContext, TypedRequest
from harness.testing_fixtures.fake_store import module_temp_store
from harness.unsafe_agent.admission import CHECK, Admission, Step, step_scope
from harness.unsafe_agent.approvals import RuleSet
from harness.unsafe_agent.gates import ACTIVE, Budgets, PhaseGate, ToolGate

setUpModule, tearDownModule = module_temp_store()
HARNESS = Path(__file__).resolve().parent
ADMITTED = "asks the run's admission step itself"
BEHIND = "is reached only through a function that asks it"
SHELL = "starts containers; their only way out is the egress proxy or the run's transport"
NO_TARGET = "does not reach a target"

# (module, function) -> how the admission step stands in front of the channel.
CHANNELS = {
    ("run_context.py", "RunContext.default_client"): BEHIND,        # run_context_send.admit_hop
    ("run_context_sessions.py", "ManagedSession.client"): BEHIND,   # the same
    ("run_context_destination.py", "_target_client"): BEHIND,       # their one constructor
    ("transport_burst.py", "_connect"): BEHIND,                     # admit_hop, for each copy
    ("socket_client.py", "_exchange"): BEHIND,                      # admit_hop, for the handshake and each message
    ("wire_raw.py", "_open"): BEHIND,                               # wire_raw._reserve
    ("admitted_socket.py", "open_socket"): ADMITTED,
    ("validators/websocket_validator.py", "WebsocketValidator._attempt_handshake"): BEHIND,
    ("validators/crypto_validator.py", "CryptoValidator._check_tls"): BEHIND,
    ("browser_driver_router.py", "_IdentityRouter._send"): BEHIND,  # _decide_send
    ("browser_driver.py", "PlaywrightDriver._open_browser"): BEHIND,    # every request is routed
    ("browser_driver.py", "PlaywrightDriver.cross_site_submit"): BEHIND,    # its own route handler
    ("browser_driver.py", "PlaywrightDriver.storage_probe"): BEHIND,    # its one way out is the router's port
    ("browser_driver.py", "PlaywrightDriver.print_html"): NO_TARGET,    # prints a page of ours, offline
    ("safety_gate.py", "GatedAsyncClient.__init__"): BEHIND,        # with a run it sends through it
    ("tool_runner.py", "_spawn"): SHELL,
    ("tool_runner.py", "_ToolRun.launch"): SHELL,
    ("tool_runner.py", "_run_proxied"): SHELL,
    ("tool_runner.py", "run"): SHELL,
    ("unsafe_agent/shell.py", "launch_in_sandbox"): SHELL,
    ("validators/sqlmap.py", "SqlmapValidator._request_step_run"): SHELL,
    # The harness's own stage, never the agent's: the tool runs behind the egress proxy, its sends are the run's.
    ("outside_tools/launch.py", "_one_target"): BEHIND,
    ("setting_audits/prowler.py", "run_tool"): BEHIND,
    ("setting_audits/run.py", "_Audit.trivy"): BEHIND,
    # Takes the socket admitted_socket.open_socket gave it.
    ("tool_tunnel.py", "ToolTunnel._handle"): ADMITTED,
    **{(module, name): NO_TARGET for module, names in {
        "anthropic_provider.py": ["AnthropicProvider.chat_json"],
        "openai_provider.py": ["OpenAiProvider.chat_json"],
        "ollama_client.py": ["OllamaClient._probe_context_windows", "OllamaClient._probe_openai_window",
                             "OllamaClient._probe_show_window", "OllamaClient._send_once",
                             "OllamaClient.list_models", "OllamaClient.health_check"],
        "setting_audits/calls.py": ["Caller._send"],         # a cloud provider; its account is named in the terms
        "setting_audits/ways.py": ["ProviderTunnel.connect"],
        "outside_lookup.py": ["read"],              # a key's issuer, a public index; named in the terms
        "github_advisories.py": ["GitHubAdvisoryClient._lookup_network"],
        "mail_sink.py": ["Catcher.open"],           # the operator's mail catcher, read only
        "alert_channels.py": ["_Connection.connect", "Mail.send"],      # the operator's Slack, Discord or mail server
        "kev_check.py": ["KevClient._ensure_loaded"],
        "web_search.py": ["WebSearch.ask"],         # the operator's search service, one masked question
        "package_registry_checks.py": ["PackageRegistryClient._check_npm",
                                       "PackageRegistryClient._check_pypi"],
        "leg_self_test.py": ["_reset", "_fixture_up"],              # its own loopback fixture
        # The operator's own command: a copy of the application in our container without a network.
        "source_fix/sandbox.py": ["_Containers.carry"],
        "run_queue.py": ["ReviewOverlap.start", "IdleReview.start"],    # a task, not a channel
        "unsafe_agent/patterns.py": ["_in_child"],                  # matches a pattern, sends nothing
        "server_routes_unsafe_agent.py": ["_add_start_routes", "_add_resume_routes"],
    }.items() for name in names},
}
# Each function that asks the step, by the call it makes.
ASKS = {"run_context_send.py": "admit_hop", "wire_raw.py": "_reserve",
        "admitted_socket.py": "open_socket", "browser_driver_router.py": "_IdentityRouter._decide_send",
        "browser_driver.py": "_CrossSiteSubmit.handle_route",
        "unsafe_agent/admission.py": "AdmittedTransport.send"}
OPENERS = {"open_connection", "create_connection", "create_datagram_endpoint", "Popen",
           "create_subprocess_exec", "create_subprocess_shell", "urlopen", "HTTPConnection",
           "HTTPSConnection", "SMTP", "SMTP_SSL", "AsyncClient", "Client", "_target_client", "launch",
           "connect_over_cdp", "_launch"}


def _calls(node: ast.AST):
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            name = sub.func.attr if isinstance(sub.func, ast.Attribute) else getattr(sub.func, "id", "")
            if name in OPENERS:
                yield name
        elif isinstance(sub, ast.Attribute) and sub.attr == "create_connection":
            yield sub.attr      # handed on as a function


def openers_in(source: str) -> dict[str, set[str]]:
    """{qualified function: the channel-opening calls inside it}."""
    found: dict[str, set[str]] = {}

    def visit(node: ast.AST, prefix: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                visit(child, prefix + child.name + ".")
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                names = set(_calls(child))
                if names:
                    found[prefix + child.name] = names
    visit(ast.parse(source), "")
    return found


def production() -> dict[str, str]:
    """{path in harness/: source} of the production modules."""
    out = {}
    for path in HARNESS.rglob("*.py"):
        name = path.relative_to(HARNESS).as_posix()
        if not path.name.startswith(("test_", "testing")) and "testing_fixtures" not in name \
                and not name.startswith("run-output"):
            out[name] = path.read_text(encoding="utf-8")
    return out


class CensusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = production()

    def test_every_channel_is_in_the_table(self):
        found = {(name, function) for name, source in self.sources.items()
                 for function in openers_in(source)}
        self.assertEqual(found, set(CHANNELS), "a new way to the network must say how the unsafe "
                         "agent's admission step stands in front of it")

    def test_control_the_scan_finds_a_new_channel(self):
        added = "class A:\n    async def f(self):\n        await asyncio.open_connection(h, p)\n"
        self.assertEqual(openers_in(added), {"A.f": {"open_connection"}})

    def test_the_functions_that_ask_are_the_ones_the_table_relies_on(self):
        asks: set[tuple[str, str]] = set()
        for name, source in self.sources.items():
            for node in ast.walk(ast.parse(source)):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                        and node.func.attr in ("admit", "admit_now") \
                        and "admission" in ast.unparse(node.func.value):
                    asks.add((name, node.func.attr))
        self.assertEqual({name for name, _ in asks}, set(ASKS))

    def test_the_agents_own_package_opens_only_the_sandbox_and_the_pattern_process(self):
        mine = {(n, f) for n, s in self.sources.items() if n.startswith("unsafe_agent/")
                for f in openers_in(s)}
        self.assertEqual(mine, {("unsafe_agent/shell.py", "launch_in_sandbox"),
                                ("unsafe_agent/patterns.py", "_in_child")})


class _Site(BaseHTTPRequestHandler):
    hits: list[str] = []

    def _answer(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        type(self).hits.append(f"{self.command} {self.path}")
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    do_GET = do_POST = _answer  # noqa: N815 - http.server's names

    def log_message(self, *args):
        pass


class ChannelTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Site)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def run_with(self, *, paused: str = "", rules: tuple = ()) -> RunContext:
        gate = {"active_enabled": True, "allow_mutating_replay": True}
        run = RunContext.create(allowed_hosts=["127.0.0.1"], gate_config=gate,
                                config={"validators": gate})
        run.pacing_exempt = True
        self.addAsyncCleanup(run.aclose)
        run.admission = run.budget.admission = Admission(
            budgets=Budgets(), phase=PhaseGate(active_enabled=True, phase=ACTIVE),
            tool_gate=ToolGate(known=frozenset({"http_send"}), approver=lambda tool, args: True,
                               rules=RuleSet.from_mapping(list(rules))),
            paused=lambda: paused, gate=run.gate)
        return run

    # -- one drive per kind of channel; each asks for `path` --------

    async def _transport(self, run, path):
        await run.target_transport().send("GET", self.base + path, capability="census")

    async def _burst(self, run, path):
        await transport_burst.execute_burst(
            run.target_transport(), [TypedRequest("GET", self.base + path)] * 2, capability="census",
            sync=transport_burst.LAST_BYTE)

    async def _wire(self, run, path):
        await wire_raw.send_raw_h1(run, "GET", self.base + path, capability="census")

    async def _socket(self, run, path):
        with contextlib.suppress(admitted_socket.SocketRefused):
            with await asyncio.to_thread(admitted_socket.open_socket, run, self.base + path,
                                         capability="census", timeout=5) as sock:
                await asyncio.to_thread(self._over, sock, path)

    @staticmethod
    def _over(sock, path):
        sock.sendall(f"GET {path} HTTP/1.0\r\nHost: x\r\n\r\n".encode())
        sock.recv(1024)

    async def _page(self, run, path):
        await browser_driver.default_driver().visit(
            self.base + path, wait_ms=10, scope=run.scope, gate=run.gate, budget=run.budget,
            cancel=run.cancel, run_context=run)

    async def _submit(self, run, path):
        await browser_driver.default_driver().cross_site_submit(
            attacker_url="http://attacker.localhost/x", victim_url=self.base + path,
            readback_url=self.base + path, victim_method="POST", cookie_name="s", cookie_value="1",
            cookie_domain="127.0.0.1", admission=run.admission)

    async def _tunnel(self, run, path):
        async with browser_driver.default_driver().storage_probe(
                self.base + path, scope=run.scope, gate=run.gate, budget=run.budget, cancel=run.cancel,
                run_context=run, wait_ms=10) as probe:
            await (await probe.context(None)).visit(self.base + path)

    def drives(self):
        rows = [self._transport, self._burst, self._wire, self._socket]
        return rows + ([self._page, self._submit, self._tunnel] if browser_driver.playwright_available() else [])

    async def arrived(self, run, path="/page") -> dict[str, bool]:
        out = {}
        for drive in self.drives():
            _Site.hits = []
            with step_scope(Step(kind=CHECK, most_writes=2)):
                await drive(run, path)
            out[drive.__name__] = any(h.split(" ")[1].startswith(path) for h in _Site.hits)
        return out

    async def test_a_step_that_refuses_stops_every_channel(self):
        for what, run in (("a pause", self.run_with(paused="operator_paused")),
                          ("a rule", self.run_with(rules=({"tool": "http_send", "path_prefix": "/page",
                                                           "decision": "deny"},)))):
            with self.subTest(what=what):
                self.assertEqual({k for k, v in (await self.arrived(run)).items() if v}, set())
                self.assertEqual(run.admission.budgets.sends, 0)

    async def test_control_a_step_that_admits_lets_every_channel_out(self):
        run = self.run_with()
        arrived = await self.arrived(run)
        self.assertEqual({k for k, v in arrived.items() if not v}, set())
        self.assertGreaterEqual(run.admission.budgets.sends, len(arrived))


if __name__ == "__main__":
    unittest.main()
