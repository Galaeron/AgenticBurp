"""The traffic marker header: every send path carries it, on by default.

TargetTransport and the raw/h2 wire send (fake transport), the ffuf and sqlmap argv,
the egress proxy's plaintext rewrite (a real in-process proxy), the sends made
without a run (GatedAsyncClient, ffuf, sqlmap), the Burp dispatch
payload, the run manifest and the report row; off -> absent and logged; an unusable
marker refuses the run (start check and server 409); the start self-check names a
path that drops it; the exceptions table is exact."""
from __future__ import annotations

import asyncio
import io
import json
import tempfile
import unittest
from unittest import mock

import httpx

from harness import egress_proxy, ffuf_runner, traffic_marker, traffic_marker_check, wire_raw
from harness.models import HttpExchange
from harness.testing_fixtures.fake_run import fake_transport, run_for

HOST = "shop.test"
URL = f"http://{HOST}/api/items?id=1"
OFF = {"traffic_marker": {"enabled": False}}


def _named(headers, name="X-Harness-Run") -> list:
    pairs = headers.items() if hasattr(headers, "items") else headers
    return [v for k, v in pairs if str(k).lower() == name.lower()]


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.seen: list[httpx.Request] = []

        def handler(request):
            self.seen.append(request)
            return httpx.Response(200, text="ok")
        fake_transport(self, handler)

    def _send(self, run, headers=None):
        outcome = asyncio.run(run.target_transport().send("GET", URL, capability="t",
                                                          headers=headers or {}))
        self.assertEqual(outcome.outcome, "ok", outcome.error)
        return self.seen[-1].headers

    def test_every_send_carries_the_run_id_replacing_a_captured_copy(self):
        run = run_for(self, [HOST])
        self.assertEqual(_named(self._send(run)), [run.run_id])
        # A replayed capture of an earlier run's marker is replaced, not duplicated.
        self.assertEqual(_named(self._send(run, {"x-harness-run": "old-run"})), [run.run_id])

    def test_name_and_value_are_settings(self):
        run = run_for(self, [HOST], config={"traffic_marker": {
            "header": "X-Pentest", "value": "acme-{run_id}"}})
        sent = self._send(run)
        self.assertEqual(_named(sent, "X-Pentest"), [f"acme-{run.run_id}"])
        self.assertEqual(_named(sent), [])

    def test_off_sends_no_marker(self):
        run = run_for(self, [HOST], config=OFF)
        self.assertEqual(_named(self._send(run)), [])

    def test_invalid_marker_is_never_sent_unmarked(self):
        run = run_for(self, [HOST], config={"traffic_marker": {"value": " "}})
        outcome = asyncio.run(run.target_transport().send("GET", URL, capability="t"))
        self.assertEqual(outcome.outcome, "blocked")
        self.assertIn("traffic_marker.value is empty", outcome.error)
        self.assertEqual(self.seen, [])

    def test_raw_and_h2_wire_sends_carry_it(self):
        run = run_for(self, [HOST])
        send = wire_raw._sends(run, [wire_raw.WireRequest("GET", URL, (("X-Harness-Run", "old"),))],
                               capability="t", session_ref=None, case_ref="")[0]
        wire_raw._admit(send)
        self.assertEqual(_named(send.headers), [run.run_id])
        self.assertIn(f"X-Harness-Run: {run.run_id}".encode(),
                      wire_raw.build_h1("GET", URL, send.headers, b""))
        self.assertIn(("x-harness-run", run.run_id), wire_raw._h2_headers(send.request, send.headers))
        off = run_for(self, [HOST], config=OFF)
        send = wire_raw._sends(off, [wire_raw.WireRequest("GET", URL)], capability="t",
                               session_ref=None, case_ref="")[0]
        wire_raw._admit(send)
        self.assertEqual(_named(send.headers), [])


class ToolArgvTests(unittest.TestCase):
    def test_ffuf_argv(self):
        marker = traffic_marker.build({}, "run-7")
        args = ffuf_runner.build_args("http://t.test", headers={"x-harness-run": "old"}, marker=marker)
        self.assertIn("X-Harness-Run: run-7", args)
        self.assertNotIn("x-harness-run: old", args)
        self.assertFalse(any("Harness-Run" in a for a in ffuf_runner.build_args(
            "http://t.test", marker=traffic_marker.build(OFF, "run-7"))))

    def test_ffuf_run_takes_the_bound_runs_marker(self):
        broker = mock.MagicMock()
        broker.return_value.run.return_value = (0, "", "")
        with mock.patch.object(ffuf_runner.tool_runner, "ToolBroker", broker), \
                traffic_marker.bound(traffic_marker.build({}, "run-9")):
            ffuf_runner.run_sync("http://t.test", state_changing=True)
        self.assertIn("X-Harness-Run: run-9", broker.return_value.run.call_args.args[0])

    def test_sqlmap_argv_carries_the_runs_marker(self):
        from harness.validators import sqlmap
        run = run_for(self, [HOST])
        exchange = HttpExchange(url=URL, method="GET", request_headers={"X-Harness-Run": "old"})
        cmd, _ = sqlmap.SqlmapValidator(run_context=run)._request_step_command(
            exchange, None, sqlmap._LaunchLimits(False, "", 0, ""))
        self.assertIn(f"X-Harness-Run: {run.run_id}", cmd)
        self.assertNotIn("X-Harness-Run: old", cmd)
        off = run_for(self, [HOST], config=OFF)
        cmd, _ = sqlmap.SqlmapValidator(run_context=off)._request_step_command(
            HttpExchange(url=URL, method="GET"), None, sqlmap._LaunchLimits(False, "", 0, ""))
        self.assertFalse(any("Harness-Run" in a for a in cmd))

    def test_sandbox_hands_the_marker_to_the_proxy(self):
        from harness import tool_runner_sandbox
        net = tool_runner_sandbox.ProxyNetwork(docker="docker", destinations=[("t.test", 80)],
                                               run_id="r", tool_tag="x", marker=("X-Harness-Run", "r"))
        self.assertEqual(json.loads(net.proxy_config())["marker"], ["X-Harness-Run", "r"])
        bare = tool_runner_sandbox.ProxyNetwork(docker="docker", destinations=[], run_id="r", tool_tag="x")
        self.assertNotIn("marker", json.loads(bare.proxy_config()))


class EgressProxyTests(unittest.IsolatedAsyncioTestCase):
    def test_plaintext_request_lacking_it_gets_it(self):
        head = b"GET http://t.test/a HTTP/1.1\r\nHost: t.test\r\n\r\n"
        out = egress_proxy.parse_request_head(head, marker=("X-Harness-Run", "r1"))[3]
        self.assertIn(b"\r\nX-Harness-Run: r1\r\n", out)
        kept = egress_proxy.parse_request_head(
            b"GET http://t.test/a HTTP/1.1\r\nx-harness-run: tool\r\n\r\n", marker=("X-Harness-Run", "r1"))[3]
        self.assertIn(b"x-harness-run: tool", kept)
        self.assertNotIn(b"r1", kept)
        self.assertNotIn(b"Harness", egress_proxy.parse_request_head(head)[3])
        self.assertEqual(egress_proxy.parse_request_head(
            b"CONNECT t.test:443 HTTP/1.1\r\n\r\n", marker=("X-Harness-Run", "r1"))[3], b"")

    async def test_proxy_forwards_the_marker_upstream(self):
        received: list[bytes] = []

        async def upstream(reader, writer):
            received.append(await reader.readuntil(b"\r\n\r\n"))
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
            writer.close()
        server = await asyncio.start_server(upstream, "127.0.0.1", 0)
        self.addAsyncCleanup(server.wait_closed)
        self.addCleanup(server.close)
        port = server.sockets[0].getsockname()[1]
        allow = egress_proxy.Allowlist.from_destinations([("t.test", port)],
                                                         resolver=lambda h: "127.0.0.1")
        proxy = await egress_proxy.EgressProxy(allow, egress_proxy.DecisionLog(io.StringIO()),
                                               bind_host="127.0.0.1", port=0,
                                               marker=("X-Harness-Run", "r2")).start()
        self.addAsyncCleanup(proxy.close)
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
        writer.write(f"GET http://t.test:{port}/ HTTP/1.1\r\nHost: t.test\r\n\r\n".encode())
        await writer.drain()
        self.assertIn(b"200 OK", await asyncio.wait_for(reader.read(), 5))
        writer.close()
        self.assertIn(b"\r\nX-Harness-Run: r2\r\n", received[0])


class OutsideRunTests(unittest.IsolatedAsyncioTestCase):
    """Sends made without a run carry outside_run()'s marker: run id = the bound run
    tag, else this process's `harness-<pid>`."""

    async def _gated_send(self, headers=None, seen=None):
        from harness import safety_gate
        seen = [] if seen is None else seen

        def handler(request):
            seen.append(request)
            return httpx.Response(200, text="ok")
        gate = safety_gate.SafetyGate(safety_gate.SafetyGateConfig(allowed_hosts={HOST}))
        async with safety_gate.GatedAsyncClient(gate, "t", transport=httpx.MockTransport(handler),
                                                headers={"X-HARNESS-RUN": "client-default"}) as client:
            await client.request("GET", URL, headers=headers)
        return seen

    async def test_gated_client_without_a_run_carries_the_process_tag(self):
        from harness import tool_runner_tags
        seen = await self._gated_send({"x-harness-run": "spoofed"})
        self.assertEqual(seen[-1].headers.get_list("X-Harness-Run"),
                         [tool_runner_tags.current_run_tag()])
        self.assertTrue(tool_runner_tags.current_run_tag().startswith("harness-"))
        token = tool_runner_tags.bind_run_tag("job-42")
        try:
            seen = await self._gated_send()
        finally:
            tool_runner_tags.unbind_run_tag(token)
        self.assertEqual(seen[-1].headers.get_list("X-Harness-Run"), ["job-42"])
        with traffic_marker.bound(traffic_marker.build({}, "run-5")):
            seen = await self._gated_send()
        self.assertEqual(seen[-1].headers.get_list("X-Harness-Run"), ["run-5"])

    async def test_gated_client_off_and_unusable(self):
        from harness import safety_gate
        with traffic_marker.bound(traffic_marker.build(OFF, "run-5")):
            seen = await self._gated_send()
        # Off: the request is sent as the caller built it (the client's own default header).
        self.assertEqual(seen[-1].headers.get_list("X-Harness-Run"), ["client-default"])
        refused = mock.patch.object(traffic_marker, "outside_run",
                                    side_effect=traffic_marker.TrafficMarkerRefused("bad header"))
        sent: list = []
        with refused, self.assertRaisesRegex(safety_gate.SafetyGateBlocked, "traffic marker unusable"):
            await self._gated_send(seen=sent)
        self.assertEqual(sent, [])

    def test_host_tools_without_a_run(self):
        from harness import tool_runner_tags
        from harness.validators import sqlmap
        expected = f"X-Harness-Run: {tool_runner_tags.current_run_tag()}"
        self.assertIn(expected, ffuf_runner.launch_args("http://t.test"))
        cmd, _ = sqlmap.SqlmapValidator()._request_step_command(
            HttpExchange(url=URL, method="GET", request_headers={"X-Harness-Run": "old"}), None,
            sqlmap._LaunchLimits(False, "", 0, ""))
        self.assertIn(expected, cmd)
        self.assertNotIn("X-Harness-Run: old", cmd)


class StartCheckTests(unittest.TestCase):
    def setUp(self):
        traffic_marker_check._CHECKED.clear()
        self.addCleanup(traffic_marker_check._CHECKED.clear)

    def test_default_is_on_and_every_path_carries_it(self):
        self.assertEqual(traffic_marker_check.self_check({}), [])
        self.assertEqual(traffic_marker_check.check_run_start({}),
                         {"enabled": True, "header": "X-Harness-Run", "value_template": "{run_id}"})

    def test_off_is_allowed_and_logged(self):
        with self.assertLogs("harness.traffic_marker", "WARNING") as logs:
            described = traffic_marker_check.check_run_start(OFF)
        self.assertFalse(described["enabled"])
        self.assertIn("traffic marker is OFF", logs.output[0])

    def test_invalid_marker_refuses_the_run(self):
        cases = {"Bad Header": "not an HTTP header name", "": "not an HTTP header name",
                 "Host": "the request itself owns", "Proxy-Run": "the request itself owns",
                 "X-Api-Key": "credential header"}
        for header, why in cases.items():
            with self.subTest(header=header), self.assertRaisesRegex(
                    traffic_marker.TrafficMarkerRefused, why):
                traffic_marker_check.check_run_start({"traffic_marker": {"header": header}})
        for value, why in {"": "empty", "  ": "empty", "a\r\nInjected: 1": "visible ASCII",
                           "x" * 300: "at most 256"}.items():
            with self.subTest(value=value), self.assertRaisesRegex(
                    traffic_marker.TrafficMarkerRefused, why):
                traffic_marker_check.check_run_start({"traffic_marker": {"value": value}})
        # Negative control: an unusable marker that is OFF does not refuse the run.
        traffic_marker_check.check_run_start({"traffic_marker": {"enabled": False, "header": "Bad Header"}})

    def test_self_check_with_every_message_switch_on(self):
        from harness import message_settings
        on = message_settings.MessageSettings(soap=True, event_streams=True, grpc_web=True, websocket=True)
        self.addCleanup(message_settings.set_default, message_settings.MessageSettings())
        message_settings.set_default(on)        # the check runs in a thread of its own, as an analysis finds it
        traffic_marker_check._CHECKED.clear()
        self.assertEqual(traffic_marker_check.self_check({}), [])

    def test_self_check_names_the_path_that_drops_it(self):
        with mock.patch.object(traffic_marker.Marker, "apply_pairs", lambda self, headers: headers):
            failing = traffic_marker_check.self_check({})
        self.assertEqual(failing, ["wire_raw"])
        traffic_marker_check._CHECKED.clear()
        with mock.patch.object(traffic_marker.Marker, "apply", lambda self, headers: headers), \
                self.assertRaisesRegex(traffic_marker.TrafficMarkerRefused,
                                       "target_transport, ffuf_argv, sqlmap_argv, "
                                       "gated_client_no_run, ffuf_no_run, sqlmap_no_run$"):
            traffic_marker_check.check_run_start({})
        traffic_marker_check._CHECKED.clear()
        with mock.patch.object(egress_proxy, "parse_request_head",
                               lambda head, marker=None: ("GET", "h", 80, b"GET / HTTP/1.1\r\n\r\n")):
            self.assertEqual(traffic_marker_check.self_check({}), ["egress_proxy"])

    def test_self_check_names_a_no_run_path_that_drops_it(self):
        from harness import safety_gate
        with mock.patch.object(safety_gate, "_with_outside_run_marker", lambda method, headers: headers):
            self.assertEqual(traffic_marker_check.self_check({}), ["gated_client_no_run"])
        traffic_marker_check._CHECKED.clear()
        with mock.patch.object(ffuf_runner, "launch_args",
                               lambda url, **kw: ffuf_runner.build_args(url, **kw)):
            self.assertEqual(traffic_marker_check.self_check({}), ["ffuf_no_run"])

    def test_exceptions_table_is_exact(self):
        self.assertEqual(sorted(traffic_marker.EXCEPTIONS), ["browser_driver"])
        self.assertIn("CORS-preflighted", traffic_marker.EXCEPTIONS["browser_driver"])


class RecordTests(unittest.TestCase):
    def test_manifest_records_the_marker_in_use(self):
        from harness import run_manifest
        with tempfile.TemporaryDirectory() as tmp:
            on = run_manifest.RunManifest.start(run_id="run-m1", target_identifier=HOST, config={},
                                                output_dir=tmp)
            off = run_manifest.RunManifest.start(run_id="run-m2", target_identifier=HOST, config=OFF,
                                                 output_dir=tmp)
            stored = json.loads(on.path.read_text(encoding="utf-8"))
        self.assertEqual(stored["traffic_marker"], {"enabled": True, "header": "X-Harness-Run",
                                                    "value": "run-m1", "value_template": "{run_id}"})
        self.assertEqual((off.data["traffic_marker"]["enabled"], off.data["traffic_marker"]["header"]),
                         (False, None))

    def test_report_row(self):
        self.assertIn("`X-Harness-Run: {run_id}`", traffic_marker.report_line({}))
        self.assertIn("off", traffic_marker.report_line(OFF))
        self.assertIn("unusable", traffic_marker.report_line({"traffic_marker": {"header": "a b"}}))


class ServerTests(unittest.TestCase):
    def setUp(self):
        from harness.test_model_egress import ServerRefusalTests
        traffic_marker_check._CHECKED.clear()
        self.addCleanup(traffic_marker_check._CHECKED.clear)
        fixture = ServerRefusalTests("test_control_local_slots_are_admitted")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture, self.server, self.client = fixture, fixture.server, fixture.client

    def _marker(self, values):
        from harness.testing_fixtures.server_app import set_section
        set_section(self.server, "traffic_marker", values)

    def test_investigate_with_an_invalid_marker_is_409_before_a_job_exists(self):
        run = mock.AsyncMock(return_value={"summary": {}})
        self.fixture._arm_active()
        self._marker({"header": "Bad Header"})
        with mock.patch.object(self.server.orchestrator, "investigate_engagement", run):
            resp = self.client.post(f"/engagement/{HOST}/investigate",
                                    json={"base_url": f"http://{HOST}:5002", "roles": []})
        self.assertEqual(resp.status_code, 409, resp.text)
        self.assertIn("not an HTTP header name", resp.json()["detail"])
        run.assert_not_called()
        # Control: the default marker is admitted.
        self._marker({})
        with mock.patch.object(self.server.orchestrator, "investigate_engagement", run):
            resp = self.client.post(f"/engagement/{HOST}/investigate",
                                    json={"base_url": f"http://{HOST}:5002", "roles": []})
        self.assertEqual(resp.status_code, 200, resp.text)

    def test_burp_dispatch_hands_out_the_marker(self):
        from harness import store
        from harness.test_plane_observations import _plan
        store.persist_retry_plan(_plan("plan-tm1", "file_upload_validation", "file_upload"))
        reply = self.client.post("/test-plans/plan-tm1/dispatch", json={"source_exchange_hash": "hash-obs"})
        self.assertEqual(reply.status_code, 200, reply.text)
        self.assertEqual(reply.json()["traffic_marker"], {"header": "X-Harness-Run", "value": "plan-plan-tm1"})
        store.persist_retry_plan(_plan("plan-tm2", "file_upload_validation", "file_upload"))
        self._marker({"enabled": False})
        reply = self.client.post("/test-plans/plan-tm2/dispatch", json={"source_exchange_hash": "hash-obs"})
        self.assertIsNone(reply.json()["traffic_marker"])


if __name__ == "__main__":
    unittest.main()
