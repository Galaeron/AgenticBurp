"""Wire-level sends (harness/wire_raw.py) on loopback fixtures: byte-exact
HTTP/1.1, HTTP/2 single packet, and the run policy applied before any socket
opens (scope, AddressPins, engagement terms, gate, budget)."""
import asyncio
import unittest
from unittest import mock

from harness import run_context, run_context_destination, wire_raw
from harness.run_context import RunContext
from harness.testing_fixtures.wire_servers import H2Server, RawH1Server

_GATE = {"active_enabled": True, "allow_mutating_replay": True, "max_burst_size": 8}


def _ctx(hosts=("127.0.0.1",), *, max_requests=None, config=None, gate=None):
    return RunContext.create(allowed_hosts=list(hosts), max_requests=max_requests,
                             config=config, gate_config=gate or _GATE)


def _run(ctx, coro_fn):
    async def go():
        try:
            return await coro_fn()
        finally:
            await ctx.aclose()
    return asyncio.run(go())


class RawH1Tests(unittest.TestCase):
    def setUp(self):
        self.server = RawH1Server()
        self.addCleanup(self.server.close)

    def test_bytes_on_the_wire_are_exactly_the_request(self):
        ctx = _ctx(max_requests=5)
        headers = [("Content-Length", "6"), ("Transfer-Encoding", "chunked"),
                   ("Transfer-encoding", "identity"), ("X-Odd", "  spaced ")]
        body = b"0\r\n\r\nGET /x HTTP/1.1\r\nX-Ignore: X"
        result = _run(ctx, lambda: wire_raw.send_raw_h1(
            ctx, "POST", self.server.base + "/cart?a=1", headers=headers, body=body,
            capability="http_request_smuggling_validator"))
        self.assertEqual(result.mode, wire_raw.MODE_RAW_H1)
        self.assertTrue(result.framing_sent)
        self.assertEqual(result.response.status, 200)
        expected = (f"POST /cart?a=1 HTTP/1.1\r\nHost: 127.0.0.1:{self.server.port}\r\n"
                    "Content-Length: 6\r\nTransfer-Encoding: chunked\r\n"
                    "Transfer-encoding: identity\r\nX-Odd:   spaced \r\n"
                    # The run's traffic marker follows the caller's headers, which keep
                    # their order and spelling.
                    f"X-Harness-Run: {ctx.run_id}\r\n\r\n").encode() + body
        self.assertEqual(result.sent, expected)
        self.assertEqual(self.server.received, [expected])
        self.assertEqual(ctx.budget.used, 1)
        self.assertTrue(result.outcomes[0].ok)
        self.assertTrue(result.outcomes[0].artifact_id)

    def test_out_of_scope_is_refused_before_connecting(self):
        ctx = _ctx(hosts=("allowed.test",), max_requests=5)
        result = _run(ctx, lambda: wire_raw.send_raw_h1(
            ctx, "GET", self.server.base + "/", capability="c"))
        self.assertEqual(result.mode, wire_raw.MODE_NOT_SENT)
        self.assertEqual(result.outcomes[0].outcome, "out_of_scope")
        self.assertEqual(self.server.accepted, 0)
        self.assertEqual(ctx.budget.used, 0)

    def test_refused_destination_is_refused_before_connecting(self):
        # The name is in scope, but resolves to cloud metadata: AddressPins refuses it.
        with mock.patch.object(run_context_destination, "_default_resolver", lambda host: "169.254.169.254"), \
                mock.patch.object(wire_raw, "_open") as opened:
            ctx = _ctx(hosts=("meta.test",), max_requests=5)
            result = _run(ctx, lambda: wire_raw.send_raw_h1(
                ctx, "GET", "http://meta.test/latest/meta-data/", capability="c"))
        opened.assert_not_called()
        self.assertEqual(result.outcomes[0].outcome, "blocked")
        self.assertIn("no connection was opened", result.outcomes[0].error)
        self.assertEqual(ctx.budget.used, 0)

    def test_control_an_allowed_destination_does_connect(self):
        with mock.patch.object(run_context_destination, "_default_resolver", lambda host: "127.0.0.1"):
            ctx = _ctx(hosts=("lab.test",), max_requests=5)
            result = _run(ctx, lambda: wire_raw.send_raw_h1(
                ctx, "GET", f"http://lab.test:{self.server.port}/", capability="c"))
        self.assertEqual(result.response.status, 200)
        self.assertEqual(self.server.accepted, 1)
        self.assertIn(b"Host: lab.test:", self.server.received[0])

    def test_engagement_window_over_refuses_the_send(self):
        ctx = _ctx(max_requests=5, config={"engagement_terms": {"end": "2020-01-31"}})
        result = _run(ctx, lambda: wire_raw.send_raw_h1(
            ctx, "GET", self.server.base + "/", capability="c"))
        self.assertEqual(result.outcomes[0].outcome, "blocked")
        self.assertIn("engagement terms", result.outcomes[0].error)
        self.assertEqual(self.server.accepted, 0)

    def test_budget_counts_each_request_and_refuses_past_it(self):
        ctx = _ctx(max_requests=1)

        async def two():
            a = await wire_raw.send_raw_h1(ctx, "GET", self.server.base + "/", capability="c")
            b = await wire_raw.send_raw_h1(ctx, "GET", self.server.base + "/", capability="c")
            return a, b
        a, b = _run(ctx, two)
        self.assertTrue(a.outcomes[0].ok)
        self.assertEqual(b.outcomes[0].outcome, "budget_exhausted")
        self.assertFalse(b.executed)
        self.assertEqual(ctx.budget.used, 1)
        self.assertEqual(len([r for r in self.server.received if r]), 1)

    def test_gate_refusal_sends_nothing(self):
        ctx = _ctx(max_requests=5, gate={"active_enabled": True, "allow_mutating_replay": False})
        result = _run(ctx, lambda: wire_raw.send_raw_h1(
            ctx, "POST", self.server.base + "/", body=b"x", capability="c"))
        self.assertEqual(result.outcomes[0].outcome, "blocked")
        self.assertEqual(self.server.accepted, 0)

    def test_a_supplied_host_header_is_refused(self):
        ctx = _ctx(max_requests=5)
        result = _run(ctx, lambda: wire_raw.send_raw_h1(
            ctx, "GET", self.server.base + "/", headers=[("Host", "evil.test")], capability="c"))
        self.assertEqual(result.outcomes[0].outcome, "blocked")
        self.assertEqual(self.server.accepted, 0)

    def test_identity_credentials_need_a_session(self):
        ctx = _ctx(max_requests=5)
        result = _run(ctx, lambda: wire_raw.send_raw_h1(
            ctx, "GET", self.server.base + "/", headers=[("Authorization", "Bearer x")],
            capability="c"))
        self.assertEqual(result.outcomes[0].outcome, "blocked")
        self.assertEqual(self.server.accepted, 0)


def _h2_requests(base, n, body=b'{"claim":true}'):
    return [wire_raw.WireRequest("POST", base + "/claim",
                                 (("Content-Type", "application/json"), ("Connection", "keep-alive")),
                                 body) for _ in range(n)]


class H2SinglePacketTests(unittest.TestCase):
    _H2 = {"transport": {"http2": True}}

    def test_every_final_frame_arrives_in_one_read(self):
        server = H2Server()
        self.addCleanup(server.close)
        ctx = _ctx(max_requests=10, config=self._H2)
        self.assertTrue(wire_raw.h2_candidate(ctx, server.base + "/claim"))
        result = _run(ctx, lambda: wire_raw.send_h2_single_packet(
            ctx, _h2_requests(server.base, 5), capability="race_condition_validator"))
        self.assertEqual(result.mode, wire_raw.MODE_H2_SINGLE_PACKET)
        self.assertEqual([r.status for r in result.responses], [200] * 5)
        self.assertEqual(ctx.budget.used, 5)
        self.assertEqual(len(server.requests), 5)
        self.assertEqual(server.ended_per_read, [5])     # all five ended in one read
        self.assertTrue(all(r["body"] == b'{"claim":true}' for r in server.requests))
        self.assertTrue(all("connection" not in r for r in server.requests))
        self.assertEqual(result.dispatch["mode"], "h2_single_packet")
        self.assertEqual(len({o.artifact_id for o in result.outcomes}), 5)

    def test_bodiless_requests_also_end_together(self):
        server = H2Server()
        self.addCleanup(server.close)
        ctx = _ctx(max_requests=10, config=self._H2)
        result = _run(ctx, lambda: wire_raw.send_h2_single_packet(
            ctx, _h2_requests(server.base, 3, body=b""), capability="c"))
        self.assertEqual([r.status for r in result.responses], [200] * 3)
        self.assertEqual(server.ended_per_read, [3])

    def test_an_h1_target_sends_nothing_and_spends_no_budget(self):
        server = RawH1Server()
        self.addCleanup(server.close)
        ctx = _ctx(max_requests=10, config=self._H2)
        result = _run(ctx, lambda: wire_raw.send_h2_single_packet(
            ctx, _h2_requests(server.base, 3), capability="c"))
        self.assertEqual(result.mode, wire_raw.MODE_NOT_H2)
        self.assertEqual(ctx.budget.used, 0)
        self.assertFalse(any(b"/claim" in r for r in server.received))

    def test_out_of_scope_is_refused_before_connecting(self):
        server = H2Server()
        self.addCleanup(server.close)
        ctx = _ctx(hosts=("allowed.test",), max_requests=10, config=self._H2)
        result = _run(ctx, lambda: wire_raw.send_h2_single_packet(
            ctx, _h2_requests(server.base, 3), capability="c"))
        self.assertEqual(result.mode, wire_raw.MODE_NOT_SENT)
        self.assertEqual({o.outcome for o in result.outcomes}, {"out_of_scope"})
        self.assertEqual(server.accepted, 0)

    def test_refused_destination_is_refused_before_connecting(self):
        with mock.patch.object(run_context_destination, "_default_resolver", lambda host: "100.64.0.1"), \
                mock.patch.object(wire_raw, "_open") as opened:
            ctx = _ctx(hosts=("meta.test",), max_requests=10, config=self._H2)
            result = _run(ctx, lambda: wire_raw.send_h2_single_packet(
                ctx, _h2_requests("http://meta.test", 2), capability="c"))
        opened.assert_not_called()
        self.assertEqual({o.outcome for o in result.outcomes}, {"blocked"})
        self.assertEqual(ctx.budget.used, 0)

    def test_budget_short_of_the_burst_sends_none(self):
        server = H2Server()
        self.addCleanup(server.close)
        ctx = _ctx(max_requests=2, config=self._H2)
        result = _run(ctx, lambda: wire_raw.send_h2_single_packet(
            ctx, _h2_requests(server.base, 3), capability="c"))
        self.assertEqual({o.outcome for o in result.outcomes}, {"budget_exhausted"})
        self.assertEqual(server.requests, [])
        self.assertEqual(ctx.budget.used, 0)

    def test_terms_refuse_the_burst(self):
        server = H2Server()
        self.addCleanup(server.close)
        ctx = _ctx(max_requests=10, config={**self._H2, "engagement_terms": {"end": "2020-01-31"}})
        result = _run(ctx, lambda: wire_raw.send_h2_single_packet(
            ctx, _h2_requests(server.base, 2), capability="c"))
        self.assertEqual({o.outcome for o in result.outcomes}, {"blocked"})
        self.assertEqual(server.accepted, 0)

    def test_cleartext_is_not_tried_with_http2_off(self):
        ctx = _ctx()
        self.assertFalse(wire_raw.h2_candidate(ctx, "http://127.0.0.1:1/x"))
        self.assertTrue(wire_raw.h2_candidate(ctx, "https://127.0.0.1:1/x"))

    def test_a_substituted_run_transport_is_not_bypassed(self):
        ctx = _ctx()
        with mock.patch("httpx.AsyncClient.request"):
            self.assertFalse(wire_raw.real_network(ctx))
            self.assertFalse(wire_raw.h2_candidate(ctx, "https://127.0.0.1:1/x"))
        self.assertTrue(wire_raw.real_network(ctx))


class DecodeTests(unittest.TestCase):
    def test_gzip_is_undone_and_a_bad_body_is_an_error(self):
        import gzip
        self.assertEqual(wire_raw._decoded(gzip.compress(b"hello"), [("Content-Encoding", "gzip")]),
                         b"hello")
        self.assertEqual(wire_raw._decoded(b"plain", []), b"plain")
        with self.assertRaises(ValueError):
            wire_raw._decoded(b"not gzip", [("Content-Encoding", "gzip")])


if __name__ == "__main__":
    unittest.main()
