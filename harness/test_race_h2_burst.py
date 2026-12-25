"""Race and TOCTOU bursts as one HTTP/2 single-packet send (harness/wire_raw.py)
on a loopback h2 fixture, and the fallback to the asyncio burst on an
HTTP/1.1-only target."""
import asyncio
import json
import time
import unittest

from harness.models import Finding, HttpExchange
from harness.run_context import RunContext
from harness.test_run_context import _Fixture
from harness.testing_fixtures.wire_servers import H2Server
from harness.validators.race_condition_validator import RaceConditionValidator
from harness.validators.toctou_validator import ToctouValidator

_H2 = {"transport": {"http2": True}}


def _ctx(n, *, config=_H2, max_requests=20):
    return RunContext.create(
        allowed_hosts=["127.0.0.1"], max_requests=max_requests, config=config,
        gate_config={"active_enabled": True, "allow_mutating_replay": True, "max_burst_size": n})


def _run(ctx, coro):
    async def go():
        try:
            return await coro
        finally:
            await ctx.aclose()
    return asyncio.run(go())


def _finding(vc):
    return Finding(vulnerability_class=vc, severity="medium", confidence=0.5, summary=vc,
                   evidence="candidate", suggested_test="burst", basis="derived")


def _claim(url):
    return HttpExchange(url=url, method="POST", request_headers={"Content-Type": "application/json"},
                        request_body='{"claim":true}', response_status=200, response_body="ok")


class RaceH2Tests(unittest.TestCase):
    def test_burst_goes_out_as_one_single_packet(self):
        server = H2Server()
        self.addCleanup(server.close)
        ctx = _ctx(4)
        v = RaceConditionValidator(burst_size=4, run_context=ctx)
        result = _run(ctx, v.validate(_finding("race_condition"), _claim(server.base + "/claim")))
        self.assertEqual(len(server.requests), 4)
        self.assertEqual(server.ended_per_read, [4])
        self.assertEqual(ctx.budget.used, 4)
        self.assertIn("HTTP/2 single packet", result.evidence)
        self.assertEqual(result.status, "not_confirmed")   # repeated success is a lead only
        self.assertEqual(server.h1_requests, [])

    def test_control_an_h1_target_gets_the_asyncio_burst(self):
        fixture = _Fixture()
        self.addCleanup(fixture.close)
        ctx = _ctx(3)
        v = RaceConditionValidator(burst_size=3, run_context=ctx)
        result = _run(ctx, v.validate(_finding("race_condition"), _claim(fixture.base + "/claim")))
        self.assertEqual(len(fixture.httpd.received), 3)
        self.assertEqual(ctx.budget.used, 3)       # the h2 attempt spent nothing
        self.assertNotIn("HTTP/2 single packet", result.evidence)
        self.assertIn("dispatch spread", result.evidence)

    def test_control_http2_off_never_tries_h2(self):
        server = H2Server()
        self.addCleanup(server.close)
        ctx = _ctx(3, config=None)
        v = RaceConditionValidator(burst_size=3, run_context=ctx)
        _run(ctx, v.validate(_finding("race_condition"), _claim(server.base + "/claim")))
        self.assertEqual(server.requests, [])
        self.assertEqual(len(server.h1_requests), 3)


class ToctouH2Tests(unittest.TestCase):
    def _server(self, allow_flip):
        state, last = {"role": "user"}, [0.0]

        def respond(method, path, body):
            # The role check fails only for a write that comes right behind another.
            together, last[0] = time.monotonic() - last[0] < 0.1, (
                time.monotonic() if method == "POST" else last[0])
            if method == "POST" and allow_flip and together:
                state["role"] = json.loads(body or b"{}").get("role", state["role"])
                return 200, b'{"ok":true}'
            if method == "POST":
                return 200, b'{"ok":true}'
            return 200, json.dumps({"role": state["role"]}).encode()
        server = H2Server(respond)
        self.addCleanup(server.close)
        return server

    def _validate(self, server):
        ctx = _ctx(3)
        v = ToctouValidator(run_context=ctx, burst_size=3)
        ex = HttpExchange(url=server.base + "/account", method="POST",
                          request_body='{"name":"alice"}',
                          request_headers={"Content-Type": "application/json"},
                          response_status=200, response_body="")
        return _run(ctx, v.validate(_finding("toctou"), ex)), ctx

    def test_flip_under_a_single_packet_burst_is_confirmed(self):
        server = self._server(allow_flip=True)
        result, ctx = self._validate(server)
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertIn("single packet", result.evidence)
        self.assertEqual(server.ended_per_read, [2])
        self.assertEqual(ctx.budget.used, 6)       # three reads, one single write, two together

    def test_control_no_flip_is_not_confirmed(self):
        server = self._server(allow_flip=False)
        result, _ = self._validate(server)
        self.assertNotEqual(result.status, "confirmed")
        self.assertEqual(server.ended_per_read, [2])


if __name__ == "__main__":
    unittest.main()
