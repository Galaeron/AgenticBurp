"""VG-9 caller-level tests: after a 429/503 park, the real TargetTransport resends
a GET/HEAD/OPTIONS exactly once, and only for an opted-in capability. Not opted in,
a POST, the pacer disabled (the shipped default) or inside `unpaced()`: the
refusal reaches the caller and nothing is resent."""
from __future__ import annotations

import asyncio
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from harness import adaptive_pacing, global_throttle
from harness.run_context import RunContext, TypedRequest


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):  # keep test output clean
        pass

    def _answer(self):
        path = self.path.split("?", 1)[0]
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        self.server.received.append((self.command, path))
        first_a = path == "/a" and sum(1 for _, p in self.server.received if p == "/a") == 1
        if self.server.always_429 or first_a:
            status, extra = 429, {"Retry-After": "1"}
        else:
            status, extra = 200, {}
        body = b"slow down" if status == 429 else b"ok"
        self.send_response(status)
        for k, v in extra.items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_POST = do_HEAD = do_OPTIONS = _answer


class _Fixture:
    def __init__(self, *, always_429: bool = False):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.httpd.received = []
        self.httpd.always_429 = always_429
        self.port = self.httpd.server_address[1]
        self._t = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._t.start()

    @property
    def base(self):
        return f"http://127.0.0.1:{self.port}"

    def received(self, path="/a"):
        return [m for m, p in self.httpd.received if p == path]

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def _ctx():
    return RunContext.create(allowed_hosts=["127.0.0.1"],
                             gate_config={"active_enabled": True,
                                          "allow_mutating_replay": True})


class AdaptiveResendTests(unittest.TestCase):
    def setUp(self):
        # A fake clock the fake sleep advances, so a pause really ends the park.
        self.now = [1000.0]
        self._enable()
        self.pauses: list[float] = []

        async def fake_sleep(s):
            self.pauses.append(s)
            self.now[0] += s

        patcher = mock.patch.object(adaptive_pacing, "_sleep", fake_sleep)
        patcher.start()
        self.addCleanup(patcher.stop)
        adaptive_pacing.set_resend_capabilities({"probe"})
        self.srv = None

    def _enable(self):
        adaptive_pacing.configure({"enabled": True, "max_park_seconds": 5})
        adaptive_pacing.pacer = adaptive_pacing.OriginPacer(
            enabled=True, max_park_s=5, clock=lambda: self.now[0])

    def tearDown(self):
        adaptive_pacing.configure({})
        adaptive_pacing.set_resend_capabilities(())
        if self.srv is not None:
            self.srv.close()

    def _send(self, method="GET", *, capability="probe", unpaced=False):
        ctx = _ctx()

        async def scenario():
            req = TypedRequest(method, f"{self.srv.base}/a",
                               body="x=1" if method == "POST" else None,
                               headers={"Content-Type": "application/x-www-form-urlencoded"}
                               if method == "POST" else {})
            transport = ctx.executor()
            if unpaced:
                with global_throttle.unpaced():
                    out = await transport.execute(req, capability=capability)
            else:
                out = await transport.execute(req, capability=capability)
            sent = transport.sent_count
            await ctx.aclose()
            return out, sent

        return asyncio.run(scenario())

    def test_opted_in_get_is_resent_once_after_the_park(self):
        self.srv = _Fixture()
        out, sent = self._send()
        self.assertEqual(out.status, 200)                 # the verdict sees the resend
        self.assertEqual(self.srv.received(), ["GET", "GET"])
        self.assertEqual(len(self.pauses), 1, self.pauses)
        self.assertTrue(0.0 < self.pauses[0] <= 1.0, self.pauses)
        self.assertEqual(sent, 2)                         # the resend is a real, counted send

    def test_opted_in_head_and_options_are_resent(self):
        for method in ("HEAD", "OPTIONS"):
            with self.subTest(method=method):
                self.now[0] += 100.0
                self.srv = _Fixture()
                out, _ = self._send(method)
                self.assertEqual(out.status, 200)
                self.assertEqual(self.srv.received(), [method, method])
                self.srv.close()
                self.srv = None

    def test_not_opted_in_sees_the_429_and_sends_once(self):
        # Negative control: a capability that did not opt in is unchanged (VG-4 only).
        self.srv = _Fixture()
        out, _ = self._send(capability="rate_limit")
        self.assertEqual(out.status, 429)
        self.assertEqual(self.srv.received(), ["GET"])
        self.assertEqual(self.pauses, [])

    def test_post_is_never_resent(self):
        self.srv = _Fixture()
        out, _ = self._send("POST")
        self.assertEqual(out.status, 429)
        self.assertEqual(self.srv.received(), ["POST"])
        self.assertEqual(self.pauses, [])

    def test_disabled_pacer_never_resends(self):
        adaptive_pacing.configure({})
        self.srv = _Fixture()
        out, _ = self._send()
        self.assertEqual(out.status, 429)
        self.assertEqual(self.srv.received(), ["GET"])
        self.assertEqual(self.pauses, [])

    def test_unpaced_never_resends(self):
        self.srv = _Fixture()
        out, _ = self._send(unpaced=True)
        self.assertEqual(out.status, 429)
        self.assertEqual(self.srv.received(), ["GET"])
        self.assertEqual(self.pauses, [])

    def test_always_429_gets_exactly_one_resend(self):
        self.srv = _Fixture(always_429=True)
        out, sent = self._send()
        self.assertEqual(out.status, 429)                 # the refusal stands; no loop
        self.assertEqual(self.srv.received(), ["GET", "GET"])
        self.assertEqual(sent, 2)

    def test_may_resend_rules(self):
        self.assertTrue(adaptive_pacing.may_resend("probe", "get"))
        self.assertTrue(adaptive_pacing.may_resend("probe", "HEAD"))
        self.assertTrue(adaptive_pacing.may_resend("probe", "OPTIONS"))
        for method in ("POST", "PUT", "PATCH", "DELETE", "TRACE"):
            self.assertFalse(adaptive_pacing.may_resend("probe", method), method)
        self.assertFalse(adaptive_pacing.may_resend("other", "GET"))
        adaptive_pacing.configure({})
        self.assertFalse(adaptive_pacing.may_resend("probe", "GET"))


if __name__ == "__main__":
    unittest.main()
