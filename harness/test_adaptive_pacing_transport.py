"""VG-4 caller-level tests: the real TargetTransport waits out an origin's
429/503 park before its next send to that origin, never resends the refused
request, and is unchanged when the pacer is disabled (the shipped default)."""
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

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        self.server.received.append(path)
        first_a = path == "/a" and self.server.received.count("/a") == 1
        if first_a and not self.server.always_ok:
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
        self.wfile.write(body)


class _Fixture:
    def __init__(self, *, always_ok: bool = False):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.httpd.received = []
        self.httpd.always_ok = always_ok
        self.port = self.httpd.server_address[1]
        self._t = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._t.start()

    @property
    def base(self):
        return f"http://127.0.0.1:{self.port}"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def _ctx():
    return RunContext.create(allowed_hosts=["127.0.0.1"],
                             gate_config={"active_enabled": True,
                                          "allow_mutating_replay": True})


class AdaptivePacingTransportTests(unittest.TestCase):
    def setUp(self):
        adaptive_pacing.configure({"enabled": True, "max_park_seconds": 5})
        self.pauses: list[float] = []

        async def fake_sleep(s):
            self.pauses.append(s)

        patcher = mock.patch.object(adaptive_pacing, "_sleep", fake_sleep)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.srv = None

    def tearDown(self):
        adaptive_pacing.configure({})
        if self.srv is not None:
            self.srv.close()

    def _send_a_then_b(self, *, unpaced: bool = False):
        ctx = _ctx()

        async def scenario():
            ex = ctx.executor()
            outs = []
            for path in ("/a", "/b"):
                req = TypedRequest("GET", f"{self.srv.base}{path}")
                if unpaced:
                    with global_throttle.unpaced():
                        outs.append(await ex.execute(req, capability="probe"))
                else:
                    outs.append(await ex.execute(req, capability="probe"))
            await ctx.aclose()
            return outs

        return asyncio.run(scenario())

    def test_429_parks_the_origin_before_the_next_send(self):
        self.srv = _Fixture()
        first, second = self._send_a_then_b()
        self.assertEqual(first.status, 429)          # the refusal reaches the caller
        self.assertEqual(second.status, 200)
        self.assertEqual(self.srv.httpd.received, ["/a", "/b"])   # no resend of /a
        self.assertTrue(0.0 < sum(self.pauses) <= 1.0, self.pauses)
        self.assertEqual(adaptive_pacing.pacer.stats()["parks"], 1)

    def test_disabled_pacer_never_pauses(self):
        # Negative control: the shipped default (disabled) leaves the transport as before.
        adaptive_pacing.configure({})
        self.srv = _Fixture()
        first, second = self._send_a_then_b()
        self.assertEqual((first.status, second.status), (429, 200))
        self.assertEqual(self.srv.httpd.received, ["/a", "/b"])
        self.assertEqual(self.pauses, [])
        self.assertEqual(adaptive_pacing.pacer.stats()["parks"], 0)

    def test_unpaced_sends_never_pause(self):
        self.srv = _Fixture()
        first, second = self._send_a_then_b(unpaced=True)
        self.assertEqual((first.status, second.status), (429, 200))
        self.assertEqual(self.pauses, [])
        self.assertEqual(adaptive_pacing.pacer.stats()["parks"], 0)

    def test_success_only_server_never_pauses(self):
        self.srv = _Fixture(always_ok=True)
        first, second = self._send_a_then_b()
        self.assertEqual((first.status, second.status), (200, 200))
        self.assertEqual(self.pauses, [])


if __name__ == "__main__":
    unittest.main()
