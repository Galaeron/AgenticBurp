"""An engagement cancel that lands inside an anyio-backed send is never lost (batch X).

The flake in test_idle_review (`..._cancelled_mid_sweep_...`, about 1 run in 10):
the operator's `task.cancel()` reached the engagement in the same loop tick as
anyio's own cancel of its happy-eyeballs scope in anyio.connect_tcp. CPython
delivered one CancelledError for both, with anyio's message; anyio's scope took it
for its own and swallowed it, and the engagement went on sending for the rest of
its sweep. harness/cancel_guard.py has the details.

These tests make that tick happen every time: the connect first runs an anyio
cancel scope whose cancel and the outside `task.cancel()` are issued from one loop
callback (exactly the two calls the trace showed), then makes the real connection.
Caller level: a real RunContext's TargetTransport.send to a loopback app, and a
real OllamaClient call. Negative control: the same tick through a plain
httpx.AsyncClient loses the cancel, so the reproduction is the real mechanism.
"""
from __future__ import annotations

import asyncio
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import anyio
import httpcore
import httpx

from harness import cancel_guard
from harness import global_throttle
from harness.ollama_client import OllamaClient
from harness.run_context import RunContext


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _reply(self):
        with self.server.lock:
            self.server.received.append((self.command, self.path))
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        data = json.dumps({"message": {"content": "{}"}, "done": True}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = _reply


class _App:
    def __enter__(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.httpd.received, self.httpd.lock = [], threading.Lock()
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self._t = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._t.start()
        return self

    def received(self):
        with self.httpd.lock:
            return list(self.httpd.received)

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
        self._t.join(5)


_REAL_CONNECT = httpcore.AnyIOBackend.connect_tcp


class _SameTickStop:
    """Patches httpcore's anyio connect: the first connect of the task under test
    gets anyio's own scope cancel and the operator's stop in one loop tick, then
    connects for real. Records whether the stop was still pending afterwards."""

    def __init__(self):
        self.victim: asyncio.Task | None = None
        self.fired = False
        self.pending_after: int | None = None

    def patch(self):
        stop = self

        async def connect_tcp(backend, host, port, **kwargs):
            task = asyncio.current_task()
            if task is stop.victim and not stop.fired:
                stop.fired = True
                with anyio.CancelScope() as scope:
                    def both():
                        scope.cancel()   # anyio cancels its own scope (happy eyeballs done)
                        task.cancel()    # the engagement stop lands in the same tick
                    asyncio.get_running_loop().call_soon(both)
                    await anyio.sleep(5)
                stop.pending_after = task.cancelling()
            return await _REAL_CONNECT(backend, host, port, **kwargs)

        return patch.object(httpcore.AnyIOBackend, "connect_tcp", connect_tcp)


def _run_sends(send_many) -> tuple[str, _SameTickStop]:
    """Run `send_many()` as the engagement task with a same-tick stop on its first
    connect. Returns ("cancelled" | "finished", the stop's record)."""
    stop = _SameTickStop()

    async def go():
        task = asyncio.create_task(send_many())
        stop.victim = task
        try:
            await task
        except asyncio.CancelledError:
            if asyncio.current_task().cancelling():
                raise
            return "cancelled"
        return "finished"

    with stop.patch():
        outcome = asyncio.run(go())
    return outcome, stop


class EngagementSendCancelTest(unittest.TestCase):
    def setUp(self):
        tstats = global_throttle.throttle.stats()
        prev_rate = tstats["rate_per_second"] if tstats["enabled"] else 0.0
        prev_burst = tstats["burst"] if tstats["enabled"] else None
        global_throttle.configure(0)
        self.addCleanup(global_throttle.configure, prev_rate, prev_burst)

    def test_a_stop_in_the_connect_tick_stops_the_engagement_before_it_sends(self):
        with _App() as app:
            async def engagement():
                rc = RunContext.create(allowed_hosts=["127.0.0.1"], config={},
                                       gate_config={"active_enabled": True})
                try:
                    transport = rc.target_transport()
                    for n in range(3):
                        await transport.send("GET", f"{app.base}/work/{n}",
                                             capability="engagement_execute")
                finally:
                    await rc.aclose()

            outcome, stop = _run_sends(engagement)
            received = app.received()
        self.assertTrue(stop.fired)
        self.assertEqual(stop.pending_after, 1, "anyio swallowed the stop's exception")
        self.assertEqual(outcome, "cancelled")
        self.assertEqual(received, [], "no request reached the target after the stop")

    def test_a_stop_in_the_connect_tick_ends_a_model_call(self):
        with _App() as app:
            client = OllamaClient(app.base)

            async def model_calls():
                for _ in range(2):
                    await client._send_once(f"{app.base}/api/chat", {"model": "m"}, "m", {})

            outcome, stop = _run_sends(model_calls)
            received = app.received()
        self.assertTrue(stop.fired)
        self.assertEqual(outcome, "cancelled")
        # The guard wraps the whole model call (the model is not the target): the
        # call in flight completes, then the stop is raised; no second call starts.
        self.assertEqual(received, [("POST", "/api/chat")])

    def test_negative_control_a_plain_client_loses_the_stop(self):
        with _App() as app:
            async def plain():
                async with httpx.AsyncClient() as client:
                    for n in range(3):
                        await client.get(f"{app.base}/work/{n}")

            outcome, stop = _run_sends(plain)
            received = app.received()
        self.assertTrue(stop.fired)
        self.assertEqual(stop.pending_after, 1)
        self.assertEqual(outcome, "finished", "without the guard the stop is lost")
        self.assertEqual(len(received), 3, "and every send goes out")


class KeepCancelTest(unittest.IsolatedAsyncioTestCase):
    async def test_a_call_with_no_cancel_is_untouched(self):
        with cancel_guard.keep_cancel() as guard:
            await asyncio.sleep(0)
        self.assertFalse(guard.lost())
        with self.assertRaises(ValueError):
            with cancel_guard.keep_cancel():
                raise ValueError("an ordinary error stays itself")

    async def test_a_cancel_turned_into_a_timeout_error_is_raised_as_a_cancel(self):
        async def call():
            with cancel_guard.keep_cancel():
                asyncio.current_task().cancel()
                try:
                    await asyncio.sleep(1)
                except asyncio.CancelledError:
                    raise TimeoutError("an anyio timeout that swallowed the cancel")
        task = asyncio.create_task(call())
        with self.assertRaises(asyncio.CancelledError) as caught:
            await task
        self.assertIn("swallowed", str(caught.exception))

    async def test_a_delivered_cancel_propagates_as_it_is(self):
        async def call():
            with cancel_guard.keep_cancel():
                await asyncio.sleep(5)
        task = asyncio.create_task(call())
        await asyncio.sleep(0)
        task.cancel("operator stop")
        with self.assertRaises(asyncio.CancelledError) as caught:
            await task
        self.assertEqual(str(caught.exception), "operator stop")


if __name__ == "__main__":
    unittest.main()
