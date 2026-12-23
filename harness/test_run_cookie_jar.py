"""A GatedAsyncClient sending through a run keeps its cookies.

A plain httpx client keeps the cookies its answers set; a leg's login /
session-fixation / logout flow relies on that between steps. Through the run's
transport the client keeps a per-client jar: the session cookie a login set is
sent back on the next step. Negative control: with the jar off the next step
arrives without the session and is denied. The jar is per client: a second
client of the same run starts with none.

Refactor A4 (RunCookieLeakTest): the run's own target clients keep no cookies.
They carry every leg's sends, so a Set-Cookie leg 1 received used to go out on
leg 2's sends too, whatever identity leg 2 sent as. Negative control: the old
storing jar leaks the login's cookie into leg 2. A response's repeated
Set-Cookie headers (joined with ", " in the run's outcome) reach a client's jar
as separate cookies; control: unsplit, the second cookie is lost.
"""
from __future__ import annotations

import asyncio
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

import httpx

from harness import run_context, run_context_destination
from harness.safety_gate import GatedAsyncClient
from harness.testing_fixtures.fake_run import make_run


class _SessionApp:
    """GET /login sets sid; GET /me answers 200 only with that sid, else 401."""

    def __init__(self):
        self.cookies_seen: list[str] = []
        seen = self.cookies_seen

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                cookie = self.headers.get("Cookie") or ""
                seen.append(cookie)
                if self.path == "/login":
                    status, extra, body = 200, [
                        ("Set-Cookie", "sid=s-123; Path=/; HttpOnly"),
                        ("Set-Cookie", "csrf=t-9; Path=/; Expires=Wed, 21 Oct 2037 07:28:00 GMT")], b"in"
                elif self.path == "/me":
                    ok = "sid=s-123" in cookie
                    status, extra, body = (200, [], b"you") if ok else (401, [], b"who")
                else:
                    status, extra, body = 404, [], b""
                self.send_response(status)
                for k, v in extra:
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class RunCookieJarTest(unittest.TestCase):
    def setUp(self):
        self.app = _SessionApp()
        self.addCleanup(self.app.close)

    def _flow(self) -> tuple[int, int, int]:
        """(login status, /me status, run budget used) for login-then-read."""
        run = make_run(["127.0.0.1"], max_requests=20)

        async def go():
            try:
                async with GatedAsyncClient(run.gate, "cookie_jar_test", run_context=run,
                                            follow_redirects=False) as client:
                    login = await client.get(f"{self.app.base}/login")
                    me = await client.get(f"{self.app.base}/me")
                return login.status_code, me.status_code, run.budget.used
            finally:
                await run.aclose()
        return asyncio.run(go())

    def test_the_login_cookie_is_sent_on_the_next_step_through_the_run(self):
        login, me, used = self._flow()
        self.assertEqual((login, me), (200, 200))
        self.assertEqual(used, 2, "the steps did not go through the run's transport")
        self.assertIn("sid=s-123", self.app.cookies_seen[-1])
        self.assertIn("csrf=t-9", self.app.cookies_seen[-1])

    def test_control_joined_set_cookie_headers_unsplit_lose_a_cookie(self):
        from harness import run_context_requests
        with mock.patch.object(run_context_requests, "split_set_cookie", lambda value: [value]):
            self._flow()
        self.assertNotIn("csrf=t-9", self.app.cookies_seen[-1])

    def test_negative_control_without_the_jar_the_session_is_lost(self):
        with mock.patch.object(GatedAsyncClient, "keeps_cookies", False):
            login, me, _used = self._flow()
        self.assertEqual((login, me), (200, 401))
        self.assertNotIn("sid=s-123", self.app.cookies_seen[-1])

    def test_the_jar_is_per_client(self):
        run = make_run(["127.0.0.1"], max_requests=20)

        async def go():
            try:
                async with GatedAsyncClient(run.gate, "a", run_context=run) as first:
                    await first.get(f"{self.app.base}/login")
                async with GatedAsyncClient(run.gate, "b", run_context=run) as second:
                    return (await second.get(f"{self.app.base}/me")).status_code
            finally:
                await run.aclose()
        self.assertEqual(asyncio.run(go()), 401)

    def test_a_caller_cookie_header_wins_over_the_jar(self):
        run = make_run(["127.0.0.1"], max_requests=20)

        async def go():
            try:
                async with GatedAsyncClient(run.gate, "c", run_context=run) as client:
                    await client.get(f"{self.app.base}/login")
                    return (await client.get(f"{self.app.base}/me",
                                             headers={"Cookie": "sid=planted"})).status_code
            finally:
                await run.aclose()
        self.assertEqual(asyncio.run(go()), 401)
        self.assertEqual(self.app.cookies_seen[-1], "sid=planted")


class RunCookieLeakTest(unittest.TestCase):
    """Leg 1 logs in (Set-Cookie); leg 2, another leg of the same run sending as
    another identity or as no one, must not send leg 1's cookie."""

    def setUp(self):
        self.app = _SessionApp()
        self.addCleanup(self.app.close)

    def _two_legs(self) -> list[str]:
        """The Cookie header of each of leg 2's sends (anonymous, then as bob)."""
        from harness.run_context import TypedRequest
        run = make_run(["127.0.0.1"], max_requests=20)
        run.sessions.register("bob", "bob", {"Authorization": "Bearer bob"},
                              allowed_origins=[self.app.base], role="user", name="bob")

        async def go():
            try:
                # Leg 1: a plain executor send (no GatedAsyncClient jar of its own).
                login = await run.executor().execute(
                    TypedRequest("GET", f"{self.app.base}/login"), capability="leg_one")
                self.assertEqual(login.status, 200)
                before = len(self.app.cookies_seen)
                await run.executor().execute(TypedRequest("GET", f"{self.app.base}/me"),
                                             capability="leg_two")
                await run.executor().execute(TypedRequest("GET", f"{self.app.base}/me"),
                                             capability="leg_two", session_ref="bob")
                return self.app.cookies_seen[before:]
            finally:
                await run.aclose()
        return asyncio.run(go())

    def test_leg_two_does_not_send_leg_ones_cookie(self):
        sent = self._two_legs()
        self.assertEqual(len(sent), 2)
        self.assertEqual([c for c in sent if "sid=" in c or "csrf=" in c], [], sent)

    def test_negative_control_a_storing_run_jar_leaks_the_cookie(self):
        real = run_context_destination._target_client

        def storing(**kwargs):
            client = real(**kwargs)
            client._cookies = httpx.Cookies()   # the jar the run's clients had before A4
            return client
        with mock.patch.object(run_context_destination, "_target_client", storing):
            sent = self._two_legs()
        self.assertIn("sid=s-123", sent[0], "control is vacuous: the old jar did not leak")


if __name__ == "__main__":
    unittest.main()
