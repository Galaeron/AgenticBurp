"""Tests for the TOCTOU privilege-escalation race leg (V19), with mocked GET
reads and a mocked concurrent burst. The distinguishing oracle: a privileged
field flips ONLY under concurrency (>=2 clean successes) + an independent re-read."""
import asyncio
import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import AsyncMock, patch, MagicMock

from harness.models import Finding, HttpExchange
from harness.run_context import RunContext, ScopePolicy
from harness.validators.toctou_validator import ToctouValidator
from harness.testing_fixtures.fake_run import enclosed_case, use_policy

# An active leg sends only through a run; each test runs in one.
_RunCase = enclosed_case(['target.test', '127.0.0.1'])


def _finding(vc="toctou"):
    return Finding(vulnerability_class=vc, severity="high", confidence=0.6,
                   summary="t", evidence="t", suggested_test="t", basis="derived")


def _ex(url="http://target.test/api/account/role", method="POST",
        body='{"name":"alice"}', headers=None):
    return HttpExchange(url=url, method=method, request_body=body,
                        request_headers=headers or {"Content-Type": "application/json"},
                        response_status=200, response_body="")


def _resp(status=200, text="ok"):
    r = MagicMock()
    r.status_code = status
    r.text = text
    return r


class _StateHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _reply(self, status, body):
        payload = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        self.server.received.append(("GET", self.headers.get("Authorization")))
        self._reply(200, json.dumps({"role": self.server.role}))

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        self.server.received.append(("POST", self.headers.get("Authorization")))
        # The role check fails only while another write is in progress.
        with self.server.lock:
            self.server.writing += 1
        time.sleep(0.2)
        with self.server.lock:
            overlapped = self.server.writing > 1 or self.server.overlapped
            self.server.overlapped = overlapped
            self.server.writing -= 1
        if self.server.allow_flip and (overlapped or self.server.single_flips):
            self.server.role = body.get("role", self.server.role)
        self._reply(200, '{"ok":true}')


class _StateFixture:
    def __init__(self, *, allow_flip=True, single_flips=False):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _StateHandler)
        self.httpd.received = []
        self.httpd.role = "user"
        self.httpd.allow_flip, self.httpd.single_flips = allow_flip, single_flips
        self.httpd.lock, self.httpd.writing, self.httpd.overlapped = threading.Lock(), 0, False
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}/account"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class ToctouTests(_RunCase, unittest.TestCase):
    def setUp(self):
        # The run's gate (scope: target.test) admits the mutating burst below.
        use_policy(self, {"active_enabled": True, "allow_mutating_replay": True,
                          "max_burst_size": 12})

    def test_skip_on_get(self):
        v = self.leg(ToctouValidator(allowed_hosts=["target.test"]))
        self.assertFalse(v.applies(_finding(), _ex(method="GET")))

    def test_skip_out_of_scope(self):
        v = self.leg(ToctouValidator(allowed_hosts=["target.test"]))
        r = asyncio.run(v.validate(_finding(), _ex(url="http://evil.test/x")))
        self.assertEqual(r.status, "skipped")

    def test_run_context_actual_transport_preserves_session_and_budget(self):
        fixture = _StateFixture()
        ctx = RunContext.create(
            allowed_hosts=["127.0.0.1"], max_requests=7,
            gate_config={"active_enabled": True, "allow_mutating_replay": True,
                         "max_burst_size": 4})
        ctx.sessions.register("user", "user", {"Authorization": "Bearer race"},
                              allowed_origins=[ScopePolicy.origin_of(fixture.url)])
        validator = ToctouValidator(
            allowed_hosts=["127.0.0.1"], burst_size=4, run_context=ctx)

        async def scenario():
            result = await validator.validate(
                _finding(), _ex(url=fixture.url, headers={"Authorization": "Bearer race"}))
            await ctx.aclose()
            return result

        try:
            result = asyncio.run(scenario())
            self.assertEqual(result.status, "confirmed", result.summary)
            # Three reads; one single write and a burst of three: the allowance of 4.
            self.assertEqual(ctx.budget.used, 7)
            self.assertIn("LEFT CHANGED: role", result.evidence)
            self.assertEqual([m for m, _ in fixture.httpd.received].count("POST"), 4)
            self.assertTrue(all(auth == "Bearer race" for _, auth in fixture.httpd.received))
        finally:
            fixture.close()

    def test_run_context_denied_burst_sends_no_mutation(self):
        fixture = _StateFixture()
        ctx = RunContext.create(
            allowed_hosts=["127.0.0.1"], max_requests=6,
            gate_config={"active_enabled": True, "allow_mutating_replay": False,
                         "max_burst_size": 4})
        validator = ToctouValidator(
            allowed_hosts=["127.0.0.1"], burst_size=4, run_context=ctx)

        async def scenario():
            result = await validator.validate(_finding(), _ex(url=fixture.url))
            await ctx.aclose()
            return result

        try:
            result = asyncio.run(scenario())
            self.assertEqual(result.status, "skipped")
            self.assertEqual([m for m, _ in fixture.httpd.received].count("POST"), 0)
            self.assertEqual(ctx.budget.used, 1)  # baseline GET only
        finally:
            fixture.close()

    def test_a_single_write_that_flips_the_field_is_no_race(self):
        fixture = _StateFixture(single_flips=True)
        self.addCleanup(fixture.close)
        ctx = RunContext.create(
            allowed_hosts=["127.0.0.1"], max_requests=20,
            gate_config={"active_enabled": True, "allow_mutating_replay": True, "max_burst_size": 4})
        validator = ToctouValidator(allowed_hosts=["127.0.0.1"], burst_size=4, run_context=ctx)

        async def scenario():
            result = await validator.validate(_finding(), _ex(url=fixture.url))
            await ctx.aclose()
            return result
        result = asyncio.run(scenario())
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertIn("single POST", result.summary)
        self.assertIn(f"LEFT CHANGED: role on {fixture.url}", result.summary)
        self.assertEqual([m for m, _ in fixture.httpd.received], ["GET", "POST", "GET"])

    def test_skip_when_the_burst_ceiling_leaves_no_room_after_the_single_write(self):
        for ceiling in (1, 2):
            with self.subTest(ceiling=ceiling):
                use_policy(self, {"active_enabled": True, "allow_mutating_replay": True,
                                  "max_burst_size": ceiling})
                v = self.leg(ToctouValidator(allowed_hosts=["target.test"]))
                sent = self._bound(v, lambda n: (200, "ok"))
                # baseline read must return JSON with a non-privileged authority field
                with patch.object(v, "_get_json", new=AsyncMock(return_value=(200, {"role": "user"}))):
                    r = asyncio.run(v.validate(_finding(), _ex()))
                self.assertEqual(r.status, "skipped")
                self.assertIn("max_burst_size", r.summary)
                self.assertEqual(sent, [])

    def test_an_unanswered_single_write_is_inconclusive_and_sends_no_burst(self):
        v = self.leg(ToctouValidator(allowed_hosts=["target.test"], burst_size=4))
        sent = self._bound(v, lambda n: (429, "slow down"))
        with patch.object(v, "_get_json", new=AsyncMock(return_value=(200, {"role": "user"}))):
            r = asyncio.run(v.validate(_finding(), _ex()))
        self.assertEqual(r.status, "inconclusive", r.summary)
        self.assertEqual(len(sent), 1)

    def _bound(self, v, answer):
        """Bind `v` to a run under the test's policy (its max_burst_size) and whose transport answers answer(n) -> (status, text)
        for the n-th burst send; returns the list of methods sent."""
        import httpx
        from harness.testing_fixtures.fake_run import bind_run
        sent = []

        def handler(request):
            sent.append(request.method)
            status, text = answer(len(sent))
            return httpx.Response(status, text=text)
        bind_run(self, v, ["target.test"], handler=handler)
        return sent

    @patch("harness.global_throttle.acquire", new_callable=AsyncMock)
    def test_confirms_when_field_flips_under_concurrency(self, _t):
        v = self.leg(ToctouValidator(allowed_hosts=["target.test"], burst_size=4))
        reads = iter([(200, {"role": "user"}),      # baseline: not privileged
                      (200, {"role": "user"}),      # after one single write: still not
                      (200, {"role": "admin"})])    # verify: flipped
        # burst: every concurrent request returns a clean 200
        sent = self._bound(v, lambda n: (200, "ok"))
        with patch.object(v, "_get_json", new=AsyncMock(side_effect=lambda *a, **k: next(reads))):
            r = asyncio.run(v.validate(_finding(), _ex()))
        self.assertEqual(r.status, "confirmed")
        self.assertTrue(r.confirmed)
        self.assertIn("role", r.summary)
        self.assertEqual(len(sent), 4)              # one single write, then three together

    @patch("harness.global_throttle.acquire", new_callable=AsyncMock)
    def test_single_success_is_mass_assign_not_race(self, _t):
        # field flips, but only ONE concurrent request succeeds cleanly (rest
        # rejected) -> that's mass-assignment (sequence's case), not a race.
        v = self.leg(ToctouValidator(allowed_hosts=["target.test"], burst_size=4))
        reads = iter([(200, {"role": "user"}), (200, {"role": "user"}), (200, {"role": "admin"})])
        self._bound(v, lambda n: (200, "ok") if n == 2 else (409, "already applied"))
        with patch.object(v, "_get_json", new=AsyncMock(side_effect=lambda *a, **k: next(reads))):
            r = asyncio.run(v.validate(_finding(), _ex()))
        self.assertEqual(r.status, "not_confirmed")
        self.assertIn("mass-assignment", r.summary)

    @patch("harness.global_throttle.acquire", new_callable=AsyncMock)
    def test_not_confirmed_when_no_flip(self, _t):
        v = self.leg(ToctouValidator(allowed_hosts=["target.test"], burst_size=4))
        reads = iter([(200, {"role": "user"})] * 3)  # never flips
        self._bound(v, lambda n: (200, "ok"))
        with patch.object(v, "_get_json", new=AsyncMock(side_effect=lambda *a, **k: next(reads))):
            r = asyncio.run(v.validate(_finding(), _ex()))
        self.assertEqual(r.status, "not_confirmed")

    def test_registered_and_active(self):
        from harness.validators.registry import ValidatorRegistry
        reg = ValidatorRegistry({"validators": {"active_enabled": True}})
        self.assertIn("toctou", reg.validators)
        self.assertTrue(reg.validators["toctou"].active)


if __name__ == "__main__":
    unittest.main()
