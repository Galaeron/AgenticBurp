"""Transport politeness (harness/transport_politeness.py) through TargetTransport.

Every test sends through RunContext.executor().execute() to REAL 127.0.0.1 fixtures
this module owns, and asserts on what the fixture received. Pauses run on a fake
clock (transport_politeness._clock/_sleep), so no test waits for a Retry-After. Each
behaviour has a negative control: the same send with the knob off (today's
behaviour) or with the exemption removed.
"""
from __future__ import annotations

import asyncio
import email.utils
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from harness import global_throttle, policy_refusal, transport_politeness as tp
from harness.models import Finding, HttpExchange
from harness.run_context import RunContext, TypedRequest
from harness.validators.rate_limit_validator import RateLimitValidator


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _serve(self):
        srv = self.server
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        path = self.path.split("?", 1)[0]
        with srv.lock:
            srv.received.append({"method": self.command, "path": path,
                                 "ua": self.headers.get("User-Agent")})
            srv.active += 1
            srv.max_active = max(srv.max_active, srv.active)
            queue = srv.script.get(path)
            status, headers = queue.pop(0) if queue else (200, {})
        try:
            if path == "/slow":
                time.sleep(0.15)
            body = b"ok"
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        finally:
            with srv.lock:
                srv.active -= 1

    do_GET = do_POST = do_HEAD = _serve


class _Fixture:
    def __init__(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.httpd.received, self.httpd.script = [], {}
        self.httpd.lock = threading.Lock()
        self.httpd.active = self.httpd.max_active = 0
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05},
                         daemon=True).start()
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def script(self, path, *responses):
        self.httpd.script[path] = list(responses)

    def sent(self, path=None):
        return [r for r in self.httpd.received if path is None or r["path"] == path]

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class _FakeClock:
    def __init__(self):
        self.now, self.slept = 1000.0, 0.0

    def __call__(self):
        return self.now

    async def sleep(self, seconds):
        self.now += seconds
        self.slept += seconds


def _backoff(**over):
    return {"enabled": True, "initial_seconds": 1.0, "max_seconds": 60.0,
            "max_retry_after_seconds": 600.0, "max_wait_seconds": 30.0, "max_retries": 0, **over}


class _Base(unittest.TestCase):
    def setUp(self):
        global_throttle.throttle.reset_origin_politeness()
        self.a, self.b = _Fixture(), _Fixture()
        self.clock = _FakeClock()
        for name, value in (("_clock", self.clock), ("_sleep", self.clock.sleep),
                            ("_wall", lambda: 1_800_000_000.0)):
            p = patch.object(tp, name, value)
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        global_throttle.throttle.reset_origin_politeness()
        self.a.close()
        self.b.close()

    def ctx(self, transport=None, **gate):
        return RunContext.create(
            allowed_hosts=["127.0.0.1"], config={"transport": transport or {}},
            gate_config={"active_enabled": True, "allow_mutating_replay": True, **gate})

    def run_sends(self, ctx, *sends):
        async def go():
            out = []
            for method, url, kw in sends:
                out.append(await ctx.executor().execute(
                    TypedRequest(method, url, headers=kw.get("headers", {}), body=kw.get("body")),
                    capability=kw.get("capability", "probe")))
            await ctx.aclose()
            return out
        return asyncio.run(go())


class HostBackoffTests(_Base):
    def test_retry_after_seconds_pauses_that_origin_only(self):
        self.a.script("/x", (429, {"Retry-After": "2"}))
        ctx = self.ctx({"backoff": _backoff()})
        first, second, other = self.run_sends(
            ctx, ("GET", f"{self.a.base}/x", {}), ("GET", f"{self.a.base}/y", {}),
            ("GET", f"{self.b.base}/z", {}))
        self.assertEqual((first.status, second.status, other.status), (429, 200, 200))
        self.assertAlmostEqual(self.clock.slept, 2.0)      # only the second send waited
        self.assertEqual(len(self.a.sent()), 2)
        self.assertEqual(len(self.b.sent()), 1)
        (row,) = ctx.health_report()["hosts_paused"]
        self.assertEqual((row["origin"], row["pauses"], row["paused_seconds"]),
                         (self.a.base, 1, 2.0))
        self.assertEqual((row["waited_sends"], row["refused_sends"], row["statuses"]),
                         (1, 0, {"429": 1}))

    def test_other_origin_never_waits(self):
        self.a.script("/x", (429, {"Retry-After": "5"}))
        ctx = self.ctx({"backoff": _backoff()})
        self.run_sends(ctx, ("GET", f"{self.a.base}/x", {}), ("GET", f"{self.b.base}/z", {}))
        self.assertEqual(self.clock.slept, 0.0)

    def test_http_date_retry_after(self):
        when = email.utils.formatdate(1_800_000_000.0 + 5, usegmt=True)
        self.a.script("/x", (503, {"Retry-After": when}))
        ctx = self.ctx({"backoff": _backoff()})
        self.run_sends(ctx, ("GET", f"{self.a.base}/x", {}), ("GET", f"{self.a.base}/y", {}))
        self.assertAlmostEqual(self.clock.slept, 5.0)

    def test_no_retry_after_doubles_the_pause_and_an_answer_resets_it(self):
        self.a.script("/x", (429, {}), (429, {}), (429, {}))
        ctx = self.ctx({"backoff": _backoff()})
        remaining = []

        async def go():
            ex = ctx.executor()
            for _ in range(3):
                await ex.execute(TypedRequest("GET", f"{self.a.base}/x"), capability="probe")
                remaining.append(global_throttle.throttle.origin_pause_remaining(
                    self.a.base, self.clock()))
            await ex.execute(TypedRequest("GET", f"{self.a.base}/ok"), capability="probe")
            self.clock.now += 100
            self.a.script("/x", (429, {}))
            await ex.execute(TypedRequest("GET", f"{self.a.base}/x"), capability="probe")
            remaining.append(global_throttle.throttle.origin_pause_remaining(
                self.a.base, self.clock()))
            await ctx.aclose()
        asyncio.run(go())
        self.assertEqual(remaining, [1.0, 2.0, 4.0, 1.0])

    def test_a_pause_longer_than_the_wait_bound_is_refused_unsent(self):
        self.a.script("/x", (429, {"Retry-After": "120"}))
        ctx = self.ctx({"backoff": _backoff(max_wait_seconds=30)})
        first, refused = self.run_sends(
            ctx, ("GET", f"{self.a.base}/x", {}), ("GET", f"{self.a.base}/y", {}))
        self.assertEqual(first.status, 429)
        self.assertEqual(refused.outcome, "host_paused")
        self.assertFalse(refused.executed)
        self.assertIsNone(refused.status)
        self.assertEqual(refused.artifact.transport_outcome, "host_paused")
        self.assertEqual([r["path"] for r in self.a.sent()], ["/x"])   # /y never sent
        self.assertEqual(self.clock.slept, 0.0)
        self.assertEqual(policy_refusal.category_for_outcome(refused.outcome),
                         policy_refusal.HOST_PAUSED)
        self.assertEqual(ctx.health_report()["hosts_paused"][0]["refused_sends"], 1)
        self.assertEqual(ctx.health.paused_routes(), [])

    def test_a_refused_send_is_no_session_feedback(self):
        self.a.script("/x", (429, {"Retry-After": "120"}))
        ctx = self.ctx({"backoff": _backoff()})
        ctx.sessions.register("s1", "alice", headers={"Authorization": "Bearer t"},
                              allowed_origins=[self.a.base])
        session = ctx.sessions.get("s1")
        before = (session.health, session.auth_failures)

        async def go():
            ex = ctx.executor()
            await ex.execute(TypedRequest("GET", f"{self.a.base}/x"), capability="probe",
                             session_ref="s1")
            out = await ex.execute(TypedRequest("GET", f"{self.a.base}/y"), capability="probe",
                                   session_ref="s1")
            await ctx.aclose()
            return out
        out = asyncio.run(go())
        self.assertEqual(out.outcome, "host_paused")
        self.assertEqual((session.health, session.auth_failures), before)

    def test_cancel_during_a_pause_wait_is_cancelled_unsent(self):
        self.a.script("/x", (429, {"Retry-After": "10"}))
        ctx = self.ctx({"backoff": _backoff()})

        async def cancelling_sleep(seconds):
            await self.clock.sleep(seconds)
            ctx.cancel.cancel()
        with patch.object(tp, "_sleep", cancelling_sleep):
            _, out = self.run_sends(ctx, ("GET", f"{self.a.base}/x", {}),
                                    ("GET", f"{self.a.base}/y", {}))
        self.assertEqual(out.outcome, "cancelled")
        self.assertEqual(len(self.a.sent()), 1)

    def test_off_is_todays_behaviour(self):
        self.a.script("/x", (429, {"Retry-After": "2"}))
        ctx = self.ctx({})
        first, second = self.run_sends(
            ctx, ("GET", f"{self.a.base}/x", {}), ("GET", f"{self.a.base}/y", {}))
        self.assertEqual((first.status, second.status), (429, 200))
        self.assertEqual(self.clock.slept, 0.0)
        self.assertEqual(ctx.health_report()["hosts_paused"], [])
        self.assertEqual(global_throttle.throttle.origin_pause_remaining(self.a.base, self.clock()), 0.0)


class RetryTests(_Base):
    def test_bodiless_get_is_resent_after_the_pause(self):
        self.a.script("/x", (429, {"Retry-After": "1"}))
        ctx = self.ctx({"backoff": _backoff(max_retries=2)})
        (out,) = self.run_sends(ctx, ("GET", f"{self.a.base}/x", {}))
        self.assertEqual(out.status, 200)
        self.assertEqual(len(self.a.sent("/x")), 2)
        self.assertAlmostEqual(self.clock.slept, 1.0)

    def test_retries_are_bounded(self):
        self.a.script("/x", *[(503, {"Retry-After": "1"})] * 5)
        ctx = self.ctx({"backoff": _backoff(max_retries=2)})
        (out,) = self.run_sends(ctx, ("GET", f"{self.a.base}/x", {}))
        self.assertEqual(out.status, 503)
        self.assertEqual(len(self.a.sent("/x")), 3)

    def test_post_and_a_get_with_a_body_are_never_resent(self):
        self.a.script("/p", (429, {"Retry-After": "1"}))
        self.a.script("/g", (429, {"Retry-After": "1"}))
        ctx = self.ctx({"backoff": _backoff(max_retries=2)})
        post, get_body = self.run_sends(
            ctx, ("POST", f"{self.a.base}/p", {"body": "a=1"}),
            ("GET", f"{self.a.base}/g", {"body": "q"}))
        self.assertEqual((post.status, get_body.status), (429, 429))
        self.assertEqual((len(self.a.sent("/p")), len(self.a.sent("/g"))), (1, 1))

    def test_a_pause_over_the_wait_bound_is_not_retried(self):
        self.a.script("/x", (429, {"Retry-After": "300"}))
        ctx = self.ctx({"backoff": _backoff(max_retries=2)})
        (out,) = self.run_sends(ctx, ("GET", f"{self.a.base}/x", {}))
        self.assertEqual(out.status, 429)       # the target's answer, not a refusal
        self.assertEqual(len(self.a.sent("/x")), 1)

    def test_burst_leg_get_is_not_resent(self):
        self.a.script("/x", (429, {"Retry-After": "1"}))
        ctx = self.ctx({"backoff": _backoff(max_retries=2)})
        (out,) = self.run_sends(ctx, ("GET", f"{self.a.base}/x",
                                      {"capability": "race_condition_validator"}))
        self.assertEqual(out.status, 429)
        self.assertEqual(len(self.a.sent("/x")), 1)

    def test_off_never_resends(self):
        self.a.script("/x", (429, {"Retry-After": "1"}))
        (out,) = self.run_sends(self.ctx({}), ("GET", f"{self.a.base}/x", {}))
        self.assertEqual(out.status, 429)
        self.assertEqual(len(self.a.sent("/x")), 1)


class InFlightCapTests(_Base):
    def _burst(self, transport, n=6):
        ctx = self.ctx(transport)

        async def go():
            ex = ctx.executor()
            outs = await asyncio.gather(*[
                ex.execute(TypedRequest("GET", f"{self.a.base}/slow"), capability="probe")
                for _ in range(n)])
            await ctx.aclose()
            return outs
        outs = asyncio.run(go())
        self.assertEqual([o.status for o in outs], [200] * n)
        return self.a.httpd.max_active

    def test_cap_bounds_concurrent_sends(self):
        self.assertLessEqual(self._burst({"max_in_flight_per_origin": 2}), 2)
        self.assertEqual(global_throttle.throttle.origin_in_flight(self.a.base), 0)

    def test_off_is_unbounded(self):
        self.assertGreater(self._burst({}), 2)


class OracleLegTests(_Base):
    """The rate-limit leg must see the raw 429s even while another leg paused the host."""

    def _rate_limit(self, ctx):
        exchange = HttpExchange(url=f"{self.a.base}/api/feedback", method="POST",
                                request_headers={"Content-Type": "application/json"},
                                request_body='{"comment":"x"}', response_status=200)
        finding = Finding(vulnerability_class="rate_limit", confidence=0.5, summary="s",
                          evidence="e", suggested_test="t", basis="derived")

        async def go():
            # Another leg's GET draws a 429 with a long Retry-After: the origin is paused.
            await ctx.executor().execute(TypedRequest("GET", f"{self.a.base}/x"),
                                         capability="probe")
            v = RateLimitValidator(allowed_hosts=["127.0.0.1"], min_attempts=5, run_context=ctx)
            result = await v.validate(finding, exchange)
            await ctx.aclose()
            return result
        self.a.script("/x", (429, {"Retry-After": "120"}))
        self.a.script("/api/feedback", (200, {}), (200, {}), (429, {"Retry-After": "120"}))
        return asyncio.run(go())

    def test_rate_limit_leg_sees_its_429(self):
        ctx = self.ctx({"backoff": _backoff(max_retries=2)}, max_burst_size=5)
        result = self._rate_limit(ctx)
        self.assertIn("IS limited", result.summary)
        self.assertEqual(len(self.a.sent("/api/feedback")), 3)

    def test_control_without_the_exemption_the_leg_is_refused(self):
        ctx = self.ctx({"backoff": _backoff(max_retries=2)}, max_burst_size=5)
        with patch.object(tp, "RAW_ORACLE_CAPABILITIES", frozenset()):
            result = self._rate_limit(ctx)
        self.assertNotIn("IS limited", result.summary)
        self.assertNotEqual(result.status, "confirmed")
        self.assertEqual(self.a.sent("/api/feedback"), [])

    def test_an_oracle_429_pauses_others_without_escalating(self):
        self.a.script("/x", (429, {}), (429, {}))
        ctx = self.ctx({"backoff": _backoff()})
        self.run_sends(ctx, ("POST", f"{self.a.base}/x", {"capability": "rate_limit", "body": "a"}),
                       ("POST", f"{self.a.base}/x", {"capability": "rate_limit", "body": "a"}))
        self.assertEqual(global_throttle.throttle.origin_pause_remaining(self.a.base, self.clock()), 1.0)
        self.assertEqual(self.clock.slept, 0.0)          # the oracle leg itself never waited


class IdentificationTests(_Base):
    CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0"

    def _ident(self, **over):
        return {"identification": {"enabled": True, "origins": [self.a.base],
                                   "label": "AcmeSec-assessment", "reference": "ENG-2026-114",
                                   **over}}

    def _uas(self, transport):
        self.run_sends(self.ctx(transport),
                       ("GET", f"{self.a.base}/1", {"headers": {"User-Agent": self.CHROME}}),
                       ("GET", f"{self.b.base}/2", {"headers": {"User-Agent": self.CHROME}}),
                       ("GET", f"{self.b.base}/3", {}))
        return self.a.sent()[0]["ua"], self.b.sent("/2")[0]["ua"], self.b.sent("/3")[0]["ua"]

    def test_listed_origin_only(self):
        listed, unlisted, unlisted_default = self._uas(self._ident())
        self.assertEqual(listed, "AcmeSec-assessment (authorized security assessment; ref ENG-2026-114)")
        self.assertEqual(unlisted, self.CHROME)
        self.assertTrue(unlisted_default.startswith("python-httpx/"), unlisted_default)

    def test_off_keeps_todays_user_agent(self):
        listed, _, _ = self._uas({})
        self.assertEqual(listed, self.CHROME)

    def test_the_default_label_names_no_product(self):
        # Owner decision 2026-11-29: the label a target's SOC sees is product-neutral.
        ident = self._ident(reference="")
        del ident["identification"]["label"]
        listed, unlisted, _ = self._uas(ident)
        self.assertEqual(listed, "Security-Assessment (authorized security assessment)")
        self.assertNotIn("agenticburp", listed.lower())
        self.assertEqual(unlisted, self.CHROME)       # unlisted origins are unaffected

    def test_secret_looking_reference_is_dropped(self):
        listed, _, _ = self._uas(self._ident(reference="token=abc123"))
        self.assertEqual(listed, "AcmeSec-assessment (authorized security assessment)")

    def test_inexact_origin_entries_are_ignored(self):
        listed, _, _ = self._uas(self._ident(origins=[f"{self.a.base}/app", "http://127.0.0.1:*"]))
        self.assertEqual(listed, self.CHROME)

    def test_redirect_to_an_unlisted_origin_is_not_identified(self):
        self.a.script("/r", (302, {"Location": f"{self.b.base}/landing"}))
        self.run_sends(self.ctx(self._ident()), ("GET", f"{self.a.base}/r", {}))
        self.assertTrue(self.a.sent("/r")[0]["ua"].startswith("AcmeSec-assessment"))
        self.assertTrue(self.b.sent("/landing")[0]["ua"].startswith("python-httpx/"))


class PolicyUnitTests(unittest.TestCase):
    def test_reference_rules(self):
        for ok in ("ENG-2026-114", "https://sec.example.org/a/114", "ticket#77"):
            self.assertEqual(tp.reference_problem(ok), "", ok)
        for bad in ("has space", "éclair", "x" * 65, "session=1", "eyJhbGciOi",
                    "Zm9vYmFyYmF6cXV4cXV1eHF1dXhxdXV4"):
            self.assertTrue(tp.reference_problem(bad), bad)

    def test_retry_after_parsing(self):
        self.assertEqual(tp.retry_after_seconds("7"), 7.0)
        self.assertEqual(tp.retry_after_seconds(
            email.utils.formatdate(100.0, usegmt=True), now_wall=90.0), 10.0)
        self.assertEqual(tp.retry_after_seconds(
            email.utils.formatdate(100.0, usegmt=True), now_wall=200.0), 0.0)
        for bad in (None, "", "soon", "-3"):
            self.assertIsNone(tp.retry_after_seconds(bad), bad)

    def test_shipped_config_is_all_off(self):
        import yaml
        from pathlib import Path
        cfg = yaml.safe_load((Path(__file__).parent / "config.yaml").read_text(encoding="utf-8"))
        pol = tp.Policy.from_transport(cfg["transport"])
        self.assertEqual((pol.backoff, pol.max_in_flight, pol.user_agent, pol.identify_origins),
                         (False, 0, "", frozenset()))

    def test_host_paused_is_framed_as_policy(self):
        text = policy_refusal.frame(policy_refusal.category_for_outcome("host_paused"), "r")
        self.assertIn("[host_paused]", text)


if __name__ == "__main__":
    unittest.main()
