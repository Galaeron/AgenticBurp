"""Per-origin back-off: a 429/503 answer's Retry-After (seconds or HTTP-date), else an
exponential back-off, delays that origin's next transport send, capped so a run
cannot hang; any other answer clears it."""
import asyncio
import email.utils
import time
import unittest
from unittest.mock import AsyncMock, patch

import httpx

from harness import global_throttle
from harness.global_throttle import GlobalRequestThrottle, retry_after_seconds
from harness.run_context import RunContext, TypedRequest


class RetryAfterParseTests(unittest.TestCase):
    def test_seconds_and_http_date(self):
        self.assertEqual(retry_after_seconds("7"), 7.0)
        now = time.time()
        date = email.utils.formatdate(now + 12, usegmt=True)
        self.assertAlmostEqual(retry_after_seconds(date, now=now), 12.0, delta=1.0)
        past = email.utils.formatdate(now - 60, usegmt=True)
        self.assertEqual(retry_after_seconds(past, now=now), 0.0)

    def test_unreadable_values_are_none(self):
        for value in (None, "", "-1", "soon", "1.5", "Mon, 99 Foo 2026"):
            with self.subTest(value=value):
                self.assertIsNone(retry_after_seconds(value))


class ThrottleBackoffTests(unittest.TestCase):
    def setUp(self):
        self.t = GlobalRequestThrottle()     # rate 0: no pacing, only back-off

    def _wait(self, origin="https://a.test"):
        with patch("harness.global_throttle.asyncio.sleep", new=AsyncMock()) as sleep:
            waited = asyncio.run(self.t.acquire_origin(origin))
        return waited, sleep

    def test_retry_after_is_honoured_even_with_no_rate(self):
        self.assertEqual(self.t.observe_response("https://a.test", 429, {"Retry-After": "5"}), 5.0)
        waited, sleep = self._wait()
        self.assertAlmostEqual(waited, 5.0, delta=0.2)
        sleep.assert_awaited_once()
        # Negative control: another origin is not delayed.
        self.assertEqual(self._wait("https://b.test")[0], 0.0)

    def test_exponential_without_retry_after_and_capped(self):
        delays = [self.t.observe_response("https://a.test", 503) for _ in range(8)]
        self.assertEqual(delays[:4], [1.0, 2.0, 4.0, 8.0])
        self.assertEqual(max(delays), global_throttle.BACKOFF_MAX_SECONDS)
        self.assertEqual(self.t.observe_response("https://a.test", 429, {"retry-after": "99999"}),
                         global_throttle.BACKOFF_MAX_SECONDS)
        self.assertLessEqual(self._wait()[0], global_throttle.BACKOFF_MAX_SECONDS)

    def test_any_other_answer_clears_the_backoff(self):
        self.t.observe_response("https://a.test", 429, {"Retry-After": "5"})
        self.t.observe_response("https://a.test", 200)
        self.assertEqual(self._wait()[0], 0.0)
        self.assertEqual(self.t.observe_response("https://a.test", 503), 1.0)  # count reset

    def test_control_other_statuses_set_nothing(self):
        for status in (200, 302, 404, 500, 502, None, "x"):
            self.assertEqual(self.t.observe_response("https://a.test", status,
                                                     {"Retry-After": "5"}), 0.0)
        self.assertEqual(self._wait()[0], 0.0)
        self.assertEqual(self.t.stats()["backoff"]["responses"], 0)


class _Target:
    """Answers each send with the next (status, headers) in `answers`."""

    def __init__(self, answers):
        self.answers = list(answers)
        self.sent_at = []

    async def request(self, method, url, **kwargs):
        self.sent_at.append(time.monotonic())
        status, headers = self.answers.pop(0)
        return httpx.Response(status, headers=headers, text="",
                              request=httpx.Request(method, url))


class TransportBackoffTests(unittest.TestCase):
    """Caller level: the run transport's sends feed and obey the back-off."""

    def setUp(self):
        global_throttle.throttle.reset_backoff()
        self.addCleanup(global_throttle.throttle.reset_backoff)

    def _two_sends(self, answers):
        ctx = RunContext.create(allowed_hosts=["backoff.test"])
        target = _Target(answers)

        async def go():
            for _ in range(2):
                await ctx.target_transport().execute(
                    TypedRequest("GET", "https://backoff.test/a"), capability="benign")
        with patch.object(ctx, "default_client", return_value=target):
            asyncio.run(go())
        return target.sent_at[1] - target.sent_at[0]

    def test_429_retry_after_delays_the_next_send(self):
        gap = self._two_sends([(429, {"Retry-After": "1"}), (200, {})])
        self.assertGreaterEqual(gap, 0.9)

    def test_control_a_200_does_not_delay(self):
        gap = self._two_sends([(200, {"Retry-After": "1"}), (200, {})])
        self.assertLess(gap, 0.5)


if __name__ == "__main__":
    unittest.main()
