"""VG-4 unit tests for harness.adaptive_pacing.OriginPacer (fake clock)."""
import asyncio
import email.utils
import time
import unittest
from unittest import mock

from harness import adaptive_pacing
from harness.adaptive_pacing import OriginPacer

A = "http://a.test"
B = "http://b.test"


class _Clock:
    def __init__(self):
        self.now = [1000.0]

    def __call__(self):
        return self.now[0]

    def advance(self, s):
        self.now[0] += s


def _pacer(**kw):
    clock = _Clock()
    kw.setdefault("enabled", True)
    return OriginPacer(clock=clock, **kw), clock


class OriginPacerTests(unittest.TestCase):
    def test_disabled_never_parks(self):
        p, _ = _pacer(enabled=False)
        self.assertEqual(p.observe(A, 429, "5"), 0.0)
        self.assertEqual(p.wait_for(A), 0.0)
        self.assertEqual(p.stats()["parks"], 0)

    def test_a_park_is_logged_and_a_success_is_not(self):
        p, _ = _pacer()
        with self.assertLogs("harness.adaptive_pacing", level="WARNING") as logs:
            p.observe(A, 429, "5")
        self.assertEqual(len(logs.output), 1)
        self.assertIn("parking it for 5.0 s", logs.output[0])
        with self.assertNoLogs("harness.adaptive_pacing", level="WARNING"):
            p.observe(A, 200, None)
            p.observe(A, 500, None)

    def test_retry_after_seconds(self):
        p, clock = _pacer()
        self.assertEqual(p.observe(A, 429, "3"), 3.0)
        self.assertEqual(p.wait_for(A), 3.0)
        clock.advance(3)
        self.assertEqual(p.wait_for(A), 0.0)

    def test_retry_after_http_date(self):
        p, _ = _pacer()
        date = email.utils.formatdate(time.time() + 10, usegmt=True)
        park = p.observe(A, 503, date)
        self.assertTrue(9.0 <= park <= 10.0, park)
        self.assertTrue(9.0 <= p.wait_for(A) <= 10.0)

    def test_backoff_without_usable_retry_after(self):
        p, _ = _pacer(max_park_s=10.0)
        self.assertEqual(p.observe(A, 429, None), 2.0)
        self.assertEqual(p.observe(A, 429, "soon"), 4.0)
        self.assertEqual(p.observe(A, 503, ""), 8.0)
        self.assertEqual(p.observe(A, 429, None), 10.0)   # 16 capped at max_park_s

    def test_success_resets_streak(self):
        p, _ = _pacer()
        self.assertEqual(p.observe(A, 429, None), 2.0)
        self.assertEqual(p.observe(A, 200, None), 0.0)
        self.assertEqual(p.observe(A, 429, None), 2.0)

    def test_huge_retry_after_is_clamped(self):
        p, _ = _pacer(max_park_s=30.0)
        self.assertEqual(p.observe(A, 429, "99999"), 30.0)
        self.assertEqual(p.wait_for(A), 30.0)
        self.assertEqual(p.stats()["max_park_s_seen"], 30.0)

    def test_payload_caused_5xx_never_parks(self):
        p, _ = _pacer()
        for status in (500, 502, 504):
            self.assertEqual(p.observe(A, status, "5"), 0.0)
            self.assertEqual(p.wait_for(A), 0.0)
        self.assertEqual(p.stats()["parks"], 0)

    def test_origins_are_independent(self):
        p, _ = _pacer()
        p.observe(A, 429, "5")
        self.assertEqual(p.wait_for(B), 0.0)
        self.assertEqual(p.observe(B, 429, None), 2.0)   # B's own streak starts at 1
        self.assertEqual(p.wait_for(A), 5.0)

    def test_stats(self):
        p, _ = _pacer()
        p.observe(A, 429, "3")
        p.observe(B, 503, "4")
        self.assertEqual(p.stats(), {"enabled": True, "parks": 2,
                                     "total_park_s": 7.0, "max_park_s_seen": 4.0})


class PauseTests(unittest.TestCase):
    def tearDown(self):
        adaptive_pacing.configure({})

    def test_pause_slices_and_honours_cancel(self):
        adaptive_pacing.configure({"enabled": True, "max_park_seconds": 30})
        adaptive_pacing.pacer.observe(A, 429, "3")
        slept = []

        async def fake_sleep(s):
            slept.append(s)

        cancel = mock.Mock(cancelled=False)
        with mock.patch.object(adaptive_pacing, "_sleep", fake_sleep):
            total = asyncio.run(adaptive_pacing.pause(A, cancel))
        self.assertTrue(all(s <= 1.0 for s in slept), slept)
        self.assertTrue(2.9 <= total <= 3.0, total)

        slept.clear()
        cancel = mock.Mock(cancelled=True)
        with mock.patch.object(adaptive_pacing, "_sleep", fake_sleep):
            self.assertEqual(asyncio.run(adaptive_pacing.pause(A, cancel)), 0.0)
        self.assertEqual(slept, [])

    def test_configure_empty_is_disabled(self):
        adaptive_pacing.configure({})
        self.assertFalse(adaptive_pacing.pacer.enabled)
        self.assertEqual(adaptive_pacing.pacer.observe(A, 429, "5"), 0.0)


if __name__ == "__main__":
    unittest.main()
