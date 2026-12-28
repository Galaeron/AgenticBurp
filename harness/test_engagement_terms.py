"""Engagement terms: parsed strictly from config, enforced at the send gate (every
transport hop, SafetyGate.authorize) and the tool gate (tool_runner), with controls
showing a run without terms behaves as before."""
import datetime as dt
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

from harness import config_model, engagement_terms, ffuf_runner, tool_runner
from harness.engagement_terms import EngagementTerms, TermsError
from harness.run_context import RunContext, TypedRequest

_PAST = {"start": "2026-01-01", "end": "2026-01-31"}
_FUTURE = {"start": "2999-01-01", "end": "2999-01-31"}
_NOW_OPEN = {"start": "2000-01-01", "end": "2999-12-31"}


class _Client:
    """A target that answers 200 and records what was sent."""

    def __init__(self):
        self.sent = []

    async def request(self, method, url, **kwargs):
        self.sent.append((method, url))
        return httpx.Response(200, text="ok", request=httpx.Request(method, url))


def _send(ctx, method="GET", url="https://target.test/ordinary"):
    import asyncio
    client = _Client()
    with patch.object(ctx, "default_client", return_value=client):
        out = asyncio.run(ctx.target_transport().execute(
            TypedRequest(method, url, body="a=1" if method != "GET" else None),
            capability="benign"))
    return out, client


def _ctx(terms=None, **gate):
    config = {"engagement_terms": terms} if terms is not None else {}
    return RunContext.create(allowed_hosts=["target.test", "other.test", "x.excluded.test"],
                             gate_config=gate or None, config=config)


class ConfigTests(unittest.TestCase):
    def test_committed_config_sets_no_terms(self):
        shipped = config_model.shipped_config()
        self.assertNotIn("engagement_terms", shipped)   # config.yaml values unchanged
        terms = EngagementTerms.from_config(None)
        self.assertFalse(terms.active)
        self.assertEqual(terms, EngagementTerms())

    def test_local_yaml_dates_and_offsets_parse(self):
        with tempfile.TemporaryDirectory() as tmp:
            local = Path(tmp) / "config.local.yaml"
            local.write_text("engagement_terms:\n  start: 2026-12-01\n  end: 2026-12-20\n"
                             "  timezone: '+01:00'\n  daily_hours: '22:00-06:00'\n"
                             "  excluded_hosts: ['*.prod.test', '10.0.0.0/8']\n"
                             "  forbidden_tool_categories: [sql_injection]\n"
                             "  max_phase: scanning\n  operator: A. Tester\n  target: t.test\n",
                             encoding="utf-8")
            loaded = config_model.load_config(local_path=local)
        terms = EngagementTerms.from_config(loaded)
        tz = dt.timezone(dt.timedelta(hours=1))
        self.assertTrue(terms.active)
        self.assertEqual(terms.start, dt.datetime(2026, 12, 1, tzinfo=tz))
        self.assertEqual(terms.end, dt.datetime(2026, 12, 21, tzinfo=tz))  # the whole end day
        self.assertEqual(terms.daily_hours, (22 * 60, 6 * 60))
        self.assertEqual(terms.operator, "A. Tester")
        inside = dt.datetime(2026, 12, 10, 23, 30, tzinfo=tz)
        self.assertEqual(terms.window_denial(inside), "")
        self.assertIn("daily hours", terms.window_denial(inside.replace(hour=12)))
        self.assertIn("ended", terms.window_denial(dt.datetime(2026, 12, 21, 0, 0, tzinfo=tz)))
        self.assertIn("not started", terms.window_denial(dt.datetime(2026, 11, 30, 23, tzinfo=tz)))

    def test_bad_terms_are_config_errors(self):
        for bad, needle in (({"end": "tomorrow"}, "end must be a date"),
                            ({"start": "2026-02-01", "end": "2026-01-01"}, "after"),
                            ({"max_phase": "pwn"}, "max_phase"),
                            ({"forbidden_tool_categories": ["nuke"]}, "forbidden_tool_categories"),
                            ({"excluded_hosts": ["http://a b"]}, "excluded_hosts"),
                            ({"daily_hours": "9-17"}, "daily_hours"),
                            ({"timezone": "Europe/Paris"}, "timezone")):
            with self.subTest(bad=bad):
                with self.assertRaises(config_model.ConfigError) as caught:
                    config_model.build_config({"engagement_terms": bad})
                self.assertTrue(any(needle in p for p in caught.exception.problems),
                                caught.exception.problems)
        with self.assertRaises(config_model.ConfigError):   # unknown key
            config_model.build_config({"engagement_terms": {"ends": "2026-01-01"}})
        with self.assertRaises(TermsError):
            EngagementTerms.from_mapping({"bogus": 1})


class SendGateTests(unittest.TestCase):
    def test_send_after_the_window_ended_is_refused_and_logged(self):
        ctx = _ctx(_PAST)
        before = engagement_terms.refusals.count
        with self.assertLogs("harness.engagement_terms", "WARNING"):
            out, client = _send(ctx)
        self.assertEqual(out.outcome, "blocked")
        self.assertIn("window has ended", out.error)
        self.assertEqual(client.sent, [])
        self.assertEqual(ctx.budget.used, 0)
        self.assertGreater(engagement_terms.refusals.count, before)
        self.assertEqual(engagement_terms.refusals.snapshot()[-1]["kind"], "send")
        # The gate itself refuses too, so a caller that checks it directly is covered.
        self.assertFalse(ctx.gate.authorize(validator_name="benign", method="GET",
                                            url="https://target.test/x").allowed)

    def test_send_before_the_window_starts_is_refused(self):
        out, client = _send(_ctx(_FUTURE))
        self.assertEqual((out.outcome, client.sent), ("blocked", []))
        self.assertIn("not started", out.error)

    def test_excluded_host_is_refused_even_in_scope(self):
        ctx = _ctx({"excluded_hosts": ["*.excluded.test"]})
        out, client = _send(ctx, url="https://x.excluded.test/a")
        self.assertEqual((out.outcome, client.sent), ("blocked", []))
        self.assertIn("excluded by the engagement terms", out.error)
        # Negative control: another in-scope host is still sent to.
        out, client = _send(ctx, url="https://other.test/a")
        self.assertEqual(out.outcome, "ok")
        self.assertEqual(len(client.sent), 1)

    def test_max_phase_gates_sends(self):
        active = {"active_enabled": True, "allow_mutating_replay": True}
        recon = _ctx({"max_phase": "recon"}, **active)
        out, client = _send(recon)
        self.assertEqual((out.outcome, client.sent), ("blocked", []))
        self.assertIn("recon", out.error)
        scanning = _ctx({"max_phase": "scanning"}, **active)
        out, client = _send(scanning, method="POST")
        self.assertEqual((out.outcome, client.sent), ("blocked", []))
        self.assertIn("max_phase", out.error)
        out, _client_ = _send(scanning)                         # a read-only send passes
        self.assertEqual(out.outcome, "ok")
        exploit = _ctx({"max_phase": "exploitation"}, **active)
        self.assertEqual(_send(exploit, method="POST")[0].outcome, "ok")

    def test_control_no_terms_and_an_open_window_send_as_before(self):
        for terms in (None, _NOW_OPEN):
            with self.subTest(terms=terms):
                out, client = _send(_ctx(terms))
                self.assertEqual(out.outcome, "ok")
                self.assertEqual(client.sent, [("GET", "https://target.test/ordinary")])

    def test_policy_status_reports_the_terms(self):
        self.assertEqual(_ctx().target_policy.status()["engagement_terms"]["active"], False)
        status = _ctx(_PAST).target_policy.status()["engagement_terms"]
        self.assertTrue(status["active"])
        self.assertEqual(status["end"], "2026-02-01T00:00:00+00:00")


class ToolGateTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(engagement_terms.set_default, EngagementTerms())

    def _bound(self, terms):
        token = engagement_terms.bind(EngagementTerms.from_mapping(terms))
        self.addCleanup(engagement_terms.unbind, token)

    def test_forbidden_category_is_never_launched(self):
        self._bound({"forbidden_tool_categories": ["sql_injection"]})
        with patch("subprocess.Popen", side_effect=AssertionError("launched")):
            with self.assertRaises(tool_runner.ToolRefusedByTerms) as caught:
                tool_runner.run_process(["sqlmap", "-u", "x"], timeout=5,
                                        category="sql_injection", phase="exploitation")
        self.assertIn("forbidden", str(caught.exception))

    def test_window_phase_and_host_refuse_a_tool(self):
        for terms, kwargs in ((_PAST, {}), ({"max_phase": "scanning"}, {"phase": "exploitation"}),
                              ({"excluded_hosts": ["prod.test"]},
                               {"target_url": "https://prod.test/"})):
            with self.subTest(terms=terms):
                token = engagement_terms.bind(EngagementTerms.from_mapping(terms))
                try:
                    with patch("subprocess.Popen", side_effect=AssertionError("launched")):
                        with self.assertRaises(tool_runner.ToolRefusedByTerms):
                            tool_runner.run_process(["tool"], timeout=5, **kwargs)
                finally:
                    engagement_terms.unbind(token)

    def test_process_default_applies_when_none_is_bound(self):
        engagement_terms.set_default(EngagementTerms.from_mapping(_PAST))
        receipt: dict = {}
        with patch("subprocess.Popen", side_effect=AssertionError("launched")):
            with self.assertRaises(tool_runner.ToolRefusedByTerms):
                tool_runner.run("alpine:3", ["true"], timeout=5, receipt=receipt)
        self.assertEqual(receipt["outcome"], "refused_by_terms")

    def test_ffuf_caller_reports_the_refusal(self):
        self._bound({"forbidden_tool_categories": ["content_discovery"]})
        with patch.object(tool_runner, "run_process", side_effect=AssertionError("launched")):
            result = ffuf_runner.run_sync("https://target.test/", state_changing=True)
        self.assertIn("Refused by engagement terms", result.error)

    def test_control_ffuf_runs_without_terms_and_with_other_categories_forbidden(self):
        fake = tool_runner.ProcessResult(args=[], returncode=0, stdout="", stderr="",
                                         outcome="exit", cleanup="not_needed",
                                         containment="job")
        for terms in (None, {"forbidden_tool_categories": ["sql_injection"]}):
            with self.subTest(terms=terms):
                token = engagement_terms.bind(EngagementTerms.from_mapping(terms))
                try:
                    with patch.object(tool_runner, "run_process", return_value=fake) as launched:
                        result = ffuf_runner.run_sync("https://target.test/", state_changing=True)
                finally:
                    engagement_terms.unbind(token)
                launched.assert_called_once()
                self.assertEqual(launched.call_args.kwargs["category"], "content_discovery")
                self.assertNotIn("Refused", result.error or "")

    def test_broker_refuses_unknown_category_or_phase(self):
        for kwargs in ({"category": "nuke"}, {"phase": "pwn"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(tool_runner.ToolBrokerRejected):
                tool_runner.ToolBroker(image="alpine:3", timeout=5, **kwargs)


if __name__ == "__main__":
    unittest.main()
