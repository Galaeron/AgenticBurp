"""Per-host negative memory: what tested as a controlled negative on one host.

Unit level on pattern_memory, and caller level through Orchestrator._validate_findings
(records) and Orchestrator._apply_known_negatives (orders last / skips) with a stub
validator (temp store and temp memory files, no model or network). Negative controls:
an error, a skip and an inconclusive negative are never recorded; another host, another
config fingerprint and another validator version do not see the entry; with the skip
flag off nothing is skipped.
"""
import asyncio
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from harness import pattern_memory as pm
from harness.models import AgentReport, Finding, HttpExchange
from harness.run_context import RunContext
from harness.testing_fixtures.fake_store import temp_store
from harness.validators.base import ValidationResult

_URL = "http://shop.invalid/search?q=s3cr3t-value&token=abc123"
_FP = "0123456789abcdef0123456789abcdef"


def _finding(cls="sqli", name="q"):
    return Finding(vulnerability_class=cls, confidence=0.5, severity="medium",
                   summary="candidate summary text", evidence="evidence-body-text",
                   suggested_test="", basis="derived", parameter_location="query",
                   parameter_name=name)


def _exchange(url=_URL):
    return HttpExchange(url=url, method="GET", response_status=200, response_body="ok",
                        request_headers={"Authorization": "Bearer sekrit-token"})


def _result(status="not_confirmed", control="control_held", validator="stub"):
    return ValidationResult(validator=validator, status=status, finding_class="sqli",
                            summary="validator summary",
                            evidence="validator evidence", control_outcome=control)


class _Validator:
    version = ""
    mechanism_version = "1"

    def __init__(self, result, name="stub"):
        self.name = name
        self.result = result

    def plan(self, finding, exchange):
        return None

    async def validate(self, finding, exchange):
        return self.result


class NegativeMemoryUnitTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.pattern_path = Path(tmp.name) / "pm.jsonl"
        self.path = pm.negatives_path(self.pattern_path)
        self.settings = SimpleNamespace(enabled=True, path=str(self.pattern_path))
        self.validator = _Validator(_result())

    def _remember(self, result, url=_URL, config=None, settings=None):
        return pm.remember_validation(settings or self.settings, config or {}, _exchange(url),
                                      _finding(), result, self.validator)

    def _known(self, url=_URL, config=None, versions=None):
        return pm.known_negatives(url, pm.shape_of(_exchange(url)), path=self.path,
                                  config_fingerprint=pm.memory_config_fingerprint(config or {}),
                                  validator_versions=versions)

    def test_negatives_file_sits_beside_the_pattern_file(self):
        self.assertEqual(self.path, self.pattern_path.with_name("pm.negatives.jsonl"))

    def test_only_a_controlled_negative_is_recorded(self):
        self.assertEqual(self._remember(_result(status="error", control="")), "")
        self.assertEqual(self._remember(_result(status="skipped", control="")), "")
        self.assertEqual(self._remember(_result(control="inconclusive")), "")
        self.assertEqual(self._remember(_result(control="")), "")
        self.assertEqual(self._remember(_result(control="control_failed")), "")
        self.assertFalse(self.path.exists(), "a non-controlled result was written")
        self.assertEqual(self._remember(_result()), "negative")
        entries = self._known()
        self.assertEqual(len(entries), 1)
        entry = entries[0]
        self.assertEqual((entry["host"], entry["vulnerability_class"], entry["validator"]),
                         ("shop.invalid", "sqli", "stub"))
        self.assertEqual(entry["validator_version"], "1")
        self.assertRegex(entry["date"], r"^\d{4}-\d{2}-\d{2}$")

    def test_memory_off_writes_nothing(self):
        off = SimpleNamespace(enabled=False, path=str(self.pattern_path))
        self.assertEqual(self._remember(_result(), settings=off), "")
        self.assertFalse(self.path.exists())

    def test_no_values_secrets_or_prose_are_stored(self):
        self._remember(_result())
        text = self.path.read_text(encoding="utf-8")
        for secret in ("s3cr3t-value", "abc123", "sekrit-token", "Bearer", "candidate summary",
                       "evidence-body-text", "validator summary", "validator evidence", "/search?"):
            self.assertNotIn(secret, text)
        self.assertIn("params=q,token", text)

    def test_a_later_positive_clears_the_negative(self):
        self._remember(_result())
        self.assertEqual(len(self._known()), 1)
        self.assertEqual(self._remember(_result(status="confirmed", control="")),
                         "positive")
        self.assertEqual(self._known(), [])
        # A negative recorded after the positive is remembered again.
        with patch("harness.pattern_memory.time.time", return_value=pm.time.time() + 5):
            self._remember(_result())
            self.assertEqual(len(self._known()), 1)

    def test_a_positive_with_nothing_to_clear_writes_nothing(self):
        self.assertEqual(self._remember(_result(status="confirmed", control="")), "")
        self.assertFalse(self.path.exists())

    def test_another_host_is_unaffected(self):
        self._remember(_result())
        self.assertEqual(self._known(url="http://other.invalid/search?q=1&token=2"), [])
        self.assertEqual(self._known(url="http://shop.invalid:8080/search?q=1&token=2"), [])
        self.assertEqual(len(self._known(url="http://SHOP.invalid/search?q=9&token=9")), 1)

    def test_a_config_change_makes_the_entry_stale(self):
        self._remember(_result(), config={"validators": {"active_enabled": False}})
        self.assertEqual(len(self._known(config={"validators": {"active_enabled": False}})), 1)
        self.assertEqual(self._known(config={"validators": {"active_enabled": True}}), [])

    def test_the_memory_section_itself_is_not_a_config_change(self):
        self._remember(_result(), config={"pattern_memory": {"enabled": True}})
        self.assertEqual(len(self._known(config={"pattern_memory": {
            "enabled": True, "skip_known_failures": True}})), 1)

    def test_a_validator_change_makes_the_entry_stale(self):
        self._remember(_result())
        self.assertEqual(len(self._known(versions={"stub": "1"})), 1)
        self.assertEqual(self._known(versions={"stub": "2"}), [])
        self.assertEqual(self._known(versions={"other": "1"}), [])

    def test_age_limit_and_per_host_cap(self):
        now = 1_800_000_000.0
        shape = pm.shape_of(_exchange())
        old = now - (pm.NEGATIVE_MAX_AGE_DAYS + 1) * 86400
        pm.record_negative(_URL, "xss", shape, shape, "stub", config_fingerprint=_FP,
                           path=self.path, now=old)
        self.assertEqual(pm.known_negatives(_URL, shape, path=self.path, config_fingerprint=_FP,
                                            now=now), [])
        with patch.object(pm, "NEGATIVE_MAX_PER_HOST", 3):
            for i in range(5):
                pm.record_negative(_URL, f"class{i}", shape, shape, "stub",
                                   config_fingerprint=_FP, path=self.path, now=now + i)
            kept = pm.known_negatives(_URL, shape, path=self.path, config_fingerprint=_FP,
                                      now=now + 10)
        self.assertEqual([e["vulnerability_class"] for e in kept], ["class4", "class3", "class2"])

    def test_compaction_keeps_only_live_entries(self):
        shape = pm.shape_of(_exchange())
        with patch.object(pm, "_NEGATIVE_COMPACT_LINES", 4):
            for i in range(3):
                pm.record_negative(_URL, "sqli", shape, shape, "stub", config_fingerprint=_FP,
                                   path=self.path, now=1000.0 + i)
            pm.record_positive(_URL, "sqli", shape, path=self.path, now=1010.0)
            pm.record_negative(_URL, "xss", shape, shape, "stub", config_fingerprint=_FP,
                               path=self.path, now=1020.0)
        lines = self.path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 1)
        self.assertIn('"xss"', lines[0])

    def test_unusual_fields_are_refused(self):
        shape = pm.shape_of(_exchange())
        for kwargs in ({"url": "http://user:pw@/x"}, {"validator": "a@b.com/x"},
                       {"vulnerability_class": "x" * 200}, {"signature": "GET /x?q=1 params=q"},
                       {"config_fingerprint": "not-hex"}):
            args = {"url": _URL, "vulnerability_class": "sqli", "signature": shape,
                    "shape": shape, "validator": "stub", "config_fingerprint": _FP, **kwargs}
            self.assertFalse(pm.record_negative(path=self.path, **args), kwargs)
        self.assertFalse(self.path.exists())


class NegativeMemoryCallerTests(unittest.TestCase):
    def setUp(self):
        temp_store(self, loop_guard="")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.pattern_path = Path(tmp.name) / "pm.jsonl"

    def _orch(self, *, enabled=True, skip=False):
        from harness.orchestrator import Orchestrator
        return Orchestrator({
            "ollama": {"base_url": "http://localhost:11434"},
            "coordinator": {"model": "llama3.1:8b"}, "agent_defaults": {"model": "gemma2:9b"},
            "agents": {}, "server": {"allowed_hosts": ["shop.invalid"]},
            "pattern_memory": {"enabled": enabled, "path": str(self.pattern_path),
                               "skip_known_failures": skip}})

    def _validate(self, orch, validator, url=_URL):
        async def go():
            async with RunContext.create(allowed_hosts=["shop.invalid"]) as run:
                report = AgentReport(agent="sqli", model="m", findings=[_finding()])
                await orch._validate_findings(_exchange(url), [report], run_context=run)
        with patch.object(orch.validator_registry, "for_finding", return_value=[validator]), \
                patch("harness.evidence_ledger.emit"):
            asyncio.run(go())

    def _route(self, orch, validator, dispatch, url=_URL):
        with patch.object(orch.validator_registry, "validators", {validator.name: validator}):
            return orch._apply_known_negatives(_exchange(url), list(dispatch))

    def test_config_default_is_off(self):
        from harness.config_model import build_config
        self.assertFalse(build_config({}).typed.pattern_memory.skip_known_failures)

    def test_controlled_negative_is_recorded_and_ordered_last_without_skipping(self):
        orch = self._orch()
        validator = _Validator(_result())
        self._validate(orch, validator)
        dispatch, skips = self._route(orch, validator, ["sqli", "xss", "idor"])
        self.assertEqual(dispatch, ["xss", "idor", "sqli"])
        self.assertEqual(skips, [])

    def test_error_result_through_the_caller_is_not_recorded(self):
        orch = self._orch()
        validator = _Validator(_result(status="error", control=""))
        self._validate(orch, validator)
        self.assertFalse(pm.negatives_path(self.pattern_path).exists())
        self.assertEqual(self._route(orch, validator, ["sqli", "xss"]), (["sqli", "xss"], []))

    def test_skip_flag_leaves_the_agent_out_and_reports_the_date(self):
        orch = self._orch(skip=True)
        validator = _Validator(_result())
        self._validate(orch, validator)
        dispatch, skips = self._route(orch, validator, ["sqli", "xss"])
        self.assertEqual(dispatch, ["xss"])
        self.assertEqual(len(skips), 1)
        self.assertEqual((skips[0].name, skips[0].status), ("agent:sqli", "skipped"))
        date = pm.known_negatives(_URL, pm.shape_of(_exchange()),
                                  path=pm.negatives_path(self.pattern_path),
                                  config_fingerprint=pm.memory_config_fingerprint(orch.config)
                                  )[0]["date"]
        self.assertIn(f"since {date}", skips[0].reason)
        self.assertIn("stub", skips[0].reason)

    def test_skip_flag_does_not_touch_another_host(self):
        orch = self._orch(skip=True)
        validator = _Validator(_result())
        self._validate(orch, validator)
        self.assertEqual(self._route(orch, validator, ["sqli", "xss"],
                                     url="http://other.invalid/search?q=1&token=2"),
                         (["sqli", "xss"], []))

    def test_a_later_confirmation_through_the_caller_clears_it(self):
        orch = self._orch(skip=True)
        self._validate(orch, _Validator(_result()))
        confirmed = _Validator(_result(status="confirmed", control=""))
        self._validate(orch, confirmed)
        self.assertEqual(self._route(orch, confirmed, ["sqli", "xss"]), (["sqli", "xss"], []))

    def test_memory_off_leaves_dispatch_alone(self):
        recorder = self._orch()
        validator = _Validator(_result())
        self._validate(recorder, validator)
        off = self._orch(enabled=False, skip=True)
        self.assertEqual(self._route(off, validator, ["sqli", "xss"]), (["sqli", "xss"], []))


if __name__ == "__main__":
    unittest.main()
