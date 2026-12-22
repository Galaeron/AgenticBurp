"""Measured impact on validator results: which legs count a set they send in full
(impact_hits of impact_trials, with a unit) and why every other leg leaves 0.

A leg measures impact only when its confirm path sends a counted set whatever
each answer is (a burst, every query parameter, every candidate host, a whole
wrong-password run), so the denominator is what it sent and the hits can be
fewer. A leg that stops at its first hit, sends one probe, or runs different
checks of one response has no such set and leaves the counts at 0: a count
from it would be an invented denominator."""
import asyncio
import ast
import importlib
import inspect
import pkgutil
import threading
import unittest
from http.server import ThreadingHTTPServer
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import harness.validators as validators_pkg
from harness import global_throttle
from harness.evidence import ProofRecord, TestCaseRef
from harness.models import Finding, HttpExchange
from harness.run_context import RunContext, ScopePolicy
from harness.validators.base import IMPACT_CONCURRENT_CLEAN, ValidationResult, Validator, proof_artifact_kwargs

# Validator module -> the impact unit its confirmations carry.
MEASURED = {
    "race_condition_validator": IMPACT_CONCURRENT_CLEAN,
    "toctou_validator": IMPACT_CONCURRENT_CLEAN,
    "business_flow_validator": "concurrent settlements accepted",
    "rate_limit_validator": "wrong-password logins answered with no throttle or lockout",
    "header_injection_validator": "query parameters injected a response header",
    "subdomain_takeover_validator": "candidate hosts matched an unclaimed-resource fingerprint",
}

_FIRST_HIT = "its confirm path returns at the first hit, so the sends before it are no denominator"
_ONE_PROBE = "it confirms from one probe (and its controls), not from a counted set"
_CHECKS = "it runs different checks of one response; a count of unlike checks is not a measured impact"
_NEVER = "it never confirms (observations and candidates only)"

# Validator module -> why it reports no measured impact.
NOT_MEASURED = {
    "api_security_validator": _CHECKS,
    "auth_sequence_validator": _ONE_PROBE,
    "browser_xss_validator": _FIRST_HIT,
    "challenge_echo_validator": _ONE_PROBE,
    "client_trust_validator": _FIRST_HIT,
    "command_injection_validator": _FIRST_HIT,
    "content_exposure_validator": _ONE_PROBE,
    "cors_validator": _CHECKS,
    "cross_identity_validator": _FIRST_HIT,
    "crypto_validator": _CHECKS,
    "csp_validator": _CHECKS,
    "csrf_validator": _ONE_PROBE,
    "deserialization_oob_validator": _FIRST_HIT,
    "deserialization_validator": _ONE_PROBE,
    "dom_xss_validator": _FIRST_HIT,
    "error_handling_validator": _ONE_PROBE,
    "exposure_leads": _FIRST_HIT,
    "file_upload_validator": _ONE_PROBE,
    "http_request_smuggling_validator": _FIRST_HIT,
    "idor_read_validator": _FIRST_HIT,
    "jwt_forge_validator": _FIRST_HIT,
    "nosql_validator": _FIRST_HIT,
    "oauth_validator": _CHECKS,
    "open_redirect_validator": _FIRST_HIT,
    "password_change_validator": _ONE_PROBE,
    "path_traversal_validator": _FIRST_HIT,
    "recon_validator": "its counts are items discovered, with no set they were drawn from",
    "reset_token_validator": _NEVER,
    "security_headers_validator": _CHECKS,
    "sequence_validator": _ONE_PROBE,
    "sqlmap": (_FIRST_HIT + "; its reproduction replicates must all hit, so hits equal trials by "
               "construction"),
    "ssrf_validator": _FIRST_HIT,
    "ssti_validator": _FIRST_HIT,
    "stored_xss_validator": _ONE_PROBE,
    "verb_tamper_validator": _NEVER,
    "verbose_error_validator": _ONE_PROBE,
    "web_cache_poisoning_validator": _NEVER,
    "websocket_validator": _ONE_PROBE,
    "write_integrity_validator": _CHECKS.replace("checks of one response", "write variants"),
    "xxe_validator": _ONE_PROBE,
}


def _validator_modules() -> dict[str, str]:
    out = {}
    for info in pkgutil.iter_modules(validators_pkg.__path__):
        mod = importlib.import_module(f"harness.validators.{info.name}")
        if any(inspect.isclass(c) and issubclass(c, Validator) and c is not Validator
               and c.__module__ == mod.__name__ for c in vars(mod).values()):
            out[info.name] = inspect.getsource(mod)
    return out


class ListingTests(unittest.TestCase):
    def test_every_validator_is_listed_once_with_a_unit_or_a_reason(self):
        modules = _validator_modules()
        self.assertFalse(set(MEASURED) & set(NOT_MEASURED))
        self.assertEqual(set(modules), set(MEASURED) | set(NOT_MEASURED))
        for name, unit in MEASURED.items():
            self.assertTrue(unit, name)
            self.assertIn("impact_trials=", modules[name], name)
        for name, why in NOT_MEASURED.items():
            self.assertTrue(why, name)
            self.assertNotIn("impact_trials=", modules[name], name)


def _proof(result) -> ProofRecord:
    """The proof a dispatcher files for `result` (one named exchange each side)."""
    result = result.with_artifacts(baseline="b", attack="a", controls=["c"])
    return ProofRecord.from_validation_result(
        case=TestCaseRef.make(run_id="run-1", request_template_id="t1", check_id=result.finding_class),
        validator=result.validator, status=result.status, confirmed=result.confirmed,
        **proof_artifact_kwargs(result))


def _finding(vc):
    return Finding(vulnerability_class=vc, severity="medium", confidence=0.6,
                   summary="t", evidence="t", suggested_test="t", basis="derived")


def _counts(result):
    return result.impact_hits, result.impact_trials, result.impact_unit


# ---------------------------------------------------------------- race (state read-back)
import harness.test_oracle_gaps_race as _race_case  # noqa: E402


class RaceImpactTests(unittest.TestCase):
    setUpClass = _race_case.OracleGapRaceTests.__dict__["setUpClass"]
    tearDownClass = _race_case.OracleGapRaceTests.__dict__["tearDownClass"]
    setUp = _race_case.OracleGapRaceTests.setUp
    _captured = _race_case.OracleGapRaceTests._captured
    run_leg = _race_case.OracleGapRaceTests.run_leg

    def test_confirmation_counts_clean_copies_of_the_burst(self):
        result = self.run_leg("/api/reviews/like", {"id": "rev7a"}, captured=self._captured())
        self.assertEqual(result.status, "confirmed", result.summary)
        raw = ast.literal_eval(result.raw_output)
        self.assertEqual(result.impact_trials, raw["burst_size"])
        self.assertEqual(result.impact_hits, raw["clean_successes"])
        self.assertEqual(_counts(result), (5, 5, IMPACT_CONCURRENT_CLEAN))

    def test_negative_measures_nothing(self):
        result = self.run_leg("/api/locked/like", {"id": "rev7b"}, captured=self._captured())
        self.assertEqual(result.status, "not_confirmed")
        self.assertEqual(_counts(result), (0, 0, ""))


# ---------------------------------------------------------------- toctou
from harness.test_toctou_validator import _StateFixture, _ex  # noqa: E402
from harness.validators.toctou_validator import ToctouValidator  # noqa: E402


class ToctouImpactTests(unittest.TestCase):
    def setUp(self):
        global_throttle.configure(0)

    def _run(self, allow_flip):
        fixture = _StateFixture(allow_flip=allow_flip)
        self.addCleanup(fixture.close)
        ctx = RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=6,
                                gate_config={"active_enabled": True, "allow_mutating_replay": True,
                                             "max_burst_size": 4})
        ctx.sessions.register("user", "user", {"Authorization": "Bearer race"},
                              allowed_origins=[ScopePolicy.origin_of(fixture.url)])
        leg = ToctouValidator(allowed_hosts=["127.0.0.1"], burst_size=4, run_context=ctx)

        async def scenario():
            try:
                return await leg.validate(_finding("toctou"),
                                          _ex(url=fixture.url, headers={"Authorization": "Bearer race"}))
            finally:
                await ctx.aclose()
        return asyncio.run(scenario())

    def test_confirmation_counts_clean_copies_of_the_burst(self):
        result = self._run(True)
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertEqual(_counts(result), (4, 4, IMPACT_CONCURRENT_CLEAN))

    def test_negative_measures_nothing(self):
        result = self._run(False)
        self.assertNotEqual(result.status, "confirmed")
        self.assertEqual(_counts(result), (0, 0, ""))


# ---------------------------------------------------------------- business-flow settlement race
import harness.test_business_flows as _flows  # noqa: E402


class SettlementRaceImpactTests(_flows._Fixture, unittest.IsolatedAsyncioTestCase):
    flow = _flows.SettlementRaceTests.flow
    race = _flows.SettlementRaceTests.race

    async def test_confirmation_counts_accepted_settlements_of_the_copies(self):
        self.server.modes.add("racy")
        result, _run = await self.race()
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertEqual(_counts(result), (2, 2, MEASURED["business_flow_validator"]))

    async def test_held_race_measures_nothing(self):
        result, _run = await self.race()
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertEqual(_counts(result), (0, 0, ""))


# ---------------------------------------------------------------- rate limit
from harness.validators.rate_limit_validator import RateLimitValidator  # noqa: E402


def _answer(status, text=""):
    return SimpleNamespace(status_code=status, text=text, headers={})


def _gate(allowed):
    decision = SimpleNamespace(allowed=True, allowed_burst_size=allowed, reason="")
    return SimpleNamespace(gate=SimpleNamespace(authorize_burst=lambda **_kw: decision))


class RateLimitImpactTests(unittest.TestCase):
    def _failed_login(self, wrong_answer):
        leg = RateLimitValidator(min_attempts=4, run_context=_gate(4))
        login = SimpleNamespace(method="POST", url="http://127.0.0.1/login", label="eval-user-1",
                                credential_headers=lambda *_a: {"Authorization": "Bearer t"})

        async def send(_login, password):
            return (_answer(200, '{"token":"t"}') if password is None else wrong_answer), ""
        with patch.object(leg, "_send_login", AsyncMock(side_effect=send)):
            return asyncio.run(leg._failed_login_burst(login))

    def test_failed_login_confirmation_counts_unthrottled_wrong_passwords(self):
        result = self._failed_login(_answer(401, "Invalid password"))
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertEqual(_counts(result), (4, 4, MEASURED["rate_limit_validator"]))

    def test_failed_login_throttle_measures_nothing(self):
        result = self._failed_login(_answer(429, "Too many requests"))
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertEqual(_counts(result), (0, 0, ""))

    def _reset(self, status, text):
        run = _gate(4)
        outcome = SimpleNamespace(executed=True, ok=True, status=status, body=text, headers={})
        run.executor = lambda: SimpleNamespace(execute=AsyncMock(return_value=outcome))
        leg = RateLimitValidator(min_attempts=4, run_context=run)
        exchange = HttpExchange(url="http://127.0.0.1/rest/user/reset-password", method="POST",
                                request_headers={"Content-Type": "application/json"},
                                request_body='{"email":"a@b.test","answer":"x","new":"p","repeat":"p"}',
                                response_status=200, response_body="{}")
        with patch("harness.validators.auth_sequence_validator._identity_identifiers",
                   return_value={"a@b.test"}), \
                patch("harness.validators.transport.bind_session", return_value=("", {})):
            return asyncio.run(leg._reset_answer_burst(exchange, "POST", "email", "answer"))

    def test_reset_answer_confirmation_counts_unthrottled_wrong_answers(self):
        result = self._reset(401, "Wrong answer to security question.")
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertEqual(_counts(result),
                         (4, 4, "wrong reset answers answered with no throttle or lockout"))

    def test_reset_answer_throttle_measures_nothing(self):
        result = self._reset(429, "Too many requests")
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertEqual(_counts(result), (0, 0, ""))


# ---------------------------------------------------------------- header injection / takeover
from harness.validators.header_injection_validator import (  # noqa: E402
    HeaderInjectionTestResult, HeaderInjectionValidator)
from harness.validators.subdomain_takeover_validator import (  # noqa: E402
    SubdomainTakeoverValidator, TakeoverTestResult)


class ProbeSetImpactTests(unittest.TestCase):
    def _header_injection(self, outcomes):
        leg = HeaderInjectionValidator(run_context=object())
        probes = [HeaderInjectionTestResult(f"p{i}", not v, "high" if v else "low", "d", "e",
                                            vulnerable=v, unsent=u)
                  for i, (v, u) in enumerate(outcomes)]
        with patch.object(leg, "_extract_query_params", return_value=[f"p{i}" for i in range(len(probes))]), \
                patch.object(leg, "_probe_param", AsyncMock(side_effect=probes)):
            return asyncio.run(leg.validate(_finding("header_injection"),
                                            HttpExchange(url="http://127.0.0.1/r?a=1", method="GET")))

    def test_header_injection_counts_injected_of_answered_parameters(self):
        # One injected, two clean, one never answered: 1 of the 3 answered.
        result = self._header_injection([(True, ""), (False, ""), (False, ""), (False, "error")])
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertEqual(_counts(result), (1, 3, MEASURED["header_injection_validator"]))
        self.assertEqual(_proof(result).measured_impact,
                         "1 of 3 query parameters injected a response header")

    def test_header_injection_negative_measures_nothing(self):
        result = self._header_injection([(False, ""), (False, "")])
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertEqual(_counts(result), (0, 0, ""))

    def _takeover(self, outcomes):
        leg = SubdomainTakeoverValidator(run_context=object())
        checks = [TakeoverTestResult(f"Fingerprint: h{i}", not v, "high" if v else "low", "d", "e",
                                     vulnerable=v, failure=f)
                  for i, (v, f) in enumerate(outcomes)]
        with patch.object(leg, "_extract_candidate_hostnames", return_value=[f"h{i}" for i in range(len(checks))]), \
                patch.object(leg, "_check_fingerprint", AsyncMock(side_effect=checks)):
            return asyncio.run(leg.validate(_finding("subdomain_takeover"),
                                            HttpExchange(url="http://127.0.0.1/", method="GET")))

    def test_takeover_counts_matched_of_answered_hosts(self):
        result = self._takeover([(True, ""), (False, ""), (False, "timeout")])
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertEqual(_counts(result), (1, 2, MEASURED["subdomain_takeover_validator"]))

    def test_takeover_negative_measures_nothing(self):
        result = self._takeover([(False, ""), (False, "")])
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertEqual(_counts(result), (0, 0, ""))


if __name__ == "__main__":
    unittest.main()
