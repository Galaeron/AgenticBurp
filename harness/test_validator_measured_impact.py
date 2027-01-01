"""Measured impact on validator results: which legs count a set they send in full
(impact_hits of impact_trials, with a unit) and why every other leg leaves 0.

sqli, IDOR and cross-identity decide their verdict at the first hit, then (active
mode only) keep going over the candidates they already enumerated, within every
cap, and count (validators/impact_count.py). A cap or gate refusal ends the count
("counted until ..."), never the verdict; passive mode sends nothing new.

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
    # Counted past the first hit (impact_count.ImpactCount); a second unit in brackets.
    "sqlmap": "reported injection points reproduced by the harness "
              "(boolean probe: parameters answered a stable truth-value differential)",
    "idor_read_validator": "foreign ids returned another account's protected object",
    "cross_identity_validator": "other identities read the object without entitlement "
                                "(BFLA: non-privileged identities obtained the admin function's "
                                "privileged response)",
}

_FIRST_HIT = "its confirm path returns at the first hit, so the sends before it are no denominator"
_ONE_PROBE = "it confirms from one probe (and its controls), not from a counted set"
_CHECKS = "it runs different checks of one response; a count of unlike checks is not a measured impact"
_NEVER = "it never confirms (observations and candidates only)"

# Validator module -> why it reports no measured impact.
NOT_MEASURED = {
    "api_security_validator": _CHECKS,
    "auth_sequence_validator": _ONE_PROBE,
    "browser_isolation_validator": _FIRST_HIT,
    "browser_storage_validator": _FIRST_HIT,
    "browser_messages_validator": _FIRST_HIT,
    "browser_xss_validator": _FIRST_HIT,
    "challenge_echo_validator": _ONE_PROBE,
    "client_injection_validator": _FIRST_HIT,
    "client_trust_validator": _FIRST_HIT,
    "command_injection_validator": _FIRST_HIT,
    "content_exposure_validator": _ONE_PROBE,
    "cors_validator": _CHECKS,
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
    "jwt_forge_validator": _FIRST_HIT,
    "nosql_validator": _FIRST_HIT,
    "oauth_validator": _CHECKS,
    "open_redirect_validator": _FIRST_HIT,
    "password_change_validator": _ONE_PROBE,
    "path_traversal_validator": _FIRST_HIT,
    "access_bypass_validator": _FIRST_HIT,
    "authz_reads_validator": _ONE_PROBE,
    "graphql_authz_validator": _ONE_PROBE,
    "graphql_validator": _CHECKS,
    "identity_drift_validator": _ONE_PROBE,
    "inband_injection_validator": _FIRST_HIT,
    "jndi_injection_validator": _ONE_PROBE,
    "one_time_credential_validator": _ONE_PROBE,
    "optimistic_lock_validator": _ONE_PROBE,
    "prompt_canary_validator": _NEVER,
    "prototype_pollution_validator": _FIRST_HIT,
    "query_injection_validator": _FIRST_HIT,
    "saml_signature_validator": _FIRST_HIT,
    "uniqueness_race_validator": _ONE_PROBE,
    "workflow_misuse_validator": "it judges each declared variant on its own; unlike variants are not a counted set",
    "probe_leg": "the shared base of two checks; it judges nothing itself",
    "type_confusion_validator": _FIRST_HIT,
    "repeated_parameters_validator": _FIRST_HIT,
    "parser_disagreement_validator": _FIRST_HIT,
    "reset_flow_validator": "a password is set or it is not; there is no set to count",
    "session_puzzling_validator": "it is so or it is not; there is no set to count",
    "parallel_sessions_validator": "it is so or it is not; there is no set to count",
    "computable_ids_validator": "it is so or it is not; there is no set to count",
    "lookalike_name_validator": "it is so or it is not; there is no set to count",
    "captcha_bypass_validator": "it is so or it is not; there is no set to count",
    "passkey_validator": "it is so or it is not; there is no set to count",
    "password_checks_validator": "a password signs in or it does not; there is no set to count",
    "run_visitor": "the shared base of the checks of session_identity; it judges nothing itself",
    "mail_header_validator": "a header arrives or it does not; there is no set to count",
    "mail_command_validator": _FIRST_HIT,
    "export_formula_validator": "one cell is a formula or it is not; there is no set to count",
    "format_string_validator": _FIRST_HIT,
    "padding_oracle_validator": "it is there or it is not; nothing is decrypted, so there is nothing to count",
    "pseudo_headers_validator": "one refused page opens or it does not; who else is refused is not asked",
    "weak_cipher_validator": "a value is made with weak cryptography or it is not; what the values protect is not looked at",
    "upload_two_kinds_validator": "it is so or it is not; there is no set to count",
    "upload_leg": "the shared base of the checks of upload_depth; it judges nothing itself",
    "upload_photo_validator": "it is so or it is not; there is no set to count",
    "upload_active_validator": "it is so or it is not; there is no set to count",
    "upload_tools_validator": "it is so or it is not; there is no set to count",
    "reach_leg": "the shared base of the checks of validators.ssrf; it judges nothing itself",
    "reach_metadata_validator": "it is so or it is not; there is no set to count",
    "reach_services_validator": "it is so or it is not; there is no set to count",
    "reach_protocols_validator": "it is so or it is not; there is no set to count",
    "reach_filter_validator": "it is so or it is not; there is no set to count",
    "soap_action_validator": "it is so or it is not; there is no set to count",
    "xml_value_validator": "it is so or it is not; there is no set to count",
    "stream_event_validator": "it is so or it is not; there is no set to count",
    "remote_include_validator": "it is so or it is not; there is no set to count",
    "upload_settings_validator": "it is so or it is not; there is no set to count",
    "upload_archive_validator": "it is so or it is not; there is no set to count",
    "upload_race_validator": "it is so or it is not; there is no set to count",
    "desync_leg": "the shared base of the desync checks; it judges nothing itself",
    "desync_http2_validator": "it is so or it is not; there is no set to count",
    "desync_length_validator": "it is so or it is not; there is no set to count",
    "request_capture_validator": "it is so or it is not; there is no set to count",
    "oauth_flow_validator": "a flow is finished or it is not; there is no set to count",
    "assistant_instructions_validator": "the planted value comes back or it does not; there is no set to count",
    "assistant_tools_validator": "one address or one object is judged, so there is no set to count",
    "mcp_server_validator": "one list is judged, so there is no set to count",
    "service_exposure_validator": "a service answers without a login or it does not; there is no set to count",
    "setting_audit_validator": "a setting is read or it is not; there is no set to count",
    "leaked_key_validator": "one key is judged, so there is no set to count",
    "platform_packs_validator": "one page or setting an item is judged, so there is no set to count",
    "public_backend_cross": "cross_identity counts for it",
    "public_backend_validator": "one row a table is asked for, so there is no set to count",
    "value_probe": "code_eval, argument_option and page_directives count for it",
    "code_eval_validator": _FIRST_HIT,
    "argument_option_validator": _FIRST_HIT,
    "page_directives_validator": _FIRST_HIT,
    "recon_validator": "its counts are items discovered, with no set they were drawn from",
    "reset_token_validator": _NEVER,
    "security_headers_validator": _CHECKS,
    "sequence_validator": _ONE_PROBE,
    "ssrf_validator": _FIRST_HIT,
    "ssti_validator": _FIRST_HIT,
    "stored_xss_validator": _ONE_PROBE,
    "subdomain_takeover_validator": "it judges one host from DNS and the captured answer; nothing is counted",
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
            self.assertTrue("impact_trials=" in modules[name] or "ImpactCount(" in modules[name], name)
        for name, why in NOT_MEASURED.items():
            self.assertTrue(why, name)
            self.assertNotIn("impact_trials=", modules[name], name)
            self.assertNotIn("ImpactCount(", modules[name], name)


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
        ctx = RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=7,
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
        # The allowance of 4 is one single write and a burst of three.
        self.assertEqual(_counts(result), (3, 3, IMPACT_CONCURRENT_CLEAN))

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

        async def send(_login, password, _case_ref=""):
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


# ---------------------------------------------------------------- header injection
from harness.validators.header_injection_validator import (  # noqa: E402
    HeaderInjectionTestResult, HeaderInjectionValidator)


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



# ---------------------------------------------------------------- counted past the first hit
import re  # noqa: E402
from urllib.parse import parse_qsl, urlsplit  # noqa: E402

import httpx  # noqa: E402

from harness import identity_compare, identity_headers, principals  # noqa: E402
from harness.access_shown import ABSENT_NAME, ABSENT_NUMBER  # noqa: E402
from harness.testing_fixtures.fake_run import enclosed_case, register_identities, run_for, use_policy  # noqa: E402
from harness.validators import impact_count  # noqa: E402
from harness.validators.cross_identity_validator import (  # noqa: E402
    IMPACT_BFLA, IMPACT_BOLA, CrossIdentityValidator, _UnsentProbe)
from harness.validators.idor_read_validator import IMPACT_UNIT, IdorReadValidator  # noqa: E402
from harness.validators.sqlmap import SqlmapValidator  # noqa: E402
from harness.validators.sqlmap_probes import IMPACT_PARAMS  # noqa: E402
from harness.testing_fixtures.fake_store import module_temp_store

_CountCase = enclosed_case(["t.test", "localhost"])
_PASSIVE = {"active_enabled": False, "allow_mutating_replay": False}

# Its tests reach the store (a RunContext's ledger and proof writes, the exchange
# cache) without a temp_store of their own: a temporary one for the whole module.
setUpModule, tearDownModule = module_temp_store()


def _verdict(result):
    """What the verdict is made of, with the probe's random marker masked."""
    def mask(text):
        return re.sub(r"zq[0-9a-f]{8}", "zq*", text or "")
    return (result.status, result.confidence, mask(result.summary), mask(result.evidence),
            [mask(c) for c in result.command], bool(result.attack_artifact_id))


class _no_counting:
    """Counting switched off in every leg that counts: the behaviour before it existed."""
    _USERS = ("sqlmap", "sqlmap_probes", "idor_read_validator", "cross_identity_validator")

    def __init__(self, counting=False):
        self._patches = [] if counting else [
            patch(f"harness.validators.{m}.counting_enabled", return_value=False) for m in self._USERS]

    def __enter__(self):
        for p in self._patches:
            p.start()

    def __exit__(self, *_exc):
        for p in self._patches:
            p.stop()


class SqliCountTests(_CountCase, unittest.TestCase):
    """The boolean probe compares every enumerated parameter after the confirming one."""
    URL = "http://t.test/items?p0=a&p1=b&p2=c&p3=d"

    def _run(self, injectable, url=URL, run=None, counting=True):
        sent = []

        async def app(_client, method, url, headers=None, content=None, **_kw):
            sent.append(url)
            values = dict(parse_qsl(urlsplit(url).query))
            body = b"x" * 40
            for name in injectable:
                if "'1'='1" in values.get(name, ""):
                    body = b"x" * 600
                elif "'1'='2" in values.get(name, ""):
                    body = b"y" * 10
            return httpx.Response(200, content=body, request=httpx.Request(method, url))
        leg = self.leg(SqlmapValidator(binary="sqlmap"))
        if run is not None:
            leg.run_context = run
        with patch("httpx.AsyncClient.request", app), \
                _no_counting(counting):
            result = asyncio.run(leg._boolean_probe_fallback(
                _finding("sqli"), HttpExchange(url=url, method="GET")))
        return result, sent

    def test_counts_every_parameter_after_the_first_hit(self):
        result, sent = self._run({"p0", "p2"})
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertEqual(_counts(result), (2, 4, IMPACT_PARAMS))
        self.assertEqual(_proof(result).measured_impact,
                         "2 of 4 parameters answered a stable truth-value differential")
        # Twice 8 + baseline for p0; then p1 (2), p2 (8), p3 (2).
        self.assertEqual(len(sent), 29)

    def test_verdict_and_first_sends_are_unchanged(self):
        counted, sent = self._run({"p0", "p2"})
        before, sent_before = self._run({"p0", "p2"}, counting=False)
        self.assertEqual(_verdict(counted), _verdict(before))
        self.assertEqual(_counts(before), (0, 0, ""))
        self.assertEqual(len(sent_before), 17)
        self.assertEqual([re.sub(r"zq[0-9a-f]{8}", "", u) for u in sent[:17]],
                         [re.sub(r"zq[0-9a-f]{8}", "", u) for u in sent_before])

    def test_hits_before_the_first_are_counted_as_misses(self):
        result, _sent = self._run({"p3"})
        self.assertEqual(_counts(result), (1, 4, IMPACT_PARAMS))

    def test_the_parameter_cap_bounds_the_count(self):
        url = "http://t.test/items?" + "&".join(f"p{i}=v" for i in range(8))
        result, _sent = self._run({f"p{i}" for i in range(8)}, url=url)
        self.assertEqual(_counts(result), (5, 5, IMPACT_PARAMS))   # _MAX_PROBE_PARAMS

    def test_a_budget_refusal_ends_the_count_not_the_verdict(self):
        run = run_for(self, ["t.test"], max_requests=19)
        result, sent = self._run({"p0", "p1", "p2"}, run=run)
        self.assertEqual(result.status, "confirmed", result.summary)
        hits, trials, unit = _counts(result)
        self.assertEqual((hits, trials), (1, 1))
        self.assertIn("counted until a send was refused or failed", unit)
        self.assertEqual(len(sent), 19)

    def test_negative_measures_nothing(self):
        result, _sent = self._run(set())
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertEqual(_counts(result), (0, 0, ""))

    def test_passive_mode_sends_nothing_new(self):
        use_policy(self, _PASSIVE)
        counted, sent = self._run({"p0", "p2"})
        before, sent_before = self._run({"p0", "p2"}, counting=False)
        self.assertEqual(len(sent), len(sent_before))
        self.assertEqual(_counts(counted), (0, 0, ""))
        self.assertEqual(_verdict(counted), _verdict(before))

    def test_a_write_method_sends_nothing_new(self):
        leg = self.leg(SqlmapValidator(binary="sqlmap"))
        setup = SimpleNamespace(exchange=HttpExchange(url=self.URL, method="PUT"))
        count = impact_count.ImpactCount(IMPACT_PARAMS)
        self.assertFalse(asyncio.run(leg._boolean_probe_count_rest(setup, [("query", "p1")], count)))
        self.assertEqual(count.trials, 0)


class SqlmapPointCountTests(_CountCase, unittest.TestCase):
    """sqlmap's reported points: each eligible point is reproduced, the count is per point."""

    def _confirm(self, outcomes, counting=True):
        leg = self.leg(SqlmapValidator(binary="sqlmap"))
        calls = []

        async def reproduce(_finding, _exchange, point, count):
            calls.append(point["parameter"])
            hit = outcomes[point["parameter"]]
            if hit is None:
                count.stop("a send was refused or failed (budget)")
                return None, "x"
            count.add(hit)
            return (ValidationResult("sqlmap", "confirmed" if hit else "not_confirmed", "sqli",
                                     evidence="e"), "a true/false differential")
        points = [{"place": "query", "parameter": p, "type": "boolean-based blind", "title": "t",
                   "payload": "id=1 AND 1=1"} for p in outcomes]
        with patch("harness.validators.sqlmap.parse_injection_points", return_value=points), \
                patch.object(leg, "_reproduce_point", side_effect=reproduce), \
                _no_counting(counting):
            result = asyncio.run(leg._sqlmap_confirmation(
                _finding("sqli"), HttpExchange(url="http://t.test/i?a=1&b=2&c=3", method="GET"),
                "sqlmap output", ["sqlmap"]))
        return result, calls

    def test_counts_every_eligible_point(self):
        result, calls = self._confirm({"a": True, "b": False, "c": True})
        self.assertEqual(calls, ["a", "b", "c"])
        self.assertEqual(_counts(result), (2, 3, MEASURED["sqlmap"].split(" (")[0]))

    def test_a_refusal_ends_the_count(self):
        result, calls = self._confirm({"a": True, "b": None, "c": True})
        self.assertEqual(calls, ["a", "b"])
        self.assertEqual(result.impact_trials, 1)
        self.assertIn("counted until a send was refused or failed (budget)", result.impact_unit)

    def test_without_counting_the_first_hit_ends_it(self):
        counted, _ = self._confirm({"a": True, "b": False, "c": True})
        before, calls = self._confirm({"a": True, "b": False, "c": True}, counting=False)
        self.assertEqual(calls, ["a"])
        self.assertEqual(_counts(before), (0, 0, ""))
        self.assertEqual((counted.status, counted.summary, counted.evidence),
                         (before.status, before.summary, before.evidence))


class IdorCountTests(_CountCase, unittest.TestCase):
    """Every foreign id after the confirming one is read; the per-finding object cap ends it."""
    URL = "http://t.test/api/orders/10"
    ALICE = {"11", "12", "13"}   # declared another account's

    def setUp(self):
        use_policy(self, {"active_enabled": True, "allow_mutating_replay": True})

    def _run(self, run=None, counting=True, candidates=("13",)):
        sent = []

        async def app(_client, method, url, headers=None, content=None, **_kw):
            sent.append(url)
            oid = urlsplit(url).path.rsplit("/", 1)[-1]
            if "Cookie" not in (headers or {}):
                return httpx.Response(401, text="", request=httpx.Request(method, url))
            if oid in {"9", "10", "11", "12", "13"}:
                return httpx.Response(200, text=f"Order {oid}: item list and address " + oid * 30,
                                      request=httpx.Request(method, url))
            return httpx.Response(404, text="Not found", request=httpx.Request(method, url))
        ledger = principals.OwnershipLedger()
        for oid in self.ALICE:
            ledger.declare(f"http://t.test/api/orders/{oid}", owner="alice")
        ledger.declare("http://t.test/api/orders/9", owner="wiener")
        leg = self.leg(IdorReadValidator(allowed_hosts=["t.test"], candidate_ids=list(candidates),
                                         ownership=ledger))
        if run is not None:
            leg.run_context = run
        leg.run_context.sessions.register("wiener", "wiener", {"Cookie": "session=wiener"},
                                          allowed_origins=["http://t.test"],
                                          principal=principals.Principal(id="wiener"))
        exchange = HttpExchange(url=self.URL, method="GET", request_headers={"Cookie": "session=wiener"},
                                response_status=200)
        with patch("httpx.AsyncClient.request", app), \
                _no_counting(counting):
            result = asyncio.run(leg.validate(_finding("idor"), exchange))
        return result, sent

    def test_counts_foreign_ids_until_the_object_cap(self):
        # 11 confirms; 9 is the reader's own (miss); 12 confirms; 13 is over the cap of 3.
        result, _sent = self._run()
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertEqual(_counts(result),
                         (2, 3, IMPACT_UNIT + " (counted until the foreign-object cap "
                                              "(foreign_object_cap))"))

    def test_every_candidate_counted_within_the_cap(self):
        result, _sent = self._run(candidates=())
        self.assertEqual(_counts(result), (2, 3, IMPACT_UNIT))

    def test_verdict_is_unchanged(self):
        counted, sent = self._run()
        before, sent_before = self._run(counting=False)
        self.assertEqual(_verdict(counted), _verdict(before))
        self.assertEqual(_counts(before), (0, 0, ""))
        self.assertEqual(sent[:len(sent_before)], sent_before)
        self.assertGreater(len(sent), len(sent_before))

    def test_a_budget_refusal_ends_the_count_not_the_verdict(self):
        # own, absent, 11 + its anonymous control, 9 + control: the read of 12 is refused.
        result, sent = self._run(run=run_for(self, ["t.test"], max_requests=6))
        self.assertEqual(result.status, "confirmed", result.summary)
        hits, trials, unit = _counts(result)
        self.assertEqual((hits, trials), (1, 2))
        self.assertIn("counted until GET http://t.test/api/orders/12: refused", unit)

    def test_passive_mode_sends_nothing_new(self):
        use_policy(self, _PASSIVE)
        counted, sent = self._run()
        before, sent_before = self._run(counting=False)
        self.assertEqual(len(sent), len(sent_before))
        self.assertEqual(_counts(counted), (0, 0, ""))


class _Responder(CrossIdentityValidator):
    def __init__(self, responder, **kw):
        super().__init__(**kw)
        self.responder, self.sent, self.absent = responder, [], []

    async def _probe(self, url, headers, session_ref=None):
        if ABSENT_NUMBER in url or ABSENT_NAME in url:   # the control: no such object
            self.absent.append(headers.get("Authorization", "anonymous"))
            return identity_compare.Probe(404, "Not Found")
        self.sent.append(headers.get("Authorization", "anonymous"))
        return self.responder(headers)

    async def validate(self, finding, exchange):
        register_identities(self.run_context, exchange.url)
        return await super().validate(finding, exchange)


class CrossIdentityCountTests(_CountCase, unittest.TestCase):
    """Every distinct identity after the confirming one reads the object."""
    DATA = "OWNER-SECRET-DATA-12345 order history and address"

    def setUp(self):
        identity_headers.clear()
        self.addCleanup(identity_headers.clear)

    def _bola(self, readers, unsent=(), counting=True):
        for name in ("bob", "carol", "dave"):
            identity_headers.set_identity("localhost", name, {"Authorization": f"Bearer {name}"})
        ledger = principals.OwnershipLedger()
        ledger.declare("http://localhost/api/tickets/1", owner="alice")

        def respond(headers):
            who = (headers.get("Authorization") or "").removeprefix("Bearer ")
            if who in unsent:
                return _UnsentProbe(0, "", outcome="budget_exhausted")
            return identity_compare.Probe(*((200, self.DATA) if who in readers else (403, "Forbidden")))
        leg = self.leg(_Responder(respond, allowed_hosts=["localhost"], ownership=ledger))
        exchange = HttpExchange(url="http://localhost/api/tickets/1", method="GET", request_headers={},
                                request_body="", response_status=200, response_headers={},
                                response_body=self.DATA)
        with _no_counting(counting):
            result = asyncio.run(leg.validate(_finding("insecure_direct_object_reference"), exchange))
        self.leg_absent = leg.absent
        return result, leg.sent

    def test_counts_every_identity_after_the_first_crossing(self):
        result, sent = self._bola({"bob", "dave"})
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertEqual(_counts(result), (2, 3, IMPACT_BOLA))
        self.assertEqual(sent, ["anonymous", "Bearer bob", "Bearer carol", "Bearer dave"])

    def test_verdict_is_unchanged(self):
        counted, _ = self._bola({"bob", "dave"})
        before, sent_before = self._bola({"bob", "dave"}, counting=False)
        self.assertEqual(_verdict(counted), _verdict(before))
        self.assertEqual(sent_before, ["anonymous", "Bearer bob"])
        self.assertEqual(self.leg_absent, ["Bearer bob"])   # one absent-object control per check
        self.assertEqual(_counts(before), (0, 0, ""))

    def test_an_unsent_read_ends_the_count_not_the_verdict(self):
        result, sent = self._bola({"bob", "dave"}, unsent={"carol"})
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertEqual(_counts(result),
                         (1, 1, IMPACT_BOLA + " (counted until a read was not sent (budget_exhausted))"))
        self.assertEqual(sent, ["anonymous", "Bearer bob", "Bearer carol"])

    def test_passive_mode_sends_nothing_new(self):
        use_policy(self, _PASSIVE)
        counted, sent = self._bola({"bob", "dave"})
        self.assertEqual(sent, ["anonymous", "Bearer bob"])
        self.assertEqual(_counts(counted), (0, 0, ""))

    def test_bfla_counts_every_non_privileged_identity(self):
        admin = "ADMIN USER LIST: alice, bob, carol, dave, eve, frank ..."
        identity_headers.set_identity("localhost", "carol", {"Authorization": "Bearer carol"}, role="user")
        identity_headers.set_identity("localhost", "dave", {"Authorization": "Bearer dave"}, role="user")
        identity_headers.set_identity("localhost", "root", {"Authorization": "Bearer root"}, role="admin")
        ledger = principals.OwnershipLedger()
        ledger.declare("http://localhost/api/admin/users", shared_with={"root"})

        def respond(headers):
            if headers.get("Authorization") in ("Bearer carol", "Bearer dave", "Bearer root"):
                return identity_compare.Probe(200, admin)
            return identity_compare.Probe(401, "Unauthorized")
        leg = self.leg(_Responder(respond, allowed_hosts=["localhost"], ownership=ledger))
        result = asyncio.run(leg.validate(_finding("broken_access_control"), HttpExchange(
            url="http://localhost/api/admin/users", method="GET", request_headers={}, request_body="",
            response_status=200, response_headers={}, response_body="")))
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertEqual(_counts(result), (2, 2, IMPACT_BFLA))


if __name__ == "__main__":
    unittest.main()
