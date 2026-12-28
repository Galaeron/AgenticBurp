"""FIX-429: a 429 or 503 is the target's rate limiter or availability answering,
not the application, so it never decides a verdict. Each check below met one on
the send that decided it and used to read it as a denial, a refusal, "not
served" or a held control (or, for a few, as the differential that confirms);
it must now be inconclusive, naming the 429/503. VG-1 made the same rule for a
WAF block page (harness/intermediary_block.py).

Every test drives the production caller (Orchestrator._validate_findings, or the
registry-bound leg for the write legs) against a stand-in that answers 429 (or
503) on the attacked path. The controls in each class are the application's own
401/403/404 answers, which keep their verdicts; rate_limit still confirms on a
429, the one check where a 429 is the evidence sought.
"""
import asyncio
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import urlsplit

import httpx

from harness import global_throttle
from harness import test_business_flows as tbf
from harness import test_exposure_leads as tel
from harness import test_r11_detection_legs as r11
from harness import test_write_integrity_update as twu
from harness.models import AgentReport, Finding, HttpExchange
from harness.run_context import RunContext
from harness.test_confirmation_soundness_rve import _finding, _json_exchange, _verdicts
from harness.test_default_history_caller import _exchange
from harness.test_unsent_not_negative_rvl import _list_api, _items, _profile_api, _response, _text
from harness.test_unsent_not_negative_rvp import (
    _HOSTS, _RvpBase, _account, _admin, _api, _JWT, _GARBAGE_SIG, _login as _rl_login, _shop, _uploads)
from harness.test_unsent_not_negative_rvu import _orders
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators.api_security_validator import ApiSecurityValidator
from harness.validators.auth_sequence_validator import AuthSequenceValidator
from harness.validators.client_trust_validator import ClientTrustValidator
from harness.validators.cross_identity_validator import CrossIdentityValidator
from harness.validators.csrf_validator import CsrfValidator
from harness.validators.file_upload_validator import FileUploadValidator
from harness.validators.idor_read_validator import IdorReadValidator
from harness.validators.jwt_forge_validator import JwtForgeValidator
from harness.validators.nosql_validator import NosqlValidator
from harness.validators.race_condition_validator import RaceConditionValidator
from harness.validators.rate_limit_validator import RateLimitValidator
from harness.validators.sequence_validator import SequenceValidator
from harness.validators.toctou_validator import ToctouValidator
from harness.validators.verb_tamper_validator import VerbTamperValidator

_store_up, tearDownModule = module_temp_store()


def setUpModule() -> None:
    """A run here persists its ledger events: keep them out of the real store. The sends after a
    429/503 are the subject, not the pause before them (test_target_backoff covers it): no waiting."""
    _store_up()
    pause = patch.object(global_throttle, "BACKOFF_MAX_SECONDS", 0.0)
    pause.start()
    unittest.addModuleCleanup(pause.stop)


THROTTLED = "not the application's answer"


def _limited(fake, when, *, status=429, retry_after=None):
    """`fake`, except that a send `when(method, url, kwargs)` picks is answered by a
    rate limiter (429, or 503) instead of the application."""
    async def request(client, method, url, **kwargs):
        u = str(url)
        if when(method, u, kwargs):
            headers = {"Retry-After": retry_after} if retry_after else {}
            return _response(method, u, status, "Too Many Requests", headers)
        return await fake(client, method, url, **kwargs)
    return request


def _auth(kwargs) -> str:
    return {k.lower(): v for k, v in (kwargs.get("headers") or {}).items()}.get("authorization", "")


class _Asserts:
    def assert_inconclusive(self, reports):
        self.assertEqual([r.status for r in reports], ["inconclusive"], _verdicts(reports))
        self.assertFalse(any(r.confirmed for r in reports), _verdicts(reports))
        self.assertFalse(any(r.control_outcome == "control_held" for r in reports), _verdicts(reports))
        self.assertIn(THROTTLED, _text(reports))


class _Base(_Asserts, _RvpBase, unittest.TestCase):   # TestCase named for the static guards
    pass


# ------------------------------------------------------------ exposure legs
class ExposureLegThrottleTests(_Asserts, tel._Fixture, unittest.TestCase):
    """sensitive_file, metrics, listing, filter_bypass and well_known against the
    exposure fixture, with the attacked paths answered by a rate limiter."""

    dispatch = tel.AgentLeadCallerTests.dispatch
    limited = ()          # path prefixes the rate limiter answers
    limit_status = 429
    retry_after = None

    def setUp(self):
        super().setUp()
        test = self

        class _Limited(tel._App):
            def do_GET(self):
                path = self.path.split("?", 1)[0]
                if any(path.startswith(p) for p in test.limited):
                    self.server.received.append(self.path)
                    self.send_response(test.limit_status)
                    if test.retry_after:
                        self.send_header("Retry-After", test.retry_after)
                    self.send_header("Content-Length", "17")
                    self.end_headers()
                    return self.wfile.write(b"Too Many Requests")
                return super().do_GET()
        self.server.RequestHandlerClass = _Limited

    def run_lead(self, path, cls, limited, **kw):
        self.pending = limited
        return self.dispatch(path, cls, **kw)

    def capture(self, path, headers=None):
        """The application's real answer is captured; the rate limiter answers later."""
        self.limited = ()
        exchange = super().capture(path, headers)
        self.limited = self.pending
        return exchange

    def test_sensitive_file_on_429_is_inconclusive_with_and_without_retry_after(self):
        for retry_after in (None, "1"):
            with self.subTest(retry_after=retry_after):
                self.retry_after = retry_after
                reports, _proofs, sent = self.run_lead("/share/roadmap.md", "information_disclosure",
                                                       ("/share/",))
                report = reports["sensitive_file_validator"]
                self.assertTrue(sent, "nothing reached the target -- vacuous")
                self.assert_inconclusive([report])
                self.assertNotIn("no longer served", report.summary)

    def test_sensitive_file_on_503_is_inconclusive(self):
        self.limit_status = 503
        reports, _proofs, _sent = self.run_lead("/share/roadmap.md", "information_disclosure", ("/share/",))
        self.assert_inconclusive([reports["sensitive_file_validator"]])
        self.assertIn("503 (unavailable)", reports["sensitive_file_validator"].summary)

    def test_metrics_on_429_is_inconclusive(self):
        reports, _proofs, _sent = self.run_lead("/metrics", "exposed_metrics_endpoint", ("/metrics",))
        self.assert_inconclusive([reports["metrics_exposure_validator"]])

    def test_listing_refetch_on_429_is_inconclusive(self):
        reports, _proofs, _sent = self.run_lead("/docs", "exposed_directory_listing", ("/docs",))
        self.assert_inconclusive([reports["listing_exposure_validator"]])

    def test_listed_files_on_429_are_inconclusive(self):
        reports, _proofs, _sent = self.run_lead("/docs", "exposed_directory_listing", ("/docs/",))
        self.assert_inconclusive([reports["listing_exposure_validator"]])

    def test_filter_bypass_with_listed_files_on_429_is_inconclusive(self):
        reports, _proofs, _sent = self.run_lead("/files", "path_filter_bypass", ("/files/",),
                                                agent="path_traversal")
        self.assert_inconclusive([reports["filter_bypass_validator"]])

    def test_well_known_on_429_is_inconclusive(self):
        reports, _proofs, _sent = self.run_lead("/.well-known/security.txt", "security_txt",
                                                ("/.well-known/",), agent="recon")
        self.assert_inconclusive([reports["well_known_validator"]])

    # -- controls: the application's own answers keep their verdicts
    def test_credential_gated_file_401_stays_not_confirmed(self):
        reports, _proofs, _sent = self.run_lead("/share/payroll.csv", "sensitive_file_exposure", (),
                                                headers={"Authorization": "Bearer a"})
        report = reports["sensitive_file_validator"]
        self.assertEqual(report.status, "not_confirmed", report.summary)
        self.assertIn("HTTP 401", report.summary)

    def test_served_file_still_confirms(self):
        reports, _proofs, _sent = self.run_lead("/share/roadmap.md", "information_disclosure", ())
        self.assertEqual(reports["sensitive_file_validator"].status, "confirmed")

    def test_harmless_listing_stays_not_confirmed(self):
        reports, _proofs, _sent = self.run_lead("/docs", "exposed_directory_listing", ())
        self.assertEqual(reports["listing_exposure_validator"].status, "not_confirmed")


# ------------------------------------------------------------------ idor_read
class IdorReadThrottleTests(_Base):
    def _ex(self):
        return _exchange("http://shop.invalid/orders/1", {"Cookie": "session=alice"})

    def _run(self, fake):
        return self._run_in("idor_read", IdorReadValidator(allowed_hosts=list(_HOSTS), timeout=1.0),
                            _finding("idor"), self._ex(), fake)

    @staticmethod
    def _foreign(method, url, kwargs):
        return "cookie" in {k.lower() for k in (kwargs.get("headers") or {})} \
            and url.rsplit("/", 1)[-1] in ("0", "2", "3")

    def test_foreign_reads_on_429_are_not_access_control_held(self):
        reports = self._run(_limited(_orders([], denied=True), self._foreign))
        self.assert_inconclusive(reports)
        self.assertNotIn("access control held", _text(reports))

    def test_one_foreign_read_on_429_among_denials_is_inconclusive(self):
        reports = self._run(_limited(_orders([], denied=True),
                                     lambda m, u, kw: self._foreign(m, u, kw) and u.endswith("/2")))
        self.assert_inconclusive(reports)

    def test_anonymous_control_on_429_is_not_a_denial(self):
        anon = lambda m, u, kw: "cookie" not in {k.lower() for k in (kw.get("headers") or {})}
        reports = self._run(_limited(_orders([]), anon, retry_after="1"))
        self.assertEqual([r.status for r in reports], ["inconclusive"], _verdicts(reports))
        self.assertIn(THROTTLED, _text(reports))

    def test_absent_id_control_on_429_is_not_a_healthy_control(self):
        absent = lambda m, u, kw: not u.rsplit("/", 1)[-1].isdigit() or len(u.rsplit("/", 1)[-1]) > 2
        reports = self._run(_limited(_orders([]), absent))
        self.assertEqual([r.status for r in reports], ["inconclusive"], _verdicts(reports))
        self.assertIn(THROTTLED, _text(reports))

    # -- controls
    def test_answered_403_denials_stay_access_control_held(self):
        reports = self._run(_orders([], denied=True))
        self.assertEqual([r.status for r in reports], ["not_confirmed"], _verdicts(reports))
        self.assertIn("access control held", _text(reports))


# ----------------------------------------------------- cross_identity BOLA/BFLA
class CrossIdentityThrottleTests(_Asserts, _RvpBase, unittest.TestCase):
    BFLA = "http://shop.invalid/admin/settings"
    BOLA = "http://shop.invalid/orders/1"
    one_refusal = False     # refuse strangers and known accounts alike

    def _check(self, url, status_for):
        orch = self._orch()
        orch.validator_registry.active_enabled = True
        orch.validator_registry.validators = {
            "cross_identity": CrossIdentityValidator(allowed_hosts=["shop.invalid"])}
        ex = _exchange(url, {"Authorization": "Bearer source"})

        async def fake(client, method, request_url, **kwargs):
            status, known = status_for(_auth(kwargs)), _auth(kwargs)
            if status == 403 and not known and not self.one_refusal:
                return _response(method, str(request_url), 401, "login required")
            return _response(method, str(request_url), status, "forbidden")

        async def go():
            async with RunContext.create(allowed_hosts=["shop.invalid"], max_requests=50,
                                         gate_config={"active_enabled": True}) as run:
                run.sessions.register("anonymous", "anonymous", {}, allowed_origins=["http://shop.invalid"])
                for name in ("other", "third"):
                    run.sessions.register(name, name, {"Authorization": f"Bearer {name}"},
                                          allowed_origins=["http://shop.invalid"], role="user")
                return await orch._validate_findings(
                    ex, [AgentReport(agent="auth", model="fake",
                                     findings=[_finding("broken_access_control")])], run_context=run)
        with patch.object(httpx.AsyncClient, "request", fake):
            reports, _proofs = asyncio.run(go())
        return reports

    def test_identity_answered_429_is_not_a_held_control(self):
        for url in (self.BFLA, self.BOLA):
            with self.subTest(url=url):
                reports = self._check(url, lambda auth: 429 if auth == "Bearer third" else 403)
                self.assertFalse(any(r.control_outcome == "control_held" for r in reports), _verdicts(reports))
                self.assertIn(THROTTLED, _text(reports))

    def test_every_identity_answered_429_is_inconclusive(self):
        for url in (self.BFLA, self.BOLA):
            with self.subTest(url=url):
                self.assert_inconclusive(self._check(url, lambda auth: 403 if not auth else 429))

    def test_anonymous_baseline_answered_503_is_inconclusive(self):
        for url in (self.BFLA, self.BOLA):
            with self.subTest(url=url):
                self.assert_inconclusive(self._check(url, lambda auth: 503 if not auth else 403))

    # -- control
    def test_every_identity_denied_403_stays_held(self):
        for url in (self.BFLA, self.BOLA):
            with self.subTest(url=url):
                reports = self._check(url, lambda auth: 403)
                self.assertEqual([(r.status, r.control_outcome) for r in reports],
                                 [("not_confirmed", "control_held")], _verdicts(reports))

    def test_a_refusal_like_the_anonymous_one_is_not_a_held_control(self):
        self.one_refusal = True
        for url in (self.BFLA, self.BOLA):
            with self.subTest(url=url):
                self.assertEqual({(r.status, r.control_outcome) for r in self._check(url, lambda auth: 403)},
                                 {("inconclusive", "inconclusive")})


# --------------------------------------------------------------- api_security
class ApiSecurityThrottleTests(_Base):
    PROFILE = "http://shop.invalid/api/profile"
    LIST = "http://shop.invalid/api/items?limit=10"

    def _profile(self, fake):
        return self._run_in("api_security", ApiSecurityValidator(), _finding("mass_assignment"),
                            _json_exchange(self.PROFILE, "POST", '{"name": "Alice"}'), fake)

    def _limit(self, fake):
        return self._run_in("api_security", ApiSecurityValidator(),
                            _finding("unbounded resource consumption"), _exchange(self.LIST), fake)

    def test_mass_assignment_write_on_429_is_inconclusive(self):
        self.assert_inconclusive(self._profile(_limited(_profile_api([]), lambda m, u, kw: m == "POST")))

    def test_mass_assignment_read_back_on_429_is_inconclusive(self):
        gets = []

        def second_get(m, u, kw):
            if m == "GET":
                gets.append(u)
                return len(gets) > 1
            return False
        reports = self._profile(_limited(_profile_api([]), second_get))
        self.assertEqual([r.status for r in reports], ["inconclusive"], _verdicts(reports))

    def test_unbounded_limit_on_429_is_inconclusive(self):
        fake = _limited(_list_api(lambda limit: _items(min(limit, 50))),
                        lambda m, u, kw: "limit=999999" in u)
        self.assert_inconclusive(self._limit(fake))

    # -- controls
    def test_answered_probes_stay_not_confirmed(self):
        self.assertEqual([r.status for r in self._profile(_profile_api([]))], ["not_confirmed"])
        self.assertEqual([r.status for r in self._limit(_list_api(lambda limit: _items(min(limit, 50))))],
                         ["not_confirmed"])


class ApiExposureThrottleTests(_Asserts, unittest.TestCase):
    """The excessive-data-exposure replay: a 429 on the baseline or the repeat."""

    def _dispatch(self, statuses):
        from harness import test_oracle_gaps_api_security as tga
        case = tga.ExposureCallerTests("test_token_without_credential_claims_is_not_confirmed")
        case.setUp()
        self.addCleanup(case.tearDown)
        a = case.bearer("alice@example.test", 1, password=tga._MD5)
        report, _ = case.dispatch(tga._LISTING, a=a, statuses=statuses)
        return report

    def test_baseline_on_429_is_inconclusive(self):
        self.assert_inconclusive([self._dispatch([429])])

    def test_repeat_on_429_is_inconclusive(self):
        self.assert_inconclusive([self._dispatch([200, 429])])

    def test_baseline_refused_401_stays_not_confirmed(self):
        self.assertEqual(self._dispatch([401]).status, "not_confirmed")


# ------------------------------------------------------------------ jwt_forge
class JwtForgeThrottleTests(_Base):
    def _run(self, fake):
        ex = _exchange("http://shop.invalid/api/me", {"Authorization": f"Bearer {_JWT}"})
        return self._run_in("jwt_forge", JwtForgeValidator(allowed_hosts=_HOSTS, timeout=1.0),
                            _finding("jwt"), ex, fake)

    @staticmethod
    def _forged(m, u, kw):
        tok = _auth(kw).split()[-1] if _auth(kw) else ""
        return bool(tok) and tok != _JWT and not tok.endswith(_GARBAGE_SIG)

    def test_forgeries_on_429_are_not_all_rejected(self):
        self.assert_inconclusive(self._run(_limited(_api([]), self._forged)))

    def test_tokenless_control_on_429_does_not_confirm(self):
        reports = self._run(_limited(_api([], garbage_ok=True), lambda m, u, kw: not _auth(kw)))
        self.assert_inconclusive(reports)

    def test_garbage_control_on_429_is_inconclusive(self):
        reports = self._run(_limited(_api([]), lambda m, u, kw: _auth(kw).endswith(_GARBAGE_SIG)))
        self.assert_inconclusive(reports)

    # -- controls
    def test_answered_401_rejections_stay_negative(self):
        self.assertEqual([r.status for r in self._run(_api([]))], ["not_confirmed"])

    def test_unverified_signature_still_confirms(self):
        self.assertEqual([r.status for r in self._run(_api([], garbage_ok=True))], ["confirmed"])


# --------------------------------------------- client_trust, verb_tamper, upload
class ClientTrustThrottleTests(_Base):
    def _run(self, fake):
        ex = _exchange("http://shop.invalid/cart/add",
                       {"Cookie": "session=abc", "Content-Type": "application/x-www-form-urlencoded"})
        ex.method, ex.request_body = "POST", "productId=1&price=1999&quantity=1"
        return self._run_in("client_trust", ClientTrustValidator(allowed_hosts=_HOSTS, timeout=1.0),
                            _finding("business_logic"), ex, fake)

    def test_tampered_write_on_429_is_not_rejected(self):
        self.assert_inconclusive(self._run(_limited(_shop([]), lambda m, u, kw: m == "POST")))

    def test_read_backs_on_429_are_not_a_negative(self):
        self.assert_inconclusive(self._run(_limited(_shop([], stores=False), lambda m, u, kw: m == "GET")))

    def test_answered_rejection_stays_negative(self):
        async def fake(client, method, url, **kwargs):
            if method == "POST":
                return _response(method, str(url), 403, "forbidden")
            return _response(method, str(url), text="<p>no form</p>", headers={"content-type": "text/html"})
        self.assertEqual([r.status for r in self._run(fake)], ["not_confirmed"])


class VerbTamperThrottleTests(_Base):
    def _run(self, fake):
        ex = _exchange("http://shop.invalid/admin/panel", {"Cookie": "session=abc"})
        ex.response_status = 403
        return self._run_in("verb_tamper", VerbTamperValidator(allowed_hosts=_HOSTS, timeout=1.0),
                            _finding("verb_tamper"), ex, fake)

    def test_alternates_on_429_are_not_no_bypass(self):
        self.assert_inconclusive(self._run(_limited(_admin([]), lambda m, u, kw: True)))

    def test_answered_403_denials_stay_negative(self):
        self.assertEqual([r.status for r in self._run(_admin([]))], ["not_confirmed"])


class FileUploadThrottleTests(_Base):
    def _run(self, fake):
        ex = _exchange("http://shop.invalid/profile/avatar", {"Cookie": "session=abc"})
        ex.method, ex.request_body = "POST", "csrf=stale&avatar=me.png"
        return self._run_in("file_upload", FileUploadValidator(allowed_hosts=_HOSTS, timeout=1.0),
                            _finding("file_upload"), ex, fake)

    def test_upload_on_429_is_not_rejected(self):
        self.assert_inconclusive(self._run(_limited(_uploads([]), lambda m, u, kw: m == "POST")))

    def test_fetch_backs_on_429_are_not_a_negative(self):
        self.assert_inconclusive(self._run(_limited(_uploads([]), lambda m, u, kw: "/uploads/" in u)))

    def test_unserved_upload_stays_negative(self):
        self.assertEqual([r.status for r in self._run(_uploads([], serves=False))], ["not_confirmed"])


# --------------------------------------------- csrf, toctou, race, sequence

class CsrfThrottleTests(_Base):
    def _run(self, status):
        ex = _exchange("http://shop.invalid/account/email",
                       {"Cookie": "session=abc", "Content-Type": "application/x-www-form-urlencoded"})
        ex.method, ex.request_body = "POST", "email=alice%40example.com&csrf=tok123"

        async def fake(client, method, url, **kwargs):
            return _response(method, str(url), status, "nope")
        v = CsrfValidator(allowed_hosts=_HOSTS, timeout=1.0, cross_site_poc_enabled=False)
        return self._run_in("csrf", v, _finding("csrf"), ex, fake)

    def test_tokenless_replay_on_429_is_not_rejected(self):
        self.assert_inconclusive(self._run(429))

    def test_tokenless_replay_403_stays_rejected(self):
        reports = self._run(403)
        self.assertEqual([r.status for r in reports], ["not_confirmed"], _verdicts(reports))
        self.assertIn("(rejected)", reports[0].summary)


class ToctouThrottleTests(_Base):
    def _run(self, fake):
        ex = _json_exchange("http://shop.invalid/api/users/1", "PUT", '{"name": "bob"}')
        return self._run_in("toctou", ToctouValidator(allowed_hosts=_HOSTS, timeout=1.0, burst_size=3),
                            _finding("toctou"), ex, fake)

    def test_burst_on_429_is_not_no_race(self):
        reports = self._run(_limited(_account([], vulnerable=False), lambda m, u, kw: m == "PUT"))
        self.assertEqual([r.status for r in reports], ["inconclusive"], _verdicts(reports))
        self.assertIn(THROTTLED, _text(reports))

    def test_answered_burst_without_flip_stays_negative(self):
        self.assertEqual([r.status for r in self._run(_account([], vulnerable=False))], ["not_confirmed"])


class RaceThrottleTests(_Base):
    def _run(self, fake):
        ex = _exchange("http://shop.invalid/coupon/redeem",
                       {"Cookie": "session=abc", "Content-Type": "application/x-www-form-urlencoded"})
        ex.method, ex.request_body = "POST", "code=SAVE10"
        return self._run_in("race_condition", RaceConditionValidator(timeout=1.0),
                            _finding("race_condition"), ex, fake)

    def test_burst_copies_on_429_are_not_no_race(self):
        state = {"n": 0}

        async def coupon(client, method, url, **kwargs):
            state["n"] += 1
            if state["n"] == 1:
                return _response(method, str(url), text="coupon applied")
            return _response(method, str(url), 429, "Too Many Requests")
        self.assert_inconclusive(self._run(coupon))

    def test_answered_already_redeemed_stays_negative(self):
        from harness.test_unsent_not_negative_rvu import _coupon
        self.assertEqual([r.status for r in self._run(_coupon([]))], ["not_confirmed"])


class SequenceThrottleTests(_Base):
    def _run(self, fake):
        ex = _json_exchange("http://shop.invalid/api/users/1", "PUT", '{"name": "bob"}')
        ex.request_headers["Authorization"] = "Bearer u"
        return self._run_in("sequence", SequenceValidator(allowed_hosts=_HOSTS),
                            _finding("mass_assignment"), ex, fake)

    def test_write_on_429_is_not_not_persisted(self):
        reports = self._run(_limited(_account([], vulnerable=False), lambda m, u, kw: m == "PUT"))
        self.assertEqual([r.status for r in reports], ["inconclusive"], _verdicts(reports))
        self.assertIn(THROTTLED, _text(reports))

    def test_answered_write_not_persisted_stays_negative(self):
        self.assertEqual([r.status for r in self._run(_account([], vulnerable=False))], ["not_confirmed"])


# ----------------------------------------------------------- auth_sequence
class AuthSequenceThrottleTests(_Asserts, unittest.TestCase):
    """Username enumeration: a rate limiter answering one probe made the two
    answers differ (a false confirmation), or answering both made them alike."""

    def _dispatch(self, cls, exchange_of, limited):
        from harness import test_oracle_gaps_auth_tokens as tat
        case = tat.QueryEnumerationTests("test_unknown_account_is_not_a_negative")
        case.setUp()
        self.addCleanup(case.tearDown)
        app = case.app()
        real = httpx.AsyncClient.request

        async def fake(client, method, url, **kwargs):
            body = kwargs.get("content") or b""
            body = body.decode() if isinstance(body, bytes) else str(body)
            if method == "POST" and limited(body):
                return _response(method, str(url), 429, "Too Many Requests")
            return await real(client, method, url, **kwargs)
        with patch.object(httpx.AsyncClient, "request", fake):
            return case.dispatch(cls, exchange_of(tat, app))

    def test_enumeration_with_the_unknown_probe_on_429_does_not_confirm(self):
        report = self._dispatch("username_enumeration", lambda tat, app: tat._login(app),
                                lambda body: "nouser_" in body)
        self.assert_inconclusive([report])

    def test_enumeration_with_both_probes_on_429_is_inconclusive(self):
        report = self._dispatch("username_enumeration", lambda tat, app: tat._login(app),
                                lambda body: "/rest/login" not in body)
        self.assert_inconclusive([report])

    def test_identical_401_denials_stay_indistinguishable(self):
        report = self._dispatch("username_enumeration", lambda tat, app: tat._login(app),
                                lambda body: False)
        self.assertEqual(report.status, "not_confirmed", report.summary)


class WeakPasswordThrottleTests(_Base):
    def _run(self, status):
        ex = _json_exchange("http://shop.invalid/api/register", "POST",
                            '{"email": "new@example.test", "password": "Str0ng!Passw0rd"}')

        async def fake(client, method, url, **kwargs):
            return _response(method, str(url), status, '{"error": "nope"}')
        return self._run_in("auth_sequence", AuthSequenceValidator(allowed_hosts=_HOSTS),
                            _finding("weak_password"), ex, fake)

    def test_register_on_429_is_inconclusive(self):
        self.assert_inconclusive(self._run(429))

    def test_register_refused_400_stays_not_confirmed(self):
        self.assertEqual([r.status for r in self._run(400)], ["not_confirmed"])


# ------------------------------------------------------- write legs (registry)
class WriteIntegrityThrottleTests(_Asserts, twu._Fixture, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await super().asyncSetUp()

        class _Limited(twu._Store):
            def do_PUT(self):
                coll, _oid = self.route()
                who = twu._OWNERS.get(self.headers.get("Authorization") or "", "")
                if coll == "locked" and who != "alice" and self.server.limited:
                    self.rfile.read(int(self.headers.get("Content-Length", 0)))
                    self.server.received.append(("PUT", self.path, who))
                    return self.reply(429, {"error": "too many requests"})
                return super().do_PUT()
        self.server.RequestHandlerClass = _Limited
        self.server.limited = True

    async def test_writers_on_429_are_not_a_held_control(self):
        result, _run = await self.direct("/api/locked/1", auth="Bearer b")
        self.assert_inconclusive([result])
        self.assertEqual(self.server.data, twu._seed())

    async def test_writers_denied_401_403_stay_held(self):
        self.server.limited = False
        result, _run = await self.direct("/api/locked/1", auth="Bearer b")
        self.assertEqual((result.status, result.control_outcome), ("not_confirmed", "control_held"))


class BusinessFlowThrottleTests(tbf._Fixture, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await super().asyncSetUp()

        class _Limited(tbf._Shop):
            def body(self):
                if not hasattr(self, "_cached_body"):
                    self._cached_body = super().body()
                return self._cached_body

            def do_POST(self):
                if (self.path == "/api/membership" and self.server.limited
                        and self.body().get("paymentId") != 1):
                    self.server.received.append((self.command, self.path, self.caller()))
                    return self.reply(429, {"error": "too many requests"})
                return super().do_POST()
        self.server.RequestHandlerClass = _Limited
        self.server.limited = True

    def flow(self):
        o = self.origin
        return [tbf._cap(o, "GET", "/api/whoami", answer={"data": {"email": "a@shop.test", "tier": "free"}}),
                tbf._cap(o, "POST", "/api/membership", body={"paymentId": 1})]

    async def test_unpaid_settlements_on_429_are_not_payment_required(self):
        result, _run = await self.dispatch("payment_tamper", "POST", "/api/membership",
                                           {"paymentId": 1}, captured=self.flow())
        self.assertEqual(result.status, "inconclusive", result.summary)
        self.assertIn(THROTTLED, result.summary)

    async def test_unpaid_settlements_refused_400_stay_negative(self):
        self.server.limited = False
        result, _run = await self.dispatch("payment_tamper", "POST", "/api/membership",
                                           {"paymentId": 1}, captured=self.flow())
        self.assertEqual(result.status, "not_confirmed", result.summary)


# ---------------------------------------------------- rate_limit is unchanged
class RateLimitStillConfirmsTests(_Base):
    """The one check where a 429 is the evidence sought: it still counts."""

    def test_429_still_counts_as_limiting(self):
        ex = _exchange("http://shop.invalid/login", {"Content-Type": "application/x-www-form-urlencoded"})
        ex.method, ex.request_body = "POST", "user=alice&pass=pw"
        v = RateLimitValidator(allowed_hosts=_HOSTS, timeout=1.0, min_attempts=5)
        reports = self._run_in("rate_limit", v, _finding("rate_limit"), ex, _rl_login([], throttle_at=3))
        self.assertEqual([r.status for r in reports], ["not_confirmed"], _verdicts(reports))
        self.assertIn("IS limited", reports[0].summary)


if __name__ == "__main__":
    unittest.main()


# ------------------------------------------------------------ challenge echo
class ChallengeEchoThrottleTests(_Asserts, r11._Base, unittest.TestCase):
    """Active submit: the control and every candidate submission meet a rate
    limiter; the old verdict was "no field passed the challenge"."""

    def _run(self, *, limit):
        model = r11._Challenges(echo=True)
        handle = model.handle

        def limited(method, path, query, body):
            if limit and method == "POST" and path == "/api/feedback":
                return 429, {"error": "Too Many Requests"}
            return handle(method, path, query, body)
        app = self.app(limited)
        captured = model.pair(app.origin, accepted=False)
        return self.dispatch(self.orch("challenge_echo", active_submit=True, confirm=True),
                             captured[0], "challenge_echo", captured=captured)

    def test_throttled_submissions_are_inconclusive(self):
        self.assert_inconclusive([self._run(limit=True)])

    def test_control_application_answer_still_confirms(self):
        self.assertEqual(self._run(limit=False).status, "confirmed")


# ------------------------------------------------------------ nosql login
class _HtmlApp:
    """A loopback app serving text; `handle(method, path, body)` -> (status, text)."""

    def __init__(self, handle):
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _serve(self):
                size = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(size).decode() if size else ""
                status, text = handle(self.command, urlsplit(self.path).path, body)
                raw = text.encode()
                self.send_response(status)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            do_GET = do_POST = _serve

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class NosqlLoginThrottleTests(unittest.TestCase):
    """The operator-shaped login check: a login form whose POST answers 429 used
    to read as "did not reach an administrator account page"."""

    _PAGE = ('<html><form method="POST" action="/login"><input name="username">'
             '<input type="password" name="password"></form></html>')

    def _run(self, mode):
        def handle(method, path, body):
            if method == "GET":
                return 200, self._PAGE
            if mode == "limit":
                return 429, "Too Many Requests"
            if mode == "vulnerable" and "%5Eadmin" in body:
                return 200, "<p>Your username is: <b>administrator</b></p>"
            return 401, "Invalid username or password"
        app = _HtmlApp(handle)
        self.addCleanup(app.close)
        global_throttle.configure(0)
        finding = Finding(vulnerability_class="NoSQL Injection", confidence=0.5,
                          severity="high", summary="s", evidence="e", suggested_test="t",
                          basis="derived", finding_id="f-nosql-429")
        exchange = HttpExchange(
            url=app.origin + "/login", method="POST",
            request_headers={"Content-Type": "application/x-www-form-urlencoded"},
            request_body="username=a&password=b", response_status=401, response_body="")
        config = {"server": {"allowed_hosts": ["127.0.0.1"]},
                  "validators": {"enabled": True, "active_enabled": True}}

        async def go():
            async with RunContext.create(allowed_hosts=["127.0.0.1"], config=config,
                                         gate_config={"active_enabled": True,
                                                      "allow_mutating_replay": True}) as ctx:
                leg = NosqlValidator(allowed_hosts=["127.0.0.1"], run_context=ctx)
                return await leg.validate(finding, exchange)
        return asyncio.run(go())

    def test_throttled_login_is_inconclusive(self):
        result = self._run("limit")
        self.assertEqual(result.status, "inconclusive", result.summary)
        self.assertIn(THROTTLED, result.summary)

    def test_control_application_refusal_stays_negative(self):
        result = self._run("refuse")
        self.assertEqual(result.status, "not_confirmed", result.summary)

    def test_control_vulnerable_login_still_confirms(self):
        result = self._run("vulnerable")
        self.assertEqual(result.status, "confirmed", result.summary)
