"""Tests for deferred-leg validators: verb_tamper, csrf, file_upload."""
import asyncio
import unittest
from unittest.mock import AsyncMock, patch, MagicMock

from harness.models import Finding, HttpExchange
from harness.validators.verb_tamper_validator import VerbTamperValidator
from harness.validators.csrf_validator import (CsrfValidator, _has_csrf_token,
                                                _readback_matches, _session_cookie_samesite)
from harness.validators.file_upload_validator import FileUploadValidator
from harness.validators.nosql_validator import (NosqlValidator, _administrator_readback,
                                                _credential_names)
from harness.run_context import RunContext, ScopePolicy
from harness.test_run_context import _Fixture
from types import SimpleNamespace
from harness.testing_fixtures.fake_run import enclosed_case

# Refactor item 4: an active leg sends only through a run; each test runs in one.
_RunCase = enclosed_case(['t', 'target.test'])


def _exchange(url="http://target.test/api/admin", method="GET", status=403,
              request_body="", request_headers=None, response_headers=None):
    return HttpExchange(
        url=url, method=method, response_status=status,
        request_headers=request_headers or {},
        response_headers=response_headers or {},
        request_body=request_body, response_body="",
    )


def _finding(vuln_class="misconfig"):
    return Finding(vulnerability_class=vuln_class, severity="medium", confidence=0.7,
                   summary="test", evidence="test", suggested_test="test", basis="derived")


class NosqlValidatorTests(_RunCase, unittest.IsolatedAsyncioTestCase):
    def test_credential_shape_and_readback_helpers(self):
        self.assertEqual(_credential_names("csrf=x&username=u&password=p"),
                         ("username", "password"))
        self.assertTrue(_administrator_readback(
            "https://t/my-account?id=administrator", ""))
        self.assertFalse(_administrator_readback("https://t/login", "Invalid username"))

    async def test_control_held_administrator_bypass_confirms(self):
        validator = NosqlValidator(allowed_hosts=["t"], run_context=object())
        validator._attempt = AsyncMock(side_effect=[
            SimpleNamespace(ok=True, status=200, final_url="https://t/login",
                            body="Invalid username or password"),
            SimpleNamespace(ok=True, status=200,
                            final_url="https://t/my-account?id=administrator",
                            body="Your username is: administrator"),
        ])
        result = await validator.validate(
            _finding("nosql"), _exchange(
                url="https://t/login", method="POST", status=200,
                request_headers={"Content-Type": "application/x-www-form-urlencoded"},
                request_body="csrf=x&username=u&password=p"))
        self.assertTrue(result.confirmed)
        self.assertEqual(result.status, "confirmed")

    async def test_negative_control_reaching_admin_rejects_confirmation(self):
        validator = NosqlValidator(allowed_hosts=["t"], run_context=object())
        validator._attempt = AsyncMock(return_value=SimpleNamespace(
            ok=True, status=200,
            final_url="https://t/my-account?id=administrator",
            body="Your username is: administrator"))
        result = await validator.validate(
            _finding("nosql"), _exchange(
                url="https://t/login", method="POST", status=200,
                request_headers={"Content-Type": "application/x-www-form-urlencoded"},
                request_body="username=u&password=p"))
        self.assertFalse(result.confirmed)
        self.assertEqual(result.status, "not_confirmed")


# ---- VerbTamperValidator ----

class VerbTamperTests(_RunCase, unittest.TestCase):
    def setUp(self):
        self.v = VerbTamperValidator(allowed_hosts=["target.test"])

    def test_skip_2xx_original(self):
        ex = _exchange(status=200)
        r = asyncio.run(self.v.validate(_finding(), ex))
        self.assertEqual(r.status, "skipped")

    def test_skip_non_denial_status(self):
        ex = _exchange(status=500)
        r = asyncio.run(self.v.validate(_finding(), ex))
        self.assertEqual(r.status, "skipped")

    def test_skip_out_of_scope(self):
        ex = _exchange(url="http://evil.test/admin", status=403)
        r = asyncio.run(self.v.validate(_finding(), ex))
        self.assertEqual(r.status, "skipped")

    def _serve(self, answer):
        """The run's transport answers every send with answer(method) -> (status, text)."""
        import httpx
        from harness.testing_fixtures.fake_run import fake_transport
        sent = []

        def handler(request):
            sent.append(request.method)
            status, text = answer(request.method)
            return httpx.Response(status, text=text)
        fake_transport(self, handler)
        return sent

    @patch("harness.global_throttle.acquire", new_callable=AsyncMock)
    def test_method_bypass_is_observation_not_confirmed(self, _throttle):
        # RETIRED (review 2026-09-09): an alternate method returning 2xx is an
        # observation, not a confirmed authz bypass (may be ordinary routing).
        ex = _exchange(method="POST", status=403)
        self._serve(lambda method: (200, '{"secret": "admin data"}'))
        r = asyncio.run(self.v.validate(_finding(), ex))
        self.assertEqual(r.status, "not_confirmed")
        self.assertFalse(r.confirmed)
        self.assertIn("observation", r.summary.lower())

    def test_mutating_methods_off_by_default(self):
        self.assertFalse(self.v.try_mutating_methods)

    @patch("harness.global_throttle.acquire", new_callable=AsyncMock)
    def test_mutating_bypass_is_observation_when_opted_in(self, _throttle):
        # V15: GET/POST denied but a mutating method (PUT/PATCH/DELETE) is open --
        # only tried under the explicit try_mutating_methods opt-in. RETIRED
        # (review 2026-09-09): this is an observation, not a confirmed bypass.
        from harness.safety_gate import reset_default_gate, get_default_gate
        reset_default_gate()
        self.addCleanup(reset_default_gate)
        get_default_gate({"active_enabled": True, "allow_mutating_replay": True})
        v = VerbTamperValidator(allowed_hosts=["target.test"], try_mutating_methods=True)
        ex = _exchange(url="http://target.test/api/item/1", method="GET", status=403)
        # safe methods all deny (403), the first mutating method (PUT) succeeds
        sent = self._serve(lambda method: (403, "denied") if method in ("HEAD", "OPTIONS", "GET", "POST")
                           else (200, "updated ok, substantial body here"))
        r = asyncio.run(v.validate(_finding(), ex))
        self.assertEqual(r.status, "not_confirmed")
        self.assertFalse(r.confirmed)
        self.assertIn("mutating", r.summary.lower())
        self.assertIn("PUT", sent)

    @patch("harness.global_throttle.acquire", new_callable=AsyncMock)
    def test_not_confirmed_all_denied(self, _throttle):
        ex = _exchange(method="DELETE", status=401)
        sent = self._serve(lambda method: (401, "Unauthorized"))
        r = asyncio.run(self.v.validate(_finding(), ex))
        self.assertEqual(r.status, "not_confirmed")
        self.assertFalse(r.confirmed)
        self.assertTrue(sent, "nothing reached the run's transport")


# ---- CsrfValidator ----

class CsrfHelperTests(_RunCase, unittest.TestCase):
    def test_has_csrf_token_in_body(self):
        ex = _exchange(request_body="csrf_token=abc123&name=test")
        self.assertTrue(_has_csrf_token(ex))

    def test_no_csrf_token(self):
        ex = _exchange(request_body="name=test&value=hello")
        self.assertFalse(_has_csrf_token(ex))

    def test_has_csrf_token_in_header(self):
        ex = _exchange(request_headers={"X-CSRF-Token": "abc123"})
        self.assertTrue(_has_csrf_token(ex))

    def test_samesite_strict(self):
        ex = _exchange(response_headers={"Set-Cookie": "session=abc; Path=/; SameSite=Strict"})
        self.assertEqual(_session_cookie_samesite(ex), "Strict")

    def test_samesite_lax(self):
        ex = _exchange(response_headers={"Set-Cookie": "sessionid=abc; SameSite=Lax"})
        self.assertEqual(_session_cookie_samesite(ex), "Lax")

    def test_samesite_none(self):
        ex = _exchange(response_headers={"Set-Cookie": "session=abc; SameSite=None"})
        self.assertEqual(_session_cookie_samesite(ex), "None")

    def test_no_samesite(self):
        ex = _exchange(response_headers={"Set-Cookie": "session=abc; Path=/"})
        self.assertIsNone(_session_cookie_samesite(ex))

    def test_no_session_cookie(self):
        ex = _exchange(response_headers={"Set-Cookie": "theme=dark; Path=/"})
        self.assertIsNone(_session_cookie_samesite(ex))

    def test_tokenless_get_method_bypass_is_retired(self):
        # I04 / LB-CSRF-REPLAY: the same-response "readback" confirmation was
        # unsound (see harness/test_csrf_reflection_control.py).
        from harness.validators import csrf_validator
        self.assertFalse(hasattr(csrf_validator, "_method_bypass_url"))

    def test_readback_needs_distinct_submitted_value(self):
        self.assertTrue(_readback_matches("email: probe@example.com",
                                          [("email", "probe@example.com")]))
        self.assertFalse(_readback_matches("ordinary page 1", [("id", "1")]))


class CsrfValidatorTests(_RunCase, unittest.TestCase):
    def setUp(self):
        self.v = CsrfValidator(allowed_hosts=["target.test"])

    def test_applies_only_to_mutating_methods(self):
        f = _finding("csrf")
        self.assertTrue(self.v.applies(f, _exchange(method="POST")))
        self.assertFalse(self.v.applies(f, _exchange(method="GET")))

    def test_not_confirmed_samesite_strict(self):
        ex = _exchange(method="POST", status=200,
                       response_headers={"Set-Cookie": "session=abc; SameSite=Strict"})
        r = asyncio.run(self.v.validate(_finding("csrf"), ex))
        self.assertEqual(r.status, "not_confirmed")
        self.assertIn("SameSite", r.summary)

    @patch("harness.global_throttle.acquire", new_callable=AsyncMock)
    def test_method_dependent_token_shape_never_confirms_from_its_own_response(self, _throttle):
        # I04 / LB-CSRF-REPLAY: this shape used to be replayed as a tokenless GET
        # and confirmed when that same response echoed the submitted value. With
        # the cross-site PoC off, it is at most the retired 0.4 observation.
        ex = _exchange(
            url="http://target.test/change-email", method="POST", status=200,
            request_headers={"Cookie": "session=victim", "Content-Type": "application/x-www-form-urlencoded"},
            request_body="email=probe%40example.com&csrf=secret")
        sent = _serve_run(self, 200, "Account email: probe@example.com")
        result = asyncio.run(self.v.validate(_finding("csrf"), ex))
        self.assertFalse(result.confirmed)
        self.assertLessEqual(result.confidence, 0.4)
        self.assertNotIn("GET", sent)   # the write is never re-sent as a GET

    @patch("harness.global_throttle.acquire", new_callable=AsyncMock)
    def test_no_token_no_samesite_is_observation_not_confirmed(self, _throttle):
        # RETIRED (review 2026-09-09): a token-strip 2xx replay is an observation,
        # not confirmed CSRF (needs a cross-site browser PoC with ambient creds).
        ex = _exchange(method="POST", status=200, request_body="action=delete&id=1",
                       response_headers={"Set-Cookie": "session=abc; Path=/"})
        sent = _serve_run(self, 200)
        r = asyncio.run(self.v.validate(_finding("csrf"), ex))
        self.assertEqual(r.status, "not_confirmed")
        self.assertFalse(r.confirmed)
        self.assertIn("observation", r.summary.lower())
        self.assertTrue(sent, "the replay never reached the run's transport")


def _serve_run(test, status, text=""):
    """The enclosing run's transport answers every send with `status`; returns the
    list of methods sent."""
    import httpx
    from harness.testing_fixtures.fake_run import fake_transport
    sent = []

    def handler(request):
        sent.append(request.method)
        return httpx.Response(status, text=text)
    fake_transport(test, handler)
    return sent


class RunContextTransportTests(_RunCase, unittest.TestCase):
    def _context(self, fixture, *, budget=10):
        ctx = RunContext.create(
            allowed_hosts=["127.0.0.1"], max_requests=budget,
            gate_config={"active_enabled": True, "allow_mutating_replay": True})
        ctx.sessions.register(
            "victim", "victim", {"Authorization": "Bearer victim"},
            allowed_origins=[ScopePolicy.origin_of(fixture.base)], role="user")
        return ctx

    def test_csrf_replay_uses_run_session_and_shared_budget(self):
        fixture = _Fixture()
        ctx = self._context(fixture, budget=1)
        validator = CsrfValidator(allowed_hosts=["127.0.0.1"], run_context=ctx)
        exchange = _exchange(
            url=fixture.base + "/csrf", method="POST", status=200,
            request_headers={"Authorization": "Bearer victim", "X-CSRF-Token": "secret"},
            request_body="action=update&csrf_token=secret")
        async def scenario():
            result = await validator.validate(_finding("csrf"), exchange)
            await ctx.aclose()
            return result
        try:
            result = asyncio.run(scenario())
            self.assertEqual(result.status, "not_confirmed")
            self.assertEqual(ctx.budget.used, 1)
            self.assertEqual(fixture.httpd.received[0]["authorization"], "Bearer victim")
            self.assertNotIn("csrf", fixture.httpd.received[0]["body"].lower())
        finally:
            fixture.close()

    def test_csrf_unknown_credentials_fail_closed_without_send(self):
        fixture = _Fixture()
        ctx = self._context(fixture)
        validator = CsrfValidator(allowed_hosts=["127.0.0.1"], run_context=ctx)
        exchange = _exchange(
            url=fixture.base + "/csrf", method="POST", status=200,
            request_headers={"Authorization": "Bearer unregistered"},
            request_body="action=update")
        async def scenario():
            result = await validator.validate(_finding("csrf"), exchange)
            await ctx.aclose()
            return result
        try:
            result = asyncio.run(scenario())
            self.assertEqual(result.status, "skipped")
            self.assertEqual(fixture.httpd.received, [])
            self.assertEqual(ctx.budget.used, 0)
        finally:
            fixture.close()

    def test_verb_tamper_uses_run_session_for_actual_alternate(self):
        fixture = _Fixture()
        ctx = self._context(fixture)
        validator = VerbTamperValidator(allowed_hosts=["127.0.0.1"], run_context=ctx)
        exchange = _exchange(
            url=fixture.base + "/admin", method="POST", status=403,
            request_headers={"Authorization": "Bearer victim"})
        async def scenario():
            result = await validator.validate(_finding(), exchange)
            await ctx.aclose()
            return result
        try:
            result = asyncio.run(scenario())
            self.assertEqual(result.status, "not_confirmed")
            self.assertIn("observation", result.summary.lower())
            self.assertEqual(fixture.httpd.received[-1]["authorization"], "Bearer victim")
            self.assertGreaterEqual(ctx.budget.used, 1)
        finally:
            fixture.close()

    @patch("harness.global_throttle.acquire", new_callable=AsyncMock)
    def test_not_confirmed_replay_rejected(self, _throttle):
        ex = _exchange(method="POST", status=200, request_body="action=delete",
                       response_headers={"Set-Cookie": "session=abc; Path=/"})
        sent = _serve_run(self, 403)
        r = asyncio.run(CsrfValidator(allowed_hosts=["target.test"]).validate(
            _finding("csrf"), ex))
        self.assertEqual(r.status, "not_confirmed")
        self.assertFalse(r.confirmed)
        self.assertTrue(sent)


# ---- FileUploadValidator ----

class FileUploadTests(_RunCase, unittest.TestCase):
    def setUp(self):
        # The leg checks allow_mutating_replay before sending anything (WG-2), so
        # the mocked-client tests run with it on; the gate itself is mocked out.
        from harness import safety_gate
        safety_gate.reset_default_gate()
        safety_gate.get_default_gate({"active_enabled": True, "allow_mutating_replay": True,
                                      "allowed_hosts": ["target.test"]})
        self.addCleanup(safety_gate.reset_default_gate)
        self.v = FileUploadValidator(allowed_hosts=["target.test"])

    def test_applies_post(self):
        f = _finding("file_upload")
        self.assertTrue(self.v.applies(f, _exchange(method="POST")))

    def test_not_applies_get(self):
        f = _finding("file_upload")
        self.assertFalse(self.v.applies(f, _exchange(method="GET")))

    def test_skip_out_of_scope(self):
        ex = _exchange(url="http://evil.test/upload", method="POST", status=200)
        r = asyncio.run(self.v.validate(_finding("file_upload"), ex))
        self.assertEqual(r.status, "skipped")

    @patch("harness.validators.file_upload_validator.GatedAsyncClient")
    @patch("harness.global_throttle.acquire", new_callable=AsyncMock)
    def test_not_confirmed_upload_rejected(self, _throttle, mock_client_cls):
        ex = _exchange(url="http://target.test/api/upload", method="POST", status=200)
        mock_resp = MagicMock()
        mock_resp.status_code = 415
        mock_client = AsyncMock()
        # GatedAsyncClient exposes only .request() (R04) -- mock that, not .post().
        mock_client.request = AsyncMock(return_value=mock_resp)
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock()
        mock_client_cls.return_value = mock_client
        r = asyncio.run(self.v.validate(_finding("file_upload"), ex))
        self.assertEqual(r.status, "not_confirmed")

    @patch("harness.validators.file_upload_validator.GatedAsyncClient")
    @patch("harness.global_throttle.acquire", new_callable=AsyncMock)
    def test_confirmed_html_stored_and_served(self, _throttle, mock_client_cls):
        ex = _exchange(url="http://target.test/api/upload", method="POST", status=200)
        upload_resp = MagicMock()
        upload_resp.status_code = 200
        upload_resp.text = ""
        upload_resp.json = lambda: {"url": "/uploads/test-abc.html"}

        retrieve_resp = MagicMock()
        retrieve_resp.status_code = 200
        retrieve_resp.text = "<!-- harness-upload-"  # will be checked for marker
        retrieve_resp.headers = {"content-type": "text/html"}

        mock_client = AsyncMock()

        # GatedAsyncClient exposes only .request(method, url, ...) (R04): dispatch
        # on the method rather than mocking .post()/.get() (which never existed).
        async def _request(method, url, *args, **kwargs):
            return retrieve_resp if method.upper() == "GET" else upload_resp

        mock_client.request = _request
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock()
        mock_client_cls.return_value = mock_client

        # Patch the nonce to make marker predictable
        import harness.validators.file_upload_validator as fu_mod
        orig_token_hex = None
        nonce = "deadbeef01234567"

        with patch("secrets.token_hex", return_value=nonce):
            marker = f"<!-- harness-upload-{nonce} -->"
            retrieve_resp.text = marker
            r = asyncio.run(self.v.validate(_finding("file_upload"), ex))

        self.assertEqual(r.status, "confirmed")
        self.assertTrue(r.confirmed)


class RealWrapperFileUploadTests(_RunCase, unittest.TestCase):
    """R04 regression guard: exercise the REAL GatedAsyncClient (which exposes
    ONLY .request(), not .post()/.get()) against an in-process httpx.MockTransport.
    The previous mocked tests used an unrestricted AsyncMock that silently
    provided .post()/.get(), so they never caught the AttributeError that fired
    before any upload request was sent. This test uses the real wrapper + gate."""

    def setUp(self):
        from harness import safety_gate
        safety_gate.reset_default_gate()
        # Seed scope so the upload POST clears the fail-closed gate (3c622c3).
        safety_gate.get_default_gate({"active_enabled": True, "allow_mutating_replay": True,
                                      "allowed_hosts": ["target.test"]})
        self.v = FileUploadValidator(allowed_hosts=["target.test"])

    def tearDown(self):
        from harness import safety_gate
        safety_gate.reset_default_gate()

    def _validate_with(self, handler):
        # Refactor item 4: the leg's GatedAsyncClient sends through the enclosing
        # run, whose transport is `handler` (the wrapper and its gate stay real).
        from harness.testing_fixtures.fake_run import fake_transport
        fake_transport(self, handler)
        ex = _exchange(url="http://target.test/api/upload", method="POST", status=200)
        with patch("harness.global_throttle.acquire", new_callable=AsyncMock):
            return asyncio.run(self.v.validate(_finding("file_upload"), ex))

    def test_confirmed_through_real_gated_wrapper(self):
        import re
        import httpx
        stored = {}

        def handler(request):
            if request.method == "POST":
                body = request.content.decode(errors="ignore")
                m = re.search(r"harness-upload-([0-9a-f]+)", body)
                token = m.group(1) if m else "x"
                stored["marker"] = f"<!-- harness-upload-{token} -->"
                return httpx.Response(200, json={"url": f"/uploads/test-{token}.html"})
            return httpx.Response(200, text=stored.get("marker", ""),
                                  headers={"content-type": "text/html"})

        r = self._validate_with(handler)
        self.assertEqual(r.status, "confirmed")
        self.assertTrue(r.confirmed)

    def test_rejected_upload_is_negative_control(self):
        import httpx

        def handler(request):
            return httpx.Response(415, text="unsupported media type")

        r = self._validate_with(handler)
        self.assertEqual(r.status, "not_confirmed")

    def test_blocked_when_mutating_not_authorized(self):
        # With mutating replay OFF in the run's gate (the gate the leg sends under),
        # the POST is blocked -> skipped, not crash, and nothing reaches the target.
        import httpx
        from harness.testing_fixtures.fake_run import bind_run
        reached = []

        def handler(request):  # should never be reached
            reached.append(request.method)
            return httpx.Response(200, json={"url": "/uploads/x.html"})

        bind_run(self, self.v, ["target.test"], handler=handler,
                 gate_config={"active_enabled": True, "allow_mutating_replay": False})
        ex = _exchange(url="http://target.test/api/upload", method="POST", status=200)
        with patch("harness.global_throttle.acquire", new_callable=AsyncMock):
            r = asyncio.run(self.v.validate(_finding("file_upload"), ex))
        self.assertEqual(r.status, "skipped")
        self.assertEqual(reached, [])

    def test_control_mutating_allowed_reaches_the_target(self):
        import httpx
        reached = []

        def handler(request):
            reached.append(request.method)
            return httpx.Response(415, text="unsupported media type")
        r = self._validate_with(handler)
        self.assertNotEqual(r.status, "skipped")
        self.assertIn("POST", reached)


# ---- Negative controls ----

class NegativeControlTests(_RunCase, unittest.TestCase):
    """New legs must never invent findings from benign inputs."""

    def test_verb_tamper_no_finding_on_2xx(self):
        v = VerbTamperValidator(allowed_hosts=["target.test"])
        ex = _exchange(status=200)
        r = asyncio.run(v.validate(_finding(), ex))
        self.assertFalse(r.confirmed)

    def test_csrf_no_finding_with_samesite_lax(self):
        v = CsrfValidator(allowed_hosts=["target.test"])
        ex = _exchange(method="POST", status=200,
                       response_headers={"Set-Cookie": "session=abc; SameSite=Lax"})
        r = asyncio.run(v.validate(_finding("csrf"), ex))
        self.assertFalse(r.confirmed)

    def test_file_upload_no_finding_on_get(self):
        v = FileUploadValidator(allowed_hosts=["target.test"])
        f = _finding("file_upload")
        ex = _exchange(method="GET")
        self.assertFalse(v.applies(f, ex))


# ---- Registry integration ----

class RegistryTests(_RunCase, unittest.TestCase):
    def test_new_validators_registered(self):
        from harness.validators.registry import ValidatorRegistry
        reg = ValidatorRegistry({"validators": {"active_enabled": True}})
        self.assertIn("verb_tamper", reg.validators)
        self.assertIn("csrf", reg.validators)
        self.assertIn("file_upload", reg.validators)

    def test_new_validators_active(self):
        from harness.validators.registry import ValidatorRegistry
        reg = ValidatorRegistry({"validators": {"active_enabled": True}})
        self.assertTrue(reg.validators["verb_tamper"].active)
        self.assertTrue(reg.validators["csrf"].active)
        self.assertTrue(reg.validators["file_upload"].active)


if __name__ == "__main__":
    unittest.main()
