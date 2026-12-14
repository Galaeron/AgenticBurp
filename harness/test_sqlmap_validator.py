import hashlib
import json
import secrets
import sqlite3
import unittest
from unittest.mock import AsyncMock, patch

import httpx

from harness.models import Finding, HttpExchange
from harness.safety_gate import get_default_gate, reset_default_gate
from harness.run_context import ExecutionOutcome, RunContext, ScopePolicy
from harness.test_run_context import _Fixture
from harness.validators.sqlmap import (
    SqlmapValidator,
    _json_top_level_params,
    _mutate_json_param,
    _form_top_level_params,
    _mutate_form_param,
    _query_top_level_params,
    _mutate_query_param,
    _responses_differ,
    _text_has_db_error_markers,
    _inferred_content_type_for_body,
    _looks_like_auth_request,
)
from harness.testing_fixtures.fake_run import enclosed_case

# Refactor item 4: an active leg sends only through a run; each test runs in one.
_RunCase = enclosed_case(['x.test', 'localhost', '127.0.0.1', 'lab.test'])


def _login_exchange(body='{"email":"bob@bob.com","password":"bobbob"}', url="http://localhost:3000/rest/user/login"):
    return HttpExchange(
        url=url, method="POST",
        request_headers={"Content-Type": "application/json"},
        request_body=body, response_status=200,
    )


def _finding(vulnerability_class="sqli"):
    return Finding(
        vulnerability_class=vulnerability_class, confidence=0.5, summary="s", evidence="e",
        suggested_test="t", basis="derived",
    )


class JsonParamHelpersTests(_RunCase, unittest.TestCase):
    def test_top_level_params_lists_string_and_numeric_fields(self):
        params = _json_top_level_params('{"email":"a@b.com","age":30,"active":true}')
        self.assertIn("email", params)
        self.assertIn("age", params)
        self.assertNotIn("active", params)  # bool excluded -- not a SQL-relevant mutation

    def test_mutate_preserves_other_fields(self):
        result = _mutate_json_param('{"email":"a@b.com","password":"x"}', "email", "' OR '1'='1' -- ")
        self.assertEqual(result, '{"email": "\' OR \'1\'=\'1\' -- ", "password": "x"}')

    def test_mutate_missing_param_returns_none(self):
        self.assertIsNone(_mutate_json_param('{"email":"a@b.com"}', "not_present", "x"))

    def test_non_dict_json_returns_no_params(self):
        self.assertEqual(_json_top_level_params('[1,2,3]'), [])


class FormParamHelpersTests(_RunCase, unittest.TestCase):
    def test_top_level_params(self):
        self.assertEqual(_form_top_level_params("id=1&sort=name"), ["id", "sort"])

    def test_mutate_percent_encodes_and_preserves_other_fields(self):
        result = _mutate_form_param("id=1&sort=name", "sort", "' OR '1'='1' -- ")
        self.assertIn("id=1", result)
        self.assertIn("sort=%27", result)
        self.assertNotIn("name", result)


class QueryParamHelpersTests(_RunCase, unittest.TestCase):
    def test_top_level_params(self):
        self.assertEqual(_query_top_level_params("https://x.test/search?q=widget&page=1"), ["q", "page"])

    def test_mutate_preserves_path_and_other_params(self):
        result = _mutate_query_param("https://x.test/search?q=widget&page=1", "q", "' OR '1'='1' -- ")
        self.assertTrue(result.startswith("https://x.test/search?"))
        self.assertIn("page=1", result)
        self.assertNotIn("widget", result)

    def test_mutate_missing_param_returns_none(self):
        self.assertIsNone(_mutate_query_param("https://x.test/search?q=widget", "not_present", "x"))


class ResponsesDifferTests(_RunCase, unittest.TestCase):
    def test_status_code_difference_is_always_a_differential(self):
        a = httpx.Response(200, request=httpx.Request("GET", "https://x.test"))
        b = httpx.Response(401, request=httpx.Request("GET", "https://x.test"))
        self.assertTrue(_responses_differ(a, b))

    def test_same_status_and_length_is_not_a_differential(self):
        a = httpx.Response(200, content=b"x" * 100, request=httpx.Request("GET", "https://x.test"))
        b = httpx.Response(200, content=b"y" * 100, request=httpx.Request("GET", "https://x.test"))
        self.assertFalse(_responses_differ(a, b))

    def test_large_relative_length_delta_at_same_status_is_a_differential(self):
        a = httpx.Response(200, content=b"x" * 1000, request=httpx.Request("GET", "https://x.test"))
        b = httpx.Response(200, content=b"x" * 10, request=httpx.Request("GET", "https://x.test"))
        self.assertTrue(_responses_differ(a, b))

    def test_small_absolute_delta_on_tiny_responses_is_not_flagged_as_noise(self):
        a = httpx.Response(200, content=b"ok", request=httpx.Request("GET", "https://x.test"))
        b = httpx.Response(200, content=b"okk", request=httpx.Request("GET", "https://x.test"))
        self.assertFalse(_responses_differ(a, b))


class DbErrorMarkerTests(_RunCase, unittest.TestCase):
    def test_sqlite_error_text_detected(self):
        self.assertTrue(_text_has_db_error_markers(
            "Error: SQLITE_ERROR: SELECTs to the left and right of UNION do not have the same number of result columns"
        ))

    def test_ordinary_response_not_flagged(self):
        self.assertFalse(_text_has_db_error_markers('{"status":"success","data":[]}'))


class InferredContentTypeTests(_RunCase, unittest.TestCase):
    def test_json_body_without_content_type(self):
        self.assertEqual(_inferred_content_type_for_body('{"a":1}', ""), "application/json")
        self.assertEqual(_inferred_content_type_for_body('  [1,2]', ""), "application/json")

    def test_form_body_without_content_type(self):
        self.assertEqual(
            _inferred_content_type_for_body("a=1&b=2", ""), "application/x-www-form-urlencoded"
        )

    def test_existing_content_type_returns_none(self):
        self.assertIsNone(_inferred_content_type_for_body('{"a":1}', "application/json"))
        self.assertIsNone(_inferred_content_type_for_body('{"a":1}', "text/plain"))

    def test_empty_body_returns_none(self):
        self.assertIsNone(_inferred_content_type_for_body("", ""))


class BooleanProbeFallbackTests(_RunCase, unittest.IsolatedAsyncioTestCase):
    def _validator(self):
        return SqlmapValidator(binary="sqlmap")

    async def test_run_context_actual_probe_preserves_session_and_budget(self):
        fixture = _Fixture()
        ctx = RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=2,
                                gate_config={"active_enabled": True})
        ctx.sessions.register("user", "user", {"Authorization": "Bearer sql"},
                              allowed_origins=[ScopePolicy.origin_of(fixture.base)])
        validator = SqlmapValidator(
            binary="sqlmap", run_context=ctx)
        exchange = HttpExchange(
            url=fixture.base + "/search?q=one", method="GET",
            request_headers={"Authorization": "Bearer sql"}, response_status=200)
        try:
            result = await validator._boolean_probe_fallback(_finding(), exchange)
            self.assertEqual(result.status, "not_confirmed")
            self.assertEqual(ctx.budget.used, 2)
            self.assertEqual(len(fixture.httpd.received), 2)
            self.assertTrue(all(r["authorization"] == "Bearer sql"
                                for r in fixture.httpd.received))
        finally:
            await ctx.aclose()
            fixture.close()

    async def test_run_context_denied_mutating_probe_sends_nothing(self):
        fixture = _Fixture()
        ctx = RunContext.create(
            allowed_hosts=["127.0.0.1"], max_requests=2,
            gate_config={"active_enabled": True, "allow_mutating_replay": False})
        validator = SqlmapValidator(binary="sqlmap", run_context=ctx)
        exchange = HttpExchange(
            url=fixture.base + "/search", method="POST",
            request_headers={"Content-Type": "application/json"},
            request_body='{"q":"one"}', response_status=200)
        try:
            result = await validator._boolean_probe_fallback(_finding(), exchange)
            self.assertEqual(result.status, "error")
            self.assertEqual(ctx.budget.used, 0)
            self.assertEqual(fixture.httpd.received, [])
        finally:
            await ctx.aclose()
            fixture.close()

    async def test_run_context_does_not_redecode_already_decoded_gzip_body(self):
        ctx = RunContext.create(
            allowed_hosts=["x.test"], max_requests=2,
            gate_config={"active_enabled": True})
        transport = AsyncMock()
        answers = [
            ExecutionOutcome(
                outcome="ok", status=200, body="x" * 1000,
                headers={"Content-Encoding": "gzip", "Content-Length": "29"}),
            ExecutionOutcome(
                outcome="ok", status=200, body="x" * 10,
                headers={"Content-Encoding": "gzip", "Content-Length": "23"}),
        ]
        # BM-2: a differential is repeated in reverse order before it confirms.
        transport.execute = AsyncMock(side_effect=answers + answers[::-1])
        ctx.executor = lambda: transport
        validator = SqlmapValidator(binary="sqlmap", run_context=ctx)
        exchange = HttpExchange(
            url="https://x.test/filter?category=Pets", method="GET",
            response_status=200)
        try:
            result = await validator._boolean_probe_fallback(
                _finding(), exchange)
            self.assertEqual(result.status, "confirmed")
            self.assertTrue(result.confirmed)
        finally:
            await ctx.aclose()

    async def test_login_bypass_refreshes_csrf_token_in_session(self):
        # A CSRF-protected login form: the captured token is stale, so without an
        # in-session refresh both probes would be rejected identically and hide
        # the injection. With the refresh, the tautology logs in (302) and the
        # contradiction is rejected (401) -> a confirmed differential.
        from urllib.parse import parse_qsl

        async def fake_execute(req, capability=None, session_ref=None):
            if req.method == "GET":  # form page hands out a fresh token
                return ExecutionOutcome(outcome="ok", status=200,
                                        body='<form><input name="csrf" value="FRESH"></form>', headers={})
            params = dict(parse_qsl(req.body or "", keep_blank_values=True))
            if params.get("csrf") != "FRESH":       # stale/absent token -> rejected
                return ExecutionOutcome(outcome="ok", status=400, body="Invalid CSRF token", headers={})
            user = params.get("username", "")
            if "'1'='1'" in user:                    # tautology -> authenticated
                return ExecutionOutcome(outcome="ok", status=302, body="", headers={"location": "/my-account"})
            if "'1'='2'" in user:                    # contradiction -> rejected
                return ExecutionOutcome(outcome="ok", status=401, body="Invalid credentials", headers={})
            return ExecutionOutcome(outcome="ok", status=200, body="Invalid credentials", headers={})

        ctx = RunContext.create(allowed_hosts=["lab.test"], max_requests=50,
                                gate_config={"active_enabled": True, "allow_mutating_replay": True})
        transport = AsyncMock()
        transport.execute = AsyncMock(side_effect=fake_execute)
        ctx.executor = lambda: transport
        v = SqlmapValidator(binary="sqlmap", run_context=ctx)
        exchange = HttpExchange(
            url="http://lab.test/login", method="POST",
            request_headers={"Content-Type": "application/x-www-form-urlencoded"},
            request_body="csrf=STALE&username=wiener&password=peter", response_status=200)
        try:
            result = await v._boolean_probe_fallback(_finding(), exchange)
            self.assertEqual(result.status, "confirmed")
            self.assertTrue(result.confirmed)
        finally:
            await ctx.aclose()

    async def test_no_mutable_parameter_returns_none_without_any_network_call(self):
        v = self._validator()
        exchange = HttpExchange(url="https://x.test/health", method="GET")
        with patch("httpx.AsyncClient.request", new_callable=AsyncMock) as mock_req:
            result = await v._boolean_probe_fallback(_finding(), exchange)
        mock_req.assert_not_called()
        self.assertIsNone(result)

    async def test_empty_header_capture_gets_json_content_type(self):
        """Regression (Juice Shop full-run sqlmap 0/26 diagnosis): a capture
        with request_headers={} and a JSON body was replayed with NO
        Content-Type, so express.json() never parsed it, req.body was empty,
        and every payload returned an identical unparsed-body response --
        making the differential silently impossible. The probe must now add
        Content-Type: application/json for a JSON-shaped body."""
        v = self._validator()
        exchange = HttpExchange(
            url="http://localhost:3000/rest/user/login", method="POST",
            request_headers={},  # <-- as captured in the real run
            request_body='{"email":"a@b.com","password":"x"}',
            response_status=200,
        )
        resp_a = httpx.Response(200, content=b"x" * 500, request=httpx.Request("POST", exchange.url))
        resp_b = httpx.Response(401, content=b"y" * 5, request=httpx.Request("POST", exchange.url))
        with patch("httpx.AsyncClient.request", new_callable=AsyncMock,
                   side_effect=[resp_a, resp_b, resp_b, resp_a]) as mock_req:
            result = await v._boolean_probe_fallback(_finding(), exchange)
        self.assertEqual(result.status, "confirmed")
        # Every replayed request must carry the JSON Content-Type.
        for call in mock_req.call_args_list:
            headers = call.kwargs.get("headers", {})
            ct = next((val for k, val in headers.items() if k.lower() == "content-type"), None)
            self.assertEqual(ct, "application/json")

    async def test_existing_content_type_is_not_overwritten(self):
        """A capture that already declared a content-type is left exactly as
        sent -- the fix only fills in a MISSING header."""
        v = self._validator()
        exchange = HttpExchange(
            url="http://localhost:3000/api/search", method="POST",
            request_headers={"Content-Type": "application/vnd.custom+json"},
            request_body='{"query":"widgets"}', response_status=200,
        )
        resp_a = httpx.Response(200, content=b"x" * 500, request=httpx.Request("POST", exchange.url))
        resp_b = httpx.Response(200, content=b"x" * 5, request=httpx.Request("POST", exchange.url))
        with patch("httpx.AsyncClient.request", new_callable=AsyncMock,
                   side_effect=[resp_a, resp_b, resp_b, resp_a]) as mock_req:
            await v._boolean_probe_fallback(_finding(), exchange)
        headers = mock_req.call_args_list[0].kwargs.get("headers", {})
        ct = next((val for k, val in headers.items() if k.lower() == "content-type"), None)
        self.assertEqual(ct, "application/vnd.custom+json")

    async def test_json_body_field_differential_confirms(self):
        """The general case the credential-only version of this fallback
        could not handle: SQLi in an ordinary, non-auth JSON body field."""
        v = self._validator()
        exchange = _login_exchange(body='{"query":"widgets"}', url="http://localhost:3000/api/search")
        resp_a = httpx.Response(200, content=b"x" * 500, request=httpx.Request("POST", exchange.url))
        resp_b = httpx.Response(200, content=b"x" * 5, request=httpx.Request("POST", exchange.url))
        with patch("httpx.AsyncClient.request", new_callable=AsyncMock, side_effect=[resp_a, resp_b, resp_b, resp_a]):
            result = await v._boolean_probe_fallback(_finding(), exchange)
        self.assertEqual(result.status, "confirmed")
        self.assertTrue(result.confirmed)
        self.assertIn("body:query", result.summary)

    async def test_query_string_param_differential_confirms(self):
        """SQLi via a GET query-string parameter (e.g. ?id=1), the other
        classic non-auth case."""
        v = self._validator()
        exchange = HttpExchange(url="https://x.test/api/products?id=1", method="GET")
        resp_a = httpx.Response(200, request=httpx.Request("GET", exchange.url))
        resp_b = httpx.Response(500, request=httpx.Request("GET", exchange.url))
        with patch("httpx.AsyncClient.request", new_callable=AsyncMock, side_effect=[resp_a, resp_b, resp_b, resp_a]):
            result = await v._boolean_probe_fallback(_finding(), exchange)
        self.assertEqual(result.status, "confirmed")
        self.assertIn("query:id", result.summary)

    async def test_second_parameter_confirms_when_first_is_not_injectable(self):
        v = self._validator()
        exchange = HttpExchange(url="https://x.test/api/products?id=1&category=tools", method="GET")
        id_a = httpx.Response(200, request=httpx.Request("GET", exchange.url))
        id_b = httpx.Response(200, request=httpx.Request("GET", exchange.url))
        cat_a = httpx.Response(200, request=httpx.Request("GET", exchange.url))
        cat_b = httpx.Response(401, request=httpx.Request("GET", exchange.url))
        with patch("httpx.AsyncClient.request", new_callable=AsyncMock,
                   side_effect=[id_a, id_b, cat_a, cat_b, cat_b, cat_a]):
            result = await v._boolean_probe_fallback(_finding(), exchange)
        self.assertEqual(result.status, "confirmed")
        self.assertIn("query:category", result.summary)

    async def test_error_signature_is_candidate_without_boolean_differential(self):
        """An identical error for both payloads is an anomaly, not SQLi proof."""
        v = self._validator()
        exchange = HttpExchange(
            url="http://localhost:3000/rest/products/search?q=apple", method="GET",
            response_status=200, response_body='{"status":"success","data":[]}',
        )
        resp_a = httpx.Response(
            500, content=b"Error: SQLITE_ERROR: incomplete input",
            request=httpx.Request("GET", exchange.url),
        )
        resp_b = httpx.Response(
            500, content=b"Error: SQLITE_ERROR: incomplete input",
            request=httpx.Request("GET", exchange.url),
        )
        with patch("httpx.AsyncClient.request", new_callable=AsyncMock, side_effect=[resp_a, resp_b]):
            result = await v._boolean_probe_fallback(_finding(), exchange)
        self.assertEqual(result.status, "inconclusive")
        self.assertFalse(result.confirmed)
        self.assertIn("independent controlled evidence", result.summary)

    async def test_baseline_already_erroring_endpoint_is_not_flagged(self):
        """An endpoint that already returns DB-error-shaped text for
        ordinary input (broken independent of injection) must not be
        flagged just for continuing to error under a mutated value."""
        v = self._validator()
        exchange = HttpExchange(
            url="http://localhost:3000/rest/products/search?q=apple", method="GET",
            response_status=500, response_body="Error: SQLITE_ERROR: something already broken",
        )
        resp_a = httpx.Response(
            500, content=b"Error: SQLITE_ERROR: something already broken",
            request=httpx.Request("GET", exchange.url),
        )
        resp_b = httpx.Response(
            500, content=b"Error: SQLITE_ERROR: something already broken",
            request=httpx.Request("GET", exchange.url),
        )
        with patch("httpx.AsyncClient.request", new_callable=AsyncMock, side_effect=[resp_a, resp_b]):
            result = await v._boolean_probe_fallback(_finding(), exchange)
        self.assertEqual(result.status, "not_confirmed")

    async def test_no_differential_on_any_parameter_does_not_confirm(self):
        v = self._validator()
        exchange = HttpExchange(url="https://x.test/api/products?id=1&category=tools", method="GET")
        resp_200 = httpx.Response(200, request=httpx.Request("GET", exchange.url))
        with patch("httpx.AsyncClient.request", new_callable=AsyncMock,
                   side_effect=[resp_200, resp_200, resp_200, resp_200]):
            result = await v._boolean_probe_fallback(_finding(), exchange)
        self.assertEqual(result.status, "not_confirmed")
        self.assertFalse(result.confirmed)

    async def test_network_failure_on_every_parameter_returns_error_not_a_false_negative(self):
        v = self._validator()
        exchange = HttpExchange(url="https://x.test/api/products?id=1", method="GET")
        with patch("httpx.AsyncClient.request", new_callable=AsyncMock,
                   side_effect=httpx.ConnectError("refused")):
            result = await v._boolean_probe_fallback(_finding(), exchange)
        self.assertEqual(result.status, "error")
        self.assertFalse(result.confirmed)

    async def test_probes_are_capped_at_max_probe_params(self):
        v = self._validator()
        url = "https://x.test/api/x?" + "&".join(f"p{i}=v{i}" for i in range(10))
        exchange = HttpExchange(url=url, method="GET")
        resp_200 = httpx.Response(200, request=httpx.Request("GET", url))
        with patch("httpx.AsyncClient.request", new_callable=AsyncMock, return_value=resp_200) as mock_req:
            await v._boolean_probe_fallback(_finding(), exchange)
        self.assertLessEqual(mock_req.call_count, v._MAX_PROBE_PARAMS * 2)


class SqlmapValidatorFallsBackWhenBinaryMissingTests(_RunCase, unittest.IsolatedAsyncioTestCase):
    """End-to-end through validate() itself, not just the helper -- proves
    the FileNotFoundError path (sqlmap not installed, the exact real
    condition found live this session) actually reaches the fallback
    rather than just returning the old bare error."""

    def setUp(self):
        reset_default_gate()
        # Seed the fixture host so the boolean-probe fallback clears the fail-closed
        # gate (3c622c3) instead of being refused out-of-scope before it runs.
        get_default_gate({"active_enabled": True, "allow_mutating_replay": True,
                          "allowed_hosts": ["localhost"]})

    def tearDown(self):
        reset_default_gate()

    async def test_missing_binary_falls_back_to_boolean_probe(self):
        v = SqlmapValidator(binary="definitely-not-a-real-sqlmap-binary-xyz")
        exchange = _login_exchange()
        resp_a = httpx.Response(200, request=httpx.Request("POST", exchange.url))
        resp_b = httpx.Response(401, request=httpx.Request("POST", exchange.url))
        with patch("httpx.AsyncClient.request", new_callable=AsyncMock, side_effect=[resp_a, resp_b, resp_b, resp_a]):
            result = await v.validate(_finding(), exchange)
        self.assertEqual(result.status, "confirmed")
        self.assertTrue(result.confirmed)

    async def test_missing_binary_with_no_mutable_parameter_reports_plain_error(self):
        v = SqlmapValidator(binary="definitely-not-a-real-sqlmap-binary-xyz")
        exchange = HttpExchange(url="http://localhost:3000/rest/user/whoami", method="GET")
        result = await v.validate(_finding(), exchange)
        self.assertEqual(result.status, "error")
        self.assertIn("sqlmap executable not found", result.summary)

    async def test_get_query_boolean_preflight_confirms_without_launching_sqlmap(self):
        v = SqlmapValidator(binary="sqlmap")
        exchange = HttpExchange(
            url="https://x.test/filter?category=Pets", method="GET",
            response_status=200, response_body="baseline")
        large = httpx.Response(
            200, content=b"x" * 600,
            request=httpx.Request("GET", exchange.url))
        small = httpx.Response(
            200, content=b"y" * 10,
            request=httpx.Request("GET", exchange.url))
        with patch("httpx.AsyncClient.request", new_callable=AsyncMock,
                   side_effect=[large, small, small, large]), \
             patch("harness.tool_runner.run_process") as sqlmap_run:
            result = await v.validate(_finding(), exchange)
        self.assertTrue(result.confirmed)
        self.assertEqual(result.status, "confirmed")
        self.assertIn("Bounded boolean preflight", result.summary)
        sqlmap_run.assert_not_called()

    async def test_quick_only_inconclusive_get_does_not_launch_sqlmap(self):
        v = SqlmapValidator(binary="sqlmap", quick_only=True)
        exchange = HttpExchange(
            url="https://x.test/product?productId=18", method="GET",
            response_status=200, response_body="baseline")
        same = httpx.Response(
            200, content=b"same",
            request=httpx.Request("GET", exchange.url))
        with patch("httpx.AsyncClient.request", new_callable=AsyncMock,
                   side_effect=[same, same]), \
             patch("harness.tool_runner.run_process") as sqlmap_run:
            result = await v.validate(_finding(), exchange)
        self.assertEqual(result.status, "not_confirmed")
        self.assertFalse(result.confirmed)
        sqlmap_run.assert_not_called()


class AuthRequestDetectionTests(_RunCase, unittest.TestCase):
    def test_credential_body_field_is_auth(self):
        self.assertTrue(_looks_like_auth_request(_login_exchange()))

    def test_auth_path_segment_is_auth(self):
        for p in ("/account/login", "/oauth/token", "/api/session", "/v1/authenticate", "/signin"):
            ex = HttpExchange(url=f"https://x.test{p}", method="POST", request_body="")
            self.assertTrue(_looks_like_auth_request(ex), p)

    def test_non_auth_is_not_flagged(self):
        # "authors"/"passengers" must NOT substring-match "auth"/"pass".
        cases = [("https://x.test/api/authors", "GET", ""),
                 ("https://x.test/api/passengers", "POST", '{"name":"x"}'),
                 ("https://x.test/api/products?id=1", "GET", "")]
        for url, method, body in cases:
            ex = HttpExchange(url=url, method=method, request_body=body)
            self.assertFalse(_looks_like_auth_request(ex), url)


# sqlmap's real negative ending: it exits 1 with this verdict (EFF-1). A nonzero
# exit WITHOUT it is a tool error, which the validator reports as inconclusive.
_SQLMAP_NEGATIVE = ("[CRITICAL] all tested parameters do not appear to be injectable. "
                    "Try to increase values for '--level'/'--risk' options")


class _FakeProc:
    def __init__(self, returncode=1, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class SqlmapAuthLoginTuningTests(_RunCase, unittest.IsolatedAsyncioTestCase):
    """HANDOVER_6 §3/§6.3: a valid-cred (2xx) login capture defeats sqlmap because
    its injection payloads flip the response to 401 and sqlmap skips non-2xx as
    'not testable'. Two fixes: tell sqlmap to ignore the auth-rejection codes, and
    fall back to the boolean-differential probe (which reads the 2xx<->401 flip
    directly) when sqlmap still misses."""

    def setUp(self):
        reset_default_gate()
        # Seed the fixture host so the boolean-probe fallback clears the fail-closed
        # gate (3c622c3) instead of being refused out-of-scope before it runs.
        get_default_gate({"active_enabled": True, "allow_mutating_replay": True,
                          "allowed_hosts": ["localhost"]})

    def tearDown(self):
        reset_default_gate()

    async def test_ignore_code_includes_auth_rejection_codes_for_login(self):
        v = SqlmapValidator(binary="sqlmap")
        exchange = _login_exchange()  # POST, 2xx baseline, password field
        same = httpx.Response(200, content=b"x" * 100, request=httpx.Request("POST", exchange.url))
        with patch("harness.tool_runner.run_process",
                   return_value=_FakeProc(returncode=1, stdout="not vulnerable")), \
             patch("httpx.AsyncClient.request", new_callable=AsyncMock, return_value=same):
            result = await v.validate(_finding(), exchange)
        self.assertIn("--ignore-code", result.command)
        codes = result.command[result.command.index("--ignore-code") + 1]
        self.assertIn("401", codes)
        self.assertIn("403", codes)

    async def test_boolean_probe_secondary_confirms_when_sqlmap_misses_login(self):
        v = SqlmapValidator(binary="sqlmap")
        exchange = _login_exchange()
        big = httpx.Response(200, content=b"x" * 500, request=httpx.Request("POST", exchange.url))
        small = httpx.Response(401, content=b"y" * 5, request=httpx.Request("POST", exchange.url))
        with patch("harness.tool_runner.run_process",
                   return_value=_FakeProc(returncode=1, stdout="not vulnerable")), \
             patch("httpx.AsyncClient.request", new_callable=AsyncMock, side_effect=[big, small, small, big]):
            result = await v.validate(_finding(), exchange)
        self.assertEqual(result.status, "confirmed")
        self.assertTrue(result.confirmed)
        self.assertIn("boolean-differential probe", result.summary)

    async def test_sqlmap_confirmation_is_not_overridden_by_secondary(self):
        # If sqlmap DOES confirm, that result stands -- the secondary never runs.
        v = SqlmapValidator(binary="sqlmap")
        exchange = _login_exchange()
        with patch("harness.tool_runner.run_process",
                   return_value=_FakeProc(returncode=0, stdout="parameter is vulnerable")), \
             patch("httpx.AsyncClient.request", new_callable=AsyncMock) as mock_req:
            result = await v.validate(_finding(), exchange)
        self.assertEqual(result.status, "confirmed")
        self.assertIn("sqlmap independently reported", result.summary)
        mock_req.assert_not_called()  # secondary probe never fired

    async def test_non_auth_endpoint_gets_no_auth_rejection_codes(self):
        v = SqlmapValidator(binary="sqlmap")
        url = "https://x.test/api/products?id=1"
        exchange = HttpExchange(url=url, method="GET", response_status=200)
        same = httpx.Response(200, content=b"same", request=httpx.Request("GET", url))
        with patch("harness.tool_runner.run_process",
                   return_value=_FakeProc(returncode=1, stdout="not vulnerable")), \
             patch("httpx.AsyncClient.request", new_callable=AsyncMock, return_value=same):
            result = await v.validate(_finding(), exchange)
        self.assertNotIn("--ignore-code", result.command)


class _SqliteLogin:
    """A JSON login over a real SQLite table: the query string-built (injectable) or
    parameterized, the password hashed before it reaches SQL. The accounts persist
    between requests, as on a target an earlier run has already written to. A login
    answers with a long per-request token, so two successful logins differ in body."""

    def __init__(self, accounts, *, parameterized=False):
        self.db = sqlite3.connect(":memory:")
        self.db.execute("CREATE TABLE Users (id INTEGER PRIMARY KEY, email TEXT, password TEXT)")
        self.db.executemany("INSERT INTO Users (email, password) VALUES (?, ?)",
                            [(e, self._hash(p)) for e, p in accounts])
        self.parameterized = parameterized
        self.answers = []   # (email sent, status)

    @staticmethod
    def _hash(password):
        return hashlib.md5(password.encode()).hexdigest()

    async def request(self, method, url, headers=None, content=None, **_):
        creds = json.loads(content or "{}")
        email, digest = creds.get("email", ""), self._hash(creds.get("password", ""))
        try:
            if self.parameterized:
                row = self.db.execute("SELECT email FROM Users WHERE email = ? AND password = ?",
                                      (email, digest)).fetchone()
            else:
                row = self.db.execute(f"SELECT email FROM Users WHERE email = '{email}' "
                                      f"AND password = '{digest}'").fetchone()
        except sqlite3.Error as e:
            status, body = 500, {"error": f"SQLITE_ERROR: {e}"}
        else:
            status, body = ((200, {"umail": row[0], "token": secrets.token_hex(400)}) if row
                            else (401, {"error": "Invalid email or password."}))
        self.answers.append((email, status))
        return httpx.Response(status, json=body, request=httpx.Request(method, url))


class SqlmapLoginDiscriminationTests(_RunCase, unittest.IsolatedAsyncioTestCase):
    """live-v8 (job f2a78499593e) missed the injectable login that v7 confirmed. sqlmap
    judged its boolean tests by page content, and a login answer carries a fresh token,
    so the page was 'not stable' and the 200<->401 flip went unread (v7's audit run got
    a stable page and sqlmap chose --code=200 itself). The secondary differential's
    false predicate reduced to email = '', which an account registered with an empty
    email matches, so both of its probes logged in."""

    _ACCOUNTS = [("admin@x.test", "admin123"), ("bob@bob.com", "bobbob"), ("", "")]

    def setUp(self):
        reset_default_gate()
        get_default_gate({"active_enabled": True, "allow_mutating_replay": True,
                          "allowed_hosts": ["localhost"]})

    def tearDown(self):
        reset_default_gate()

    async def _validate(self, login, exchange=None):
        self.addCleanup(login.db.close)   # the fixture's in-memory table
        v = SqlmapValidator(binary="sqlmap")
        with patch("harness.tool_runner.run_process",
                   return_value=_FakeProc(returncode=1, stdout=_SQLMAP_NEGATIVE)), \
             patch("httpx.AsyncClient.request", new_callable=AsyncMock, side_effect=login.request):
            return await v.validate(_finding(), exchange or _login_exchange())

    async def test_sqlmap_judges_a_successful_login_by_its_status_code(self):
        result = await self._validate(_SqliteLogin(self._ACCOUNTS, parameterized=True))
        self.assertEqual(result.status, "not_confirmed")   # ran, not refused
        self.assertIn("--code", result.command)
        self.assertEqual(result.command[result.command.index("--code") + 1], "200")

    async def test_control_no_status_code_without_a_successful_auth_baseline(self):
        failed_login = _login_exchange()
        failed_login.response_status = 401
        result = await self._validate(_SqliteLogin(self._ACCOUNTS, parameterized=True), failed_login)
        self.assertNotIn("--code", result.command)
        url = "http://localhost/api/products?id=1"
        same = httpx.Response(200, content=b"same", request=httpx.Request("GET", url))
        v = SqlmapValidator(binary="sqlmap")
        with patch("harness.tool_runner.run_process",
                   return_value=_FakeProc(returncode=1, stdout="not vulnerable")), \
             patch("httpx.AsyncClient.request", new_callable=AsyncMock, return_value=same):
            result = await v.validate(_finding(), HttpExchange(url=url, method="GET", response_status=200))
        self.assertNotIn("--code", result.command)

    async def test_differential_confirms_when_an_account_has_an_empty_email(self):
        login = _SqliteLogin(self._ACCOUNTS)
        result = await self._validate(login)
        self.assertEqual(result.status, "confirmed")
        self.assertTrue(result.confirmed)
        self.assertIn("body:email", result.summary)
        # The BM-2 repeat sends the pair again in reverse order; then the run
        # replays the original value as the proof baseline (Ticket 6).
        self.assertEqual([status for _, status in login.answers], [200, 401, 401, 200, 200])

    async def test_control_a_parameterized_login_with_the_same_accounts_is_not_confirmed(self):
        login = _SqliteLogin(self._ACCOUNTS, parameterized=True)
        result = await self._validate(login)
        self.assertFalse(result.confirmed)
        self.assertEqual(result.status, "not_confirmed")
        self.assertEqual({status for _, status in login.answers}, {401})


if __name__ == "__main__":
    unittest.main()


class ContainerEgressRoutingTests(_RunCase, unittest.IsolatedAsyncioTestCase):
    """PR-11/R02: the containerised sqlmap path routes through tool_runner.run
    (force-clean wrapper) with an enforced per-run egress policy, NOT a bare
    docker_cmd + subprocess.run. Docker is fully mocked -- no real container."""

    async def test_container_run_routes_through_tool_runner_with_enforced_egress(self):
        from harness import tool_runner
        validator = SqlmapValidator(binary="sqlmap", container_image="sqlmap:test",
                                    allowed_hosts=["127.0.0.1"])
        exchange = HttpExchange(url="http://127.0.0.1:5000/item?id=1", method="GET",
                                request_headers={}, response_status=200)
        captured = {}

        def fake_run(image, args, **kwargs):
            captured["image"] = image
            captured["kwargs"] = kwargs
            if kwargs.get("receipt") is not None:
                kwargs["receipt"]["argv"] = ["docker", "run", "sqlmap:test"]
            return (0, "the back-end DBMS is MySQL; parameter 'id' is vulnerable", "")

        with patch.object(tool_runner, "available", return_value=(True, "27")), \
                patch.object(tool_runner, "run", side_effect=fake_run) as mrun, \
                patch.object(tool_runner, "run_process") as mraw:
            result = await validator.validate(_finding(), exchange)

        mrun.assert_called_once()
        self.assertEqual(captured["image"], "sqlmap:test")
        self.assertTrue(captured["kwargs"].get("enforce_egress"),
                        "container sqlmap must enforce egress (fail-closed seam)")
        self.assertIsNotNone(captured["kwargs"].get("egress"),
                             "container sqlmap must pass a per-run EgressPolicy")
        # The container path must NOT fall through to the raw host launch.
        mraw.assert_not_called()
        self.assertEqual(result.status, "confirmed")
        self.assertTrue(result.confirmed)


class SqlmapVerdictEvidenceTests(_RunCase, unittest.IsolatedAsyncioTestCase):
    """The ledger keeps only evidence[:1000], and sqlmap's own verdict comes last in
    a ~7k log (the 8h juice-shop run lost every one of them). The verdict lines now
    lead the evidence and ride on the result as its limitation. Docker is mocked."""

    _LOG = "\n".join(
        ["[12:00:01] [INFO] testing connection to the target URL",
         "[12:00:02] [WARNING] it appears that the target is protected by some kind of WAF/IPS"]
        + [f"[12:00:{i % 60:02d}] [INFO] testing 'payload variant {i}'" for i in range(120)]
        + ["[12:09:58] [WARNING] GET parameter 'id' does not seem to be injectable",
           "[12:09:59] [CRITICAL] all tested parameters do not appear to be injectable. "
           "Try to increase values for '--level'/'--risk' options"])

    def test_verdict_lines_are_the_last_distinct_flagged_lines_without_timestamps(self):
        from harness.validators.sqlmap import verdict_lines
        lines = verdict_lines(self._LOG)
        self.assertEqual(lines[-1][:60],
                         "[CRITICAL] all tested parameters do not appear to be injecta")
        self.assertIn("[WARNING] GET parameter 'id' does not seem to be injectable", lines)
        self.assertFalse(any(line.startswith("[12:") for line in lines))
        self.assertEqual(verdict_lines("[INFO] nothing to see\nplain line"), [])

    async def test_not_confirmed_scan_keeps_its_final_verdict_in_the_first_1000_chars(self):
        from harness import tool_runner
        self.assertGreater(len(self._LOG), 4000)
        self.assertNotIn("all tested parameters", self._LOG[:1000])
        validator = SqlmapValidator(binary="sqlmap", container_image="sqlmap:test",
                                    allowed_hosts=["127.0.0.1"])
        exchange = HttpExchange(url="http://127.0.0.1:5000/item?id=1", method="GET",
                                request_headers={}, response_status=200)
        with patch.object(tool_runner, "available", return_value=(True, "27")), \
                patch.object(tool_runner, "run", return_value=(0, self._LOG, "")):
            result = await validator.validate(_finding(), exchange)
        self.assertFalse(result.confirmed)
        head = result.evidence[:1000]
        self.assertIn("all tested parameters do not appear to be injectable", head)
        self.assertIn("WAF/IPS", head)
        self.assertIn("all tested parameters do not appear", result.limitation)
        self.assertTrue(result.limitation.startswith("sqlmap: "), result.limitation)
        # The full log is still there, after the verdict block.
        self.assertIn("payload variant 119", result.evidence)
        self.assertEqual(result.raw_output.strip(), self._LOG.strip())

    async def test_negative_control_a_log_without_verdict_lines_is_left_as_is(self):
        from harness import tool_runner
        log = "\n".join(f"[12:00:{i:02d}] [INFO] testing 'variant {i}'" for i in range(40))
        validator = SqlmapValidator(binary="sqlmap", container_image="sqlmap:test",
                                    allowed_hosts=["127.0.0.1"])
        exchange = HttpExchange(url="http://127.0.0.1:5000/item?id=1", method="GET",
                                request_headers={}, response_status=200)
        with patch.object(tool_runner, "available", return_value=(True, "27")), \
                patch.object(tool_runner, "run", return_value=(0, log, "")):
            result = await validator.validate(_finding(), exchange)
        self.assertFalse(result.confirmed)
        self.assertEqual(result.limitation, "")
        self.assertNotIn("sqlmap verdict:", result.evidence)

class SqlmapNonzeroExitTests(_RunCase, unittest.IsolatedAsyncioTestCase):
    """EFF-1: a sqlmap that exits nonzero without its own tested-parameter verdict
    (a crash, a bad option, a tool error) compared nothing, so it is inconclusive,
    never a negative. sqlmap's normal negative also exits 1 but carries the verdict;
    it stays not_confirmed, with no held control, so the gate does not refute it."""

    URL = "http://localhost/api/products?id=1"

    def setUp(self):
        reset_default_gate()
        get_default_gate({"active_enabled": True, "allowed_hosts": ["localhost"]})

    def tearDown(self):
        reset_default_gate()

    async def _run(self, proc):
        same = httpx.Response(200, content=b"same", request=httpx.Request("GET", self.URL))
        with patch("harness.tool_runner.run_process", return_value=proc), \
             patch("httpx.AsyncClient.request", new_callable=AsyncMock, return_value=same):
            return await SqlmapValidator(binary="sqlmap").validate(
                _finding(), HttpExchange(url=self.URL, method="GET", response_status=200))

    @staticmethod
    def _gate(result):
        from harness.confirmation_gate import apply_confirmation_suppression
        from harness.models import AgentReport, ValidationReport
        finding = _finding()
        report = AgentReport(agent="sqli", model="synthetic", findings=[finding])
        apply_confirmation_suppression([report], [ValidationReport(
            validator=result.validator, status=result.status, finding_class="sqli",
            confirmed=result.confirmed, control_outcome=result.control_outcome)])
        return finding

    async def test_nonzero_exit_without_a_verdict_is_inconclusive(self):
        result = await self._run(_FakeProc(returncode=2, stdout="[CRITICAL] unrecognized option"))
        self.assertEqual((result.status, result.control_outcome), ("inconclusive", "not_run"))
        self.assertFalse(result.confirmed)
        self.assertIn("not a negative result", result.summary)
        self.assertEqual(self._gate(result).review_verdict, "inconclusive_unverified")

    async def test_control_nonzero_exit_with_the_verdict_stays_not_confirmed(self):
        result = await self._run(_FakeProc(returncode=1, stdout=_SQLMAP_NEGATIVE))
        self.assertEqual((result.status, result.control_outcome), ("not_confirmed", ""))
        # Absence of sqlmap's signal is not a held control: unverified, not refuted.
        self.assertEqual(self._gate(result).review_verdict, "inconclusive_unverified")
