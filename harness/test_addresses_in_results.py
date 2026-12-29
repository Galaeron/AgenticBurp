"""An address in a result, a ledger event or a stored exchange keeps its scheme, host, path and
parameter names; a one-time value in it (an authorization code, a state, a reset token) is kept nowhere."""
import asyncio
import json
import unittest
from unittest import mock

from harness import plane_observations, run_changes, security, withheld_values
from harness.answer_difference import describe
from harness.models import Finding, HttpExchange
from harness.private_sends import HIDDEN, Keeper
from harness.run_context_requests import TypedRequest
from harness.test_access_shown_callers import _CallerCase
from harness.test_cross_identity_ownership_gate import _CannedModel
from harness.testing_fixtures.fake_run import bind_run, make_run
from harness.testing_fixtures.fake_store import temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.validators.auth_sequence_support import _anonymous_denial
from harness.validators.base import ValidationResult
from harness.validators.idor_read_validator import _denial
from harness.validators.injection_targets import mutate
from harness.validators.open_redirect_validator import OpenRedirectValidator, _shown_payload
from harness.validators.verb_tamper_validator import _created

CODE, STATE, RESET = "c0de-81726354-ab9f2", "st4te-99887766-cd31e", "r3set-55443322-ef70b"
QUERY = f"?code={CODE}&state={STATE}&rk={RESET}#k={RESET}"
SECRETS = (CODE, STATE, RESET)


class _NoSecret(unittest.TestCase):
    def assertClean(self, text, *kept):
        for secret in SECRETS:
            self.assertNotIn(secret, text)
        for part in kept:
            self.assertIn(part, text)


class ResultTextTests(_NoSecret):
    def test_a_refusal_that_redirects_to_the_login(self):
        for judge in (_anonymous_denial, _denial):
            self.assertClean(judge(302, "", "https://a.test/login" + QUERY),
                             "https://a.test/login", "code=", "state=", "rk=", "302")

    def test_a_create_that_names_its_object(self):
        made = _created("https://a.test/api/things", 201, {"Location": "/api/things/7" + QUERY}, "")
        self.assertClean(json.dumps(made), "/api/things/7", "code=")
        self.assertEqual(made["id"], "7")

    def test_what_a_redirect_became(self):
        self.assertClean(describe(("location", "/cb" + QUERY)), "/cb", "code=")

    def test_the_open_redirect_of_the_burp_plane(self):
        obs = plane_observations.OpenRedirectObservation(
            parameter="next", injected_url="https://probe.example/x", response_received=True, status_code=302,
            location="https://probe.example/x" + QUERY)
        verdict = plane_observations._judge_open_redirect(obs, {"url": "https://a.test/go"}, True)
        self.assertEqual(verdict.status, "confirmed")
        self.assertClean(repr(verdict), "https://probe.example/x", "code=")

    def test_an_allowed_address_inside_a_payload(self):
        shown = _shown_payload("https://oob.example/query-next?https://a.test/cb" + QUERY)
        self.assertClean(shown, "https://oob.example/query-next?https://a.test/cb?code=")

    def _redirect(self, status, answer):
        temp_store(self)

        def app(method, path, headers, body):
            return status, {"Location": answer}, ""
        with LoopbackApp(app) as server:
            leg = OpenRedirectValidator(allowed_hosts=["127.0.0.1"])
            bind_run(self, leg)
            exchange = HttpExchange(url=server.base + "/go?next=/home", method="GET", response_status=302)
            finding = Finding(agent="x", vulnerability_class="open_redirect", severity="low", confidence=0.5,
                              summary="s", evidence="", suggested_test="", basis="b")
            result = asyncio.run(leg.validate(finding, exchange))
        return result

    def test_a_confirmed_open_redirect(self):
        result = self._redirect(302, "https://oob-openredirect.example/landing" + QUERY)
        self.assertEqual(result.status, "confirmed")
        self.assertClean(repr(result), "https://oob-openredirect.example/landing", "code=")

    def test_an_open_redirect_candidate(self):
        result = self._redirect(302, "/oob-openredirect.example/x" + QUERY)
        self.assertEqual(result.status, "inconclusive")
        self.assertClean(repr(result), "/oob-openredirect.example/x", "code=")


class StoredEvidenceTests(_NoSecret):
    def test_an_ordinary_send(self):
        db = temp_store(self, loop_guard="")

        def app(method, path, headers, body):
            return 302, {"Location": "https://a.test/cb" + QUERY}, f'<a href="https://a.test/in?code={CODE}">in</a>'

        async def send(run, base):
            out = await run.target_transport().execute(
                TypedRequest("GET", f"{base}/start?state={STATE}", headers={"Referer": f"https://a.test/?code={CODE}"}),
                capability="t", case_ref="case-1", max_redirects=0)
            await run.aclose()
            return out
        with LoopbackApp(app) as server:
            out = asyncio.run(send(make_run(), server.base))
            self.assertIn(STATE, server.sent[0][1])           # what is sent is not changed
        self.assertIn(CODE, out.headers["location"])          # nor what the check works with
        self.assertClean(self._stored(db), "https://a.test/cb?code=", "/start?state=")

    def test_a_captured_exchange(self):
        temp_store(self, loop_guard="")
        from harness.store_observations import _observation_evidence
        data, _ = _observation_evidence(HttpExchange(
            url="https://a.test/cb" + QUERY.replace("rk=", "reset_token="), method="GET", response_status=302,
            request_headers={"Referer": f"https://idp.test/?state={STATE}"},
            response_headers={"Location": "/home" + QUERY}))
        self.assertClean(data.decode().replace("#k=" + RESET, ""), "https://a.test/cb?code=", "/home?code=")

    @staticmethod
    def _stored(db):
        import sqlite3
        conn = sqlite3.connect(db)
        try:
            tables = [t for (t,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
            return "\n".join(str(row) for t in tables for row in conn.execute(f'SELECT * FROM "{t}"')
                             ).replace("\\\\", "")
        finally:
            conn.close()


RANDOM = "Xk29fQ7bLm31Tz8Wc5Rd"

# (parameters of an address, whether their first value is withheld)
TABLE = (
    ("ticket=483920117", False), ("key=user:1001:profile", False), ("key=invoices/2026/12/INV-20412.pdf", False),
    ("code=..%2F..%2Fetc%2Fpasswd", False), ("code=..%2F..%2Fetc%2Fpasswd&state=ab", False), ("product_code=AB-12345-XY9921", False),
    ("code=SAVE20", False), ("code=FR", False), ("key=INV-2026-12-20412", False), ("ticket=order_2026_000123", False), ("state=active", False), ("code=1' OR '1'='1", False),
    ("code=1+UNION+SELECT+NULL,NULL,version", False), ("code={{7*7}}aaaaaaaaaaaaaaaa1", False), ("hash=48392011748392011748", False),
    (f"code={RANDOM}", True), (f"ticket={RANDOM}", True), (f"key={RANDOM}", True), (f"state={RANDOM}", True), (f"hash={RANDOM}", True),
    ("code=4%2F0AY0e-g7Xk29fQ7bLm31Tz8Wc5Rd", True), ("code=a1b2c3&state=x", True), ("code=a1b2c3&iss=https://idp.test", True),
    ("code=a1b2c3&session_state=q", True), ("otp=483920", True), ("nonce=a1b2c3", True), ("sig=a1b2c3", True), ("SAMLart=a1b2c3", True),
    ("reset_token=a1b2c3", True))


class AddressRedactionTests(unittest.TestCase):
    def test_the_table(self):
        for query, withheld in TABLE:
            shown = security.redact_secrets_in_url("https://a.test/x?" + query)
            with self.subTest(query):
                if withheld:        # the text says that a value was there
                    self.assertIn("=" + security.SECRET_VALUE_PLACEHOLDER, shown.partition("&")[0])
                else:
                    self.assertEqual(shown, "https://a.test/x?" + query)

    def test_a_random_segment_after_a_reset(self):
        for word in ("reset", "password-reset", "verify", "confirm", "activate", "invite", "magic", "unsubscribe"):
            shown = security.redact_secrets_in_url(f"https://a.test/{word}/{RANDOM}/x")
            self.assertEqual(shown, f"https://a.test/{word}/{security.SECRET_VALUE_PLACEHOLDER}/x")
            self.assertNotIn(RANDOM, Keeper().url(f"/{word}/{RANDOM}"))
        token = "c8x2ab-1f0e9d8c7b6a5f4e3d2c1b0a99887766"
        for path in ("/accounts/reset/MTI", "/reset/confirm/MTI", "/verify/7"):
            shown = security.redact_secrets_in_url(f"https://a.test{path}/{token}/")
            self.assertEqual(shown, f"https://a.test{path}/{security.SECRET_VALUE_PLACEHOLDER}/")
        for path in ("/confirm/order-2026-000123", f"/reset/a/b/{RANDOM}", f"/orders/{RANDOM}", "/reset/password", "/verify/483920117", "/confirm/order-of-monday.html"):
            self.assertEqual(security.redact_secrets_in_url("https://a.test" + path), "https://a.test" + path)

    def test_the_code_of_a_token_request_only(self):
        for body in ("grant_type=authorization_code&code=a1b2c3d4&client_id=web",
                     '{"grant_type": "authorization_code", "code": "a1b2c3d4"}'):
            shown = security.redact_secrets_in_body(body)
            self.assertNotIn("a1b2c3d4", shown)
            self.assertIn("authorization_code", shown)
            self.assertEqual(security.redact_secrets_in_body(shown), shown)
        for body in ("code=a1b2c3d4&qty=1", f'{{"code": "{RANDOM}"}}'):
            self.assertEqual(security.redact_secrets_in_body(body), body)

    def test_a_probe_of_the_harness_stays_in_its_own_result(self):
        exchange = HttpExchange(url=f"https://a.test/x?code={RANDOM}", method="GET")
        probe = "zq81probe77ab42cd90ef"
        self.assertNotIn(probe, security.redact_secrets_in_url(f"https://a.test/x?code={probe}"))
        url, _ = mutate(exchange, "query", "code", probe)
        self.assertIn(probe, security.redact_secrets_in_url(url))
        url, _ = mutate(exchange, "query", "code", RANDOM + "zz")       # it carries the captured value on
        self.assertNotIn(RANDOM, security.redact_secrets_in_url(url))

    def test_what_is_no_one_time_value_stays(self):
        for url in ("https://a.test/?code=EN&state=pending", "https://a.test/?state=in_progress",
                    "https://a.test/?code=1' OR '1'='1", "https://a.test/?q=c0de-81726354&page=2",
                    "/x?code=%3Cscript%3Ealert(1)%3C/script%3E", "https://a.test/orders/c0de-81726354"):
            self.assertEqual(security.redact_secrets_in_url(url), url)

    def test_a_redacted_address_is_a_fixed_point(self):
        once = security.redact_secrets_in_url("https://a.test/cb" + QUERY)
        self.assertEqual(security.redact_secrets_in_url(once), once)
        self.assertIn("code=" + security.SECRET_VALUE_PLACEHOLDER, once)

    def test_other_spellings_of_the_names(self):
        for name in ("auth_code", "resetCode", "RelayState", "login_ticket_token", "SAMLResponse", "code_verifier"):
            self.assertNotIn(CODE, security.redact_secrets_in_url(f"/x?{name}={CODE}"), name)

    def test_only_address_headers_change(self):
        headers = security.redact_headers({"Location": f"/cb?code={CODE}", "X-Note": f"/cb?code={CODE}"})
        self.assertNotIn(CODE, headers["Location"])
        self.assertIn(CODE, headers["X-Note"])

    def test_two_objects_named_by_a_code_stay_two(self):
        a, b = (run_changes.foreign_object_id(f"https://a.test/v?code=GIFT-Xk29fQ7bLm31-{n}") for n in (111, 222))
        self.assertNotEqual(a, b)
        self.assertNotIn("GIFT-Xk29", a)
        self.assertEqual(a, run_changes.foreign_object_id("https://a.test/v?code=GIFT-Xk29fQ7bLm31-111"))
        self.assertEqual(run_changes.foreign_object_id("https://a.test/v?id=1"), "/v?id=1")

    def test_a_path_parameter_is_withheld(self):
        self.assertEqual(Keeper().url("https://a.test/login;jsessionid=ABC123/x"),
                         f"https://a.test/login;jsessionid={HIDDEN}/x")


class StillFoundTests(_CallerCase, unittest.TestCase):
    """An ordinary value under such a name reaches the model, the check and a retest."""

    def test_an_object_id_and_a_file_path(self):
        from harness.store_observations import _observation_evidence
        from harness.validators.inband_injection_validator import InbandInjectionValidator
        from harness.validators.path_traversal_validator import PathTraversalValidator
        for query, label, leg in (("ticket=483920117", "sqli", InbandInjectionValidator),
                                  ("key=invoices/2026/12/INV-20412.pdf", "path_traversal", PathTraversalValidator)):
            prompts, handed = [], []

            async def validate(leg, finding, exchange, handed=handed):
                handed.append(exchange.url)
                return ValidationResult(leg.name, "not_confirmed", finding.vulnerability_class, summary="seen")
            reply = _CannedModel._reply

            def seen(model, prompt, prompts=prompts):
                prompts.append(prompt)
                return reply(model, prompt)
            with self.subTest(query), LoopbackApp(lambda *a: (200, {}, "a document")) as app, \
                    mock.patch.object(_CannedModel, "_reply", seen), mock.patch.object(leg, "validate", validate):
                self.analyze(app, "/download?" + query, label, keep=(leg.name,))
                address = f"{app.base}/download?{query}"
                self.assertTrue(any(f"URL: {address}" in p for p in prompts))
                self.assertIn(address, handed)
                kept = json.loads(_observation_evidence(HttpExchange(url=address, method="GET", response_status=200))[0])
                self.assertEqual(kept["url"], address)
                self.assertEqual(withheld_values.withheld_reason(kept["url"]), "")


if __name__ == "__main__":
    unittest.main()
