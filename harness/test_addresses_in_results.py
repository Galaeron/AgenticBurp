"""An address in a result, a ledger event or a stored exchange keeps its scheme, host, path and
parameter names; a one-time value in it (an authorization code, a state, a reset token) is kept nowhere."""
import asyncio
import json
import unittest

from harness import plane_observations, run_changes, security
from harness.answer_difference import describe
from harness.models import Finding, HttpExchange
from harness.private_sends import HIDDEN, Keeper
from harness.run_context_requests import TypedRequest
from harness.testing_fixtures.fake_run import bind_run, make_run
from harness.testing_fixtures.fake_store import temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.validators.auth_sequence_support import _anonymous_denial
from harness.validators.idor_read_validator import _denial
from harness.validators.open_redirect_validator import OpenRedirectValidator, _shown_payload
from harness.validators.verb_tamper_validator import _created

CODE, STATE, RESET = "c0de-81726354", "st4te-99887766", "r3set-55443322"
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


class AddressRedactionTests(unittest.TestCase):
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
        a, b = (run_changes.foreign_object_id(f"https://a.test/v?code=GIFT-{n}") for n in (111, 222))
        self.assertNotEqual(a, b)
        self.assertNotIn("GIFT-111", a)
        self.assertEqual(a, run_changes.foreign_object_id("https://a.test/v?code=GIFT-111"))
        self.assertEqual(run_changes.foreign_object_id("https://a.test/v?id=1"), "/v?id=1")

    def test_a_path_parameter_is_withheld(self):
        self.assertEqual(Keeper().url("https://a.test/login;jsessionid=ABC123/x"),
                         f"https://a.test/login;jsessionid={HIDDEN}/x")


if __name__ == "__main__":
    unittest.main()
