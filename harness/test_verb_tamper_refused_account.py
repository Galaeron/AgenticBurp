"""verb_tamper where the caller may read the page and another account of the run may not: that account takes its place.

Two accounts of one role that got different answers stand in the access matrix as a list, and count as a refusal too."""
import asyncio
import unittest

from harness import global_throttle, test_cipher_drive as cipher_drive
from harness.coverage_model_checks import _has_denied_role
from harness.models import Finding, HttpExchange
from harness.role_crawl import RoleSession
from harness.run_context import RunContext
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.validators.verb_tamper_validator import VerbTamperValidator

setUpModule, tearDownModule = module_temp_store()

PATH = "/admin/pay"
PAY = "payroll of the staff: smith 4100 jones 3900 brown 5200"
KIM, ANN = {"Cookie": "s=kim"}, {"Cookie": "s=ann"}


def site(flawed, seen):
    def answer(method, path, headers, body):
        seen.append((method, headers.get("cookie")))
        if not path.startswith(PATH):
            return 404, {}, "nothing here"
        if headers.get("cookie") == "s=ann" or flawed and method == "OPTIONS":
            return 200, {}, PAY
        return 403, {}, "not for you"
    return answer


class RefusedAccountTests(unittest.TestCase):
    def setUp(self):
        global_throttle.configure(0)

    def ask(self, flawed=True, *, caller=ANN, others=(KIM,), method="GET", path=PATH):
        seen: list = []
        with LoopbackApp(site(flawed, seen)) as app:
            async def go():
                async with RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=60,
                                             gate_config={"active_enabled": True}) as run:
                    for number, headers in enumerate((caller, *others)):
                        run.sessions.register(f"p{number}", f"p{number}", headers, allowed_origins=[app.base], role="user")
                    return await VerbTamperValidator(allowed_hosts=["127.0.0.1"], run_context=run).validate(
                        Finding(vulnerability_class="verb_tamper", confidence=0.5, severity="medium", summary="s", evidence="e",
                                suggested_test="t", basis="derived", finding_id="f"),
                        HttpExchange(url=app.base + path, method=method, request_headers=dict(caller),
                                     response_status=200 if caller is ANN else 403, response_body=""))
            return asyncio.run(go()), seen

    def test_the_refused_account_takes_the_callers_place(self):
        result, sent = self.ask()
        self.assertIn("OBSERVATION", result.summary)
        self.assertIn("GET returns 403 but OPTIONS returns 200", result.summary)
        self.assertIn("identity 'p1'", result.evidence)
        self.assertEqual(sent, [("GET", "s=kim"), ("HEAD", "s=kim"), ("OPTIONS", "s=kim")])

    def test_a_server_that_refuses_every_method_gives_no_observation(self):
        result, sent = self.ask(False)
        self.assertNotIn("OBSERVATION", result.summary)
        self.assertEqual({who for _, who in sent}, {"s=kim"})

    def test_a_refused_caller_costs_what_it_did(self):
        result, sent = self.ask(caller=KIM, others=(ANN,))
        self.assertIn("OBSERVATION", result.summary)
        self.assertNotIn("identity", result.evidence)
        self.assertEqual(sent, [("HEAD", "s=kim"), ("OPTIONS", "s=kim")])

    def test_where_nobody_is_refused_it_is_skipped(self):
        result, sent = self.ask(others=())
        self.assertEqual((result.status, sent), ("skipped", []))
        result, sent = self.ask(others=({**ANN, "Authorization": "Bearer other"},) * 5)
        self.assertEqual((result.status, len(sent)), ("skipped", 3))

    def test_no_write_and_no_state_change_is_sent_as_somebody_else(self):
        for kw in ({"method": "POST"}, {"method": "DELETE"}, {"path": PATH + "/delete"}):
            with self.subTest(**kw):
                result, sent = self.ask(**kw)
                self.assertEqual((result.status, sent), ("skipped", []))

    def test_two_accounts_of_one_role(self):
        for access, seen in (({"user": [200, 403]}, True), ({"user": ("200", "405")}, True), ({"user": 401}, True),
                             ({"user": [200, 404]}, False), ({"user": 200}, False), ({}, False)):
            with self.subTest(access):
                self.assertIs(_has_denied_role({"access": access})[0], seen)


# unittest.TestCase is named so that the static guard against orphan tests collects these.
class DriveTests(cipher_drive.DriveCase, unittest.TestCase):
    LEG = "verb_tamper"
    PACE: dict = {}

    def test_whichever_account_comes_first(self):
        def answer(method, path, headers, body):
            if not path.startswith(PATH):
                return None
            return (200, PAY) if {k.lower(): v for k, v in headers}.get("cookie") == "s=ann" else (403, "not for you")
        kim, ann = RoleSession("user", KIM, name="kim"), RoleSession("user", ANN, name="ann")
        for roles, status in (([kim, ann], 403), ([ann, kim], 200)):
            with self.subTest(first=roles[0].name):
                _, sent = self.drive(PATH, answer, True, front={"roles": roles, "status": status})
                self.assertIn(("OPTIONS", PATH), sent)


if __name__ == "__main__":
    unittest.main()
