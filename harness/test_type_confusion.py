"""A JSON value of the wrong type (validators.type_confusion, CWE-1287), on pages of odd_inputs.py."""
import json
import unittest

from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures import odd_inputs as pages
from harness.testing_fixtures.odd_input_runs import capture, raw, run
from harness.testing_fixtures.odd_inputs import App
from harness.validators.foreign_records import Records, is_other_record
from harness.validators.random_order import READ_REPEATS
from harness.validators.type_confusion_validator import TypeConfusionValidator

setUpModule, tearDownModule = module_temp_store()

CLS = "type_confusion"
NOWHERE = "http://127.0.0.1:9"
FLAWS = {
    "an array passes the owner check": (pages.order_by_json, {"orderId": "41"}, "an array holding it"),
    "text passes a check of numbers": (pages.order_by_number, {"orderId": 41}, "a string"),
    "true passes an access code": (pages.report_by_code(True), {"accessCode": "K-7731"}, "true"),
    "a type drops the owner": (pages.list_of_mine(True), {"scope": "mine"}, "an array holding it"),
}
SAFE = {
    "one is turned into the other first": (pages.order_checked_after, {"orderId": "41"}),
    "the same with a number": (pages.order_checked_after, {"orderId": 41}),
    "a strict access code": (pages.report_by_code(False), {"accessCode": "K-7731"}),
    "only the caller's own": (pages.list_of_mine(False), {"scope": "mine"}),
    "finds more for 0 and true as text too": (pages.fuzzy_orders, {"scope": "mine"}),
    "an unknown scope shows everybody's": (pages.public_orders, {"scope": "mine"}),
    "a type error": (pages.fails_on_types, {"scope": "mine"}),
}


def leg():
    return TypeConfusionValidator(allowed_hosts=["127.0.0.1"])


def ask(page, body, *, method="GET", **kw):
    return run(leg, capture(NOWHERE, page, "/api/orders/search", method=method, body=body), CLS, page=page, **kw)


class ReadTests(unittest.TestCase):
    def test_each_flaw_is_confirmed_on_a_read_and_on_a_post_search(self):
        for name, (page, body, form) in FLAWS.items():
            for method in ("GET", "POST"):
                with self.subTest(name, method=method), App(page) as app:
                    result, _ = run(leg, capture(app.base, page, "/api/orders/search", method=method, body=body), CLS)
                    self.assertEqual(result.status, "confirmed", result.summary)
                    self.assertIn(form, result.summary)
                    self.assertIn("CWE-1287", result.summary)
                    self.assertTrue(result.baseline_artifact_id and result.attack_artifact_id and result.control_artifact_ids)
                    self.assertLessEqual(len(app.sent), 20 if method == "POST" else 24 + 2 * READ_REPEATS)

    def test_the_look_alikes_stay_unconfirmed(self):
        for name, (page, body) in SAFE.items():
            for method in ("GET", "POST"):
                with self.subTest(name, method=method), App(page) as app:
                    result, _ = run(leg, capture(app.base, page, "/api/orders/search", method=method, body=body), CLS)
                    self.assertFalse(result.confirmed, result.summary)
                    # A POST keeps eight of its twenty writes for the closing proof.
                    self.assertLessEqual(len(app.sent), 24 if method == "GET" else 12)
                    if method == "GET" and name != "a type error":      # decided before any closing proof
                        self.assertIn("Nothing observed", result.summary)

    def test_a_value_the_caller_is_given_anyway_and_a_field_nobody_needs(self):
        def shared(a):
            wanted = a.json.get("orderId", "42")
            return 200, pages.ORDERS.get(str(wanted[0] if isinstance(wanted, list) else wanted), {})
        self.assertIn("in its right type too", ask(shared, {"orderId": "41"})[0].summary)

        def teaser(a):      # without the code there is a public summary, so the code is no gate
            if "accessCode" not in a.json:
                return 200, {"report": "Q3", "teaser": "ask your manager for the numbers"}
            return pages.report_by_code(True)(a)
        result, sent = ask(teaser, {"accessCode": "K-7731"})
        self.assertIn("no odd type got more", result.summary)
        self.assertLess(sent, 10)

        def optional(a):
            wanted = a.json.get("orderId", ["42"])
            return (403, {"error": "forbidden"}) if wanted == "42" else (
                200, pages.ORDERS["42" if isinstance(wanted, list) else "41"])
        result, _ = ask(optional, {"orderId": "41"})
        self.assertIn("Lead", result.summary)
        self.assertIn("the field left out", result.raw_output)

    def test_a_server_error_is_a_lead(self):
        result, _ = ask(pages.fails_on_types, {"scope": "mine"})
        self.assertIn("Lead, not confirmed", result.summary)
        self.assertIn("TypeError", result.summary)

    def test_without_a_known_owner_a_record_of_somebody_else_is_nobody_s(self):
        for name in ("an array passes the owner check", "a type drops the owner"):
            page, body, _form = FLAWS[name]
            self.assertFalse(ask(page, body, owners={})[0].confirmed, name)

    def test_what_another_identity_was_served_counts_without_a_declared_owner(self):
        theirs = capture(NOWHERE, pages.order_by_json, "/api/orders/search", body={"orderId": "42"}, user="bob")
        self.assertEqual(theirs.response_status, 200)
        result, _ = ask(pages.order_by_json, {"orderId": "41"}, owners={}, captured=[theirs])
        self.assertTrue(result.confirmed, result.summary)
        self.assertIn("bob was served", result.summary)

    def test_the_caller_s_own_other_objects_are_not_wanted(self):
        own = {"/api/orders/41": "alice", "/api/orders/42": "alice"}
        self.assertFalse(ask(pages.order_by_json, {"orderId": "41"}, owners=own)[0].confirmed)
        seen = capture(NOWHERE, pages.order_by_json, "/api/orders/search", body={"orderId": "42"}, user="bob")
        mine = seen.model_copy(update={"request_headers": {"Authorization": "Bearer tok-alice"}})
        self.assertFalse(ask(pages.order_by_json, {"orderId": "41"}, owners={}, captured=[mine])[0].confirmed)

    def test_what_is_a_record_of_its_own(self):
        own = pages.ORDERS["41"]
        for record, expected in ((pages.ORDERS["42"], True), ({**own, "id": 42}, False),
                                 ({"id": 42, "error": "forbidden", "total": 1}, False),
                                 ({"id": 42, "customer": "****", "total": 99, "town": "York"}, False), ({"id": 42}, False),
                                 ({**pages.ORDERS["42"], "ownerId": 5}, True)):
            self.assertEqual(is_other_record(record, own), expected, record)
        self.assertFalse(is_other_record({"id": 42, "ownerId": 5, "total": 9}, {"id": 41, "ownerId": 5, "total": 1}))

    def test_a_batch_that_says_what_it_withholds_shows_nothing(self):
        for stub in pages.STUBS:
            page = pages.batch(stub)
            theirs = capture(NOWHERE, page, "/api/orders/search", body={"orderId": "42"}, user="bob")
            for known in ([], [theirs]):
                for owners in (None, {}):
                    result, _ = ask(page, {"orderId": "41"}, captured=known, owners=owners)
                    self.assertFalse(result.confirmed, (stub, result.summary))
        self.assertTrue(ask(pages.batch(pages.PAID["42"]), {"orderId": "41"})[0].confirmed)

    def test_what_only_the_owner_s_capture_can_tell_from_a_stub(self):
        open_order = {"id": 42, "status": "open"}

        def page(a):
            return (200, open_order) if a.user == "bob" else pages.batch(open_order)(a)
        theirs = capture(NOWHERE, page, "/api/orders/search", body={"orderId": "42"}, user="bob")
        self.assertFalse(ask(page, {"orderId": "41"})[0].confirmed)
        self.assertTrue(ask(page, {"orderId": "41"}, captured=[theirs])[0].confirmed)

    def test_a_record_the_caller_gets_anyway_is_not_the_owner_s_alone(self):
        from types import SimpleNamespace
        served = json.dumps({"items": [pages.PAID["42"]]})
        answer = SimpleNamespace(status=200, body=served)
        records = Records.__new__(Records)
        self.assertTrue(records._holds_answer(served, answer, []))
        self.assertFalse(records._holds_answer(served, answer, [answer]))

    def test_a_check_passed_with_a_value_the_run_knew_is_medium_at_most(self):
        page, body, _ = FLAWS["true passes an access code"]
        result, _ = ask(page, body)
        self.assertEqual(result.severity_cap, "medium")
        self.assertIn("right value was known to the run", result.evidence)
        page, body, _ = FLAWS["a type drops the owner"]
        self.assertEqual(ask(page, body)[0].severity_cap, "")

    def test_a_type_the_application_sends_itself_is_not_odd(self):
        many = capture(NOWHERE, pages.order_by_json, "/api/orders/search", body={"orderId": ["41"]})
        self.assertFalse(ask(pages.order_by_json, {"orderId": "41"}, captured=[many])[0].confirmed)

    def test_a_secret_is_touched_only_for_an_identity_of_the_run_and_never_shown(self):
        def page(a):
            pin = a.json.get("pin")
            return (200, {"id": 41, "total": 12, "town": "Leeds"}) if pin == "7731-x" or pin is True else (
                403, {"error": "wrong pin"})
        result, sent = ask(page, {"pin": "7731-x"}, identities=False)
        self.assertEqual((result.confirmed, sent), (False, 0))
        self.assertIn("does not own", result.summary)
        result, _ = ask(page, {"pin": "7731-x"})
        self.assertTrue(result.confirmed, result.summary)
        self.assertNotIn("7731-x", result.summary + result.evidence + result.raw_output)

    def test_a_field_that_names_an_account_takes_only_the_id_of_another_run_identity(self):
        asked = []

        def page(a):
            asked.append(a.json.get("userId"))
            return 200, {"id": 1, "name": "ann", "town": "Leeds"}
        ask(page, {"userId": 1}, owners={"/api/users/2": "carol", "/api/users/3": "bob"})
        self.assertEqual({str(v) for v in asked}, {"1", "3"})

    def test_a_field_that_may_be_left_out_is_no_check(self):
        def page(a):
            code = a.json.get("accessCode")
            return (403, {"error": "wrong access code"}) if isinstance(code, str) and code != "K-7731" else (
                200, {"report": "Q3", "revenue": 1200, "region": "north"})
        result, sent = ask(page, {"accessCode": "K-7731"})
        self.assertIn("no odd type got more", result.summary)
        self.assertLess(sent, 10)

    def test_a_filter_that_nothing_switches_off_is_no_confusion(self):
        def page(a):
            if "scope" not in a.json:
                return 400, {"error": "scope is missing"}
            scope = a.json["scope"]
            return 200, {"items": [o for o in pages.ORDERS.values()
                                   if scope in (0, "") or (scope == "mine" and o["customer"] == a.user)]}
        self.assertFalse(ask(page, {"scope": "mine"})[0].confirmed)

    def test_an_owner_declared_under_another_address_needs_a_refusal(self):
        owners = {"/shop/receipts/42": "bob"}
        self.assertTrue(ask(pages.order_by_json, {"orderId": "41"}, owners=owners)[0].confirmed)

        def quiet(a):       # never refuses: 42 is another kind of object here
            wanted = a.json.get("orderId")
            return 200, pages.ORDERS["42"] if isinstance(wanted, list) else {"id": 7, "total": 1, "town": "Hull"}
        self.assertFalse(ask(quiet, {"orderId": "41"}, owners=owners)[0].confirmed)

    def test_a_code_nobody_finds_is_no_refusal(self):
        def page(a):
            code = a.json.get("coupon")
            return (200, {"coupon": "SPRING", "percent": 10}) if code in ("SPRING", True) else (404, {"error": "no such coupon"})
        result, sent = ask(page, {"coupon": "SPRING"})
        self.assertIn("no odd type got more", result.summary)
        self.assertLess(sent, 10)


class GateTests(unittest.TestCase):
    PAGE, BODY = pages.order_by_json, {"orderId": "41"}

    def test_what_holds_a_request_back_is_said(self):
        for changed, method, code in (({"gate": {"active_enabled": False, "allow_mutating_replay": False}}, "GET", "active_disabled"),
                                      ({"gate": {"allow_mutating_replay": False}}, "POST", "mutating_replay_off"),
                                      ({"ceiling": 0}, "POST", "ceiling_missing"), ({"ceiling": 11}, "POST", "ceiling_too_low")):
            with self.subTest(code):
                result, sent = ask(GateTests.PAGE, self.BODY, method=method, **changed)
                self.assertEqual((result.status, sent), ("skipped", 0))
                self.assertEqual(result.guardrail["code"], code)

    def test_a_write_is_never_asked(self):
        for method in ("PUT", "PATCH", "DELETE"):
            exchange = capture(NOWHERE, GateTests.PAGE, "/api/orders/search", body=self.BODY).model_copy(update={"method": method})
            result, sent = run(leg, exchange, CLS, page=GateTests.PAGE)
            self.assertEqual((result.status, sent), ("skipped", 0))


LOGIN = {"path": "/api/login", "body": {"email": "alice", "password": "right-one-1"}, "token_pointer": "/token"}


def login_page(passes=lambda password: False, fails_with=401, log=None, lock_after=0):
    """A login; `passes` says which wrong passwords get in."""
    failed = []

    def page(a):
        if a.method == "GET":       # /api/me
            sent = a.headers.get("authorization", "")
            return (200, {"user": "alice", "plan": "gold"}) if sent.startswith(("Bearer t-", "Bearer tok-alice")) else (
                401, {"error": "log in first"})
        password = a.json.get("password")
        if log is not None:
            log.append(password)
        if lock_after and len(failed) >= lock_after:
            return 401, {"error": "locked"}
        if password == "right-one-1" or passes(password):
            return 200, {"token": f"t-{len(log or []):040d}", "user": "alice"}
        failed.append(1)
        return fails_with, {"error": "wrong password"}
    return page


class LoginTests(unittest.TestCase):
    def login(self, page, **kw):
        exchange = capture(NOWHERE, page, "/api/login", method="POST", body=LOGIN["body"], user="")
        kw.setdefault("captured", [capture(NOWHERE, page, "/api/me")])
        return run(leg, exchange, CLS, page=page, login=kw.pop("login", LOGIN), **kw)

    def test_each_odd_password_that_logs_in_is_confirmed(self):
        for name, passes in (("array", lambda p: isinstance(p, list)), ("object", lambda p: isinstance(p, dict)),
                             ("true", lambda p: p is True), ("0", lambda p: p == 0 and p is not False)):
            with self.subTest(name):
                log = []
                result, _ = self.login(login_page(passes, log=log))
                self.assertTrue(result.confirmed, result.summary)
                self.assertLessEqual(len(log), 20)
                self.assertEqual(log[-1], "right-one-1")     # the account is shown to work afterwards
                self.assertNotIn("right-one-1", result.summary + result.evidence + result.raw_output)

    def test_over_a_socket_within_the_ceiling(self):
        page = login_page(lambda p: p is True)
        with App(page) as app:
            exchange = capture(app.base, page, "/api/login", method="POST", body=LOGIN["body"], user="")
            result, _ = run(leg, exchange, CLS, login=LOGIN, captured=[capture(app.base, page, "/api/me")])
            self.assertTrue(result.confirmed, result.summary)
            self.assertLessEqual(sum(m == "POST" for m, _p, _b in app.sent), 20)

    def test_whose_session_it_is_decides(self):
        body = {**LOGIN["body"], "email": "alice"}
        for html in (False, True):
            login = {"path": "/api/login", "body": body, **({"cookie": "sid"} if html else {"token_pointer": "/token"})}
            for who, expected in (("guest", False), ("alice", True)):
                page = pages.login(lambda p, who=who: "" if isinstance(p, str) else who, html=html)
                with self.subTest(html=html, who=who), App(page) as app:
                    exchange = capture(app.base, page, "/api/login", method="POST", body=body, user="")
                    result, _ = run(leg, exchange, CLS, login=login, captured=[capture(app.base, page, "/api/me")])
                    self.assertEqual(result.confirmed, expected, result.summary)
                    self.assertIn("its session is shown what" if expected else "not this account's",
                                  result.evidence if expected else result.raw_output)

    def test_the_declared_probe_page_tells_too_and_nothing_to_ask_is_a_lead(self):
        flawed = pages.login(lambda p: "" if isinstance(p, str) else "alice")
        self.assertTrue(self.login(flawed, captured=[], probe="/api/me")[0].confirmed)
        result, _ = self.login(flawed, captured=[])
        self.assertIn("Lead, not confirmed", result.summary)
        self.assertIn("transport.session_probe.path", result.summary)

    def test_a_page_every_session_is_shown_alike_tells_nothing(self):
        inner = pages.login(lambda p: "" if isinstance(p, str) else "guest")

        def page(a):
            answer = inner(a)
            return (200, {"news": "sale on rugs"}) if a.path == "/api/news" and answer[0] == 200 else answer
        result, _ = self.login(page, captured=[capture(NOWHERE, page, "/api/news")])
        self.assertFalse(result.confirmed)
        self.assertIn("transport.session_probe.path", result.summary)

    def test_a_public_page_that_names_the_account_tells_nothing(self):
        inner = pages.login(lambda p: "" if isinstance(p, str) else "guest")

        def page(a):
            return (200, {"seller of the month": "alice"}) if a.path == "/api/best" else inner(a)
        result, _ = self.login(page, captured=[capture(NOWHERE, page, "/api/best")])
        self.assertIn("transport.session_probe.path", result.summary)

    def test_only_this_identity_s_own_reads_are_used(self):
        page = pages.login(lambda p: "" if isinstance(p, str) else "alice")
        result, _ = self.login(page, captured=[capture(NOWHERE, page, "/api/me", user="bob")])
        self.assertIn("transport.session_probe.path", result.summary)

    def test_the_last_session_is_asked_as_the_first_is(self):
        odd = []
        page = pages.login(lambda p: "" if isinstance(p, str) else odd.append(1) or ("alice" if len(odd) == 1 else "guest"))
        result, _ = self.login(page)
        self.assertFalse(result.confirmed)
        self.assertIn("last session", result.summary)

    def test_no_session_stays_registered(self):
        legs = []

        def kept():
            legs.append(leg())
            return legs[-1]
        page = pages.login(lambda p: "" if isinstance(p, str) else "alice")
        exchange = capture(NOWHERE, page, "/api/login", method="POST", body=LOGIN["body"], user="")
        run(kept, exchange, CLS, page=page, login=LOGIN, captured=[capture(NOWHERE, page, "/api/me")])
        self.assertEqual({s.session_id for s in legs[0].run_context.sessions.all()}, {"identity:alice", "identity:bob"})

    def test_a_jwt_names_its_account(self):
        import base64

        def jwt(sub):
            part = base64.urlsafe_b64encode(json.dumps({"sub": sub}).encode()).decode().rstrip("=")
            return f"eyJhbGciOiJIUzI1NiJ9.{part}.c2lnbmF0dXJl"
        for sub, expected in (("u-1", True), ("guest", False)):
            def page(a, sub=sub):
                password = a.json.get("password")
                if password == "right-one-1" or not isinstance(password, str):
                    return 200, {"token": jwt("u-1" if password == "right-one-1" else sub)}
                return 401, {"error": "wrong"}
            result, _ = self.login(page, captured=[])
            self.assertEqual(result.confirmed, expected, result.summary)

    def test_a_token_is_neither_stored_nor_shown(self):
        from harness import store, store_writer
        for html in (False, True):
            page = pages.login(lambda p: "" if isinstance(p, str) else "alice", html=html)
            login = {**LOGIN, "token_pointer": "", "cookie": "sid"} if html else LOGIN
            with self.subTest(html=html), App(page) as app:
                exchange = capture(app.base, page, "/api/login", method="POST", body=LOGIN["body"], user="")
                result, _ = run(leg, exchange, CLS, login=login, captured=[capture(app.base, page, "/api/me")])
                self.assertTrue(result.confirmed, result.summary)
                token = "0" * 31
                self.assertNotIn(token, result.summary + result.evidence + result.raw_output)
                store_writer.drain_deferred_writes()
                kept = store._DB_PATH.read_bytes()
                self.assertIn(b"api/login", kept)       # the evidence is there, the token is not
                self.assertNotIn(token.encode(), kept)

    def test_a_login_that_checks_the_type_is_not_confirmed(self):
        result, sent = self.login(login_page())
        self.assertFalse(result.confirmed)
        self.assertEqual(sent, 8 + 3)       # and three reads of /api/me

    def test_a_login_that_lets_everybody_in_proves_nothing_about_types(self):
        result, sent = self.login(login_page(lambda p: True))
        self.assertIn("cannot be told from the right one", result.summary)
        self.assertEqual(sent, 2 + 3)

    def test_an_account_left_locked_is_named(self):
        result, _ = self.login(login_page(lock_after=4))
        self.assertFalse(result.confirmed)
        self.assertIn("LEFT CHANGED", result.raw_output)

    def test_another_answer_than_the_right_login_s_is_no_login(self):
        def page(a):
            password = a.json.get("password")
            if password == "right-one-1":
                return 200, {"token": "t" * 40, "user": "alice"}
            if password is True:
                return 200, {"token": "g" * 40, "user": "guest"}
            return 401, {"error": "wrong"}
        self.assertFalse(self.login(page)[0].confirmed)

    def test_a_login_that_takes_an_empty_password_is_another_flaw(self):
        result, _ = self.login(login_page(lambda p: p in (0, "") and p is not False))
        self.assertFalse(result.confirmed)
        self.assertIn("empty password", result.summary)

    def test_a_login_the_run_does_not_own_gets_nothing(self):
        result, sent = self.login(login_page(lambda p: p is True), login=None)
        self.assertEqual((result.status, sent), ("skipped", 0))

    def test_a_login_needs_writes_and_sixteen_requests(self):
        page = login_page(lambda p: p is True)
        for changed in ({"gate": {"allow_mutating_replay": False}}, {"ceiling": 0}, {"ceiling": 15}):
            result, sent = self.login(page, **changed)
            self.assertEqual((result.status, sent), ("skipped", 0), changed)
        with App(page) as app:
            exchange = capture(app.base, page, "/api/login", method="POST", body=LOGIN["body"], user="")
            self.assertTrue(run(leg, exchange, CLS, login=LOGIN, ceiling=16,
                                captured=[capture(app.base, page, "/api/me")])[0].confirmed)


class ShapeTests(unittest.TestCase):
    def test_raw_output_names_the_field_and_its_requests(self):
        result, sent = ask(pages.order_checked_after, {"orderId": "41"})
        (one,) = raw(result)["inputs"]
        self.assertEqual((one["location"], one["parameter"], one["requests"]), ("body", "orderId", sent))
        json.dumps(one)


if __name__ == "__main__":
    unittest.main()
