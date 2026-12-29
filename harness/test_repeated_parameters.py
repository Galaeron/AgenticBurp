"""One name sent twice (validators.repeated_parameters, CWE-235), on pages of odd_inputs.py."""
import unittest

from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.odd_input_runs import capture, raw, run
from harness.testing_fixtures.odd_inputs import ORDERS, PAID, REPEATED, SAFE_REPEATED, STUBS, App, batch
from harness.validators.random_order import READ_REPEATS
from harness.validators.repeated_parameters_validator import RepeatedParametersValidator, inputs_of

setUpModule, tearDownModule = module_temp_store()

CLS = "repeated_parameter"
NOWHERE = "http://127.0.0.1:9"


def leg():
    return RepeatedParametersValidator(allowed_hosts=["127.0.0.1"])


def ask(page, query=(("id", "41"),), **kw):
    return run(leg, capture(NOWHERE, page, "/api/orders", query=query), CLS, page=page, **kw)


class RepeatedParameterTests(unittest.TestCase):
    def test_each_pair_of_layers_is_confirmed(self):
        for name, page in REPEATED.items():
            with self.subTest(name), App(page) as app:
                result, _ = run(leg, capture(app.base, page, "/api/orders", query=[("id", "41")]), CLS)
                self.assertEqual(result.status, "confirmed", result.summary)
                self.assertIn("CWE-235", result.summary)
                self.assertTrue(result.baseline_artifact_id and result.attack_artifact_id and result.control_artifact_ids)
                self.assertLessEqual(len(app.sent), 24 + 2 * READ_REPEATS)

    def test_the_look_alikes_stay_unconfirmed(self):
        for name, page in SAFE_REPEATED.items():
            with self.subTest(name), App(page) as app:
                result, _ = run(leg, capture(app.base, page, "/api/orders", query=[("id", "41")]), CLS)
                self.assertFalse(result.confirmed, result.summary)
                self.assertLessEqual(len(app.sent), 24)

    def test_a_value_given_alone_or_not_refused_is_decided_before_the_closing_proof(self):
        self.assertIn("is given on its own", ask(SAFE_REPEATED["everybody may read both"])[0].summary)

        def quiet(a):       # 42 alone is another thing here, not a refusal
            ids = a.values("id")
            return 200, ORDERS["42"] if ids == ["41", "42"] else ORDERS["41"] if ids == ["41"] else {"id": 7, "total": 1}
        result, _ = ask(quiet, owners={"/shop/receipts/42": "bob"})
        self.assertIn("alone is not refused", result.summary)

    def test_a_batch_that_says_what_it_withholds_shows_nothing(self):
        for stub in STUBS:
            for owners in (None, {}):
                theirs = capture(NOWHERE, batch(stub), "/api/orders", query=[("id", "42")], user="bob")
                refused = capture(NOWHERE, batch(stub), "/api/orders", query=[("id", "42")])
                result, _ = ask(batch(stub), owners=owners, captured=[theirs, refused])
                self.assertFalse(result.confirmed, (stub, result.summary))
                self.assertFalse(ask(batch(stub), owners=owners, captured=[refused])[0].confirmed, stub)
        self.assertTrue(ask(batch(PAID["42"]))[0].confirmed)

    def test_which_value_wins_is_in_the_evidence_and_no_finding(self):
        for name, reads in (("first checked, last used", "the last"), ("last checked, first used", "the first")):
            result, _ = ask(REPEATED[name], owners={})
            self.assertFalse(result.confirmed)
            self.assertIn("knows no value", result.summary)
            self.assertEqual(raw(result)["inputs"][0]["reads"], reads)
        result, _ = ask(SAFE_REPEATED["a repeated name refused"])
        self.assertEqual(raw(result)["inputs"][0]["reads"], "refuses a repeated name")

    def test_a_value_seen_refused_counts_when_the_records_carry_it(self):
        staff = {"sales": [{"id": 1, "dept": "sales", "name": "ann"}], "board": [{"id": 9, "dept": "board", "name": "zoe"}]}

        def page(a):
            if a.first("dept") == "board":
                return 403, {"error": "forbidden"}
            return 200, {"items": staff.get((a.values("dept") or [""])[-1], [])}
        refused = capture(NOWHERE, page, "/api/orders", query=[("dept", "board")])
        self.assertEqual(refused.response_status, 403)
        self.assertTrue(ask(page, [("dept", "sales")], captured=[refused])[0].confirmed)
        self.assertFalse(ask(page, [("dept", "sales")])[0].confirmed)
        staff["board"] = [{"id": 9, "dept": "board", "name": ""}]       # only the name of what is withheld
        self.assertFalse(ask(page, [("dept", "sales")], captured=[refused])[0].confirmed)

    def test_what_another_identity_was_served_counts(self):
        page = REPEATED["first checked, last used"]
        theirs = capture(NOWHERE, page, "/api/orders", query=[("id", "42")], user="bob")
        self.assertTrue(ask(page, owners={}, captured=[theirs])[0].confirmed)

    def test_a_name_already_repeated_and_paging_are_not_inputs(self):
        exchange = capture(NOWHERE, lambda a: (200, ORDERS["41"]), "/api/orders",
                           query=[("id", "41"), ("tag", "a"), ("tag", "b"), ("page", "1")])
        self.assertEqual([i.name for i in inputs_of(exchange)], ["id"])

    def test_a_form_and_a_json_search_by_post(self):
        def page(a):
            ids = a.values("id") + [v for k, v in a.form if k == "id"] + ([str(a.json["id"])] if "id" in a.json else [])
            if ids[:1] == ["42"]:
                return 403, {"error": "forbidden"}
            found = ORDERS.get(ids[-1] if ids else "")
            return (200, found) if found else (404, {"error": "none"})
        for body in ("id=41", {"id": 41}):
            with self.subTest(body), App(page) as app:
                exchange = capture(app.base, page, "/api/orders/search", method="POST", body=body)
                result, _ = run(leg, exchange, CLS)
                self.assertTrue(result.confirmed, result.summary)
                self.assertLessEqual(len(app.sent), 20)

    def test_what_holds_a_request_back_is_said(self):
        page = REPEATED["first checked, last used"]
        post = capture(NOWHERE, page, "/api/orders/search", method="POST", body="id=41").model_copy(
            update={"response_status": 200, "response_body": '{"id": 41, "total": 12}'})
        for changed, code in (({"gate": {"allow_mutating_replay": False}}, "mutating_replay_off"),
                              ({"ceiling": 0}, "ceiling_missing"), ({"ceiling": 13}, "ceiling_too_low")):
            result, sent = run(leg, post, CLS, page=page, **changed)
            self.assertEqual((result.status, sent, result.guardrail["code"]), ("skipped", 0, code))
        result, sent = ask(page, gate={"active_enabled": False, "allow_mutating_replay": False})
        self.assertEqual((result.status, sent), ("skipped", 0))

    def test_an_identity_name_takes_only_another_run_identity(self):
        asked = []

        def page(a):
            asked.extend(a.values("userId"))
            return 200, {"id": 1, "name": "ann", "town": "Leeds"}
        ask(page, [("userId", "1")], owners={"/api/users/2": "carol"})
        self.assertNotIn("2", asked)


if __name__ == "__main__":
    unittest.main()
