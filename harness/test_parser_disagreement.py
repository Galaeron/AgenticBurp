"""One request that two parsers read differently (validators.parser_disagreement, CWE-436), on pages of parser_pages.py."""
import itertools
import json
import random
import unittest
from types import SimpleNamespace
from typing import Any
from unittest import mock
from urllib.parse import parse_qsl

from harness import wire_raw
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.odd_input_runs import capture, raw, run, run_many
from harness.testing_fixtures.odd_inputs import ORDERS, App
from harness.testing_fixtures.parser_pages import JSON_TWICE, PATHS, SAFE_JSON, SAFE_PATHS, SAFE_TYPES, TWO_TYPES
from harness.validators import probe_leg
from harness.validators.parser_disagreement_validator import (LEAST_WRITES, ParserDisagreementValidator, both_kinds, forms, inputs_of,
                                                              _Case)

setUpModule, tearDownModule = module_temp_store()

CLS = "parser_disagreement"
NOWHERE = "http://127.0.0.1:9"
SEARCH, ORDER = "/api/orders/search", "/api/orders/41"
OWNERS = {"/api/orders/41": "alice", "/api/orders/42": "bob"}


def leg():
    return ParserDisagreementValidator(allowed_hosts=["127.0.0.1"])


def search(page, base=NOWHERE, body=None):
    return capture(base, page, SEARCH, method="POST", body={"id": 41} if body is None else body)


def ask(page, exchange, **kw):
    """(result, app) for a real server on 127.0.0.1."""
    with App(page) as app:
        moved = exchange.model_copy(update={"url": app.base + exchange.url[len(NOWHERE):]})
        captured = [c.model_copy(update={"url": app.base + c.url[len(NOWHERE):]}) for c in kw.pop("captured", ())]
        return run(leg, moved, CLS, captured=captured, **kw)[0], app


class ConfirmTests(unittest.TestCase):
    def test_each_pair_of_readers_is_confirmed(self):
        cases = [(n, p, search(p)) for n, p in {**JSON_TWICE, **{f"types: {k}": v for k, v in TWO_TYPES.items()}}.items()]
        cases += [(n, p, capture(NOWHERE, p, ORDER)) for n, p in PATHS.items()]
        cases += [("a form body", TWO_TYPES["first checked, last used"], search(TWO_TYPES["first checked, last used"], body="id=41"))]
        for name, page, exchange in cases:
            with self.subTest(name):
                result, app = ask(page, exchange)
                self.assertEqual(result.status, "confirmed", result.summary)
                self.assertIn("CWE-436", result.summary)
                self.assertTrue(result.baseline_artifact_id and result.attack_artifact_id and len(result.control_artifact_ids) == 2)
                self.assertLessEqual(len(app.sent), 20 if exchange.method == "POST" else 32)
                repeats = raw(result)["inputs"][0]["closing_repeats"]
                self.assertTrue(5 <= repeats <= 8 if exchange.method == "POST" else repeats == 8, repeats)

    def test_the_look_alikes_stay_unconfirmed(self):
        cases = [(n, p, search(p)) for n, p in {**SAFE_JSON, **{f"types: {k}": v for k, v in SAFE_TYPES.items()}}.items()]
        cases += [(n, p, capture(NOWHERE, p, ORDER)) for n, p in SAFE_PATHS.items()]
        for name, page, exchange in cases:
            with self.subTest(name):
                result, app = ask(page, exchange)
                self.assertEqual(result.status, "not_confirmed", result.summary)
                self.assertLessEqual(len(app.sent), 12)
                self.assertEqual("Lead" in result.summary, name == "not checked at all when repeated", result.summary)

    def test_what_another_identity_was_served_counts(self):
        page = PATHS["the first id checked, the climb resolved"]
        theirs = capture(NOWHERE, page, "/api/orders/42", user="bob")
        self.assertTrue(ask(page, capture(NOWHERE, page, ORDER), owners={}, captured=[theirs])[0].confirmed)
        page = JSON_TWICE["first checked, last used"]
        self.assertTrue(ask(page, search(page), owners={}, captured=[capture(NOWHERE, page, SEARCH, method="POST", body={"id": 42},
                                                                             user="bob")])[0].confirmed)


class LimitTests(unittest.TestCase):
    def test_only_objects_of_an_identity_of_the_run(self):
        page = JSON_TWICE["first checked, last used"]
        for exchange in (search(page), capture(NOWHERE, PATHS["the first id checked, the climb resolved"], ORDER)):
            for owners in ({"/api/orders/41": "alice", "/api/orders/42": "carol"}, {}):
                result, app = ask(page, exchange, owners=owners)
                self.assertEqual((result.status, app.sent), ("inconclusive", []))
                self.assertIn("another identity of its own", result.summary)
        many = {f"/api/orders/{n}": "carol" for n in range(100, 110)}       # somebody else's do not push it out
        self.assertTrue(ask(page, search(page), owners={"/api/orders/41": "alice", **many, "/api/orders/42": "bob"})[0].confirmed)

    def test_what_holds_a_request_back_is_said(self):
        page = JSON_TWICE["first checked, last used"]
        for changed, code in (({"gate": {"allow_mutating_replay": False}}, "mutating_replay_off"), ({"ceiling": 0}, "ceiling_missing"),
                              ({"ceiling": LEAST_WRITES - 1}, "ceiling_too_low"), ({"gate": {"active_enabled": False}}, "active_disabled")):
            result, app = ask(page, search(page), **changed)
            self.assertEqual((result.status, app.sent, result.guardrail["code"]), ("skipped", [], code))

    def test_a_request_that_changes_something_is_not_asked(self):
        page = JSON_TWICE["first checked, last used"]
        for exchange in (capture(NOWHERE, page, "/api/orders", method="POST", body={"id": 41, "note": "x"}).model_copy(
                             update={"response_body": '{"id": 77}'}),
                         search(page).model_copy(update={"method": "PUT"}), search(page).model_copy(update={"method": "DELETE"}),
                         capture(NOWHERE, page, "/api/orders/41/delete")):
            result, app = ask(page, exchange)
            self.assertEqual((result.status, app.sent), ("skipped", []), result.summary)

    def test_without_a_connection_of_its_own_the_ordinary_forms_are_asked(self):
        page = JSON_TWICE["first checked, last used"]
        self.assertTrue(run(leg, search(page), CLS, page=page)[0].confirmed)
        with mock.patch("harness.wire_raw.real_network", return_value=False), mock.patch("harness.wire_raw.send_raw_h1") as sent:
            result, _ = run(leg, search(TWO_TYPES["first checked, last used"]), CLS, page=TWO_TYPES["first checked, last used"])
            self.assertIn("left out", result.raw_output)
            sent.assert_not_called()


class FormTests(unittest.TestCase):
    def test_the_inputs(self):
        def names(url, **kw):
            return [i.name for i in inputs_of(capture(NOWHERE, SAFE_PATHS["one reader"], url, **kw))]
        self.assertEqual(names("/api/v2/shops/7/orders/41/items"), ["/api/v2/shops/7/orders/{id}/items", "/api/v2/shops/{id}/orders/41/items"])
        self.assertEqual(names("/api/orders"), [])
        self.assertEqual(names("/s", method="POST", body={"q": "a", "on": True, "none": None, "orderId": 4, "in": {"id": 1}}), ["orderId", "q"])
        self.assertEqual(names("/s", method="POST", body="id=1&tag=a&tag=b"), ["id"])

    def test_both_kinds_hold_one_value_each(self):
        fields = {"id": 41, "text": 'a&id=7"\\ü%26+', "zz": 1, "many": [1, 2]}
        for in_json, in_form in ((41, 42), (42, 41)):
            body = both_kinds(fields, "id", in_json, in_form)
            self.assertEqual({k: v for k, v in json.loads(body).items() if k != "zzz"}, {**fields, "id": in_json})
            found = parse_qsl(body, keep_blank_values=True)
            self.assertEqual([v for k, v in found if k == "id"], [str(in_form)])
            self.assertEqual([v for k, v in found if k == "text"], [fields["text"]])

    def test_the_json_forms(self):
        exchange = search(JSON_TWICE["first checked, last used"], body={"a": 1, "id": 41, "b": 2})
        bodies = [f.body for f in forms(exchange, inputs_of(exchange)[0], 41, 42)[:3]]
        self.assertEqual(bodies, ['{"a": 1, "id": 41, "id": 42, "b": 2}', '{"a": 1, "id": 42, "id": 41, "b": 2}',
                                  '{"a": 1, "id": 41, "\\u0069d": 42, "b": 2}'])
        self.assertEqual([json.loads(b)["id"] for b in bodies], [42, 41, 42])

    def test_the_evidence_shows_both_headers(self):
        send: Any = SimpleNamespace(headers=[("Content-Type", "a/b"), ("X", "1"), ("Content-Type", "c/d")], pseudo=None)
        self.assertEqual(wire_raw._Send.shown(send), {"Content-Type": "a/b | c/d", "X": "1"})

    def test_both_headers_go_out_in_order(self):
        page, seen = TWO_TYPES["first checked, last used"], []

        def watched(a):
            seen.append(a.headers.get("content-type"))
            return page(a)
        self.assertTrue(ask(watched, search(page))[0].confirmed)
        self.assertIn("application/json\napplication/x-www-form-urlencoded", seen)


OWN, OTHER, NO, FAIL = (200, ORDERS["41"]), (200, ORDERS["42"]), (403, {"error": "forbidden"}), (500, {"error": "try again"})


class ChanceTests(unittest.TestCase):
    """Servers without the flaw that answer by chance, by turns or with noise. Every random part is fixed by seed."""
    RUNS = 400

    def setUp(self):
        rng = random.Random(20261230)
        chosen = mock.patch("harness.validators.random_order.secrets.SystemRandom", lambda: rng)
        chosen.start()
        self.addCleanup(chosen.stop)

        async def wire(case, form):         # the form as an ordinary request, for a server that does not look at it
            return await case.sender.send(form.url, form.body)
        for patch in (mock.patch.object(_Case, "wire", wire), mock.patch.object(_Case, "usable", lambda *_: True),
                      mock.patch.object(probe_leg.global_throttle, "acquire", mock.AsyncMock())):
            patch.start()
            self.addCleanup(patch.stop)

    def confirmed(self, exchange, make):
        reached = [r for r, _ in run_many(leg, exchange, CLS, [make(n) for n in range(self.RUNS)])]
        return sum(r.confirmed for r in reached)

    @staticmethod
    def steady(then, after=2, first=(OWN, NO)):
        """The captured request and the refusal answered rightly, so that a run comes further."""
        count = itertools.count()

        def page(a):
            n = next(count)
            return first[n] if n < after else then(a)
        return page

    def test_no_server_that_errs_is_confirmed(self):
        def chance(answers):
            def make(n):
                rng = random.Random(n)
                return self.steady(lambda a: rng.choice(answers))
            return make

        def turns(answers):
            def make(n):
                turn = itertools.cycle(answers[n % len(answers):] + answers[:n % len(answers)])
                return self.steady(lambda a: next(turn))
            return make

        def noise(page):
            def make(n):
                rng = random.Random(n)
                return self.steady(lambda a: rng.choice([OTHER, NO, FAIL]) if rng.random() < 0.3 else page(a))
            return make
        servers = {"chance, half": chance([OTHER, NO]), "chance, mostly refused": chance([NO, NO, NO, OTHER]),
                   "chance, mostly given": chance([OTHER, OTHER, OTHER, NO]), "chance, three answers": chance([OWN, OTHER, NO]),
                   "chance, failures": chance([OTHER, NO, FAIL]), "two servers in turn": turns([OTHER, NO]),
                   "turns of three": turns([OTHER, NO, NO]), "turns of four": turns([OTHER, OTHER, NO, NO]),
                   "turns of five": turns([OTHER, NO, OTHER, NO, NO])}
        for kind, exchange, safe in (("path", capture(NOWHERE, SAFE_PATHS["one reader"], ORDER), SAFE_PATHS["checked after it is resolved"]),
                                     ("body", search(SAFE_JSON["one reader, the last"]), SAFE_JSON["one reader, the last"])):
            for name, make in {**servers, "noise": noise(safe)}.items():
                with self.subTest(name, kind=kind):
                    self.assertEqual(self.confirmed(exchange, make), 0)

    def test_the_flaw_is_found_every_time(self):
        for page, exchange in ((JSON_TWICE["first checked, last used"], search(SAFE_JSON["one reader, the last"])),
                               (PATHS["the first id checked, the climb resolved"], capture(NOWHERE, SAFE_PATHS["one reader"], ORDER))):
            self.assertTrue(all(r.confirmed for r, _ in run_many(leg, exchange, CLS, [page] * 40)))


class OffTests(unittest.TestCase):
    def test_shipped_off(self):
        from harness.validators.registry import ValidatorRegistry
        from harness.safety_gate import reset_default_gate
        self.addCleanup(reset_default_gate)
        self.assertNotIn(CLS, ValidatorRegistry(None).validators)


if __name__ == "__main__":
    unittest.main()
