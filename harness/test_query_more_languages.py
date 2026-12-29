"""validators.query_injection.more_languages: JMESPath, PartiQL, and the objects Elasticsearch and a
DynamoDB scan filter take in place of a string (P15), on pages of testing_fixtures/odd_inputs.py."""
import json
import unittest

from harness.models import HttpExchange
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.odd_input_runs import raw, run, search_capture
from harness.testing_fixtures.odd_inputs import PEOPLE, SAFE_SEARCHES, SEARCHES, App, QueryError, elastic, search
from harness.validators import probe_inputs
from harness.validators import query_injection_grammar as g
from harness.validators.query_injection_validator import QueryInjectionValidator
from harness.validators.random_order import READ_REPEATS

setUpModule, tearDownModule = module_temp_store()

CLS = "query language injection"
IN_JSON = ("elasticsearch", "elasticsearch clause", "dynamodb")


def leg(more=True):
    return lambda: QueryInjectionValidator(allowed_hosts=["127.0.0.1"], more_languages=more)


class LanguageTests(unittest.TestCase):
    def test_each_language_is_confirmed_on_a_read_and_on_a_post_search(self):
        for name, page in SEARCHES.items():
            for method in ("GET", "POST"):
                with self.subTest(name, method=method), App(page) as app:
                    exchange = search_capture(app.base, page, name in IN_JSON, method=method)
                    result, _ = run(leg(), exchange, CLS)
                    self.assertEqual(result.status, "confirmed", result.summary)
                    proof = raw(result)
                    self.assertEqual(proof["family"], name.split()[0])
                    self.assertEqual(proof["cwe"], "CWE-943")
                    (sent,) = proof["sends_per_input"]
                    self.assertEqual(sent, len(app.sent))
                    if method == "POST":        # the closing repeats count against the ceiling
                        self.assertLessEqual(sent, 20)
                        self.assertGreaterEqual(proof["inputs"][0]["closing_repeats"], probe_inputs.LEAST_REPEATS)
                    else:
                        self.assertLessEqual(sent, 24 + 2 * READ_REPEATS)
                        self.assertEqual(proof["inputs"][0]["closing_repeats"], READ_REPEATS)

    def test_the_look_alikes_stay_unconfirmed(self):
        for name, (page, in_json) in SAFE_SEARCHES.items():
            for method in ("GET", "POST"):
                with self.subTest(name, method=method), App(page) as app:
                    result, _ = run(leg(), search_capture(app.base, page, in_json, method=method), CLS)
                    self.assertFalse(result.confirmed, result.summary)
                    self.assertLessEqual(len(app.sent), 24)

    def test_operators_that_are_meant_are_refuted_with_the_reason(self):
        for name, said in (("comparison objects of its own", "words of its own"),
                           ("comparison objects it lists", "lists the operators")):
            page, in_json = SAFE_SEARCHES[name]
            result, _ = run(leg(), search_capture("http://127.0.0.1:9", page, in_json), CLS, page=page)
            self.assertIn("Refuted", result.summary)
            self.assertIn(said, result.summary)

    def test_a_field_the_application_sends_objects_in_gets_no_object(self):
        page = SEARCHES["dynamodb"]
        exchange = search_capture("http://127.0.0.1:9", page, True)
        by_design = exchange.model_copy(update={"request_body": json.dumps({"status": {"NE": "locked"}})})
        result, _ = run(leg(), exchange, CLS, page=page, captured=[by_design])
        self.assertFalse(result.confirmed)
        self.assertNotIn("dynamodb", raw(result)["inputs"][0]["family_order"])

    def test_the_requests_ask_for_two_records_more_than_the_page_has(self):
        for name in ("jmespath", "partiql", "dynamodb"):
            page = SEARCHES[name]
            with self.subTest(name), App(page) as app:
                result, _ = run(leg(), search_capture(app.base, page, name in IN_JSON, limit=50), CLS)
                self.assertTrue(result.confirmed, result.summary)
                most = max(c["count"] or 0 for c in raw(result)["inputs"][0]["cells"])
                self.assertLessEqual(most, 4)
                self.assertFalse([s for s in app.sent[3:] if "50" in s[1] + s[2]])

    def test_a_page_that_hides_its_errors_and_knows_no_slices(self):
        from harness.testing_fixtures.odd_inputs import jmespath, partiql

        def simple(v):
            return [] if "[:" in v else jmespath(f"[?status=='{v}']", PEOPLE)

        def bare(v):
            return [] if "MISSING" in v else partiql(f"status = '{v}'", PEOPLE)
        for find in (simple, bare):
            inner = search(find)

            def page(a, inner=inner):
                status, doc = inner(a)
                return (status, doc) if status == 200 else (200, {"items": []})
            for method in ("GET", "POST"):
                exchange = search_capture("http://127.0.0.1:9", page, False, method=method)
                self.assertTrue(run(leg(), exchange, CLS, page=page)[0].confirmed)

    def test_a_target_that_slows_us_down_during_the_closing_proof_is_no_answer(self):
        import itertools
        count, page = itertools.count(), SEARCHES["elasticsearch"]
        result, _ = run(leg(), search_capture("http://127.0.0.1:9", page, True), CLS,
                        page=lambda a: page(a) if next(count) < 10 else (429, {"error": "slow down"}))
        self.assertFalse(result.confirmed)
        self.assertIn("got no answer", result.summary)

    def test_a_store_s_own_answer_shape_is_read(self):
        def page(a):
            try:
                hits = elastic({"match": {"status": a.json.get("status")}}, PEOPLE)
            except QueryError:
                return 400, {"error": {"type": "parsing_exception"}, "status": 400}
            return 200, {"hits": {"total": len(hits), "hits": [{"_id": str(r["id"]), "_source": r} for r in hits]}}
        result, _ = run(leg(), search_capture("http://127.0.0.1:9", page, True), CLS, page=page)
        self.assertTrue(result.confirmed, result.summary)

    def test_a_json_object_in_a_query_parameter_is_an_input(self):
        page = SEARCHES["dynamodb"]
        url = "http://127.0.0.1:9/api/people/search?filter=%7B%22status%22%3A%22active%22%7D"
        exchange = HttpExchange(url=url, method="GET", response_status=200, response_body="{}")
        result, _ = run(leg(), exchange, CLS, page=page)
        self.assertTrue(result.confirmed, result.summary)
        self.assertEqual(raw(result)["inputs"][0]["parameter"], "filter/status")


class LimitTests(unittest.TestCase):
    def test_off_the_requests_are_those_of_the_old_families(self):
        sent = {}
        for more in (False, True):
            page, _ = SAFE_SEARCHES["the value is data"]
            with App(page) as app:
                run(leg(more), search_capture(app.base, page, False, limit=50), CLS)
                sent[more] = [p for _m, p, _b in app.sent]
        self.assertEqual(len(sent[False]), 15)
        old = [v for f in g.GENERIC_FAMILIES for p in g.pairs(f, "active", "status") for v in (p.true_value, p.false_value)]
        from urllib.parse import parse_qs, urlsplit
        self.assertEqual([parse_qs(urlsplit(p).query)["status"][0] for p in sent[False][3:]], old)
        self.assertTrue(all("limit=50" in p for p in sent[False]))
        self.assertGreater(len(sent[True]), 15)

    def test_off_a_get_with_a_json_body_has_no_input(self):
        page = SEARCHES["dynamodb"]
        result, sent = run(leg(False), search_capture("http://127.0.0.1:9", page, True), CLS, page=page)
        self.assertEqual((result.status, sent), ("inconclusive", 0))

    def test_a_post_without_its_permissions_is_not_tested_and_says_why(self):
        page = SEARCHES["elasticsearch"]
        exchange = search_capture("http://127.0.0.1:9", page, True, method="POST")
        for changed, code in (({"gate": {"allow_mutating_replay": False}}, "mutating_replay_off"),
                              ({"ceiling": 0}, "ceiling_missing"), ({"ceiling": 14}, "ceiling_too_low")):
            with self.subTest(code):
                result, sent = run(leg(), exchange, CLS, page=page, **changed)
                self.assertEqual((result.status, sent), ("skipped", 0))
                self.assertEqual(result.guardrail["code"], code)

    def test_only_a_post_that_is_a_search_is_asked(self):
        page = SEARCHES["elasticsearch"]
        good = search_capture("http://127.0.0.1:9", page, True, method="POST")
        self.assertEqual(probe_inputs.not_a_search(good), "")
        created = {"id": 9, "status": "active"}
        for change in ({"response_status": 201}, {"url": "http://127.0.0.1:9/api/people/create"},
                       {"url": "http://127.0.0.1:9/api/people/3/delete"}, {"method": "PUT"},
                       {"url": "http://127.0.0.1:9/api/people", "response_body": json.dumps(created)},
                       {"request_body": ""}, {"response_body": "<p>Saved</p>"}):
            with self.subTest(change):
                self.assertTrue(probe_inputs.not_a_search(good.model_copy(update=change)))
        other = good.model_copy(update={"response_status": 201})
        result, _ = run(leg(), other, CLS, page=page)
        self.assertFalse(result.confirmed)
        self.assertIn("more_languages not tested", result.summary)

    def test_a_run_asks_twenty_inputs(self):
        from types import SimpleNamespace
        context = SimpleNamespace(probed_inputs={})
        asked = [probe_inputs.may_ask(context, "x", (n,)) for n in range(22)]
        self.assertEqual(asked, [True] * 20 + [False] * 2)
        self.assertTrue(probe_inputs.may_ask(context, "x", (3,)))

    def test_a_field_that_may_be_cut_off_keeps_its_page_size(self):
        page = search(lambda v: PEOPLE)
        exchange = search_capture("http://127.0.0.1:9", page, False, limit=5)
        self.assertEqual(probe_inputs.small_page(exchange, 5).url, exchange.url)
        self.assertIn("limit=3", probe_inputs.small_page(exchange, 1).url)

    def test_every_structured_twin_spells_the_operator_wrong(self):
        for family in g.STRUCTURED_FAMILIES:
            for pair in g.structured_pairs(family, "zz"):
                self.assertNotEqual(pair.twin, pair.true_value)
                self.assertFalse(g.operator_words(pair.twin) & g.operator_words(pair.true_value) - {
                    "ComparisonOperator", "AttributeValueList"})


if __name__ == "__main__":
    unittest.main()
