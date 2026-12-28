"""Pages that answer by chance or by turns are not confirmed, and a real flaw is every time (P15).

Several hundred runs of each part, in process, without waiting. A page that answers strictly by turns
would fit the secret order of the closing proof once in 12,870 tries (random_order.py; 2 in 24,000 runs
measured). The order comes from a fixed seed here, so a test gives one answer however often it runs.
Without the closing proof 49 to 300 of the 300 are confirmed.
"""
import itertools
import random
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from harness.models import Finding
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures import odd_inputs as pages
from harness.testing_fixtures.odd_input_runs import capture, run_many, search_capture
from harness.test_type_confusion import LOGIN, login_page
from harness.validators import random_order
from harness.validators.query_injection_validator import QueryInjectionValidator
from harness.validators.repeated_parameters_validator import RepeatedParametersValidator
from harness.validators.type_confusion_validator import TypeConfusionValidator

setUpModule, tearDownModule = module_temp_store()

RUNS = 300
BASE = "http://127.0.0.1:9"


def query(more=True):
    return lambda: QueryInjectionValidator(allowed_hosts=["127.0.0.1"], more_languages=more)


def types():
    return TypeConfusionValidator(allowed_hosts=["127.0.0.1"])


def repeated():
    return RepeatedParametersValidator(allowed_hosts=["127.0.0.1"])


def by_chance(answers, seed):
    rng = random.Random(seed)
    return lambda a: rng.choice(answers)


def by_turns(answers):
    turn = itertools.cycle(answers)
    return lambda a: next(turn)


def steady(first, then, after):
    """The captured request's answer until `after` requests, so that a run comes further."""
    count = itertools.count()
    return lambda a: first if next(count) < after else then(a)


def login_by(answers):
    """A login that lets in by chance, and an account page that is honest about every token it gave."""
    honest = login_page()
    return lambda a: honest(a) if a.method == "GET" else answers(a)


OWN, OTHER, NO = (200, pages.ORDERS["41"]), (200, pages.ORDERS["42"]), (403, {"error": "forbidden"})
FEW, ALL, NONE = (200, {"items": pages.PEOPLE[:2]}), (200, {"items": pages.PEOPLE}), (200, {"items": []})


class ChanceTests(unittest.TestCase):
    def setUp(self):
        rng = random.Random(20261228)
        order = patch.object(random_order, "secrets", SimpleNamespace(SystemRandom=lambda: rng))
        order.start()
        self.addCleanup(order.stop)

    def confirmed(self, check, exchange, cls, make, **kw):
        return sum(result.confirmed for result, _ in run_many(check, exchange, cls, map(make, range(RUNS)), **kw))

    def test_query_injection_old_and_new_families(self):
        plain = pages.search(pages.plain)
        for more in (False, True):
            for in_json in (False, True) if more else (False,):
                exchange = search_capture(BASE, plain, in_json)
                for name, make in (
                        ("chance", lambda n: steady(FEW, by_chance([ALL, NONE], n), 2)),
                        ("chance, mostly all", lambda n: steady(FEW, by_chance([ALL, ALL, ALL, NONE, FEW], n), 3)),
                        ("turns", lambda n: steady(FEW, by_turns([NONE, ALL]), 2 + n % 3))):
                    with self.subTest(name, more=more, in_json=in_json):
                        self.assertEqual(self.confirmed(query(more), exchange, "query language injection", make), 0)

    def test_a_post_search_with_fewer_repeats(self):
        exchange = search_capture(BASE, pages.search(pages.plain), True, method="POST")
        got = self.confirmed(query(), exchange, "query language injection",
                             lambda n: steady(FEW, by_chance([ALL, NONE], n), 3))
        self.assertEqual(got, 0)

    def test_type_confusion(self):
        exchange = capture(BASE, pages.order_checked_after, "/api/orders/search", body={"orderId": "41"})
        code = capture(BASE, pages.report_by_code(False), "/api/orders/search", body={"accessCode": "K-7731"})
        granted = pages.report_by_code(False)(pages.Asked("GET", "/", [], '{"accessCode": "K-7731"}'))
        for name, shown, make in (
                ("chance", exchange, lambda n: steady(OWN, by_chance([OTHER, NO], n), 1)),
                ("turns", exchange, lambda n: steady(OWN, by_turns([NO, OTHER]), 1 + n % 3)),
                ("a check by chance", code, lambda n: steady(granted, by_chance([granted, NO], n), 1)),
                ("a check by turns", code, lambda n: steady(granted, by_turns([NO, NO, granted]), 1 + 3 * (n % 2)))):
            with self.subTest(name):
                self.assertEqual(self.confirmed(types, shown, "type_confusion", make), 0)

    def test_a_login_by_chance(self):
        right, wrong = (200, {"token": "t-" + "0" * 40, "user": "alice"}), (401, {"error": "wrong"})
        exchange = capture(BASE, login_page(), "/api/login", method="POST", body=LOGIN["body"], user="")
        for share in ([right, wrong], [right, right, wrong]):
            self.assertEqual(self.confirmed(types, exchange, "type_confusion", lambda n: login_by(by_chance(share, n)), login=LOGIN,
                                            captured=[capture(BASE, login_page(), "/api/me")]), 0)

    def test_repeated_parameters(self):
        page = pages.SAFE_REPEATED["every value checked"]
        exchange = capture(BASE, page, "/api/orders", query=[("id", "41")])
        for name, make in (("chance", lambda n: steady(OWN, by_chance([OTHER, NO, OWN], n), 1)),
                           ("turns", lambda n: steady(OWN, by_turns([NO, OTHER]), 1 + n % 5))):
            with self.subTest(name):
                self.assertEqual(self.confirmed(repeated, exchange, "repeated_parameter", make), 0)

    def every_time(self, check, exchange, cls, page):
        self.assertTrue(all(result.confirmed for result, _ in run_many(check, exchange, cls, [page] * 30)))

    def test_a_real_flaw_is_confirmed_every_time(self):
        for name, page in pages.SEARCHES.items():
            in_json = name.startswith(("elastic", "dynamo"))
            for method in ("GET", "POST"):
                with self.subTest(name, method=method):
                    self.every_time(query(), search_capture(BASE, page, in_json, method=method), "query language injection", page)
        page = pages.order_by_json
        self.every_time(types, capture(BASE, page, "/api/orders/search", body={"orderId": "41"}), "type_confusion", page)
        for name, page in pages.REPEATED.items():
            with self.subTest(name):
                self.every_time(repeated, capture(BASE, page, "/api/orders", query=[("id", "41")]), "repeated_parameter", page)


class OffTests(unittest.TestCase):
    def test_the_shipped_switches_are_off_and_register_nothing(self):
        from harness.validators.registry import ValidatorRegistry
        from harness.safety_gate import reset_default_gate
        self.addCleanup(reset_default_gate)
        registry = ValidatorRegistry(None)
        self.assertFalse({"type_confusion", "repeated_parameters", "query_injection"} & set(registry.validators))
        on = ValidatorRegistry({"validators": {"active_enabled": True, "query_injection": {"enabled": True}}})
        self.assertFalse(on.validators["query_injection"].more_languages)
        exchange = capture(BASE, pages.order_by_json, "/api/orders/search", body={"orderId": "41"})
        for cls in ("type_confusion", "repeated_parameter", "http parameter pollution"):
            found = Finding(vulnerability_class=cls, confidence=0.5, summary="s", evidence="e", suggested_test="t", basis="derived")
            self.assertEqual([v.name for v in on.for_finding(found, exchange) if v.name in ("type_confusion", "repeated_parameters")], [])


if __name__ == "__main__":
    unittest.main()
