"""A page that answers by chance or by turns is not a NoSQL injection.

The parts of the nosql check that confirm are driven against made-up answers, many times:
a proof that rests on two repeats in a fixed order was passed by a page that answers
200 or 400 at random about once in twenty runs.
"""
import asyncio
import json
import random
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import unquote

from harness.models import Finding, HttpExchange
from harness.validators import nosql_validator as nv

RUNS = 400


def _answer(status, body=""):
    return SimpleNamespace(status=status, body=body, artifact_id="a", ok=True, executed=True)


class _Leg(nv.NosqlValidator):
    """The check with `page(url, body)` in place of the target."""

    def __init__(self, page):
        super().__init__(allowed_hosts=["t.test"])
        self.page, self.sent = page, 0

    async def _nosql_send_raw(self, op, url, body, restore_ref=""):
        self.sent += 1
        return self.page(unquote(url), body)

    def _affordable(self, op):
        return True


def _run(page, method="GET", path="/offers?sort=name", body=""):
    """(the result or None, requests sent) of one input."""
    leg = _Leg(page)
    exchange = HttpExchange(url="http://t.test" + path, method=method, request_body=body,
                            request_headers={"Content-Type": "application/json"} if body else {})
    finding = Finding(vulnerability_class="nosql", confidence=0.5, severity="high", summary="s", evidence="e",
                      suggested_test="t", basis="derived", finding_id="f")
    op = nv._NosqlProbe(finding, exchange, method, None, {}, "harness-nosql-x")

    async def go():
        if method != "GET":
            return await leg._write_param(op, nv.BODY, "id", [])
        if "?" in path:
            return await leg._nosql_param(op, nv.QUERY, "sort", 1, [])
        return await leg._path_differential(exchange, 2, lambda url, b: leg._nosql_send_raw(op, url, b))
    with patch.object(nv.run_changes, "mark_restore"):
        out = asyncio.run(go())
    return (out if isinstance(out, nv.ValidationResult) else None), leg.sent


def _by_chance(rng):
    return lambda url, body: _answer(rng.choice([200, 200, 200, 400]), "x" * 40)


def _by_turns():
    turn = iter(range(10_000))
    return lambda url, body: _answer(200, "x" * (40 if next(turn) % 2 else 400))


def _lists_by_chance(rng):
    return lambda url, body: _answer(200, json.dumps(list(range(rng.choice([0, 3])))))


SHAPES = {"query": {}, "path": {"path": "/shops/s1001"},
          "write": {"method": "PUT", "path": "/notes", "body": '{"id": "n-1"}'}}


class RandomPageTests(unittest.TestCase):
    def test_a_page_that_answers_by_chance_is_never_confirmed(self):
        rng = random.Random(3)
        for name, shape in SHAPES.items():
            for page in (_by_chance, _lists_by_chance):
                with self.subTest(shape=name, page=page.__name__):
                    confirmed = sum(_run(page(rng), **shape)[0] is not None for _ in range(RUNS))
                    # A write is held to ten sends: about 1 in 1,000 for two answers that are equally likely.
                    self.assertLessEqual(confirmed, 5 if name == "write" else 0)

    def test_a_page_that_answers_by_turns_is_never_confirmed(self):
        for name in ("query", "path"):
            with self.subTest(shape=name):
                self.assertEqual(sum(_run(_by_turns(), **SHAPES[name])[0] is not None for _ in range(RUNS)), 0)

    def test_the_proof_order_is_not_the_same_twice(self):
        orders = {tuple(nv._random_order(8)) for _ in range(20)}
        self.assertGreater(len(orders), 15)
        self.assertTrue(all(sum(o) == 8 and len(o) == 16 for o in orders))


class RealFlawTests(unittest.TestCase):
    def test_a_query_that_evaluates_operators_is_confirmed_every_time(self):
        def page(url, body):
            return _answer(200, json.dumps([1, 2, 3] if "[$ne]" in url else []))
        for _ in range(50):
            result, sent = _run(page)
            self.assertIsNotNone(result)
            self.assertEqual(sent, 5 + 2 * nv._READ_REPEATS)

    def test_a_filter_built_from_the_path_is_confirmed_every_time(self):
        def page(url, body):
            tail = url.rsplit("/", 1)[1]
            if "|| '1'=='1" in tail:
                return _answer(200, json.dumps([1, 2, 3]))
            own = tail == "s1001" or "|| '1'=='2" in tail or "&& '1'=='1" in tail
            return _answer(200, json.dumps([1] if own else []))
        for _ in range(50):
            self.assertIsNotNone(_run(page, **SHAPES["path"])[0])

    def test_a_write_that_evaluates_operators_is_confirmed_within_ten_sends(self):
        def page(url, body):
            value = json.loads(body)["id"]
            return _answer(500 if isinstance(value, dict) and nv._UNKNOWN_OPERATOR in value else 200, "{}")
        for _ in range(50):
            result, sent = _run(page, **SHAPES["write"])
            self.assertIsNotNone(result)
            self.assertEqual(sent, nv._SENDS_PER_VERDICT)

    def test_a_safe_write_costs_four_sends(self):
        for _ in range(50):
            result, sent = _run(lambda url, body: _answer(200, "{}"), **SHAPES["write"])
            self.assertIsNone(result)
            self.assertLessEqual(sent, 4)


if __name__ == "__main__":
    unittest.main()
