"""A page that answers by chance or by turns is no injection and no unverified token.

The parts of the nosql, inband_injection and jwt_forge checks that confirm are driven against made-up
answers, many times: a proof that rests on a few repeats in a fixed order was passed by a
page that answers 200 or 400 at random about once in twenty runs.
"""
import asyncio
import json
import random
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import unquote

from harness.models import Finding, HttpExchange
from harness.validators import inband_injection_validator as iv
from harness.validators import jwt_forge_validator as jv
from harness.validators import jwt_key_sources as ks
from harness.validators import nosql_validator as nv
from harness.validators import random_order

RUNS = 400


class _RepeatableOrder(unittest.TestCase):
    """The secret order of the proofs comes from a fixed seed, so a test gives one answer however often it
    runs: a page that answers by turns passes one try in 12,870 by design, which failed the suite now and then."""

    def setUp(self):
        rng = random.Random(20261228)
        order = patch.object(random_order, "secrets", SimpleNamespace(SystemRandom=lambda: rng))
        order.start()
        self.addCleanup(order.stop)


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


class RandomPageTests(_RepeatableOrder):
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


class ProofOrderTests(unittest.TestCase):
    def test_the_proof_order_is_not_the_same_twice(self):
        orders = {tuple(nv.random_order(8)) for _ in range(20)}
        self.assertGreater(len(orders), 15)
        self.assertTrue(all(sum(o) == 8 and len(o) == 16 for o in orders))


class RealFlawTests(unittest.TestCase):
    def test_a_query_that_evaluates_operators_is_confirmed_every_time(self):
        def page(url, body):
            return _answer(200, json.dumps([1, 2, 3] if "[$ne]" in url else []))
        for _ in range(50):
            result, sent = _run(page)
            self.assertIsNotNone(result)
            self.assertEqual(sent, 5 + 2 * nv.READ_REPEATS)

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


def _inband(page, language, *, read_only=True):
    """(proof or None, whether every probe answered, requests sent) of one input with the value 7."""
    leg, sent = iv.InbandInjectionValidator(allowed_hosts=["t.test"]), []

    async def probe(payload):
        sent.append(payload)
        return page(payload)
    base = _answer(200, "one")

    def sign(out, payload, value):
        return out.status, out.body

    async def go():
        proof, complete = await leg._syntax_error(probe, language, "7", base, read_only)
        if proof is None:
            proof, answered = await leg._boolean(probe, sign, sign(base, "", ""), language, "7", read_only)
            complete = complete and answered
        return proof, complete
    return *asyncio.run(go()), len(sent)


class RandomPageInbandTests(_RepeatableOrder):
    def confirmed(self, page, **kw):
        return {lang: sum(_inband(page, lang, **kw)[0] is not None for _ in range(RUNS)) for lang in iv._CLASS}

    def test_a_page_of_two_answers_by_chance_is_never_confirmed(self):
        rng = random.Random(5)
        for shown in (["one", "two"], ["one", "one", "one", "two"]):
            with self.subTest(shown):
                def page(payload, shown=shown):
                    return _answer(200, rng.choice(shown))
                self.assertEqual(self.confirmed(page), dict.fromkeys(iv._CLASS, 0))
                # A write stays within twelve sends a verdict: about 1 in 1,000 for each condition.
                self.assertLessEqual(max(self.confirmed(page, read_only=False).values()), 12)

    def test_a_page_that_shows_a_database_error_by_chance_is_never_confirmed(self):
        rng = random.Random(6)
        error = {iv.SQL: "you have an error in your sql syntax", iv.LDAP: "bad search filter", iv.XPATH: "XPathEvalError"}
        for lang, text in error.items():
            with self.subTest(lang):
                def page(payload, text=text):
                    return _answer(200, rng.choice(["one", text]))
                self.assertEqual(sum(_inband(page, lang)[0] is not None for _ in range(RUNS)), 0)

    def test_an_error_or_a_condition_that_follows_the_value_is_confirmed_every_time(self):
        def broken(payload):
            return _answer(200, "you have an error in your sql syntax" if payload == "7'" else "one")

        def condition(payload):
            return _answer(200, "none" if payload in ("7 AND 1=2", "7 AND 9 BETWEEN 4 AND 6") else "one")
        for _ in range(50):
            self.assertIsNotNone(_inband(broken, iv.SQL)[0])
            for read_only, most in ((True, 2 + 4 + 2 * iv.READ_REPEATS), (False, iv._SENDS_PER_VERDICT)):
                proof, _complete, sent = _inband(condition, iv.SQL, read_only=read_only)
                self.assertIsNotNone(proof)
                self.assertLessEqual(sent, most)

    def test_an_input_that_stops_answering_during_the_proof_is_not_called_tested(self):
        for last in (3, 9):
            count = iter(range(100))

            def page(payload, count=count, last=last):
                if next(count) > last:
                    return None
                return _answer(200, "you have an error in your sql syntax" if payload == "7'" else "one")
            with self.subTest(last):
                self.assertEqual(_inband(page, iv.SQL)[:2], (None, False))


_CLAIMS = {"sub": "ann", "plan": "basic"}
_KEY = b"a key no list holds 5e1c"
_PAGE = (200, '{"shop": "open", "offers": ["rug", "chair", "table"], "town": "Springfield"}')
_DENIED = (401, '{"error": "invalid token"}')


class _JwtLeg(jv.JwtForgeValidator):
    """The check with `page(token)` in place of the target."""

    def __init__(self, page, key_sources=None):
        run = SimpleNamespace(observations=None, experiment_context=None, key_source_tokens={})
        super().__init__(allowed_hosts=["t.test"], run_context=run, key_sources=key_sources)
        self.page = page

    async def _probe(self, url, headers):
        return self.page(headers.get("Authorization", "").removeprefix("Bearer "))


def _jwt(page, key_sources=None):
    token = jv.jwt_weak_secret.sign({"alg": "HS256", "typ": "JWT"}, _CLAIMS, _KEY)
    exchange = HttpExchange(url="http://t.test/me", method="GET", request_body="",
                            request_headers={"Authorization": f"Bearer {token}"})
    finding = Finding(vulnerability_class="jwt", confidence=0.5, severity="high", summary="s", evidence="e",
                      suggested_test="t", basis="derived", finding_id="f")
    return asyncio.run(_JwtLeg(page, key_sources).validate(finding, exchange)), token


class RandomPageTokenTests(_RepeatableOrder):
    def setUp(self):
        super().setUp()
        artifacts = patch.object(jv.ValidationResult, "with_artifacts", lambda self, **kw: self)
        artifacts.start()
        self.addCleanup(artifacts.stop)

    def test_a_page_that_refuses_by_chance_is_never_confirmed(self):
        for name, sources in (("off", None), ("key sources", ks.KeySources(oob_callbacks_enabled=False))):
            for share in (0.5, 0.75, 0.9):
                with self.subTest(sources=name, share=share):
                    rng, seen = random.Random(11), set()
                    for _ in range(RUNS // 4):
                        seen.add(_jwt(lambda token: _PAGE if rng.random() < share else _DENIED, sources)[0].status)
                    self.assertNotIn("confirmed", seen)
                    self.assertIn("inconclusive", seen)     # it came as far as the closing repeats

    def test_an_unchecked_signature_is_confirmed_every_time(self):
        for _ in range(20):
            self.assertEqual(_jwt(lambda token: _PAGE if token else _DENIED)[0].status, "confirmed")

    def test_an_accepted_forgery_is_confirmed_every_time(self):
        def page(token):    # alg:none passes, a wrong signature does not
            real = jv.jwt_weak_secret.sign({"alg": "HS256", "typ": "JWT"}, _CLAIMS, _KEY)
            return _PAGE if token and (token.endswith(".") or token == real) else _DENIED
        for _ in range(20):
            result, _token = _jwt(page)
            self.assertEqual(result.status, "confirmed", result.summary)
            self.assertIn("alg:none", result.summary)


if __name__ == "__main__":
    unittest.main()
