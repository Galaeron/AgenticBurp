"""The race and client-trust checks through Orchestrator.analyze: a limit that holds is
no race, and a tampered amount is always below the captured one."""
from __future__ import annotations

import json
import threading
import time
import unittest
from urllib.parse import parse_qsl

from harness.test_access_shown_callers import _CallerCase
from harness.testing_fixtures.loopback_app import LoopbackApp

_JSON = {"Content-Type": "application/json"}


class RaceTests(_CallerCase, unittest.TestCase):
    def run_case(self, *, stock, atomic, extra=None, fast=0):
        """POST /api/items/42/reserve takes one of `stock`; `atomic` checks and takes under
        a lock. The object is readable, with `extra` fields. Returns (response, app state)."""
        state = {"stock": stock, "taken": 0}
        lock = threading.Lock()

        def reserve():
            if state["stock"] <= 0:
                return 409, _JSON, '{"error": "sold out"}'
            if not atomic:
                time.sleep(0.3)
            state["stock"] -= 1
            state["taken"] += 1
            return 200, _JSON, '{"reserved": true}'

        def handler(method, path, headers, body):
            if method == "POST" and path == "/api/items/42/reserve":
                if atomic:
                    with lock:
                        return reserve()
                return reserve()
            if path == "/api/items/42":
                return 200, _JSON, json.dumps({"id": 42, "stock": state["stock"], **(extra or {})})
            return 404, _JSON, "{}"
        app = LoopbackApp(handler)
        app.__enter__()
        self.addCleanup(app.__exit__)
        # The capture itself takes one.
        state["stock"] += 1
        resp = self.analyze(app, "/api/items/42/reserve", "race_condition", keep=("race_condition",),
                            method="POST", body='{"note": "x"}',
                            settings={"allow_mutating_replay": True, "max_burst_size": 12})
        return resp, state

    def test_a_stock_that_holds_under_the_burst_is_no_race(self):
        resp, state = self.run_case(stock=5, atomic=True)
        self.assertEqual(state["stock"], 0)
        said = self.assert_not_confirmed(resp, "race_condition_validator")
        self.assertTrue(said[0][2].startswith("Lead, not confirmed"), said)

    def test_a_stock_driven_below_zero_confirms(self):
        resp, state = self.run_case(stock=1, atomic=False)
        self.assertLess(state["stock"], 0)
        self.assert_confirmed(resp, "race_condition_validator")

    def test_visible_bounds(self):
        from harness.validators.race_readback import _beyond_bound
        self.assertIn("max_uses", _beyond_bound({"uses": 0, "max_uses": 1}, {"uses": 7, "max_uses": 1}, "uses"))
        self.assertIn("below zero", _beyond_bound({"stock": 1}, {"stock": -3}, "stock"))
        for before, after in (({"uses": 0, "max_uses": 7}, {"uses": 7, "max_uses": 7}),
                              ({"uses": 0, "total": 1}, {"uses": 7, "total": 1}),
                              ({"stock": 5}, {"stock": 0})):
            self.assertEqual(_beyond_bound(before, after, next(iter(before))), "")


class ClientTrustTests(_CallerCase, unittest.TestCase):
    def run_case(self, body, *, trusts=True, page=lambda cents: f"Total ${cents // 100}.{cents % 100:02d}"):
        posts, state = [], {"cents": 52000}

        def handler(method, path, headers, sent):
            if method == "POST":
                fields = dict(parse_qsl(sent)) if "=" in sent else json.loads(sent)
                amount = int(next(v for k, v in fields.items() if k in ("price", "amount", "value", "total")))
                posts.append(amount)
                if trusts:
                    state["cents"] = amount
                return 200, {}, "added"
            return 200, {}, page(state["cents"]) if path == "/cart" else "nothing"
        app = LoopbackApp(handler)
        app.__enter__()
        self.addCleanup(app.__exit__)
        resp = self.analyze(app, "/cart/add", "business_logic", keep=("client_trust",), method="POST", body=body,
                            settings={"allow_mutating_replay": True})
        return resp, posts[1:]

    def test_a_trusted_price_confirms_with_a_smaller_amount(self):
        for price in (500, 1999, 133700):
            with self.subTest(price=price):
                resp, posts = self.run_case(json.dumps({"item": 1, "price": price}))
                self.assertTrue(posts)
                self.assertTrue(all(0 < p < price for p in posts), posts)
                self.assert_confirmed(resp, "client_trust")
                evidence = " ".join(v.evidence for v in resp.validation_reports)
                self.assertNotIn("No checkout", evidence)
                self.assertIn("One such write was sent to POST /cart/add", evidence)

    def test_a_sum_the_user_chooses_is_not_tampered_with(self):
        for key in ("amount", "value"):
            with self.subTest(key=key):
                resp, posts = self.run_case(json.dumps({"to": "bob", key: 500}))
                self.assert_not_confirmed(resp, "client_trust")
                self.assertEqual(posts, [])

    def test_a_price_that_is_named_but_not_accepted_does_not_confirm(self):
        def money(cents):
            return f"${cents // 100}.{cents % 100:02d}"
        pages = {"a refusal": (lambda c: f"<p>We cannot sell this for {money(c)}.</p>", "not_confirmed"),
                 "an unchanged total": (lambda c: f"<p>Sie boten {money(c)}</p><p>Summe {money(1999)}</p>",
                                        "inconclusive"),
                 "an echo of a new kind": (lambda c: f"<p>Preis {money(c)} stimmt nicht</p>", "inconclusive")}
        for label, (page, status) in pages.items():
            with self.subTest(label):
                def handler(method, path, headers, sent, _page=page):
                    cents = int(json.loads(sent)["price"]) if method == "POST" else 1999
                    return 200, {}, _page(cents) if cents != 1999 else "<p>Warenkorb</p>"
                app = LoopbackApp(handler)
                app.__enter__()
                self.addCleanup(app.__exit__)
                resp = self.analyze(app, "/cart/add", "business_logic", keep=("client_trust",), method="POST",
                                    body='{"price": 1999}', settings={"allow_mutating_replay": True})
                said = self.assert_not_confirmed(resp, "client_trust")
                self.assertEqual({s[0] for s in said}, {status}, said)
                manual = [v.manual_verification for v in resp.validation_reports if v.validator == "client_trust"]
                self.assertEqual(all(manual), status == "inconclusive")

    def test_a_smaller_amount_beside_the_captured_one(self):
        """A later page that shows both amounts: the one it names as due decides."""
        cases = {
            ("list price kept, the client's price is due", "confirmed"):
                lambda new: f"<p>List price $19.99</p><p>You pay: <b>{new}</b></p>",
            ("a line price beside the smaller total", "confirmed"):
                lambda new: f"<td>Lamp $19.99</td><td>Order total</td><td>{new}</td>",
            ("JSON total", "confirmed"): lambda new: f'{{"list": "$19.99", "amount_due": "{new}"}}',
            ("a line total below the captured order total", "inconclusive"):
                lambda new: f"<p>Line total: {new}</p><p>Order total: $19.99</p>",
            ("a subtotal below the captured total", "inconclusive"):
                lambda new: f"<p>Subtotal {new}</p><p>Total $19.99</p>",
            ("both are named as payable", "inconclusive"):
                lambda new: f"<p>Total: $19.99</p><p>You pay {new}</p>",
            ("the page as a whole refuses", "not_confirmed"): lambda new: f"<h1>Not allowed</h1><p>{new}</p>",
            ("the offer is noted, the total stands", "inconclusive"):
                lambda new: f"<p>Your offer: {new}</p><p>Cart total: $19.99</p>",
            ("savings are no total", "inconclusive"):
                lambda new: f"<p>Total savings: {new}</p><p>You pay: $19.99</p>",
            ("neither is named", "inconclusive"): lambda new: f"<p>Lamp $19.99 {new}</p>",
            ("a refusal beside a total", "not_confirmed"):
                lambda new: f"<p>Invalid price {new}</p><p>Cart total: $19.99</p>",
        }
        for (label, status), page in cases.items():
            with self.subTest(label):
                state = {"cents": 1999}

                def handler(method, path, headers, sent, _state=state, _page=page):
                    if method == "POST":
                        _state["cents"] = int(json.loads(sent)["price"])
                        return 200, {}, "added"
                    if path != "/cart" or _state["cents"] == 1999:
                        return 200, {}, "<p>Cart total: $19.99</p>"
                    return 200, {}, _page(f"${_state['cents'] // 100}.{_state['cents'] % 100:02d}")
                app = LoopbackApp(handler)
                app.__enter__()
                self.addCleanup(app.__exit__)
                resp = self.analyze(app, "/cart/add", "business_logic", keep=("client_trust",), method="POST",
                                    body='{"price": 1999}', settings={"allow_mutating_replay": True})
                _leg, _finding, said = self.outcome(resp, "client_trust")
                self.assertEqual({s[0] for s in said}, {status}, said)

    def test_a_total_only_in_the_answer_to_the_write_is_unclear(self):
        def handler(method, path, headers, sent):
            cents = int(json.loads(sent)["price"]) if method == "POST" else 1999
            if cents == 1999:
                return 200, {}, "<p>Welcome</p>"
            return 200, {}, f"<p>Total ${cents // 100}.{cents % 100:02d}</p>"
        app = LoopbackApp(handler)
        app.__enter__()
        self.addCleanup(app.__exit__)
        resp = self.analyze(app, "/cart/add", "business_logic", keep=("client_trust",), method="POST",
                            body='{"price": 1999}', settings={"allow_mutating_replay": True})
        said = self.assert_not_confirmed(resp, "client_trust")
        self.assertEqual({s[0] for s in said}, {"inconclusive"}, said)

    def test_a_server_priced_cart_does_not_confirm(self):
        resp, _posts = self.run_case('{"item": 1, "price": 500}', trusts=False)
        self.assert_not_confirmed(resp, "client_trust")

    def test_a_page_that_lists_every_smaller_amount_does_not_confirm(self):
        prices = " ".join(f"${c // 100}.{c % 100:02d}" for c in range(1, 500))
        resp, _posts = self.run_case('{"item": 1, "price": 500}', trusts=False, page=lambda cents: prices)
        self.assert_not_confirmed(resp, "client_trust")


if __name__ == "__main__":
    unittest.main()
