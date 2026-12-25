"""An expired second session is refused everywhere: its refusal must not read as access
control. Cross-identity reads and writes through the real dispatcher."""
from __future__ import annotations

import itertools
import json
import unittest

from harness.testing_fixtures.dispatch import DispatchCase

_JSON = {"Content-Type": "application/json"}
_ALICE, _BOB = {"Authorization": "Bearer alice"}, {"Authorization": "Bearer bob"}
_ORDER = json.dumps({"id": 7, "owner": "alice", "address": "12 Orchard Lane"})
_NO = '{"error": "forbidden"}'


class SessionRefusalTests(DispatchCase, unittest.TestCase):
    def shop(self, *, order, profile=None, anonymous=(403, _JSON, _NO)):
        """/orders/7 is alice's; `order()` is bob's answer to it, `profile(who)` the answer to
        /me for "bob" or "" (by default bob's own page, which others are refused)."""
        def handler(method, path, headers, body):
            who = headers.get("authorization", "").removeprefix("Bearer ")
            if path == "/me":
                if profile is not None:
                    return profile(who)
                return (200, _JSON, '{"name": "Robert Miller", "plan": "gold"}') if who == "bob" else anonymous
            if path != "/orders/7":
                return 404, _JSON, '{"error": "no such page"}'
            if who == "alice":
                return 200, _JSON, _ORDER
            return order() if who == "bob" else anonymous
        self.start(handler)

    def check(self, *, probe="", own_capture=False, method="GET", body="", settings=None):
        order = self.capture("/orders/7", headers=_ALICE)
        own = self.capture("/me", headers=_BOB) if own_capture else None
        exchange = order.model_copy(update={"method": method, "request_body": body})
        origin = self.app.base

        def sessions(run):
            for name, headers in (("alice", _ALICE), ("bob", _BOB), ("anonymous", {})):
                run.sessions.register(f"identity:{name}" if headers else name, name, dict(headers),
                                      allowed_origins=[origin], role="user", name=name)
            if probe:
                run.sessions.set_login("identity:bob", {"session_probe": probe}, origin)
            run.experiment_context = {"captured": [e for e in (order, own) if e is not None]}
        (report,) = self.dispatch(exchange, "idor", ["cross_identity"], sessions=sessions,
                                  settings={"cross_identity": {"enabled": True}, **(settings or {})})
        self.report, self.asked = report, [(p, h.get("authorization", "")) for (_m, p, _b), h in
                                           zip(self.app.sent, self.app.headers_sent, strict=True)]
        return report.status, report.control_outcome

    HELD, OPEN = ("not_confirmed", "control_held"), ("inconclusive", "inconclusive")

    def test_an_expired_session_is_no_held_control(self):
        self.shop(order=lambda: (401, _JSON, '{"error": "token expired"}'),
                  profile=lambda who: (401, _JSON, '{"error": "token expired"}'))
        for how in ({}, {"probe": "/me"}):
            with self.subTest(how):
                self.assertEqual(self.check(**how), self.OPEN, self.report.summary)
                self.assertIn("session probe", self.report.manual_verification)

    def test_a_known_account_that_is_refused_is(self):
        self.shop(order=lambda: (403, _JSON, _NO), anonymous=(401, _JSON, '{"error": "login required"}'))
        self.assertEqual(self.check(), self.HELD)
        self.assertEqual(len(self.asked), 2)

    def test_equal_refusals_with_a_session_that_works_are_held(self):
        for how in ({"probe": "/me"}, {"own_capture": True}):
            with self.subTest(how):
                self.shop(order=lambda: (403, _JSON, _NO))
                self.assertEqual(self.check(**how), self.HELD, self.report.summary + self.report.evidence)
                self.assertEqual(self.asked[2:], [("/me", "Bearer bob"), ("/me", "")])
                self.assertEqual(self.run_context.budget.used, 4)

    def test_a_page_that_is_the_same_without_the_identity_proves_nothing(self):
        numbers = itertools.count(100)
        for name, page in {"public": lambda who: (200, _JSON, '{"name": "Robert Miller"}'),
                           "with a counter": lambda who: (200, {}, f"Welcome to the shop, visit no{next(numbers)}x"),
                           "ended": lambda who: ((200, {}, "<h1>Welcome back</h1> Your session has expired")
                                                 if who else (403, _JSON, _NO)),
                           "login form": lambda who: (200, {}, "<h1>Sign in</h1><input name=user>")}.items():
            for how in ({"probe": "/me"}, {"own_capture": True}):
                with self.subTest(name, **how):
                    self.shop(order=lambda: (403, _JSON, _NO), profile=page)
                    self.assertEqual(self.check(**how), self.OPEN, self.report.evidence)

    def test_a_control_read_that_is_throttled_or_sent_to_the_login_proves_nothing(self):
        for answer in ((429, {}, "slow down"), (302, {"Location": "/login"}, ""), (503, {}, "")):
            with self.subTest(answer[0]):
                seen = itertools.count()
                self.shop(order=lambda: (403, _JSON, _NO), profile=lambda who, a=answer, n=seen: (
                    a if next(n) else (200, _JSON, '{"name": "Robert Miller"}')) if who == "bob" else (403, _JSON, _NO))
                self.assertEqual(self.check(own_capture=True), self.OPEN, self.report.summary)

    def test_a_clock_an_id_or_the_echoed_name_does_not_tell_refusals_apart(self):
        for said in (lambda n: f'{{"error": "forbidden", "time": "12:00:{n}"}}', lambda n: f'{{"error": "forbidden", "id": "ref-{chr(97 + n % 26) * 5}"}}',
                     lambda n: '{"error": "forbidden", "user": "bob"}'):
            numbers = itertools.count(10)
            self.shop(order=lambda s=said, n=numbers: (403, _JSON, s(next(n))))
            self.assertEqual(self.check(), self.OPEN)

    def test_a_refusal_with_words_of_its_own_is_held(self):
        self.shop(order=lambda: (403, _JSON, '{"error": "this order belongs to another customer"}'))
        self.assertEqual(self.check(), self.HELD)

    def test_a_refused_write_needs_the_same_proof(self):
        for words, how, wanted in (("Forbidden", {}, self.OPEN), ("Forbidden", {"probe": "/me"}, self.HELD),
                                   ("Forbidden", {"own_capture": True}, self.HELD),
                                   ("this order belongs to another customer", {}, self.HELD),
                                   ("not yours", {}, self.HELD),
                                   ("this order doesn't belong to you", {}, self.HELD),
                                   ("you do not have permission", {}, self.OPEN),
                                   ("this is not allowed for your request", {}, self.OPEN)):
            with self.subTest(words, **how):
                self.shop(order=lambda w=words: (403, _JSON, json.dumps({"error": w})))
                got = self.check(**how, method="PATCH", body='{"address": "1 New Road"}',
                                 settings={"mutating_ceiling_by_check": {"cross_identity": 2}})
                self.assertEqual(got, wanted, self.report.summary + self.report.evidence)
                # The owner's reads that show the object unchanged come before the control read.
                last_owner = max(i for i, (_p, who) in enumerate(self.asked) if who == "Bearer alice")
                self.assertTrue(all(i > last_owner for i, (p, _w) in enumerate(self.asked) if p == "/me"))
                self.assertNotIn("", [who for (m, p, _b), (_p, who) in zip(self.app.sent, self.asked, strict=True)
                                      if m == "PATCH"])

    def test_a_real_crossing_is_still_found(self):
        self.shop(order=lambda: (200, _JSON, _ORDER))
        self.assertIn(self.check()[0], ("supported", "confirmed"))


if __name__ == "__main__":
    unittest.main()
