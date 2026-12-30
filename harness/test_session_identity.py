"""validators.session_identity (P21), checks 1 and 2: a first step that signs in, and two sessions at once."""
import asyncio
import itertools
import random
import sqlite3
import unittest
from contextlib import closing
from typing import TYPE_CHECKING
from unittest import mock

from harness import engagement_terms, global_throttle, guardrails, store, store_writer
from harness.config_schema import resolve_operating_profile
from harness.models import HttpExchange
from harness.testing_fixtures.fake_run import make_run
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.session_app import SessionApp, capture, finding, run_leg
from harness.validators import random_order
from harness.validators.cookie_prefixes import broken_prefixes, exposed_to_siblings
from harness.validators.factory import SESSION_IDENTITY, ValidatorFactory, validator_class
from harness.validators.parallel_sessions_validator import ParallelSessionsValidator
from harness.validators.run_visitor import PlacedSender, decide, fair_order, reads_follow
from harness.validators.session_puzzling_validator import SessionPuzzlingValidator

setUpModule, tearDownModule = module_temp_store()


# A plain mixin at run time, so that no module collects it.
if TYPE_CHECKING:
    _Case = unittest.TestCase
else:
    _Case = object


def stored() -> str:
    """Everything the harness's store holds, as text."""
    store_writer.drain_deferred_writes()
    with closing(sqlite3.connect(store._DB_PATH)) as conn:
        tables = [r[0] for r in conn.execute("select name from sqlite_master where type='table'")]
        return "\n".join(str([bytes(c).decode("utf-8", "replace") if isinstance(c, bytes) else c for c in row])
                         for t in tables for row in conn.execute(f'select * from "{t}"'))


def seeded(seed: int):
    """The checks' secret order, drawn from a fixed seed."""
    rng = random.Random(seed)
    return mock.patch.object(random_order.secrets, "SystemRandom", lambda: rng)


class Base(_Case):
    def setUp(self):
        stats = global_throttle.throttle.stats()
        self.addCleanup(global_throttle.configure, stats["rate_per_second"] if stats["enabled"] else 0.0,
                        stats["burst"] if stats["enabled"] else None)
        global_throttle.configure(0)

    def assertNoSecret(self, app, result):
        text = repr(result) + stored()
        self.assertIn("127.0.0.1", text)
        for secret in (*app.passwords.values(), *(s for s in app.sessions if s.startswith("s3ss-"))):
            self.assertNotIn(secret, text)

    def assertConfirmed(self, result):
        self.assertEqual(result.status, "confirmed", result.summary)
        ids = [result.baseline_artifact_id, result.attack_artifact_id, *result.control_artifact_ids]
        self.assertTrue(all(ids) and len(set(ids)) == len(ids) >= 3, ids)


class PuzzlingTests(Base, unittest.TestCase):
    page = "/account"

    def held(self, app):
        return [capture(app, "/forgot", "POST", body="username=alice&csrf=old"), capture(app, self.page, user="alice", answer="alice")]

    def ask(self, *words, seed=7, **kw):
        app = SessionApp(*words, seed=seed)
        return run_leg(app, SessionPuzzlingValidator, self.held, **kw), app

    def test_a_step_that_signs_in_is_confirmed(self):
        result, app = self.ask("shared_variable")
        self.assertConfirmed(result)
        self.assertIn("CWE-841", result.summary)
        self.assertLessEqual(sum(m == "POST" for m, _ in app.log), SessionPuzzlingValidator.least_writes)
        self.assertNoSecret(app, result)

    def test_a_separate_variable_is_not(self):
        result, _ = self.ask()
        self.assertEqual(result.status, "not_confirmed")

    def test_a_page_that_repeats_the_typed_name_is_a_lead(self):
        self.page = "/welcome"
        result, _ = self.ask("greets_typed_name")
        self.assertEqual((result.status, "Lead" in result.summary), ("not_confirmed", True), result.summary)

    def test_a_page_that_everybody_is_shown_says_nothing(self):
        app = SessionApp()
        result = run_leg(app, SessionPuzzlingValidator, lambda a: [*self.held(a), capture(a, "/news", user="alice", answer="News")])
        self.assertIn("Nothing observed", result.summary)

    def test_a_page_that_answers_by_chance(self):
        for seed in range(25):
            self.assertFalse(self.ask("by_chance", seed=seed)[0].confirmed, seed)

    def test_a_sign_of_a_lockout_ends_it(self):
        result, app = self.ask("shared_variable", "locks_out")
        self.assertEqual(result.status, "inconclusive")
        self.assertEqual(app.log.count(("POST", "/forgot")), 1)

    def test_without_permission_nothing_is_sent(self):
        for gate in ({"active_enabled": False}, {"allow_mutating_replay": False}, {"mutating_ceiling_by_check": {}},
                     {"mutating_ceiling_by_check": {"session_puzzling": 14}}):
            result, app = self.ask("shared_variable", gate=gate)
            self.assertEqual((result.status, app.log), ("skipped", []), gate)

    def test_an_account_the_run_does_not_own(self):
        result, app = self.ask("shared_variable", logins=("bob",))
        self.assertEqual((result.status, app.log), ("skipped", []))


LUCK = ("chance", "send_2", "send_3", "request_2", "request_3")


class LuckTests(Base, unittest.TestCase):
    """An application that signs a session in at the step by luck, whatever name the step holds."""

    def test_by_chance_and_by_turns(self):
        held = PuzzlingTests.held
        for word in LUCK:
            confirmed = 0
            for seed in range(300):
                app = SessionApp(f"step_{word}", seed=seed)
                with seeded(seed):
                    confirmed += run_leg(app, SessionPuzzlingValidator, lambda a: held(PuzzlingTests(), a), in_process=True).confirmed
            self.assertEqual(confirmed, 0, word)

    def test_the_real_flaw_is_found_each_time(self):
        for seed in range(20):
            with seeded(seed):
                self.assertTrue(run_leg(SessionApp("shared_variable", seed=seed), SessionPuzzlingValidator,
                                        lambda a: PuzzlingTests.held(PuzzlingTests(), a), in_process=True).confirmed)


class DecideTests(unittest.TestCase):
    def test_the_order_never_strictly_alternates(self):
        with seeded(20261229):
            for order in (fair_order(2) for _ in range(2000)):
                self.assertTrue(any(a == b for a, b in zip(order, order[1:])), order)

    def test_one_turn_that_does_not_fit_ends_it(self):
        async def always(worked):
            return worked
        for attack, control, said in ((True, False, ""), (False, False, "attack"), (True, True, "control")):
            self.assertEqual(asyncio.run(decide(_Counting(), lambda a=attack: always(a), lambda c=control: always(c), 5)), said)

    def test_the_writes_of_a_side_stand_at_different_places(self):
        """Whatever else a turn sends, the residues by 2 and by 3 of each side's places cover every server."""
        for seed in range(200):
            rng, places = random.Random(seed), {True: [], False: []}
            sender = _Counting()

            async def turn(side, rng=rng, places=places, sender=sender):
                await sender.take_place()
                places[side].append((sender.sent + sender.reads) % 6)
                sender.sent += 1
                sender.reads += rng.randrange(4)
                return side
            with seeded(seed):
                self.assertEqual(asyncio.run(decide(sender, lambda: turn(True), lambda: turn(False), 5)), "")
            for side in places.values():
                self.assertEqual(len(set(side)), 5)
                self.assertEqual(({n % 2 for n in side}, {n % 3 for n in side}), ({0, 1}, {0, 1, 2}))


class _Counting(PlacedSender):
    """A sender that only counts."""
    def __init__(self):
        self.sent = self.reads = 0
        self.exchange = HttpExchange(url="http://127.0.0.1/", method="GET")

    async def request(self, request, session_ref=None, *, counted=True):
        self.reads += 1


class ClosingReadsTests(unittest.TestCase):
    """reads_follow on an application that never looks at the session: 600 cases with a fixed seed."""

    def cases(self, page, count=300):
        rng = random.Random(20261229)

        async def one():
            answers = page(rng)

            async def attack():
                return next(answers)

            async def control():
                return not next(answers)
            return await reads_follow([attack] * 3, [control] * 5)
        with mock.patch.object(random_order.secrets, "SystemRandom", lambda: rng):
            return sum(asyncio.run(one()) for _ in range(count))

    def test_by_chance_and_by_turns(self):
        self.assertEqual(self.cases(lambda rng: iter(lambda: rng.random() < 0.5, None)), 0)
        self.assertEqual(self.cases(lambda rng: itertools.cycle([True, False])), 0)

    def test_a_page_that_follows_the_session(self):
        async def yes():
            return True
        self.assertTrue(asyncio.run(reads_follow([yes] * 3, [yes] * 5)))


class PrefixTests(unittest.TestCase):
    def test_rules(self):
        good = ["__Host-sid=a; Path=/; Secure", "__Secure-sid=a; Secure; Domain=a.test", "sid=a"]
        self.assertEqual(broken_prefixes(good, "https"), [])
        for cookie, said in (("__Host-sid=v4lue; Path=/", "no Secure"), ("__host-sid=v4lue; Path=/app; Secure", "Path is not /"),
                             ("__Host-sid=v4lue; Path=/; Secure; Domain=a.test", "has a Domain"), ("__Secure-sid=v4lue", "no Secure")):
            found = broken_prefixes([cookie], "https")
            self.assertIn(said, found[0])
            self.assertNotIn("v4lue", found[0])
        self.assertIn("plain HTTP", broken_prefixes(good[:1], "http")[0])

    def test_a_sibling_is_a_lead(self):
        self.assertIn("blog.shop.test", exposed_to_siblings(["sid=v4lue"], "www.shop.test", ["blog.shop.test"]))
        for cookies, host, known in ((["__Host-sid=v"], "www.shop.test", ["blog.shop.test"]), (["sid=v"], "www.shop.test", ["www.shop.test"]),
                                     (["sid=v"], "a.co.uk", ["b.co.uk"]), (["theme=v"], "www.shop.test", ["blog.shop.test"]),
                                     (["sid=v"], "10.0.0.1", ["10.0.0.2"])):
            self.assertEqual(exposed_to_siblings(cookies, host, known), "")

    def test_the_switch_and_what_the_result_keeps(self):
        exchange = HttpExchange(url="http://127.0.0.1/", method="GET", response_status=200, response_headers={
            "Set-Cookie": "__Host-sid=v4lue-1234; Path=/; HttpOnly; SameSite=Lax"})
        for on in (False, True):
            run = make_run()
            check = ValidatorFactory({"validators": {"session_identity": {"cookie_prefixes": on}}}, allowed_hosts=["127.0.0.1"]
                                     ).build("crypto", run_context=run)
            result = asyncio.run(check.validate(finding("crypto"), exchange))
            self.assertEqual("Cookie Prefix" in result.summary, on)
            self.assertNotIn("v4lue", repr(result))


class SwitchTests(unittest.TestCase):
    def test_off_by_default_and_each_by_its_own_switch(self):
        shipped = ValidatorFactory(None)
        self.assertEqual([leg for leg in SESSION_IDENTITY if shipped.enabled(leg)], [])
        for leg, switch in SESSION_IDENTITY.items():
            one = ValidatorFactory({"validators": {"session_identity": {switch: True}}})
            self.assertEqual([x for x in SESSION_IDENTITY if one.enabled(x)], [leg])

    def test_passive_only_forces_them_off(self):
        config = {"validators": {"session_identity": dict.fromkeys(SESSION_IDENTITY.values(), True)}}
        section = resolve_operating_profile(config, "passive-only")["validators"]["session_identity"]
        self.assertEqual({section[v] for v in SESSION_IDENTITY.values()}, {False})

    def test_the_least_writes_are_those_the_guardrails_name(self):
        for leg in SESSION_IDENTITY:
            self.assertEqual(guardrails.CEILING_LEGS[leg], (validator_class(leg).least_writes, True), leg)
            self.assertLessEqual(validator_class(leg).least_writes, 20)


class ParallelTests(Base, unittest.TestCase):
    def held(self, app):
        return [capture(app, "/login", "POST", body="username=alice&password=x"), capture(app, "/account", user="alice", answer="alice")]

    def test_a_read_capture_needs_the_same_permission(self):
        for gate in ({"mutating_ceiling_by_check": {}}, {"mutating_ceiling_by_check": {"parallel_sessions": 1}}):
            app = SessionApp()
            result = run_leg(app, ParallelSessionsValidator, lambda a: self.held(a)[1:], gate=gate)
            self.assertEqual((result.status, app.log), ("skipped", []), gate)

    def ask(self, *words, rule=False):
        app = SessionApp(*words)
        terms = engagement_terms.EngagementTerms.from_mapping({"one_session_per_account": rule})
        with mock.patch.object(engagement_terms, "_DEFAULT", [terms]):
            return run_leg(app, ParallelSessionsValidator, self.held), app

    def test_two_sessions_are_an_observation(self):
        result, _ = self.ask()
        self.assertEqual(result.status, "not_confirmed")
        self.assertTrue(result.summary.startswith("OBSERVATION"))

    def test_where_one_session_is_the_rule_it_is_a_finding(self):
        result, app = self.ask(rule=True)
        self.assertConfirmed(result)
        self.assertEqual(app.log.count(("POST", "/login")), 2)
        self.assertNoSecret(app, result)

    def test_a_server_that_ends_the_first_session(self):
        self.assertFalse(self.ask("one_session", rule=True)[0].confirmed)

    def test_the_rule_must_be_true_or_false(self):
        with self.assertRaises(engagement_terms.TermsError):
            engagement_terms.EngagementTerms.from_mapping({"one_session_per_account": "yes"})


if __name__ == "__main__":
    unittest.main()
