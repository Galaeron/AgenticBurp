"""The whole password-reset flow against an application on 127.0.0.1 that mails its tokens to the run's receiver."""
import asyncio
import itertools
import json
import logging
import unittest
from unittest import mock

from harness import evidence
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.testing_fixtures.reset_runs import context, raw, run_flow
from harness.testing_fixtures.reset_server import CASE_WORDS, PASSWORDS, World, smtp_to
from harness.validators.reset_flow import HOST_HEADERS, LEG, NO_TOKEN, OUTLIVES, POISON, REUSE, SWAP, Settings
from harness.validators.reset_flow_validator import CWES
from harness.validators.reset_known import code_in, made_up, stated_expiry, token_link

setUpModule, tearDownModule = module_temp_store()


class FlawTests(unittest.TestCase):
    def test_each_flaw_is_found_and_only_in_its_class(self):
        for case, words in CASE_WORDS.items():
            with self.subTest(case=case):
                results, world, _ = run_flow(words)
                self.assertEqual([c for c, r in results.items() if r.status == "confirmed"], [case])
                found = results[case]
                self.assertEqual(raw(found)["cwe"], CWES[case])
                self.assertTrue(found.attack_artifact_id and found.baseline_artifact_id and all(found.control_artifact_ids))
                self.assertEqual(world.passwords, PASSWORDS)       # put back
                self.assertTrue(raw(found)["password_restored"])

    def test_a_sound_application(self):
        results, world, _ = run_flow("")
        self.assertEqual({r.status for r in results.values()}, {"not_confirmed"})
        self.assertEqual(world.passwords, PASSWORDS)
        self.assertIn("ended by the newer one", raw(results[OUTLIVES])["older_token"])
        self.assertIn("1800 s; not tested", raw(results[REUSE])["expiry"])

    def test_every_host_header_is_told_by_name(self):
        for header in HOST_HEADERS[1:]:
            with self.subTest(header=header):
                results, _, _ = run_flow(f"host:{header}", [POISON])
                self.assertEqual(results[POISON].status, "confirmed", results[POISON].summary)
                self.assertEqual(raw(results[POISON])["headers"][header], "in the link")

    def test_an_empty_and_a_made_up_token(self):
        for word in ("empty_token", "any_token"):
            results, world, _ = run_flow(word, [NO_TOKEN, REUSE, SWAP])
            self.assertEqual(results[NO_TOKEN].status, "confirmed")
            self.assertEqual(world.passwords, PASSWORDS)
        # A made-up token works too: nothing can be said about a used one or another account's.
        self.assertNotIn("confirmed", {results[REUSE].status, results[SWAP].status})

    def test_a_token_in_the_path(self):
        for case in CASE_WORDS:
            words = {NO_TOKEN: "any_token"}.get(case, CASE_WORDS[case])
            results, world, _ = run_flow(f"token_in_path {words}", [case])
            self.assertEqual(results[case].status, "confirmed", results[case].summary)
            self.assertEqual(world.passwords, PASSWORDS)

    def test_an_older_token_is_an_observation(self):
        results, _, _ = run_flow("older_valid", [OUTLIVES])
        self.assertEqual(results[OUTLIVES].status, "not_confirmed")
        self.assertIn("an observation", raw(results[OUTLIVES])["older_token"])


class LookAlikeTests(unittest.TestCase):
    def quiet(self, words, cases=(POISON, REUSE, SWAP, NO_TOKEN, OUTLIVES), **kw):
        results, world, run = run_flow(words, cases, **kw)
        self.assertNotIn("confirmed", {r.status for r in results.values()}, words)
        self.assertEqual(world.passwords, PASSWORDS, words)
        return results, world

    def test_habits_that_look_like_flaws(self):
        for words in ("host_in_text", "host_in_image", "tracker", "says_ok", "same_token", "both_logins"):
            with self.subTest(words=words):
                results, _ = self.quiet(words)
                if words == "host_in_image":
                    self.assertTrue(raw(results[POISON]).get("lead"))
                if words == "tracker":
                    self.assertEqual(results[POISON].status, "inconclusive")

    def test_what_cannot_be_decided_says_so(self):
        for words, says in (("keeps_old_password", "does not log in"), ("no_mail", "no mail"), ("mail_other", "no mail"),
                            ("too_many", "asked too often")):
            with self.subTest(words=words):
                results, _ = self.quiet(words, [REUSE], sink={"wait_seconds": 0.3})
                self.assertEqual(results[REUSE].status, "inconclusive")
                self.assertIn(says, results[REUSE].summary)
        results, _ = self.quiet("change_does_nothing", [OUTLIVES])
        self.assertEqual(results[OUTLIVES].status, "inconclusive")

    def test_a_login_that_lets_anybody_in(self):
        for words in ("any_login", "guest_login"):
            with self.subTest(words=words):
                results, _, _ = run_flow(words, [REUSE, NO_TOKEN, SWAP, OUTLIVES])
                self.assertNotIn("confirmed", {r.status for r in results.values()})

    def test_a_guests_session_is_no_login(self):
        """Only a password that a refused request carried gets a guest's session: nothing but the owner tells. With
        "says_ok" the refusal reads like a success, so the login is tried."""
        for words in ("guest_for_tried", "guest_for_tried says_ok"):
            with self.subTest(words=words):
                results, _ = self.quiet(words, [NO_TOKEN])
                self.assertEqual(raw(results[NO_TOKEN])["tried"]["no token at all"], "refused")


class RestoreTests(unittest.TestCase):
    def test_without_an_account_page_a_new_mail_puts_the_password_back(self):
        results, world, _ = run_flow("used_twice", [REUSE], without="/account/password")
        self.assertEqual(results[REUSE].status, "confirmed")
        self.assertEqual((world.passwords, world.mails), (PASSWORDS, 2))

    def test_a_password_that_stays_changed_is_said_first_and_ends_the_check(self):
        class Stuck(World):
            def _set(self, user, password):
                if password not in PASSWORDS.values():
                    super()._set(user, password)
        results, world, _ = run_flow("", [REUSE, POISON], world=Stuck("used_twice"))
        self.assertTrue(results[REUSE].summary.startswith("PASSWORD NOT RESTORED: run identity 'alice'"))
        self.assertIn("NOT RESTORED", results[REUSE].limitation)
        self.assertEqual(results[POISON].status, "skipped")
        self.assertIn("NOT RESTORED", results[POISON].summary)
        for secret in world.secrets:
            self.assertNotIn(secret, repr(results))


    def test_a_cancelled_run_still_puts_it_back(self):
        kept = []

        class Cancels(World):
            def _set(self, user, password):
                super()._set(user, password)
                kept[0].cancel.cancel("operator")
        world = Cancels("used_twice")
        with mock.patch("harness.testing_fixtures.reset_runs.context",
                        side_effect=lambda *a, **k: kept.append(context(*a, **k)) or kept[0]):
            results, _, _ = run_flow("", [REUSE], world=world)
        self.assertEqual(results[REUSE].status, "inconclusive")
        self.assertEqual(world.passwords, PASSWORDS)
        self.assertTrue(raw(results[REUSE])["password_restored"], results[REUSE].summary)


class MailedTokenTests(unittest.TestCase):
    """reset_token's own check, with its tokens read from the mailbox."""

    def judge(self, address="alice@shop.test", mint=None, **sink):
        from harness.mail_sink import mailroom
        from harness.testing_fixtures.reset_runs import finding
        from harness.validators.reset_token_validator import ResetTokenValidator
        world = World()

        async def go():
            run = context(world, sink=sink, gate={"mutating_ceiling_by_check": {"reset_token": 5}})
            async with run:
                room = mailroom(run)
                if room.settings.enabled:
                    self.assertEqual(await room.ready(), "")
                    world.deliver = smtp_to(room.reader.port)
                exchange = world.captures()[0].model_copy(update={"request_body": json.dumps({"email": address})})
                check = ResetTokenValidator(allowed_hosts=["127.0.0.1"])
                check.run_context = run
                return await check.validate(finding("reset_token"), exchange)
        with LoopbackApp(world) as app:
            world.base = app.base
            if mint:
                with mock.patch("harness.testing_fixtures.reset_server.secrets.token_hex", mint):
                    return asyncio.run(go()), world
            return asyncio.run(go()), world

    def test_random_tokens_and_counted_ones(self):
        result, world = self.judge()
        self.assertEqual((result.status, world.mails), ("not_confirmed", 5))
        self.assertIn("No deterministic", result.summary)
        numbers = itertools.count(483920117731)
        result, world = self.judge(mint=lambda _n: str(next(numbers)))
        self.assertEqual(result.status, "not_confirmed")
        self.assertIn("OBSERVATION", result.summary)
        self.assertNotIn("483920117", repr(result))

    def test_no_mailbox_another_address_and_no_mails_left(self):
        for sink, address, mails in (({"enabled": False}, "alice@shop.test", 5), ({}, "someone@shop.test", 0),
                                     ({"max_mails": 1}, "alice@shop.test", 1)):
            with self.subTest(sink=sink, address=address):
                result, world = self.judge(address, **sink)
                self.assertEqual((result.status, world.mails), ("skipped", mails))


    def test_a_sound_application_that_locks_an_account_is_left_unlocked(self):
        for words in ("locks", "locks says_ok"):
            for case in CASE_WORDS:
                with self.subTest(words=words, case=case):
                    results, world, _ = run_flow(words, [case])
                    self.assertEqual(results[case].status, "not_confirmed", results[case].summary)
                    self.assertLessEqual(world.most_wrong, 2)
                    self.assertEqual(set(world.wrong.values()) | {0}, {0})
                    self.assertEqual(world.passwords, PASSWORDS)
        # Refused in so many words, no password is tried at all: the one wrong login checks the way home.
        _, world, _ = run_flow("locks", [NO_TOKEN])
        self.assertEqual(world.most_wrong, 1)

    def test_a_flaw_beside_the_lock_is_still_found(self):
        for case, words in CASE_WORDS.items():
            with self.subTest(case=case):
                results, world, _ = run_flow(f"locks {words}", [case])
                self.assertEqual(results[case].status, "confirmed", results[case].summary)
                self.assertLessEqual(world.most_wrong, 2)
                self.assertEqual(world.passwords, PASSWORDS)

    def test_a_login_that_takes_any_password_verifies_nothing(self):
        for words in ("any_login", "any_login says_ok"):
            for case in (REUSE, NO_TOKEN, SWAP, OUTLIVES):
                with self.subTest(words=words, case=case):
                    results, world, _ = run_flow(words, [case])
                    self.assertNotEqual(results[case].status, "confirmed")
                    self.assertIn("could not be verified because this login accepts any password", results[case].summary)
                    self.assertNotIn("is back and logs in", results[case].summary)
                    self.assertFalse(raw(results[case])["password_restored"])
                    self.assertEqual(world.passwords, PASSWORDS)       # the way home itself worked


class LimitTests(unittest.TestCase):
    def test_nothing_is_sent_without_what_it_needs(self):
        for name, options, says in (
                ("writes off", {"gate": {"allow_mutating_replay": False}}, "allow_mutating_replay"),
                ("active off", {"gate": {"active_enabled": False}}, "active_enabled"),
                ("ceiling", {"gate": {"mutating_ceiling_by_check": {LEG: 19}}}, "20"),
                ("no entry", {"gate": {"mutating_ceiling_by_check": {}}}, "mutating_ceiling_by_check"),
                ("sink off", {"sink": {"enabled": False}}, "mail_sink.enabled"),
                ("no login", {"logins": ""}, "declared login"),
                ("no address", {"sink": {"addresses": {"carol": "carol@shop.test"}}}, "mail_sink.addresses"),
                ("mails", {"sink": {"max_mails": 0}}, "mail_sink.max_mails")):
            with self.subTest(name):
                results, world, _ = run_flow("used_twice", [REUSE], **options)
                self.assertIn(results[REUSE].status, ("skipped", "inconclusive"))
                self.assertIn(says, results[REUSE].summary)
                self.assertEqual(world.seen, [])

    def test_writes_stay_under_the_ceiling_and_are_charged_to_the_finding(self):
        for case, words in CASE_WORDS.items():
            results, world, run = run_flow(words, [case])
            left, used, ceiling = run.gate.mutating_headroom(f"f-{case}", LEG)
            writes = sum(m != "GET" for m, _ in world.seen)
            with self.subTest(case=case, writes=writes):
                self.assertEqual(results[case].status, "confirmed")
                self.assertEqual(used, min(writes, 20))
                self.assertLessEqual(writes, 26)        # 20, and what puts two passwords back (3 each at most)

    def test_the_budget_of_mails(self):
        results, world, _ = run_flow("host:X-Host", [POISON], sink={"max_mails": 8})
        self.assertEqual(results[POISON].status, "not_confirmed")
        self.assertTrue(raw(results[POISON])["lead"])
        self.assertLessEqual(world.mails, 8)

    def test_a_token_after_its_stated_end(self):
        waited = []

        async def sleep(seconds):
            waited.append(seconds)
        with mock.patch("harness.validators.reset_flow.asyncio.sleep", sleep):
            results, _, _ = run_flow("", [REUSE], Settings(enabled=True, max_wait_seconds=3600))
        self.assertIn(1802, waited)
        self.assertTrue(raw(results[REUSE])["lead"])


class SecretTests(unittest.TestCase):
    def test_no_token_password_or_mail_text_is_kept(self):
        for words in ("used_twice outlives swap host:Host", "used_twice outlives swap host:Host token_in_path"):
            with self.subTest(words=words):
                self.search(words)

    def search(self, words):
        lines = []

        class Keep(logging.Handler):
            def emit(self, record):
                lines.append(self.format(record))
        root, handler = logging.getLogger(), Keep(logging.DEBUG)
        before = root.level
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)
        kept = []
        original = evidence.ExchangeArtifact.__init__

        def noted(self, *a, **k):
            original(self, *a, **k)
            kept.append(self)
        evidence.ExchangeArtifact.__init__ = noted
        try:
            results, world, run = run_flow(words)
        finally:
            evidence.ExchangeArtifact.__init__ = original
            root.removeHandler(handler)
            root.setLevel(before)
        self.assertGreater(len(kept), 50)
        texts = {"results": repr(results), "logs": "\n".join(lines), "evidence": repr([vars(a) for a in kept]),
                 "audit": repr(run.gate.audit_log)}
        standing = {"standing-alice-5e1c77", "standing-bob-90ab12"}
        for where, text in texts.items():
            for secret in world.secrets - standing:
                self.assertNotIn(secret, text, where)
            self.assertNotIn("Set a new password", text, where)


class ShapeTests(unittest.TestCase):
    def test_a_made_up_token_has_the_shape_and_no_character_in_place(self):
        for token in ("0f3a9c", "Ab9-xyZ_01", "483920", "aaa.bbb.cc1"):
            other = made_up(token)
            self.assertEqual(len(other), len(token))
            changed = zip(token.rpartition(".")[2], other.rpartition(".")[2])
            self.assertFalse([a for a, b in changed if a.isalnum() and a == b])

    def test_where_a_mail_carries_its_token(self):
        self.assertEqual(token_link("https://a.test/#/reset?token=abc123xyz").token, "abc123xyz")
        self.assertEqual(token_link("https://a.test/reset/9f8e7d6c5b4a39281706").place.where, "path")
        self.assertIsNone(token_link("https://a.test/help"))
        self.assertIsNone(token_link("https://a.test/r?token=abc"))
        self.assertEqual(code_in("Your code is 483920."), "483920")
        self.assertEqual(code_in("Codes 483920 and 111222"), "")

    def test_the_stated_end(self):
        self.assertEqual(stated_expiry("The link expires in 30 minutes.", "x"), 1800)
        self.assertEqual(stated_expiry("valid for an hour", "x"), 3600)
        self.assertIsNone(stated_expiry("Hello", "x"))


class OwnHostTests(unittest.TestCase):
    def test_only_this_check_may_name_a_host_that_exists_nowhere(self):
        from harness.run_context_requests import TypedRequest

        async def go():
            async with context(World()) as run:
                for capability, random_name, name in (("hidden_inputs", True, "x.invalid"), (LEG, False, "x.invalid"),
                                                      (LEG, True, "x.example")):
                    out = await run.target_transport().execute(
                        TypedRequest("GET", "http://127.0.0.1:9/", host_name=name, random_name=random_name), capability=capability)
                    self.assertEqual(out.outcome, "out_of_scope", (capability, name))
        asyncio.run(go())


if __name__ == "__main__":
    unittest.main()
