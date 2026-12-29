"""validators.session_identity (P21), checks 3, 4, 6 and 7: ids that can be computed, look-alike names, a
captcha and passkeys that are not checked."""
import json
import random
import unittest
import uuid

from harness.test_session_identity import LUCK, Base, seeded, stored
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.session_app import SessionApp, capture, run_leg
from harness.validators import id_kinds
from harness.validators.captcha_bypass_validator import CaptchaBypassValidator
from harness.validators.computable_ids_validator import ComputableIdsValidator
from harness.validators.lookalike_name_validator import LookalikeNameValidator, displayed, lookalikes
from harness.validators.passkey_key import Passkey, b64
from harness.validators.passkey_validator import PasskeyValidator

setUpModule, tearDownModule = module_temp_store()
JSON = "application/json"


class KindTests(unittest.TestCase):
    def test_kinds(self):
        node, start = 0x0242AC120002, 0x1F1C0A2B3C4D5E6
        ones = [str(uuid.UUID(fields=((start + n) & 0xFFFFFFFF, (start + n) >> 32 & 0xFFFF,
                                      (start + n) >> 48 & 0xFFF | 0x1000, 0x92, 0x34, node))) for n in (0, 3)]
        rows = {id_kinds.UUID1: ones, id_kinds.COUNTER: ["41", "43"],
                id_kinds.OBJECT_ID: ["6590a1b05f0c1d2e3a000001", "6590a1b05f0c1d2e3a000003"],
                id_kinds.ULID: ["01HK3S9Q0G0000000000000001", "01HK3S9Q0G0000000000000003"],
                id_kinds.SNOWFLAKE: [str((1735689600000 - 1288834974657 + n) << 22) for n in (0, 2)],
                id_kinds.UUID7: ["018cc251-f400-7000-8000-000000000001", "018cc251-f400-7000-8000-000000000003"]}
        for kind, (first, last) in rows.items():
            with self.subTest(kind):
                self.assertEqual(id_kinds.kind_of([first, last]), kind)
                found, total = id_kinds.between(last, first, kind, 50)
                self.assertEqual(total, len(found))
                self.assertTrue(found)
                self.assertNotIn(first, found)
                self.assertNotIn(last, found)
                self.assertEqual(id_kinds.kind_of([first]), "", "one id is no kind")
        self.assertEqual(id_kinds.between("1", "100", id_kinds.COUNTER, 50), ([], 98))

    def test_random_ids_are_no_kind(self):
        rng = random.Random(20261229)
        for make in (lambda: str(uuid.UUID(int=rng.getrandbits(128), version=4)), lambda: f"{rng.getrandbits(96):024x}",
                     lambda: str(uuid.UUID(int=rng.getrandbits(128))),
                     lambda: "".join(rng.choice("0123456789ABCDEFGHJKMNPQRSTVWXYZ") for _ in range(26))):
            for _ in range(500):
                row = [make(), make()]
                self.assertEqual(id_kinds.kind_of(row), "", row)


class ComputableTests(Base, unittest.TestCase):
    def held(self, app):
        return [capture(app, "/notes", "POST", user="alice", body='{"text": "hello"}', kind=JSON, status=201, answer='{"id": 998}',
                        answered={"Content-Type": JSON}),
                capture(app, "/notes/997", user="alice", answer='{"text": "x"}'), capture(app, "/notes/997", "DELETE", user="alice")]

    def ask(self, *words, **kw):
        app = SessionApp(*words)
        return run_leg(app, ComputableIdsValidator, self.held, **kw), app

    def test_a_computed_id_opens_another_accounts_object(self):
        for words in (("any_reader",), ("any_reader", "object_ids")):
            with self.subTest(words):
                result, app = self.ask(*words)
                self.assertConfirmed(result)
                self.assertIn("CWE-340", result.summary)
                self.assertEqual(app.notes, {}, "an object of the test is left")
                self.assertIn("removed again", result.evidence)

    def test_only_ids_between_our_own_are_read(self):
        _, app = self.ask()
        self.assertLessEqual({p for m, p in app.log if p.startswith("/notes/")}, {"/notes/1001", "/notes/1002", "/notes/1003"})

    def test_what_stays_unconfirmed(self):
        for words, said in (((), "each of"), (("any_reader", "random_ids"), "Nothing observed"), (("any_reader", "public_notes"), "public"),
                            (("any_reader", "shared_list"), "shared"), (("any_reader", "wide_ids"), "nothing was tried")):
            with self.subTest(words):
                result, _ = self.ask(*words)
                self.assertEqual(result.status, "not_confirmed", result.summary)
                self.assertIn(said, result.summary)

    def test_an_object_of_a_stranger_stops_it_and_is_not_kept(self):
        result, app = self.ask("any_reader", "strangers")
        self.assertIn("nobody of the run made", result.summary)
        self.assertNotIn("carols own words", repr(result) + stored())
        self.assertEqual(len([1 for m, p in app.log if m == "GET" and p == "/notes/1002"]), 1)

    def test_the_kind_is_named_without_a_send(self):
        result, app = self.ask(gate={"allow_mutating_replay": False})
        self.assertIn("OBSERVATION: the captured ids are of the kind counter", result.summary)
        self.assertEqual(app.log, [])


class LookalikeTests(Base, unittest.TestCase):
    def held(self, app):
        found = [capture(app, "/register", "POST", body="username=newbie&password=Xy1!abcd", status=201),
                 capture(app, "/account", user="alice", answer="alice")]
        return found + ([capture(app, "/account", "DELETE", user="alice", status=204)] if self.deletes else [])
    deletes = True

    def ask(self, *words):
        app = SessionApp(*words)
        return run_leg(app, LookalikeNameValidator, self.held), app

    def test_names(self):
        for name in ("alice", "bob", "kurt"):
            for _, twin in lookalikes(name):
                self.assertNotEqual(twin, name)
                self.assertEqual(displayed(twin), displayed(name))
        self.assertNotEqual(displayed("alice"), displayed("alicia"))

    def test_a_second_account_that_looks_the_same(self):
        result, app = self.ask()
        self.assertConfirmed(result)
        self.assertEqual(sorted(app.passwords), ["alice", "bob"], "the second account was not removed")
        self.assertNoSecret(app, result)

    def test_an_account_that_cannot_be_removed_is_named(self):
        self.deletes = False
        result, app = self.ask()
        self.assertIn("LEFT IN PLACE", result.evidence)
        self.assertEqual(len(app.passwords), 3)

    def test_a_name_that_is_refused_or_brought_to_one_form(self):
        for word in ("ascii_names", "normalises"):
            result, app = self.ask(word)
            self.assertEqual(result.status, "not_confirmed", word)
            self.assertEqual(sorted(app.passwords), ["alice", "bob"])


    def test_a_name_that_is_kept_but_shown_in_one_form(self):
        result, app = self.ask("shows_one_form")
        self.assertIn("no page shows it as a second account", result.summary)
        self.assertEqual(sorted(app.passwords), ["alice", "bob"])


class CaptchaTests(Base, unittest.TestCase):
    def login(self, app):
        return [capture(app, "/login", "POST", body="username=alice&password=x&captcha=real-1"), capture(app, "/account", user="alice", answer="alice")]

    def note(self, app):
        return [capture(app, "/notes", "POST", user="alice", body='{"text": "hello", "captcha": "real-1"}', kind=JSON, status=201,
                        answer='{"id": 998}', answered={"Content-Type": JSON}), capture(app, "/notes/9", "DELETE", user="alice")]

    def ask(self, held, *words, seed=7):
        app = SessionApp(*words, seed=seed)
        app.used_captchas.add("real-1")
        return run_leg(app, CaptchaBypassValidator, held, extra={"captcha": "real-1"}), app

    def test_a_made_up_or_a_repeated_answer(self):
        for held, where in ((self.login, "captcha_login"), (self.note, "captcha_note")):
            for word, way in (("captcha_any_answer", "made-up"), ("captcha_reusable", "captured answer again")):
                with self.subTest(where + word):
                    result, app = self.ask(held, where, word)
                    self.assertConfirmed(result)
                    self.assertIn(way, result.summary)
                    self.assertNotIn("real-1", repr(result) + stored())
                    self.assertEqual(app.notes, {})
                    self.assertLessEqual(sum(m != "GET" for m, _ in app.log), CaptchaBypassValidator.least_writes)

    def test_a_captcha_that_is_checked_or_not_asked_for_yet(self):
        for held, where in ((self.login, "captcha_login"), (self.note, "captcha_note")):
            self.assertIn("Nothing observed", self.ask(held, where)[0].summary)
            self.assertIn("at this moment", self.ask(held, where, "captcha_after_failures")[0].summary)

    def test_an_application_that_lets_a_write_through_by_luck(self):
        for held, where in ((self.login, "captcha_login"), (self.note, "captcha_note")):
            for word in LUCK:
                confirmed = 0
                for seed in range(300):
                    app = SessionApp(where, f"luck_{word}", seed=seed)
                    with seeded(seed):
                        confirmed += run_leg(app, CaptchaBypassValidator, held, extra={"captcha": "real-1"}, in_process=True).confirmed
                self.assertLessEqual(confirmed, 1 if word == "chance" else 0, (where, word))


class PasskeyTests(Base, unittest.TestCase):
    def held(self, app):
        key = Passkey("127.0.0.1", app.base)
        login, new = key.sign("b2xk"), key.register("b2xk")

        def body(fields):
            return json.dumps({"id": fields["id"], "rawId": fields["rawId"], "type": "public-key",
                               "response": {k: v for k, v in fields.items() if k not in ("id", "rawId")}})
        return [capture(app, "/passkeys/login", "POST", body=body(login), kind=JSON),
                capture(app, "/passkeys/login/options", "POST", body='{"username": "alice"}', kind=JSON,
                        answer='{"challenge": "b2xk", "rpId": "127.0.0.1"}'),
                capture(app, "/passkeys/register", "POST", user="alice", body=body(new), kind=JSON, status=201),
                capture(app, "/passkeys/register/options", "POST", user="alice", body="{}", kind=JSON,
                        answer='{"publicKey": {"challenge": "b2xk", "pubKeyCredParams": []}}'),
                capture(app, "/account", user="alice", answer="alice"), capture(app, "/account", user="bob", answer="bob"),
                capture(app, "/passkeys/" + b64(key.id), "DELETE", user="alice", status=204)]

    def ask(self, *words, held=None):
        app = SessionApp(*words)
        return run_leg(app, PasskeyValidator, held or self.held), app

    def test_each_check_that_is_left_out(self):
        for word, way in {"ignores_signature": "a wrong signature", "ignores_challenge": "used before", "ignores_origin": "another origin",
                          "ignores_rp": "another RP ID", "ignores_verification": "no user verification",
                          "any_key": "another account"}.items():
            with self.subTest(word):
                result, app = self.ask(word)
                self.assertConfirmed(result)
                self.assertIn(way, result.summary)
                self.assertIn("CWE-294" if word == "ignores_challenge" else "CWE-287", result.summary)
                self.assertEqual(app.keys, {}, "a key of the test is still registered")
                self.assertNoSecret(app, result)
                self.assertLessEqual(sum(m != "GET" for m, _ in app.log), 40)
                self.assertRegex(result.evidence, r"([3-6]) of \1 times.* 0 of \1 ")

    def test_a_key_nobody_registered(self):
        result, app = self.ask("trusts_name")
        self.assertConfirmed(result)
        self.assertIn("a key nobody registered", result.summary)
        self.assertNoSecret(app, result)
        self.assertEqual(app.keys, {})
        result, _ = self.ask("trusts_anybody")          # the made-up name gives a session as well
        self.assertEqual((result.status, "a made-up name" in result.summary), ("not_confirmed", True), result.summary)

    def test_a_key_nobody_registered_without_a_name_is_a_lead(self):
        def nameless(app):
            found = self.held(app)
            found[1].request_body = "{}"
            return found
        result, _ = self.ask("trusts_anybody", held=nameless)
        self.assertEqual(result.status, "not_confirmed")
        self.assertIn("carries no name", result.summary)

    def test_a_server_that_checks_everything(self):
        self.assertIn("Nothing observed", self.ask()[0].summary)

    def test_habits_that_are_allowed(self):
        self.assertIn("OBSERVATION: a signature counter", self.ask("ignores_counter")[0].summary)
        self.assertEqual(self.ask("prefers_verification")[0].status, "not_confirmed")

    def test_without_a_captured_flow_nothing_is_sent(self):
        result, app = self.ask(held=lambda app: self.held(app)[:2])
        self.assertEqual((result.status, app.log), ("skipped", []))


if __name__ == "__main__":
    unittest.main()
