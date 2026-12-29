"""The password-reset flow (validators.reset_flow): each flaw is proven by a mail or a login, no look-alike
is, and the declared password is always put back."""
from __future__ import annotations

import asyncio
import json
import logging
import random
import re
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from harness import mail_sink
from harness.models import Finding, HttpExchange
from harness.testing_fixtures.fake_run import run_for
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.reset_app import Memory, ResetApp, by_smtp, serve
from harness.validators import random_order, reset_shapes
from harness.validators import reset_flow_validator as flow
from harness.validators.reset_token_validator import ResetTokenValidator
from harness.validators.reset_flow_validator import NOT_REVOKED, POISONING, REUSE, SWAP, UNCHECKED, ResetFlowValidator

setUpModule, tearDownModule = module_temp_store()

GATE = {"active_enabled": True, "allow_mutating_replay": True, "mutating_ceiling_by_check": {"reset_flow": 20}}
ADDRESSES = (("alice", "alice@shop.example"), ("bob", "bob@shop.example"))
READS = ("GET", "HEAD", "OPTIONS")


def finding(label: str) -> Finding:
    return Finding(vulnerability_class=label, confidence=0.5, severity="high", summary="s", evidence="e",
                   suggested_test="t", basis="derived", finding_id=f"f-{label}")


class FlowCase(unittest.TestCase):
    def setUp(self):
        self.rng = random.Random(20261229)
        order = patch.object(random_order, "secrets", SimpleNamespace(SystemRandom=lambda: self.rng))
        order.start()
        self.addCleanup(order.stop)

    def check(self, case, app, *, page=True, captures=None, gate=None, hosts=("127.0.0.1", "app.shop.example"), exchange=None,
              handler=None, run=None, **kw):
        box = {"enabled": True, "addresses": ADDRESSES, "wait_seconds": 0.0, "mail_interval_seconds": 0.0, "max_mails": 14,
               **kw.pop("box", {})}
        self.app = app
        if run is None:
            run = run_for(self, hosts, gate_config=gate or GATE, handler=handler or app.handler)
            app.register(run)
            held = [app.ask(), app.set(), *app.me()] + ([app.page()] if page else []) if captures is None else captures
            run.experiment_context = {"captured": held}
        self.run_of_test = run
        leg = ResetFlowValidator(allowed_hosts=list(hosts), run_context=run,
                                 mailbox=mail_sink.MailBox(mail_sink.Settings(**box), app.box), **kw)
        result = asyncio.run(leg.validate(finding(case), exchange or app.ask()))
        self.writes = [r for r in app.requests if r[0] not in READS]
        return result

    def confirmed(self, case, app, most=20, **kw):
        result = self.check(case, app, **kw)
        self.assertEqual(result.status, "confirmed", result.summary + result.evidence)
        self.assertEqual(result.mechanism_classes, (case,))
        self.assertTrue(result.baseline_artifact_id and result.attack_artifact_id and result.control_artifact_ids)
        self.back(result, most)
        return result

    def open(self, case, app, *statuses, **kw):
        """Not confirmed, and everything as it was."""
        result = self.check(case, app, **kw)
        self.assertIn(result.status, statuses or ("not_confirmed", "inconclusive"), result.summary)
        self.back(result)
        return result

    def back(self, result, most=20):
        self.assertEqual([u.password for u in self.app.users], ["Alice-first-1", "Bob-first-1"], result.summary)
        self.assertNotIn("RESTORE FAILED", result.summary)
        self.assertLessEqual(len(self.writes), most)


class LinkTests(FlowCase):
    def test_each_header_that_decides_the_link_is_proven(self):
        for name in ("host", "x-forwarded-host", "forwarded", "x-host", "x-forwarded-server"):
            with self.subTest(name):
                result = self.confirmed(POISONING, ResetApp("poison", name))
                self.assertRegex(result.summary.lower(), rf"^the {name} header decides where")
                self.assertIn("CWE-640", result.summary)
                self.assertLessEqual(len(self.writes), flow.WRITES_NEEDED[POISONING])
                self.assertFalse([p for _m, p, _h in self.app.requests if p.startswith("/reset")], "the link is read, not opened")

    def test_one_header_at_a_time_and_a_host_of_its_own_each_time(self):
        self.check(POISONING, ResetApp())
        seen = []
        for _method, path, head in self.app.requests:
            if path == "/forgot":
                named = [n for n in ("x-forwarded-host", "forwarded", "x-host", "x-forwarded-server") if n in head]
                named += ["host"] if head["host"] != "127.0.0.1" else []
                self.assertLessEqual(len(named), 1)
                seen += [head[n] for n in named]
        self.assertEqual(len(seen), 5)
        self.assertEqual(len(set(seen)), 5)
        for host in seen:
            self.assertRegex(host, r"^(host=)?r[0-9a-f]{12}\.(invalid|shop\.example)$")

    def test_the_link_of_a_correct_application_is_held(self):
        result = self.open(POISONING, ResetApp(), "not_confirmed")
        self.assertEqual(result.control_outcome, "control_held")
        self.assertEqual(len(self.writes), 1 + 1 + 5)

    def test_a_host_in_a_picture_or_in_the_text_is_a_lead(self):
        for flaw in ("picture only", "quotes the host"):
            result = self.open(POISONING, ResetApp(flaw, "x-forwarded-host"), "not_confirmed")
            self.assertIn("Lead, not confirmed", result.summary, flaw)
            self.assertIn("not in the link", result.summary)

    def test_a_link_through_a_tracking_host_is_undecided(self):
        for flaws in (("tracker",), ("tracker", "poison", "x-forwarded-host")):
            result = self.open(POISONING, ResetApp(*flaws), "inconclusive")
            self.assertIn("click-tracking", result.summary)

    def test_without_a_domain_the_host_header_is_left_out_and_named(self):
        result = self.open(POISONING, ResetApp(), hosts=("127.0.0.1",))
        self.assertEqual(result.control_outcome, "partial_coverage")
        self.assertIn("The Host header was not tested", result.evidence)

    def test_an_application_with_several_names_of_its_own_is_not_confirmed(self):
        for seed in range(150):
            self.assertFalse(self.check(POISONING, ResetApp("names by chance", seed=seed)).confirmed)

    def test_a_link_that_follows_only_now_and_then_is_mostly_a_lead(self):
        """It is a flaw where it happens; three repeats in a row are asked for, which 1 in 16 gives by chance."""
        confirmed = 0
        for seed in range(100):
            result = self.check(POISONING, ResetApp("poison by chance", "x-forwarded-host", seed=seed))
            confirmed += result.confirmed
            self.assertTrue(result.confirmed or "Lead" in result.summary or result.control_outcome == "control_held", result.summary)
        self.assertLessEqual(confirmed, 14)

    def test_no_mail_is_undecided(self):
        result = self.open(POISONING, ResetApp("no mail"), "inconclusive")
        self.assertIn("no reset mail", result.summary)

    def test_a_token_in_the_path(self):
        self.confirmed(POISONING, ResetApp("poison", "x-host", path_token=True))


class PasswordTests(FlowCase):
    def test_a_used_token_that_works_again(self):
        for page in (True, False):
            result = self.confirmed(REUSE, ResetApp("used token works"), page=page)
            self.assertIn("used password-reset token works again", result.summary)
            self.assertLessEqual(len(self.writes), flow.WRITES_NEEDED[REUSE])

    def test_a_token_in_the_path_and_a_code_without_a_link(self):
        self.confirmed(REUSE, ResetApp("used token works", path_token=True))
        self.confirmed(REUSE, ResetApp("used token works", code=True))

    def test_a_second_click_that_only_says_done_is_held(self):
        result = self.open(REUSE, ResetApp("says done"), "not_confirmed")
        self.assertEqual(result.control_outcome, "control_held")

    def test_an_older_token_beside_a_newer_one_is_an_observation(self):
        result = self.open(REUSE, ResetApp("older token works"), "not_confirmed")
        self.assertIn("Observation: a token still set the password after a newer one", result.evidence)
        self.assertNotIn("Observation", self.open(REUSE, ResetApp()).evidence)
        self.assertIn("sent the same token", self.open(REUSE, ResetApp("same token")).evidence)

    def test_the_stated_lifetime_is_reported_and_not_waited_out(self):
        self.assertIn("said to work for 1800 s; not waited out", self.open(REUSE, ResetApp()).evidence)

    def test_a_token_that_outlives_a_change_on_the_account_page(self):
        result = self.confirmed(NOT_REVOKED, ResetApp("token outlives a change"))
        self.assertIn("after the password was changed on the account page", result.summary)
        held = self.open(NOT_REVOKED, ResetApp(), "not_confirmed")
        self.assertEqual(held.control_outcome, "control_held")

    def test_a_token_past_its_lifetime(self):
        naps = []

        async def nap(seconds, *_):
            naps.append(seconds)
        with patch.object(flow.asyncio, "sleep", nap):
            result = self.confirmed(NOT_REVOKED, ResetApp("lives a second"), page=False, max_wait_seconds=5)
            self.assertIn("had passed", result.summary)
            self.assertIn(2.0, naps)
            late = self.open(NOT_REVOKED, ResetApp(), "inconclusive", page=False, max_wait_seconds=5)
        self.assertIn("states a lifetime of 1800 s", late.summary)
        off = self.open(NOT_REVOKED, ResetApp("lives a second"), "inconclusive", page=False)
        self.assertIn("max_wait_seconds", off.summary)
        self.assertEqual(self.writes, [])

    def test_a_token_for_another_account(self):
        for page in (True, False):
            result = self.confirmed(SWAP, ResetApp("swap"), page=page)
            self.assertIn("'alice' sets the password of 'bob'", result.summary)
            self.assertIn("CWE-639", result.summary)
        for flaws in ((), ("ignores the name",)):
            self.assertEqual(self.open(SWAP, ResetApp(*flaws), "not_confirmed").control_outcome, "control_held", flaws)

    def test_a_request_that_names_no_account_or_an_unknown_number(self):
        app = ResetApp("swap")
        result = self.open(SWAP, app, "inconclusive", captures=[app.ask(), app.set({}), *app.me(), app.page()])
        self.assertIn("names no account", result.summary)
        self.assertEqual(self.writes, [])
        app = ResetApp("swap")
        result = self.open(SWAP, app, "inconclusive", captures=[app.ask(), app.set({"id": 7}), *app.me(), app.page()])
        self.assertIn("number run identity", result.summary)

    def test_a_password_without_a_good_token(self):
        for flaw, text in (("no token", "no token at all"), ("empty token", "an empty token")):
            result = self.confirmed(UNCHECKED, ResetApp(flaw))
            self.assertIn(f"set with {text}", result.summary)
            self.assertLessEqual(len(self.writes), flow.WRITES_NEEDED[UNCHECKED] + 1)
        self.assertIn("a made-up token", self.confirmed(UNCHECKED, ResetApp("any token")).summary)
        self.assertEqual(self.open(UNCHECKED, ResetApp(), "not_confirmed").control_outcome, "control_held")

    def test_an_application_that_takes_any_token_is_no_reuse_and_no_swap(self):
        for case in (REUSE, SWAP, NOT_REVOKED):
            result = self.open(case, ResetApp("any token", "swap", "used token works", "token outlives a change"), "inconclusive")
            self.assertIn("a made-up token sets a password as well", result.summary)

    def test_a_token_that_is_taken_and_changes_nothing(self):
        for case in (REUSE, SWAP, UNCHECKED, NOT_REVOKED):
            self.open(case, ResetApp("takes the token only", "swap"), "inconclusive")

    def test_logins_that_prove_nothing(self):
        for flaw, text in (("any login", "a wrong password logs in as well"), ("guest", "a wrong password logs in as well")):
            for case in (REUSE, NOT_REVOKED, SWAP, UNCHECKED):
                result = self.open(case, ResetApp(flaw, "used token works", "any token", "swap"), "inconclusive")
                self.assertIn(text, result.summary)
                self.assertFalse([p for _m, p, _h in self.writes if p == "/reset"], "nothing was changed")

    def test_a_session_nobody_can_name_is_undecided_before_anything_changes(self):
        app = ResetApp("used token works")
        result = self.open(REUSE, app, "inconclusive", captures=[app.ask(), app.set()])
        self.assertIn("whose session this is", result.summary)
        self.assertEqual({p for _m, p, _h in self.writes}, {"/login"})

    def test_logins_by_chance_or_by_turns_prove_nothing(self):
        """By chance about 1 in 2,000 passes. By turns: 1 in 20 for the repeats, and 1 in 2 or 4 for the
        steps before them, which go out in a random order too."""
        confirmed = {"login by chance": 0, "login by turns": 0}
        for seed in range(50):
            for case in (REUSE, SWAP, NOT_REVOKED, UNCHECKED):
                for flaw in confirmed:
                    app = ResetApp(flaw, seed=seed)
                    app.logins = seed
                    confirmed[flaw] += self.check(case, app).confirmed
        self.assertEqual(confirmed["login by chance"], 0)
        self.assertLessEqual(confirmed["login by turns"], 6)        # of 200

    def test_a_mail_for_the_other_identity_is_not_ours(self):
        app = ResetApp("mail for the other", "used token works")
        result = self.confirmed(REUSE, app)
        self.assertEqual({m["address"] for m in json.loads(result.raw_output)["mails"]}, {"alice@shop.example"})


class RestoreTests(FlowCase):
    def test_a_password_that_cannot_be_put_back_is_the_first_thing_said_and_stops_the_rest(self):
        app = ResetApp("used token works", "refuses the old password")
        result = self.check(REUSE, app, page=False)
        self.assertTrue(result.summary.startswith("RESTORE FAILED: the password of run identity 'alice'"), result.summary)
        self.assertEqual(result.status, "confirmed")
        self.assertIn("alice", result.limitation)
        for text in (result.summary, result.evidence, result.raw_output):
            self.assertNotIn(app.users[0].password, text)
        entries = [e for e in self.run_of_test.change_log.entries() if e["path"] == "/reset"]
        self.assertEqual({e["restore_status"] for e in entries}, {"restore_failed"})
        before = len(app.requests)
        for case in (POISONING, SWAP):
            again = self.check(case, app, run=self.run_of_test)
            self.assertEqual(again.status, "skipped")
            self.assertIn("could not put a password back", again.summary)
        self.assertEqual(len(app.requests), before)

    def test_the_mail_is_the_second_way_back(self):
        result = self.confirmed(REUSE, ResetApp("used token works", "page is broken"), most=20 + 3)
        self.assertIn("The declared password was put back and logs in", result.evidence)
        self.assertEqual({e["restore_status"] for e in self.run_of_test.change_log.entries() if e["path"] == "/reset"},
                         {"restored", "restore_send"})

    def test_a_cancelled_check_puts_it_back(self):
        app = ResetApp("used token works")
        cancelled = []

        def handler(request):
            answer = app.handler(request)
            if request.url.path == "/reset" and not cancelled:
                cancelled.append(1)
                for task in asyncio.all_tasks():
                    task.cancel()
            return answer
        with self.assertRaises(asyncio.CancelledError):
            self.check(REUSE, app, handler=handler)
        self.assertEqual(app.users[0].password, "Alice-first-1")

    def test_an_error_inside_a_case_puts_it_back(self):
        with patch.object(flow.Flow, "proven", side_effect=RuntimeError("boom")):
            result = self.open(REUSE, ResetApp("used token works"), "inconclusive")
        self.assertIn("RuntimeError", result.summary)


class LimitTests(FlowCase):
    def test_a_sign_of_a_lockout_ends_the_checks_of_the_account(self):
        app = ResetApp("locks", "used token works")
        result = self.check(REUSE, app)
        self.assertIn("too many attempts", result.summary)
        self.assertIn("nothing more is asked for this account", result.summary)
        self.assertEqual(self.check(POISONING, app, run=self.run_of_test).status, "skipped")
        result = self.check(POISONING, ResetApp("captcha"))
        self.assertIn("captcha required", result.summary)

    def test_what_is_off_or_missing_sends_nothing(self):
        app = ResetApp("poison", "host")
        cases = [
            ({"gate": {**GATE, "active_enabled": False, "allow_mutating_replay": False}}, "active_enabled"),
            ({"gate": {**GATE, "allow_mutating_replay": False}}, "allow_mutating_replay"),
            ({"gate": {"active_enabled": True, "allow_mutating_replay": True}}, "mutating_ceiling_by_check.reset_flow >= 14"),
            ({"gate": {**GATE, "mutating_ceiling_by_check": {"reset_flow": 13}}}, "mutating_ceiling_by_check.reset_flow >= 14"),
            ({"box": {"enabled": False}}, "mail_sink.enabled"), ({"box": {"addresses": ()}}, "mail_sink.addresses"),
            ({"box": {"addresses": (("carol", "carol@shop.example"),)}}, "declared address"),
        ]
        for settings, text in cases:
            result = self.check(POISONING, app, **settings)
            self.assertEqual(result.status, "skipped", result.summary)
            self.assertIn(text, result.summary)
        self.assertEqual(self.check(SWAP, app, box={"addresses": ADDRESSES[:1]}).status, "skipped")
        self.assertEqual(app.requests, [])

    def test_a_mail_is_only_asked_for_a_declared_address(self):
        app = ResetApp()
        for case in flow.CWE:
            self.check(case, app)
        self.assertEqual({m.address for m in app.box.kept}, {"alice@shop.example"})

    def test_the_mails_of_the_run_are_limited(self):
        result = self.open(POISONING, ResetApp(), "inconclusive", box={"max_mails": 7})
        self.assertIn("mail_sink.max_mails", result.summary)
        app = ResetApp("poison", "x-forwarded-server")
        result = self.open(POISONING, app, "not_confirmed", box={"max_mails": 10})
        self.assertIn("Not tested, the run's mails do not reach (mail_sink.max_mails): X-Host, X-Forwarded-Server", result.evidence)
        self.assertEqual(len(app.box.kept), 4)
        app = ResetApp("used token works")
        result = self.open(REUSE, app, "inconclusive", page=False, box={"max_mails": 1})
        self.assertEqual(self.writes, [])

    def test_no_result_holds_a_password_a_token_or_a_mail(self):
        for case, flaws in ((REUSE, ("used token works",)), (POISONING, ("poison", "host")), (SWAP, ("swap",)), (UNCHECKED, ())):
            app = ResetApp(*flaws)
            with self.assertLogs("harness", "INFO") as logged:
                result = self.check(case, app)
            text = " ".join((result.summary, result.evidence, result.raw_output, result.limitation))
            secrets_ = [u.password for u in app.users] + [t for u in app.users for t in u.tokens + u.used]
            for secret in secrets_:
                self.assertNotIn(secret, text)
                self.assertNotIn(secret, "\n".join(logged.output))
            self.assertNotIn("Reset your password", text)
            self.assertRegex(text, r"sha256:[0-9a-f]{16}")

    def test_every_write_is_counted(self):
        for case, flaws in ((POISONING, ()), (REUSE, ()), (NOT_REVOKED, ()), (SWAP, ()), (UNCHECKED, ())):
            self.check(case, ResetApp(*flaws))
            self.assertEqual(self.run_of_test.gate.mutating_headroom(f"f-{case}", "reset_flow")[1], len(self.writes), case)


class SampleTests(FlowCase):
    """The check for predictable tokens reads what is mailed, with its own rules for a verdict."""

    def sample(self, app, *, email="alice@shop.example", box=True, counted=5, left=12):
        run = run_for(self, ["127.0.0.1"], handler=app.handler, gate_config={**GATE, "mutating_ceiling_by_check": {"reset_token": counted}})
        app.register(run)
        self.run_of_test = run
        mailbox = mail_sink.MailBox(mail_sink.Settings(enabled=box, addresses=ADDRESSES, wait_seconds=0.0, mail_interval_seconds=0.0,
                                                       max_mails=left), app.box)
        leg = ResetTokenValidator(allowed_hosts=["127.0.0.1"], mailbox=mailbox)
        leg.run_context = run
        ask = app.ask()
        ask.request_body = json.dumps({"email": email})
        return asyncio.run(leg.validate(finding("reset_token"), ask))

    def test_random_tokens_from_the_mailbox_are_no_weakness(self):
        app = ResetApp()
        result = self.sample(app)
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertIn("No deterministic reset-token weakness", result.summary)
        self.assertIn("Sampled 5 tokens", result.evidence)
        self.assertEqual(self.run_of_test.mail_ledger.asked, 5)

    def test_a_short_or_constant_token_is_the_same_observation_as_before(self):
        class Constant(random.Random):
            def getrandbits(self, k):
                return 7
        app = ResetApp()
        app.rng = Constant()
        result = self.sample(app)
        self.assertIn("OBSERVATION (not confirmed)", result.summary)
        self.assertIn("CONSTANT", result.summary)
        self.assertNotIn(app.users[0].tokens[0], result.summary + result.evidence)

    def test_only_for_a_declared_address_and_within_the_mails_of_the_run(self):
        for settings in ({"email": "someone@shop.example"}, {"box": False}, {"left": 4}):
            result = self.sample(ResetApp(), **settings)
            self.assertEqual(result.status, "skipped", result.summary)
            self.assertIn("likely emailed out-of-band", result.summary)


class ShapeTests(unittest.TestCase):
    @staticmethod
    def exchange(body, path="/reset", method="POST"):
        return HttpExchange(url=f"http://127.0.0.1{path}", method=method, request_headers={"Content-Type": "application/json",
                            "Cookie": "sid=1", "Authorization": "Bearer x", "X-App": "1"}, request_body=json.dumps(body))

    def test_the_request_that_asks(self):
        ask = reset_shapes.ask_shape(self.exchange({"email": "a@b", "lang": "de"}, "/api/forgot-password"))
        request = ask.request("alice@shop.example", "alice", {"X-Host": "h"})
        self.assertEqual(json.loads(request.body), {"email": "alice@shop.example", "lang": "de"})
        self.assertEqual(request.headers, {"Content-Type": "application/json", "X-App": "1", "X-Host": "h"})
        by_name = reset_shapes.ask_shape(self.exchange({"username": "x"}, "/recover")).request("alice@shop.example", "alice")
        self.assertEqual(json.loads(by_name.body), {"username": "alice"})
        for body, path, method in (({"email": "a"}, "/newsletter", "POST"), ({"q": "a"}, "/forgot", "POST"), ({"email": "a"}, "/forgot", "GET"),
                                   ({"email": "a", "password": "b"}, "/reset", "POST")):
            self.assertIsNone(reset_shapes.ask_shape(self.exchange(body, path, method)), (body, path))

    def test_the_request_that_sets_the_password(self):
        form = reset_shapes.set_shape(self.exchange({"resetToken": "abc123", "newPassword": "a", "confirmPassword": "a", "csrf_token": "c"}))
        self.assertEqual((form.token_in, form.token_key, form.password_keys), ("body", "resetToken", ("newPassword", "confirmPassword")))
        self.assertEqual(json.loads(form.request("T", "P").body), {"resetToken": "T", "newPassword": "P", "confirmPassword": "P", "csrf_token": "c"})
        self.assertNotIn("resetToken", json.loads(form.request(None, "P").body))
        query = reset_shapes.set_shape(self.exchange({"password": "a"}, "/reset?token=old&x=1"))
        self.assertEqual([query.request(t, "P").url for t in ("new", "", None)],
                         [f"http://127.0.0.1/reset?{q}" for q in ("token=new&x=1", "token=&x=1", "x=1")])
        path = reset_shapes.set_shape(self.exchange({"password": "a"}, "/reset/0123456789abcdef0123"))
        self.assertEqual(path.request("a/b", "P").url, "http://127.0.0.1/reset/a%2Fb")
        for body, where in (({"password": "a"}, "/reset"), ({"token": "a", "current_password": "b", "new_password": "c"}, "/reset"),
                            ({"csrf_token": "a", "password": "b"}, "/reset"), ({"token": "a"}, "/reset"), ({"token": "a", "password": "b"}, "/r?password=x")):
            self.assertIsNone(reset_shapes.set_shape(self.exchange(body, where)), (body, where))

    def test_a_made_up_token_has_the_form_and_is_another(self):
        for token in ("0123456789abcdef", "AB-12-cd", "123456", "eyJhbGciOi.J9x_y.z-1"):
            form = reset_shapes.set_shape(self.exchange({"token": token, "password": "a"}))
            made = form.forged()
            self.assertEqual(re.sub(r"[a-z]", "a", re.sub(r"[A-Z]", "A", re.sub(r"\d", "0", made))),
                             re.sub(r"[a-z]", "a", re.sub(r"[A-Z]", "A", re.sub(r"\d", "0", token))))
        self.assertRegex(reset_shapes.set_shape(self.exchange({"token": "0a1b" * 8, "password": "a"})).forged(), r"^[0-9a-f]{32}$")

    def test_the_token_in_an_address(self):
        for url, token in (("https://a/reset?token=T1&x=2", "T1"), ("https://a/#/reset?resetToken=T1", "T1"), ("https://a/r/0123456789abcdefgh", "0123456789abcdefgh"),
                           ("https://a/#/reset/0123456789abcdefgh", "0123456789abcdefgh"), ("https://a/reset?csrf_token=1", ""), ("https://a/help/contact", ""),
                           ("https://[broken", ""), ("https://a/reset", "")):
            self.assertEqual(reset_shapes.token_of(url), token, url)

    def test_the_lifetime_a_mail_states(self):
        for text, seconds in (("This link expires in 30 minutes.", 1800), ("valid for the next\n 2 hours", 7200), ("It is good for 1 day", 86400),
                              ("Thank you", None), ("Order 30 minutes ago", None)):
            self.assertEqual(reset_shapes.lifetime(text, "x"), seconds, text)

    def test_a_code_is_taken_only_when_it_is_the_only_one(self):
        form = reset_shapes.set_shape(self.exchange({"code": "123456", "password": "a"}))
        self.assertEqual(reset_shapes.code_of("Your code: 987654. Again 987654.", form), "987654")
        for text in ("987654 or 111222", "call 0800-987654", "order #987654", ""):
            self.assertEqual(reset_shapes.code_of(text, form), "", text)


class OnTheWireTests(FlowCase):
    """The whole way once: an application, a mail sender and the receiver, each on a port of 127.0.0.1."""

    def test_both_ends(self):
        sink = mail_sink.SmtpSink(mail_sink.Settings(enabled=True, addresses=ADDRESSES, listen_port=0))
        sink.start()
        self.addCleanup(sink.stop)
        for case, flaws in ((POISONING, ("poison", "x-forwarded-host")), (REUSE, ("used token works",)), (SWAP, ("swap",))):
            app = ResetApp(*flaws, deliver=by_smtp(sink.port))
            serve(self, app)
            app.box = sink
            run = run_for(self, ["127.0.0.1"], gate_config=GATE)
            app.register(run)
            run.experiment_context = {"captured": [app.ask(), app.set(), *app.me(), app.page()]}
            result = self.check(case, app, run=run, hosts=("127.0.0.1",), box={"wait_seconds": 5.0})
            self.assertEqual(result.status, "confirmed", result.summary + result.evidence)
            self.assertEqual(app.users[0].password, "Alice-first-1")


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    unittest.main()
