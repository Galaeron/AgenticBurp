"""validators.oauth.complete_flows (P19): finished OAuth flows with accounts the run owns.

A small authorization server and client on 127.0.0.1 (testing_fixtures/oauth_server.py), safe as
built, with one word for each flaw and each odd but safe habit.
"""
import asyncio
import logging
import sqlite3
import unittest
from contextlib import closing
from urllib.parse import parse_qsl, urlsplit

from harness import global_throttle, security, store, store_writer
from harness.config_schema import resolve_operating_profile
from harness.testing_fixtures import oauth_server as server
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.testing_fixtures.oauth_runs import GATE, ask, context, finding, raw, run_flow
from harness.testing_fixtures.oauth_server import World
from harness.validators.factory import ValidatorFactory
from harness.validators.oauth_finish import (
    BINDING, LINK, PKCE, REDIRECT, REPLAY, SCOPE, Settings, changed_addresses, wider_scope)
from harness.validators.oauth_flow_validator import CWES, LEG
from harness.validators.oauth_known import KnownClient, Known
from harness.validators.oauth_walk import Wire
from harness.validators.probe_leg import Stopped

setUpModule, tearDownModule = module_temp_store()

FLAWS = {
    "any_address": (REDIRECT, "another host"), "address_prefix": (REDIRECT, "the registered path with a suffix"),
    "host_prefix": (REDIRECT, "the registered host with a suffix"),
    "user_info": (REDIRECT, "the registered host as user info before another host"),
    "checks_first": (REDIRECT, "a second redirect_uri after the registered one"),
    "checks_last": (REDIRECT, "a second redirect_uri before the registered one"),
    "verifier_ignored": (PKCE, "a wrong code_verifier"), "verifier_optional": (PKCE, "no code_verifier"),
    "challenge_optional": (PKCE, "a flow whose challenge was left out, redeemed with a verifier"),
    "plain_allowed": (PKCE, "a flow whose challenge was lowered to plain"),
    "code_twice": (REPLAY, "the same code a second time"),
    "code_by_any_client": (BINDING, "another client's id"),
    "code_for_any_address": (BINDING, "another redirect_uri in the token request"),
    "scope_from_token_request": (SCOPE, "more scope in the token request than was agreed to"),
    "unbound": (LINK, "one account's code finished in another account's session")}


class Base(unittest.TestCase):
    def setUp(self):
        stats = global_throttle.throttle.stats()
        self.addCleanup(global_throttle.configure, stats["rate_per_second"] if stats["enabled"] else 0.0,
                        stats["burst"] if stats["enabled"] else None)
        global_throttle.configure(0)

    def verdict(self, *words, case, **options):
        world = World(*words)
        return run_flow(world, [case], **options)[case], world

    def assertNothingLeft(self, world):
        self.assertEqual(len(world.tokens), 0, "a token of the run is still valid")


class FlawTests(Base):
    def test_each_flaw_is_confirmed_as_its_own_class_and_no_other(self):
        for word, (case, way) in FLAWS.items():
            with self.subTest(word):
                world = World(word)
                results = run_flow(world, CWES)
                confirmed = {c: r for c, r in results.items() if r.confirmed}
                self.assertEqual(list(confirmed), [case], {c: r.summary for c, r in results.items()})
                result = confirmed[case]
                self.assertTrue(result.summary.endswith(way), result.summary)
                self.assertIn(CWES[case], result.summary)
                self.assertEqual(result.mechanism_classes, (case,))
                ids = [result.baseline_artifact_id, result.attack_artifact_id, *result.control_artifact_ids]
                self.assertTrue(all(ids) and len(set(ids)) == len(ids) >= 3, ids)
                self.assertNothingLeft(world)
                self.assertEqual(world.login_posts, 1)

    def test_a_server_whose_refusal_ends_the_code(self):
        for word in ("verifier_ignored", "code_twice", "code_for_any_address", "scope_from_token_request"):
            with self.subTest(word):
                case = FLAWS[word][0]
                result, _ = self.verdict("burns", "asks_every_time", word, case=case)
                self.assertTrue(result.confirmed, result.summary)

    def test_a_code_in_the_fragment_counts(self):
        self.assertTrue(self.verdict("any_address", "fragment", case=REDIRECT)[0].confirmed)

    def test_the_general_class_gives_the_first_proven_one(self):
        result, _ = self.verdict("code_twice", case="oauth")
        self.assertTrue(result.confirmed)
        self.assertEqual(result.finding_class, REPLAY)

    def test_an_open_redirect_confirmed_in_this_run(self):
        def prepare(run):
            origin = run.experiment_context["captured"][0].url.split("/authorize")[0]
            run.observations.record_redirect_target(f"{origin}/app/go?to=x", "to", "https://oob-openredirect.example/t")
        result, world = self.verdict("origin_only", case=REDIRECT, prepare=prepare)
        self.assertTrue(result.confirmed)       # a path of the client's own comes first, and is enough
        ways = changed_addresses(KnownClient("c", redirects=["https://app.test/cb"]), [("https://app.test", "/go", "to")])
        self.assertEqual(ways["open_redirect"][2], "https://app.test/go")
        self.assertTrue(ways["open_redirect"][1][0].startswith("https://app.test/go?to=https://hx"))
        self.assertNotIn("open_redirect", changed_addresses(KnownClient("c", redirects=["https://app.test/cb"]),
                                                           [("https://other.test", "/go", "to")]))
        self.assertFalse([p for m, p in world.seen if p.startswith("/app/go")])


class SafeHabitTests(Base):
    def test_look_alikes_stay_unconfirmed(self):
        for words in ((), ("burns",), ("errors_as_200",), ("error_to_client",), ("error_names_address",), ("any_port",),
                      ("same_token_again",), ("second_revokes_first",), ("asks_every_time",), ("fragment",),
                      ("useless_token",), ("useless_token", "verifier_ignored", "code_twice"),
                      ("code_twice", "useless_second"), ("plain_allowed", "plain_in_document"), ("no_document",)):
            with self.subTest(words):
                results = run_flow(World(*words), CWES)
                self.assertEqual([r.summary for r in results.values() if r.confirmed], [])

    def test_what_stays_a_lead(self):
        for words, case, why in ((("same_token_again",), REPLAY, "same token again"),
                                 (("code_twice", "useless_second"), REPLAY, "works nowhere"),
                                 (("plain_allowed", "plain_in_document"), PKCE, "RFC 7636")):
            with self.subTest(words):
                result, _ = self.verdict(*words, case=case)
                self.assertEqual((result.status, raw(result).get("lead")), ("not_confirmed", True))
                self.assertIn(why, result.summary)
        result, _ = self.verdict("second_revokes_first", case=SCOPE)
        self.assertNotIn("lead", raw(result))

    def test_a_token_needs_a_read_that_tells(self):
        """Without a captured read a token proves nothing, whatever the server let through."""
        result, _ = self.verdict("verifier_ignored", case=PKCE, held=lambda w: server.captures(w, reads=False))
        self.assertFalse(result.confirmed)
        self.assertIn("tells a working token from none", result.summary)

    def test_a_read_that_answers_anybody_tells_nothing(self):
        result, _ = self.verdict("verifier_ignored", "public_api", case=PKCE)
        self.assertFalse(result.confirmed)
        self.assertIn("tells a working token from none", result.summary)

    def test_every_token_of_the_proof_has_to_work(self):
        result, _ = self.verdict("verifier_ignored", "wrong_tires", case=PKCE)
        self.assertEqual((result.status, raw(result)["lead"]), ("not_confirmed", True))
        self.assertIn("did not hold in the closing repeats", result.summary)

    def test_the_ordinary_token_has_to_work_beside_the_wider_one(self):
        """A dead token is refused everywhere: that it does not open the read shows nothing."""
        result, _ = self.verdict("scope_from_token_request", "ordinary_tires", case=SCOPE)
        self.assertEqual((result.status, raw(result)["lead"]), ("not_confirmed", True))
        result, _ = self.verdict("scope_from_token_request", case=SCOPE, held=lambda w: [
            c for c in server.captures(w) if not c.url.endswith("/api/me")])
        self.assertFalse(result.confirmed)

    def test_a_loopback_client_may_use_any_port(self):
        client = KnownClient("c", redirects=["http://127.0.0.1:5001/cb"])
        self.assertTrue(client.registered("http://127.0.0.1:6002/cb"))
        self.assertFalse(client.registered("http://127.0.0.1:6002/cb/x"))
        self.assertFalse(KnownClient("c", redirects=["https://app.test/cb"]).registered("https://app.test:8443/cb"))


class NothingLeavesTests(Base):
    def test_no_redirect_address_is_visited(self):
        """Only the account link finishes a callback, and only the client's own."""
        for word in ("any_address", "address_prefix", "checks_first", "verifier_ignored"):
            world = World(word)
            contexts = []
            run_flow(world, CWES, prepare=contexts.append)
            self.assertEqual([p for _, p in world.seen if p.startswith("/app/callback")], [], word)
            hosts = {urlsplit(e.url).hostname for e in contexts[0].gate.audit_log}
            self.assertEqual(hosts, {"127.0.0.1"})

    def test_an_issuer_outside_the_scope_gets_nothing(self):
        world = World()

        def held(world):
            exchanges = server.captures(world)
            exchanges[0].url = exchanges[0].url.replace(world.base, "https://idp.example.test")
            return [exchanges[1], exchanges[0]]     # the token request in scope is the one handed over
        result = run_flow(world, [REDIRECT], held=held)[REDIRECT]
        self.assertEqual(result.status, "inconclusive")
        self.assertIn("idp.example.test, which is not in the allowed hosts", result.summary)
        self.assertEqual([p for _, p in world.seen if "well-known" not in p], [])

    def test_secrets_are_in_no_result_log_evidence_or_ledger(self):
        records = []

        class Collect(logging.Handler):
            def emit(self, record):
                records.append(self.format(record))
        handler, root = Collect(level=logging.DEBUG), logging.getLogger()
        levels = {n: logging.getLogger(n).level for n in ("", "httpx", "harness.safety_gate")}
        root.addHandler(handler)
        security.install_privacy_log_filters()      # as the server does for its handlers
        self.addCleanup(root.removeHandler, handler)
        for name, level in levels.items():
            self.addCleanup(logging.getLogger(name).setLevel, level)
            logging.getLogger(name).setLevel(logging.DEBUG)
        for words in (("verifier_ignored", "asks_every_time"), ("any_address", "fragment"), ("code_twice", "login_by_json"),
                      ("unbound",), ("scope_from_token_request", "no_revocation")):
            with self.subTest(words):
                world, contexts = World(*words), []
                results = run_flow(world, CWES, prepare=contexts.append, by_json="login_by_json" in words)
                self.assertTrue(any(r.confirmed for r in results.values()))
                store_writer.drain_deferred_writes()
                audit = [e.url for e in contexts[0].gate.audit_log]
                with closing(sqlite3.connect(store._DB_PATH)) as conn:
                    tables = [r[0] for r in conn.execute("select name from sqlite_master where type='table'")]
                    rows = [str([bytes(c).decode("utf-8", "replace") if isinstance(c, bytes) else c for c in row])
                            for t in tables for row in conn.execute(f'select * from "{t}"')]
                places = {"results": [repr(r) for r in results.values()], "log": records, "gate": audit, "store": rows}
                self.assertGreater(len(world.secrets), 10)
                self.assertTrue(records and audit and rows)
                self.assertTrue(any("[withheld" in text for text in rows), "the sends are not in the evidence at all")
                for place, texts in places.items():
                    text = "\n".join(texts)
                    self.assertEqual([s for s in world.secrets if s in text], [], place)

    def test_what_stays_valid_is_said(self):
        result, world = self.verdict("no_revocation", case=REPLAY)
        self.assertGreater(len(world.tokens), 0)
        self.assertEqual(raw(result)["tokens"]["left_valid"], len(world.tokens))
        self.assertRegex(result.summary, r"tokens of the run's own account stay valid \(until 20\d\d-")
        result, world = self.verdict(case=REPLAY)
        self.assertEqual(raw(result)["tokens"]["left_valid"], 0)
        self.assertNothingLeft(world)


class AccountTests(Base):
    def test_a_login_that_fails_or_asks_for_more_ends_the_account(self):
        for word, why, posts in (("captcha", "captcha", 0), ("second_factor", "second factor", 1), ("locked", "locked", 1),
                                 ("wrong_password_always", "did not sign it in", 1)):
            for by_json in (False, True) if word in ("locked", "wrong_password_always") else (False,):
                with self.subTest(word, by_json=by_json):
                    world = World(word, *(["login_by_json"] if by_json else []))
                    results = run_flow(world, CWES, by_json=by_json)
                    self.assertFalse(any(r.confirmed for r in results.values()))
                    self.assertIn(why, results[PKCE].summary)
                    self.assertEqual(world.login_posts, posts)

    def test_only_accounts_the_run_owns(self):
        for options in ({"sessions": False}, {"logins": ""}):
            result, world = self.verdict("any_address", case=REDIRECT, **options)
            self.assertFalse(result.confirmed)
            self.assertEqual((world.login_posts, world.issued, world.consents), (0, 0, 0))

    def test_a_stored_session_is_enough(self):
        world = World("any_address")

        def prepare(run):
            world.logins["kept-session-1"] = "alice"
            run.sessions.register("identity:carol", "carol", {"Cookie": "idp=kept-session-1"}, allowed_origins=[world.base], name="carol")
        result = run_flow(world, [REDIRECT], sessions=False, prepare=prepare)[REDIRECT]
        self.assertTrue(result.confirmed, result.summary)
        self.assertEqual(world.login_posts, 0)

    def test_consent_for_more_than_the_capture_shows_is_not_given(self):
        result, world = self.verdict("extra_scope_on_page", "any_address", case=REDIRECT)
        self.assertEqual(world.consents, 0)
        self.assertEqual(result.status, "inconclusive")
        self.assertIn("more scopes than the capture shows", result.summary)


class LinkTests(Base):
    def test_the_link_is_taken_off_again(self):
        result, world = self.verdict("unbound", case=LINK)
        self.assertTrue(result.confirmed)
        self.assertEqual(world.links, {"alice": set(), "bob": set()})
        self.assertEqual(sum(p == "/app/account/unlink" for _, p in world.seen), 3)

    def test_without_a_way_back_it_is_a_lead_and_nothing_is_linked(self):
        result, world = self.verdict("unbound", case=LINK, held=lambda w: [
            c for c in server.captures(w) if "unlink" not in c.url])
        self.assertTrue(raw(result)["lead"])
        self.assertIn("no captured request takes a linked login off again", result.summary)
        self.assertFalse([p for _, p in world.seen if p.startswith("/app/callback")])

    def test_a_way_back_that_fails_is_said_and_ends_it(self):
        result, world = self.verdict("unbound", "steals_unlink", case=LINK)
        self.assertFalse(result.confirmed)
        self.assertIn("LEFT CHANGED: the login of alice may still be linked to bob's account", result.summary)
        self.assertEqual(sum(p == "/app/account/unlink" for _, p in world.seen), 1)

    def test_a_page_that_does_not_come_back_as_it_was_is_said(self):
        """The way back took off another login too, one the second account had before."""
        world = World("unbound")
        world.links["bob"].add("carol")
        result = run_flow(world, [LINK])[LINK]
        self.assertFalse(result.confirmed)
        self.assertIn("LEFT CHANGED", result.summary)
        self.assertEqual(sum(p == "/app/account/unlink" for _, p in world.seen), 1)

    def test_a_link_that_was_there_before_is_left_alone(self):
        world = World("unbound")
        world.links["bob"].add("alice")
        result = run_flow(world, [LINK])[LINK]
        self.assertFalse(result.confirmed)
        self.assertEqual(world.links["bob"], {"alice"})
        self.assertFalse([p for _, p in world.seen if "unlink" in p])

    def test_a_client_that_ties_its_callback_is_not_tried(self):
        result, world = self.verdict(case=LINK, held=lambda w: server.captures(w) + [
            server.exchange(w, "GET", "/app/account", user="bob"),
            server.exchange(w, "POST", "/app/account/unlink", user="bob", body="a=b", status=200)])
        self.assertFalse(result.confirmed or raw(result).get("lead"))
        self.assertFalse([p for _, p in world.seen if "/app/callback" in p])


class LimitTests(Base):
    def test_gates_and_ceiling(self):
        for gate, code in (({"active_enabled": False}, "active_disabled"), ({"allow_mutating_replay": False}, "mutating_replay_off"),
                           ({"mutating_ceiling_by_check": {}}, "ceiling_missing"),
                           ({"mutating_ceiling_by_check": {LEG: 15}}, "ceiling_too_low")):
            with self.subTest(code):
                result, world = self.verdict("any_address", case=REDIRECT, gate=gate)
                self.assertEqual((result.status, result.guardrail["code"], world.seen), ("skipped", code, []))

    def test_each_client_is_examined_once_and_two_a_run(self):
        async def go(world):
            exchanges = server.captures(world)
            exchanges += [server.authorization(world, "third")]
            run = context(world, exchanges)
            async with run:
                first = await ask(run, exchanges[0], [PKCE])
                sent = len(world.seen)
                again = await ask(run, exchanges[0], [PKCE, REPLAY])
                self.assertEqual(len(world.seen), sent)     # both come from the examination
                second = await ask(run, exchanges[2], [PKCE])
                sent = len(world.seen)
                third = await ask(run, exchanges[-1], [PKCE])
                self.assertEqual(len(world.seen), sent)
                return first, again, second, third
        world = World()
        with LoopbackApp(world) as app:
            world.base = app.base
            first, again, second, third = asyncio.run(go(world))
        self.assertEqual(first[PKCE].status, "not_confirmed")
        self.assertEqual((again[PKCE].status, again[REPLAY].status), ("skipped", "not_confirmed"))
        self.assertEqual(second[PKCE].status, "not_confirmed")
        self.assertIn("examined its 2 clients", third[PKCE].summary)
        self.assertEqual(world.login_posts, 1)

    def test_at_most_four_codes_to_examine_and_twenty_writes_a_budget(self):
        for words in ((), ("burns", "asks_every_time"), ("verifier_ignored", "asks_every_time"),
                      ("code_twice", "asks_every_time"), ("scope_from_token_request", "asks_every_time"), ("unbound", "asks_every_time")):
            with self.subTest(words):
                world, contexts = World(*words), []
                results = run_flow(world, CWES, prepare=contexts.append)
                self.assertLessEqual(max(raw(r)["flows_examined"] for r in results.values() if r.raw_output), 4)
                counts = contexts[0].gate._mutating_counts
                self.assertLessEqual(max(counts.values()), 20, counts)
                self.assertFalse([r.guardrail for r in results.values() if r.guardrail])

    ALL = ("verifier_ignored", "code_twice", "code_for_any_address", "scope_from_token_request", "any_address", "asks_every_time")

    def test_one_total_for_a_client_over_all_its_findings(self):
        """A server with several flaws: once the client's total is used up the open proofs end as leads.
        The shipped total pays for all that four codes can show."""
        for most in (60, 30):
            world, runs = World(*self.ALL), []
            results = run_flow(world, [*CWES, "oauth"], settings=Settings(max_writes=most), prepare=runs.append)
            counts = runs[0].gate._mutating_counts
            spent = sum(n for key, n in counts.items() if not key.endswith(":revoke"))
            self.assertLessEqual(spent, most, counts)
            self.assertLessEqual(max(counts.values()), 20)
            leads = [r for r in results.values() if r.raw_output and raw(r).get("lead") and f"total of {most} writes" in r.summary]
            self.assertEqual(bool(leads), most == 30, {c: r.summary[:200] for c, r in results.items()})
            self.assertTrue(any(r.confirmed for r in results.values()))
            self.assertNothingLeft(world)

    def test_an_undo_is_sent_when_the_total_is_used_up(self):
        for most in range(5, 16):
            with self.subTest(most):
                world = World("unbound")
                run_flow(world, [LINK], settings=Settings(max_writes=most))
                self.assertEqual(world.links, {"alice": set(), "bob": set()})

    def test_only_issued_tokens_go_out_under_the_revocations_key(self):
        for words in (("code_twice",), ("verifier_ignored", "no_revocation"), ("unbound",)):
            world, asked = World(*words), []

            def prepare(run):
                real = run.gate.authorize

                def authorize(**kw):
                    asked.append((kw["finding_id"] or "", kw["method"], urlsplit(kw["url"]).path, kw["body"]))
                    return real(**kw)
                run.gate.authorize = authorize
            run_flow(world, CWES, prepare=prepare)
            revocations = [a for a in asked if a[0].endswith(":revoke")]
            self.assertEqual(bool(revocations), "no_revocation" not in words)
            self.assertEqual({a[1:3] for a in revocations}, {("POST", "/revoke")} if revocations else set())
            sent = [dict(parse_qsl(a[3]))["token"] for a in revocations]
            self.assertLessEqual(set(sent), set(world.given))
            self.assertEqual(len(sent), len(set(sent)))         # the access and the refresh token, once each

    def test_nothing_else_leaves_while_tokens_are_revoked(self):
        wire = Wire.__new__(Wire)
        wire.revoking = "https://i.test/revoke", {"d1": 2}
        wire._count("POST", "https://i.test/revoke", False, "undo", "d1")
        for method, url, digest in (("GET", "https://i.test/revoke", "d1"), ("POST", "https://i.test/token", "d1"),
                                    ("POST", "https://i.test/revoke", "other"), ("POST", "https://i.test/revoke", "")):
            with self.assertRaises(Stopped):
                wire._count(method, url, False, "undo", digest)
        wire._count("POST", "https://i.test/revoke", False, "undo", "d1")
        with self.assertRaises(Stopped):
            wire._count("POST", "https://i.test/revoke", False, "undo", "d1")

    def test_settings(self):
        section = ValidatorFactory({"validators": {"oauth": {"max_flows": 99, "max_clients": 9, "proof_repeats": 1}}}).section("oauth")
        got = Settings.of(section)
        self.assertEqual((got.max_flows, got.max_clients, got.proof_repeats, got.max_writes), (8, 2, 3, 60))


class OffTests(Base):
    CAPTURED = "http://{}/authorize?response_type=code&client_id=shop&redirect_uri=http%3A%2F%2Fapp.test%2Fcb&state=abcdefgh12"

    def test_off_by_default_and_under_passive_only(self):
        self.assertFalse(ValidatorFactory(None).enabled(LEG))
        self.assertTrue(ValidatorFactory({"validators": {"oauth": {"complete_flows": True}}}).enabled(LEG))
        config = resolve_operating_profile({"validators": {"oauth": {"complete_flows": True}}}, "passive-only")
        self.assertIs(config["validators"]["oauth"]["complete_flows"], False)
        self.assertFalse(ValidatorFactory(config).enabled(LEG))

    def test_with_the_switch_off_the_same_requests_go_out(self):
        """The registry of the shipped config, and the same without the section: one changed
        redirect_uri, sent by oauth_validator, and nothing of the new leg."""
        from harness.validators.registry import ValidatorRegistry
        sent = {}
        for name, section in (("shipped", {"complete_flows": False}), ("absent", {}), ("on", {"complete_flows": True})):
            world = World()
            with LoopbackApp(world) as app:
                world.base = app.base
                exchanges = server.captures(world)

                async def go():
                    run = context(world, exchanges)
                    registry = ValidatorRegistry({"server": {"allowed_hosts": ["127.0.0.1"]},
                                                  "validators": {**GATE, "oauth": section}})
                    async with run:
                        found = registry.for_finding(finding("oauth"), exchanges[0], run_context=run)
                        for check in (c for c in found if c.name in ("oauth_validator", LEG)):
                            check.run_context = run
                            await check.validate(finding("oauth"), exchanges[0])
                asyncio.run(go())
            sent[name] = [(m, urlsplit(p).path, "oauth-validator-probe" in p) for m, p in world.seen]
        self.assertEqual(sent["shipped"], [("GET", "/authorize", True)])
        self.assertEqual(sent["shipped"], sent["absent"])
        self.assertEqual(sent["on"][0], sent["shipped"][0])
        self.assertGreater(len(sent["on"]), 10)


class KnownTests(Base):
    def test_a_client_known_only_by_its_token_request_and_the_document(self):
        world = World("any_address")
        result = run_flow(world, [REDIRECT], held=lambda w: [server.redemption(w)] + server.captures(w)[4:])[REDIRECT]
        self.assertTrue(result.confirmed, result.summary)
        self.assertIn("client 'shop'", result.summary)

    def test_a_document_without_a_client(self):
        world = World()
        result = run_flow(world, [REDIRECT], held=lambda w: [server.exchange(w, "GET", "/.well-known/openid-configuration")])[REDIRECT]
        self.assertEqual(result.status, "inconclusive")
        self.assertIn("no capture shows a client", result.summary)

    def test_a_secret_that_is_not_known(self):
        def held(world):
            return [server.authorization(world, "partner"), *server.captures(world)[4:]]
        result, world = self.verdict("code_twice", case=REPLAY, held=held)
        self.assertFalse(result.confirmed)
        self.assertIn("knows no secret", result.summary)

    def test_what_the_server_says_of_itself_is_no_finding(self):
        result, _ = self.verdict("old_grants", "address_prefix", case=PKCE)
        seen = " ".join(raw(result)["observed"])
        for words in ("password grant", "implicit grant", "register themselves", "matched by its beginning"):
            self.assertIn(words, seen)
        self.assertEqual(result.status, "not_confirmed")
        self.assertNotIn("lead", raw(result))

    def test_wider_scope(self):
        client = KnownClient("a", authorize_url="https://i.test/a", asked={"scope": "openid"})
        known = Known([])
        known.documents["https://i.test"] = {"scopes_supported": ["openid", "reports", "offline_access", 7]}
        self.assertEqual(wider_scope(client, known), "openid reports")
        self.assertEqual(wider_scope(client, Known([])), "")


if __name__ == "__main__":
    unittest.main()
