"""validators.password_checks (P22): listed accounts only, five tries each in the engagement, stop at a lockout sign."""
import asyncio
import hashlib
import hmac
import json
import multiprocessing
import os
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from harness import global_throttle, guardrails, password_tries, store, store_state
from harness.config_schema import resolve_operating_profile
from harness.engagement_terms import EngagementTerms, TermsError
from harness.run_context import RunContext
from harness.test_session_identity import stored
from harness.testing_fixtures.fake_store import temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.testing_fixtures.oauth_runs import InProcess
from harness.testing_fixtures.password_app import OWN, PasswordApp, held
from harness.testing_fixtures.session_app import FORM, finding
from harness.validators import password_checks_validator as checks
from harness.validators.factory import ValidatorFactory
from harness.validators.password_candidates import VENDOR_DEFAULTS, candidates, read_file
from harness.validators.password_checks_validator import PasswordChecksValidator, PasswordSettings

FAST = {"pause_seconds": 0.0}


async def ask(app, *, accounts=("admin",), own=True, gate=None, in_process=False, settings=None, config=None, prepare=None):
    """One run of the check against `app`, as a run with these accounts on its list asks it."""
    exchanges = held(app)
    listed = [{"login": app.base + "/login", "account": name} for name in accounts]
    run = RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=3000,
                            config={**(config or {}), "engagement_terms": {"password_accounts": listed}}, gate_config={
                                "active_enabled": True, "allow_mutating_replay": True,
                                "mutating_ceiling_by_check": {"password_checks": 20}, **(gate or {})})
    run.sessions.register("identity:tester", OWN[0], {"Cookie": "sid=stored-tester"}, allowed_origins=[app.base], name=OWN[0])
    if own:
        run.sessions.set_login("identity:tester", {"method": "POST", "path": "/login", "content_type": FORM, "cookie": "sid",
                                                   "body": f"username={OWN[0]}&password={OWN[1]}"}, app.base)
    run.experiment_context = {"captured": exchanges}
    async with run:
        if prepare:
            prepare(run)
        if in_process:
            stand_in = InProcess(app, run)
            run.target_transport = lambda: stand_in
        check = PasswordChecksValidator(allowed_hosts=["127.0.0.1"], run_context=run,
                                        settings=PasswordSettings(**{**FAST, **(settings or {})}))
        return await check.validate(finding(check.finding_class), exchanges[0])


def served(app, **kw):
    with LoopbackApp(app) as server:
        app.base = server.base
        return asyncio.run(ask(app, **kw))


def _reserve_in_process(path, results):
    store._DB_PATH = Path(path)
    results.put(sum(not password_tries.reserve("http://t.test/login", ["admin"], page_limit=99) for _ in range(5)))


class Base(unittest.TestCase):
    def setUp(self):
        temp_store(self)
        stats = global_throttle.throttle.stats()
        self.addCleanup(global_throttle.configure, stats["rate_per_second"] if stats["enabled"] else 0.0,
                        stats["burst"] if stats["enabled"] else None)
        global_throttle.configure(0)

    def tried(self, app, name="admin"):
        return [p for who, p in app.tried if who == name]

    def assertStopped(self, app, result, tries, why):
        self.assertEqual((result.status, len(self.tried(app))), ("inconclusive", tries), result.summary)
        self.assertIn(why, result.summary)


class ProofTests(Base):
    def test_a_vendor_default_is_confirmed_with_controls_and_a_repeat(self):
        app = PasswordApp()
        result = served(app)
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertIn("the vendor's default password for Grafana signs in as 'admin' (CWE-1392)", result.summary)
        self.assertIn("opened this account 2 of 2 times, 3 random passwords were refused; a login that lets anybody in now and then "
                      "would look the same", result.evidence)
        ids = [result.baseline_artifact_id, result.attack_artifact_id, *result.control_artifact_ids]
        self.assertTrue(all(ids) and len(set(ids)) == len(ids) == 4, ids)
        self.assertEqual(result.finding_class, "default_credentials")
        tried = self.tried(app)
        self.assertEqual([p == "admin" for p in tried], [False, True, False, False, True])
        self.assertEqual(len(set(tried)), 4)
        self.assertEqual(self.tried(app, OWN[0]), [OWN[1]] * 2)     # before the repeat and at the end
        self.assertEqual(app.tried[-1][0], OWN[0])
        self.assertEqual({who for who, _ in app.tried}, {"admin", OWN[0]})
        self.assertNotIn("admin", app.sessions.values())        # logged out
        self.assertEqual({p for _, p in app.log} - {"/login", "/profile", "/logout", "/"}, set())

    def test_an_entry_of_the_file_is_named_by_its_number_and_shown_nowhere(self):
        app = PasswordApp(password="Quiet-River-88")
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "own.txt"
            file.write_text("root\tnot-for-admin\n\nadmin\tQuiet-River-88\n", encoding="utf-8")
            with self.assertLogs(level="DEBUG") as logs:
                result = served(app, settings={"password_file": str(file)})
        self.assertIn("entry 2 of the operator's file signs in as 'admin' (CWE-521)", result.summary)
        self.assertEqual(result.finding_class, "guessable_password")
        self.assertEqual(len(self.tried(app)), 5)               # the default was the first candidate
        text = repr(result) + stored() + "\n".join(logs.output)
        self.assertIn("127.0.0.1", text)
        for secret in {*self.tried(app), OWN[1], "not-for-admin"} - {"admin"}:
            self.assertNotIn(secret, text)

    def test_wrong_passwords_are_no_finding(self):
        app = PasswordApp(password="Not-Known-1")
        result = served(app, settings={"company": "Acme"})
        self.assertEqual((result.status, len(self.tried(app))), ("not_confirmed", 3), result.summary)
        self.assertIn("Nothing observed", result.summary)

    def test_a_page_that_lets_anybody_in_and_a_guest_session_prove_nothing(self):
        app = PasswordApp("any_password")
        self.assertStopped(app, served(app), 1, "a random password signs in too")
        app = PasswordApp("guest")
        result = served(app, accounts=("root",), settings={"company": "Acme"})
        self.assertNotIn("Lead", result.summary)
        self.assertEqual(len(self.tried(app, "root")), 3)

    def test_a_sessions_page_is_needed_before_the_first_try(self):
        app = PasswordApp()
        result = served(app, prepare=lambda run: run.experiment_context.update(captured=held(app)[::2]))
        self.assertStopped(app, result, 0, "no page of the run shows")

    def test_a_page_that_names_everybody_to_everybody_gives_no_tries(self):
        app = PasswordApp("names_all")
        self.assertStopped(app, served(app), 0, "no page of the run shows")

    def test_a_page_that_names_the_account_only_at_first_proves_nothing(self):
        app = PasswordApp("forgets")
        self.assertStopped(app, served(app), 5, "every time")

    def test_every_try_stands_at_the_same_place_among_all_requests(self):
        app = PasswordApp()
        real, places = app.login, []

        def login(user, password):
            if user == "admin":
                places.append(len(app.log) % 6)
            return real(user, password)
        app.login = login
        self.assertEqual(served(app).status, "confirmed")
        self.assertEqual((len(places), len(set(places))), (5, 1), places)

    def test_a_session_that_cannot_be_ended_is_said(self):
        self.assertIn("a session was left open", served(PasswordApp("no_logout")).evidence)

    def test_without_a_repeat_that_fits_no_turns_it_is_a_lead(self):
        app = PasswordApp()
        result = served(app, own=False)
        self.assertEqual((result.status, len(self.tried(app))), ("not_confirmed", 4))
        self.assertIn("Lead, not confirmed", result.summary)
        temp_store(self)
        app = PasswordApp()
        self.assertIn("no try left", served(app, settings={"max_tries_per_account": 4}).summary)


class StopTests(Base):
    def test_each_sign_ends_the_account_at_once(self):
        for word, tries, why in (("lock_1", 2, "sign of a lockout"), ("captcha_2", 3, "captcha"), ("counts", 1, "counts the tries"),
                                 ("other_words_1", 2, "unlike the one"), ("soft_2", 3, "more slowly"), ("second_factor", 2, "second factor")):
            with self.subTest(word):
                temp_store(self)
                app = PasswordApp(word, password="admin" if word == "second_factor" else "Not-Known-1")
                result = served(app, settings={"company": "Acme"})
                self.assertStopped(app, result, tries, why)
                self.assertStopped(app, served(app), tries, "ended earlier, for good")

    def test_a_lockout_after_three_or_five_is_met_or_not_reached(self):
        app = PasswordApp("lock_3", password="Not-Known-1")
        served(app, settings={"company": "Acme"})
        self.assertEqual((len(self.tried(app)), app.wrong["admin"]), (3, 3))
        temp_store(self)
        app = PasswordApp("lock_5")
        self.assertEqual(served(app).status, "confirmed")
        self.assertEqual(app.wrong["admin"], 3)

    def test_a_lockout_by_address_is_said_first_and_ends_the_login(self):
        app = PasswordApp("address_3", password="Not-Known-1")
        result, later = served(app, settings={"company": "Acme"}), None
        self.assertIn("POSSIBLE LOCKOUT BY ADDRESS", result.summary[:60])
        temp_store(self)
        app = PasswordApp("address_3", password="Not-Known-1")
        with LoopbackApp(app) as server:
            app.base = server.base
            asyncio.run(ask(app, settings={"company": "Acme"}))
            later = asyncio.run(ask(app, accounts=("root",), settings={"company": "Acme"}))
        self.assertStopped(app, later, 3, "ended earlier")
        self.assertEqual(self.tried(app, "root"), [])

    def test_two_accounts_with_a_sign_end_the_login(self):
        app = PasswordApp("counts")
        app.passwords["carol"] = "x"
        with LoopbackApp(app) as server:
            app.base = server.base
            result = asyncio.run(ask(app, accounts=("admin", "root"), settings={"company": "Acme"}))
            self.assertEqual(result.status, "inconclusive")
            asyncio.run(ask(app, accounts=("carol",), settings={"company": "Acme"}))
        self.assertEqual(self.tried(app, "carol"), [])

    def test_a_mail_about_a_lockout_ends_the_account(self):
        app = PasswordApp()
        with tempfile.TemporaryDirectory() as folder:
            real = app.login

            def login(user, password):
                if user == "admin" and not self.tried(app):
                    Path(folder, "1.eml").write_text("To: admin@test.example\nSubject: Failed sign-in\n\nSomebody tried.\n", encoding="utf-8")
                return real(user, password)
            app.login = login
            result = served(app, config={"mail_sink": {"enabled": True, "folder": folder, "addresses": {"admin": "admin@test.example"}}})
        self.assertStopped(app, result, 1, "a mail about")


class LimitTests(Base):
    def test_a_restart_and_a_second_run_give_no_new_tries(self):
        app = PasswordApp(password="Not-Known-1")
        with LoopbackApp(app) as server:
            app.base = server.base
            for _ in range(3):
                asyncio.run(ask(app, settings={"company": "Acme"}))
            self.assertEqual(len(self.tried(app)), 3)

            async def cut_short():
                """A run that dies right after a send: the try stays counted."""
                task = asyncio.ensure_future(ask(app, accounts=("root",), settings={"company": "Acme"}))
                while not self.tried(app, "root"):
                    await asyncio.sleep(0)
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
            asyncio.run(cut_short())
            for _ in range(3):
                asyncio.run(ask(app, accounts=("root",), settings={"company": "Acme"}))
        self.assertLessEqual(len(self.tried(app, "root")), 5)
        self.assertGreaterEqual(password_tries.known(app.base + "/login", ["root"]).used, len(self.tried(app, "root")))

    def test_two_runs_at_once_share_the_five(self):
        app = PasswordApp(password="Not-Known-1")

        async def both():
            return await asyncio.gather(*(ask(app, settings={"company": "Acme"}) for _ in range(4)))
        with LoopbackApp(app) as server:
            app.base = server.base
            asyncio.run(both())
        self.assertLessEqual(len(self.tried(app)), 5)

    def test_threads_and_processes_at_once_get_five_together(self):
        self.assertEqual(password_tries.MOST_TRIES, 5)
        given = []
        threads = [threading.Thread(target=lambda: given.append(sum(
            not password_tries.reserve("http://t.test/login", ["root"], page_limit=99) for _ in range(5)))) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sum(given), 5)
        context = multiprocessing.get_context("spawn")
        results = context.Queue()
        processes = [context.Process(target=_reserve_in_process, args=(str(store._DB_PATH), results)) for _ in range(3)]
        for p in processes:
            p.start()
        self.assertEqual(sum(results.get(timeout=60) for _ in processes), 5)
        for p in processes:
            p.join()

    def test_no_caller_and_no_setting_goes_past_five(self):
        login = "http://t.test/login"
        for i in range(9):
            why = password_tries.reserve(login, ["admin"], account_limit=50, page_limit=50)
            self.assertEqual(bool(why), i >= 5)
        for login, name in (("http://t.test/login/", "ADMIN "), ("https://T.test:8443/api/other", "admin"), ("http://t.test/login?x=1", "Admin")):
            self.assertTrue(password_tries.reserve(login, [name]), login)
        self.assertEqual(password_tries.reserve("http://other.test/login", ["admin"]), "")
        section = mock.Mock(max_tries_per_account=50, max_tries_per_login=10**6, pause_seconds=-1, password_file="", company="")
        self.assertEqual(PasswordSettings.of(section).max_tries_per_account, 5)
        self.assertEqual(PasswordSettings.of(section).max_tries_per_login, 100)

    def test_wipes_other_stores_and_new_lists_keep_the_count_and_no_name(self):
        password_tries.reserve("http://t.test/login", ["admin", "chief@t.test"])
        store.wipe_engagement("t.test")
        legacy = store.legacy_store_path()
        with mock.patch.object(store_state, "_ACTIVE_ENGAGEMENT", "other"), mock.patch.object(store_state, "_LEGACY_DB_PATH", legacy), \
                mock.patch.object(store_state, "_ACTIVE_STORE_PATH", legacy.parent / "engagements" / "x.db"), \
                mock.patch.object(store_state, "_DB_PATH", legacy.parent / "engagements" / "x.db"):
            self.assertEqual(password_tries.known("http://t.test/login", ["admin"]).used, 1)
        self.assertEqual(password_tries.known("http://t.test/login", ["CHIEF@t.test"]).used, 1)
        for _ in range(9):
            password_tries.reserve("http://t.test/login", ["admin"])
            password_tries.reserve("http://t.test/login", ["chief@t.test", "admin"])
        self.assertEqual(password_tries.known("http://t.test/login", ["chief@t.test"]).used, 5)
        raw = (legacy.parent / "password_tries.db").read_bytes()
        for name in (b"admin", b"chief", b"t.test"):
            self.assertNotIn(name, raw)

    def test_another_spelling_of_the_address_goes_on_with_the_count(self):
        for urls in (("http://localhost:81/login", "http://127.0.0.1:81/login", "http://[::1]:81/Login/"),
                     ("http://t.test/login", "https://t.test/login", "https://t.test:443/a/../login"),
                     ("http://b\u00fccher.test/login", "http://xn--bcher-kva.test/login", "http://xn--bcher-kva.test./login")):
            for url in urls:
                self.assertEqual(password_tries.reserve(url, ["admin"]), "", url)
            for url in urls:
                known = password_tries.known(url, ["admin"])
                self.assertEqual((known.used, known.page_used), (3, 3), url)
            self.assertEqual([password_tries.reserve(url, ["admin"]) == "" for url in urls], [True, True, False])
            password_tries.end(urls[0], ["root"], "locked")
            self.assertEqual(password_tries.known(urls[1], ["root"]).ended, "locked")

    def test_what_was_counted_under_an_older_spelling_is_added(self):
        """Rows as they were written before the spellings were one."""
        password_tries.reserve("http://other.test/", ["x"])
        folder = store.legacy_store_path().parent
        key = (folder / ".password_tries_key").read_bytes()

        def subject(*what):
            return hmac.new(key, "\0".join(what).encode(), hashlib.sha256).hexdigest()
        with closing(sqlite3.connect(folder / "password_tries.db")) as conn, conn:
            for host, tries in (("127.0.0.1", 2), ("localhost", 1)):
                page, account = subject("page", host, "80", "/Login"), subject("account", host, "admin")
                conn.execute("INSERT INTO password_tries VALUES (?, ?, ?, ?, '', 0)", (page, "", "", tries))
                conn.execute("INSERT INTO password_tries VALUES (?, ?, ?, ?, '', 0)", (account, page, account, tries))
        login = "http://[::1]:80/Login"
        known = password_tries.known(login, ["admin"])
        self.assertEqual((known.used, known.page_used), (3, 3))
        self.assertEqual([password_tries.reserve(login, ["admin"]) == "" for _ in range(3)], [True, True, False])

    def test_a_lost_count_or_key_ends_the_tries(self):
        folder = store.legacy_store_path().parent
        for lost in ("password_tries.db", ".password_tries_key"):
            with self.subTest(lost):
                for name in ("password_tries.db", ".password_tries_key"):
                    (folder / name).unlink(missing_ok=True)
                self.assertEqual(password_tries.reserve("http://t.test/login", ["admin"]), "")
                if os.name == "posix":
                    self.assertEqual((folder / ".password_tries_key").stat().st_mode & 0o777, 0o600)
                (folder / lost).unlink()
                app = PasswordApp()
                self.assertStopped(app, served(app), 0, "cannot be counted")

    def test_the_limit_of_the_login_holds_for_all_its_accounts(self):
        app = PasswordApp(password="Not-Known-1")
        served(app, accounts=("admin", "root"), settings={"company": "Acme", "max_tries_per_login": 6})
        self.assertEqual((len(self.tried(app)), len(self.tried(app, "root"))), (3, 0))

    def test_a_lower_limit_sends_less(self):
        app = PasswordApp(password="Not-Known-1")
        served(app, settings={"company": "Acme", "max_tries_per_account": 4})
        self.assertEqual(len(self.tried(app)), 2)
        temp_store(self)
        app = PasswordApp()
        self.assertStopped(app, served(app, settings={"max_tries_per_account": 3}), 0, "a proof needs 4 more")

    def test_a_pause_stands_between_two_tries(self):
        slept = []

        async def sleep(seconds):
            slept.append(seconds)
        with mock.patch.object(checks, "_sleep", sleep):
            served(PasswordApp(), settings={"pause_seconds": 30.0})
        self.assertEqual(len(slept), 4)
        self.assertGreater(min(slept), 20)

    def test_without_a_count_nothing_is_sent(self):
        app = PasswordApp()
        with mock.patch.object(password_tries, "reserve", side_effect=sqlite3.OperationalError("locked")):
            self.assertStopped(app, served(app), 0, "cannot be counted")


class ListTests(Base):
    def test_no_list_sends_nothing_and_suggests_what_was_seen(self):
        app = PasswordApp()
        result = served(app, accounts=())
        self.assertEqual((result.status, app.log), ("inconclusive", []))
        self.assertIn("password_accounts", result.summary)
        self.assertIn("not tried: 'admin', 'carol'", result.summary)

    def test_an_account_of_the_run_is_not_guessed(self):
        app = PasswordApp()
        served(app, accounts=(OWN[0],), settings={"company": "Acme"})
        self.assertEqual(app.tried, [])

        def signs_in_as_another(run):
            run.sessions.identities()[0].login["body"] = "username=other&password=x"
        served(app, accounts=(OWN[0],), settings={"company": "Acme"}, prepare=signs_in_as_another)
        self.assertEqual(app.tried, [])

    def test_a_login_with_a_one_time_value_is_not_repeated(self):
        app = PasswordApp()

        def add_token(run):
            run.sessions.identities()[0].login["body"] += "&csrf=c1"
        self.assertStopped(app, served(app, prepare=add_token), 0, "one-time value")

    def test_without_an_own_login_the_result_says_what_was_not_noticed(self):
        self.assertIn("would not have been noticed", served(PasswordApp(), own=False).summary)

    def test_the_section_is_strict(self):
        good = {"login": "https://t.test/login", "account": "admin"}
        self.assertEqual(EngagementTerms.from_mapping({"password_accounts": [good]}).password_accounts, (("https://t.test/login", ("admin",)),))
        named = EngagementTerms.from_mapping({"password_accounts": [{**good, "email": "chief@t.test"}]})
        self.assertEqual(named.password_accounts[0][1], ("admin", "chief@t.test"))
        for bad in ("admin", [{"account": "admin"}], [{**good, "more": "x"}], [{**good, "login": "/login"}],
                    [{**good, "login": "https://u:p@t.test/"}], [good, {**good, "login": "https://t.test/api", "account": "Admin"}]):
            with self.subTest(bad), self.assertRaises(TermsError):
                EngagementTerms.from_mapping({"password_accounts": bad})

    def test_other_tools_do_not_get_the_list(self):
        terms = EngagementTerms.from_mapping({"password_accounts": [{"login": "https://t.test/login", "account": "zoe"}]})
        for shown in (terms.to_mapping(), terms.describe(), repr(terms)):
            self.assertNotIn("zoe", str(shown))
        self.assertFalse(terms.active)
        root = Path(checks.__file__).parents[1]
        readers = {p.name for p in root.rglob("*.py") if not p.name.startswith("test_") and "testing_fixtures" not in p.parts
                   and any(w in p.read_text(encoding="utf-8") for w in ("password_accounts", "password_file"))}
        self.assertEqual(readers, {"engagement_terms.py", "config_model.py", "listed_accounts.py", "password_checks_validator.py",
                                   "coverage_model_catalog_identity.py", "coverage_tracker_tables.py", "browser_driver_policy.py"})
        # The addresses alone, for the senders with a way of their own; the unsafe agent's process gets them so.
        self.assertEqual(terms.to_mapping()["listed_logins"], ["http://t.test/login"])       # one form for both schemes
        readers = {p.name for p in root.rglob("*.py") if not p.name.startswith("test_") and "listed_login" in p.read_text(encoding="utf-8")}
        self.assertEqual(readers, {"engagement_terms.py", "target_request_policy.py", "listed_accounts.py", "sqlmap.py", "api_surface_walk.py",
                                   "browser_driver_policy.py",
                                   # an outside tool gets no request there, and no lead is fetched from there
                                   "launch.py", "stage.py",
                                   # nor does a path of the source map lead there
                                   "source_stage.py"})


class CandidateTests(unittest.TestCase):
    def test_the_order_and_no_password_in_a_repr(self):
        grafana = [d for d in VENDOR_DEFAULTS if d.product == "Grafana"]
        found = list(candidates(["Admin"], grafana, [(1, "", "for-all"), (2, "admin", "mine"), (3, "bob", "his")], "Acme Inc"))
        self.assertEqual([c.password for c in found[:4]], ["admin", "mine", "for-all", found[3].password])
        self.assertTrue(found[3].password.startswith("AcmeInc20"))
        self.assertNotIn("his", [c.password for c in found])
        self.assertNotIn("mine", repr(found))
        self.assertEqual(list(candidates(["root"], grafana, [], "")), list(candidates(["root"], grafana, [], ""))[:2])

    def test_the_table_names_its_sources(self):
        self.assertLessEqual(len(VENDOR_DEFAULTS), 10)
        self.assertTrue(all(d.source.startswith("https://") for d in VENDOR_DEFAULTS))

    def test_a_word_list_is_no_file_of_the_operator(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "big.txt"
            file.write_text("password\n" * 10_000, encoding="utf-8")
            for path in (file, Path(folder) / "missing"):
                with self.assertRaises(ValueError):
                    read_file(str(path))


class SwitchTests(Base):
    def test_off_by_default_and_forced_off_when_passive(self):
        self.assertFalse(ValidatorFactory(None).enabled("password_checks"))
        self.assertTrue(ValidatorFactory({"validators": {"password_checks": {"enabled": True}}}).enabled("password_checks"))
        cfg = {"operating_profile": "passive-only", "validators": {"password_checks": {"enabled": True}}}
        resolved = resolve_operating_profile(cfg, "passive-only")
        self.assertFalse(resolved["validators"]["password_checks"]["enabled"])

    def test_each_gate_holds_it_back_before_the_first_send(self):
        for gate in ({"active_enabled": False}, {"allow_mutating_replay": False}, {"mutating_ceiling_by_check": {}},
                     {"mutating_ceiling_by_check": {"password_checks": 8}}):
            with self.subTest(gate):
                app = PasswordApp()
                result = served(app, gate=gate)
                self.assertEqual((result.status, app.log), ("skipped", []), result.summary)
        self.assertEqual(guardrails.CEILING_LEGS["password_checks"], (PasswordChecksValidator.least_writes, True))

    def test_the_raw_result_names_no_password(self):
        raw = json.loads(served(PasswordApp()).raw_output)
        self.assertEqual(raw["accounts"][0]["password"], "the vendor's default password for Grafana")
        self.assertEqual((raw["cwe"], raw["accounts"][0]["tries"]), ("CWE-1392", 5))


if __name__ == "__main__":
    unittest.main()
