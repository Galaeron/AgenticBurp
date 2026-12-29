"""browser_storage's `login_form`: the declared login typed once into the page's own form. Chromium, applications on
127.0.0.1. What the page then keeps is judged as before; a form it must not use gets nothing, no login is
tried twice, and the password is nowhere but in that one request."""
import json
import logging
import sqlite3
import unittest
import unittest.mock
from contextlib import closing
from types import SimpleNamespace

from harness import security, store, store_writer
from harness import test_browser_storage as base
from harness.browser_driver_login import FormLogin, _NotUsed, pick
from harness.browser_driver_storage import Stored
from harness.testing_fixtures import login_pages as lp
from harness.testing_fixtures import storage_pages as sp
from harness.testing_fixtures.chromium import NOT_INSTALLED
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators import browser_login_form as login_form
from harness.validators import browser_storage_validator as bs

setUpModule, tearDownModule = module_temp_store()
ONLY_FORM = frozenset({bs.FORM})


class FormCase(unittest.TestCase):
    def judge(self, kind: str, *, parts=ONLY_FORM, page="/signin", path="/account", then=(), login=None, **kw):
        """(result or results, the shop, the target); checks what holds whatever the page does."""
        with unittest.mock.patch.object(base, "LOGIN", {**base.LOGIN, **({"page": page} if page else {}), **(login or {})}), \
                base.Target(lp.LoginShop(kind)) as target:
            result = base.run_check(target, "stored", "", path=path, then=then, parts=parts, **kw)
        shop = target.shop
        self.assertLessEqual(len([p for p, _ in shop.posts if p == "/login"]), 1, "a second login arrived")
        self.assertLessEqual({p for p, _ in shop.posts}, {"/login"}, "another write arrived")
        for method, address, headers in target.sent:
            self.assertNotIn(sp.PASSWORD, address + json.dumps(headers))
        for one in result if then else [result]:
            told = json.dumps([one.summary, one.evidence, one.raw_output or ""])
            for text in (sp.PASSWORD, *shop.given):
                self.assertNotIn(text, told)
        return result, shop, target


@unittest.skipUnless(base._CHROMIUM, NOT_INSTALLED)
class PageTests(FormCase):
    def test_a_token_stored_at_login_is_found(self):
        for kind in lp.FOUND:
            with self.subTest(kind):
                result, shop, _ = self.judge(kind)
                self.assertEqual((result.status, result.finding_class, shop.logins), ("confirmed", bs.STORED, 1),
                                 (result.summary, result.evidence))
                self.assertIn("stays signed in", result.summary)
                self.assertIn("typed once into the page's own login form", result.evidence)
                self.assertEqual("ended the operator's captured session" in result.summary, kind == "ends_operator")
                self.assertEqual("tried to sign in 1 more time(s)" in result.summary, kind == "twice")

    def test_what_is_safe_is_not_found(self):
        for kind in lp.SAFE:
            with self.subTest(kind):
                result, shop, _ = self.judge(kind)
                self.assertEqual((result.status, shop.logins), ("not_confirmed", 1), result.summary)
                self.assertIn("stays signed in", result.summary)

    def test_a_form_that_is_not_a_plain_login_is_not_tested(self):
        for kind, why in lp.UNTESTED.items():
            with self.subTest(kind):
                result, shop, _ = self.judge(kind)
                self.assertEqual((result.status, shop.posts), ("skipped", []), result.summary)
                self.assertIn(why, result.summary)
                self.assertNotIn("stays signed in", result.summary)

    def test_a_refused_login_is_not_tried_again_by_any_part(self):
        for kind, why in lp.REFUSED.items():
            with self.subTest(kind):
                (result, after), shop, _ = self.judge(kind, parts=ONLY_FORM | {bs.LOGOUT}, then=("logout",))
                self.assertEqual((result.status, len(shop.posts)), ("inconclusive", 1), result.summary)
                self.assertIn(why, result.summary)
                self.assertEqual(after.status, "skipped")
                self.assertIn("no further login is made", after.summary)

    def test_a_stored_password_is_named_and_nothing_of_it_shown(self):
        result, _, _ = self.judge("password")
        self.assertEqual(result.status, "supported", result.summary)
        self.assertIn("the typed password itself lies in localStorage 'remember'", result.summary)
        self.assertNotIn("sha256", result.evidence)

    def test_beside_the_page_load(self):
        """The page load shows nothing, the form does; where the form is not tested, the page load's result stands."""
        both = ONLY_FORM | {bs.STORED}
        result, _, target = self.judge("token", parts=both)
        self.assertEqual(result.status, "confirmed", result.summary)
        result, _, _ = self.judge("captcha", parts=both)
        self.assertEqual((result.status, result.control_outcome), ("not_confirmed", ""), result.summary)
        self.assertIn("carries a captcha", result.summary)
        _, shop, target = self.judge("token", parts=frozenset({bs.STORED}))
        self.assertEqual((shop.posts, [p for _, p, _ in target.sent if p == "/signin"]), ([], []))

    def test_the_page_comes_from_a_capture_when_none_is_declared(self):
        result, shop, _ = self.judge("token", page="", more=("/signin",))
        self.assertEqual((result.status, shop.logins), ("confirmed", 1), result.summary)

    def test_the_password_is_in_no_log_and_no_store(self):
        records = []

        class Collect(logging.Handler):
            def emit(self, record):
                records.append(self.format(record))
        handler, root, level = Collect(level=logging.DEBUG), logging.getLogger(), logging.getLogger().level
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)
        security.install_privacy_log_filters()
        self.addCleanup(root.removeHandler, handler)
        self.addCleanup(root.setLevel, level)
        given = set()
        for kind in ("token", "refuses", "elsewhere", "in_address", "password"):
            given |= self.judge(kind)[1].given
        store_writer.drain_deferred_writes()
        with closing(sqlite3.connect(store._DB_PATH)) as conn:
            tables = [r[0] for r in conn.execute("select name from sqlite_master where type='table'")]
            rows = "\n".join(str([bytes(c).decode("utf-8", "replace") if isinstance(c, bytes) else c for c in row])
                             for t in tables for row in conn.execute(f'select * from "{t}"'))
        self.assertTrue(records and rows)
        for text in (sp.PASSWORD, *given):
            self.assertNotIn(text, "\n".join(records))
            self.assertNotIn(text, rows)


class NoBrowser:
    def storage_probe(self, *a, **k):
        raise AssertionError("a browser was started")


class GateTests(FormCase):
    """What stops it before a browser starts."""

    def test_not_tested(self):
        for name, says, kw in (
                ("writes off", "allow_mutating_replay", {"config": {"allow_mutating_replay": False}}),
                ("no entry", "mutating_ceiling_by_check", {"config": {"mutating_ceiling_by_check": {}}}),
                ("a ceiling of 0", "mutating_ceiling_by_check", {"config": {"mutating_ceiling_by_check": {"browser_storage": 0}}}),
                ("no login", "declares its login", {"login_there": False}),
                ("no page", "role.login.page", {"page": ""}),
                ("a page elsewhere", "another origin", {"page": "http://127.0.0.2:9/signin"}),
                ("a page that acts", "changes something", {"page": "/logout"}),
                ("a login that reads", "no request a form writes with", {"login": {"method": "GET"}})):
            with self.subTest(name):
                there = kw.pop("login_there", True)
                options = {"page": "/signin", **kw}
                with unittest.mock.patch.object(base, "LOGIN", {**base.LOGIN, "page": options.pop("page"), **options.pop("login", {})}), \
                        base.Target(lp.LoginShop("token")) as target:
                    result = base.run_check(target, "stored", "", path="/account", parts=ONLY_FORM, driver=NoBrowser(),
                                            login=there, **options)
                self.assertEqual((result.status, target.sent), ("skipped", []), result.summary)
                self.assertIn(says, result.summary)

    def test_off_as_shipped_and_a_switch_of_its_own(self):
        from harness.config_model import shipped_config
        from harness.validators.factory import ValidatorFactory
        self.assertIs(shipped_config()["validators"]["browser_storage"]["login_form"], False)
        built = ValidatorFactory({"validators": {"browser_storage": {"enabled": True, "login_form": True}}}).build("browser_storage")
        self.assertEqual(built.parts, ONLY_FORM)
        built = ValidatorFactory({"validators": {"browser_storage": {"enabled": True, "stored_credentials": True}}}).build("browser_storage")
        self.assertNotIn(bs.FORM, built.parts)

    def test_one_attempt_a_site(self):
        run = SimpleNamespace(sessions=None)
        v = SimpleNamespace(run_context=run, parts=ONLY_FORM, name="browser_storage")
        exchange = SimpleNamespace(url="http://shop.example/other")
        loads = SimpleNamespace(kept={(login_form.TRIED, "http://shop.example"): True})
        self.assertIn("already tried", login_form.plan(v, exchange, loads, "f").why)
        v.parts |= {bs.STORED}
        self.assertIsNone(login_form.plan(v, exchange, loads, "f"))


class RequestTests(unittest.TestCase):
    """Which request is the one login."""
    PASSWORD = "p&ss wörd\"1"

    def order(self, url="http://shop.example/login"):
        out = FormLogin(url, "POST", "alice", self.PASSWORD)
        return out

    def test_the_declared_address(self):
        for declared, asked, same in (
                ("/login", "/login", True), ("/login", "/login/", True), ("/login", "/login?next=%2Fhome", True),
                ("/login", "/login?action=register", False), ("/index?do=login", "/index?do=login", True),
                ("/index?do=login", "/index?do=register", False), ("/index?do=login", "/index", False), ("/login", "/register", False)):
            with self.subTest(asked):
                order = self.order("http://shop.example" + declared)
                self.assertEqual(order._is_declared("POST", "http://shop.example" + asked), same)
        self.assertFalse(self.order()._is_declared("PUT", "http://shop.example/login"))
        self.assertFalse(self.order()._is_declared("POST", "http://other.example/login"))
        self.assertFalse(self.order()._is_declared("POST", "https://shop.example/login"))

    def test_the_password_is_seen_however_it_is_written(self):
        import base64
        from urllib.parse import quote, urlencode
        for text in (self.PASSWORD, json.dumps({"p": self.PASSWORD}), json.dumps({"p": self.PASSWORD}, ensure_ascii=False),
                     urlencode({"p": self.PASSWORD}), quote(self.PASSWORD), "http://x.example/?a=" + quote(self.PASSWORD, safe=""),
                     *(base64.b64encode((before + self.PASSWORD + "x").encode()).decode() for before in ("", "a", "al", "alice:"))):
            with self.subTest(text):
                self.assertTrue(FormLogin._holds(self.PASSWORD, text))
        self.assertFalse(FormLogin._holds(self.PASSWORD, "p&ss", "", "alice"))

    def test_a_text_with_the_password_is_set_apart(self):
        good, bad = Stored("localStorage", "t", "abc123"), Stored("localStorage", "p", f"x{self.PASSWORD}")
        self.assertEqual(self.order().without_password([good, bad]), ([good], [bad]))
        self.assertNotIn(self.PASSWORD, repr(self.order()))

    def test_which_form_is_a_login(self):
        user, secret = ["input", "text", "text username"], ["input", "password", "password"]
        plain = {"fields": [user, secret], "buttons": [[True, "Sign in"]]}
        self.assertEqual(pick([plain]), (0, 0, 1, 0))
        self.assertEqual(pick([{**plain, "buttons": []}])[3], None)
        self.assertEqual(pick([{**plain, "buttons": [[False, "Show"], [True, "Go"], [True, "Sign up"]]}])[3], 1)
        self.assertEqual(pick([{"fields": [secret, secret, user], "buttons": []}, plain])[0], 1)
        for forms in ([], [plain, plain], [{**plain, "fields": [secret]}], [{**plain, "fields": [user, user, secret]}],
                      [{**plain, "fields": [["select", "select-one", "tenant"], secret]}],
                      [{**plain, "buttons": [[True, "Sign in"], [True, "Log in as guest"]]}]):
            with self.subTest(forms=forms), self.assertRaises(_NotUsed):
                pick(forms)


if __name__ == "__main__":
    unittest.main()
