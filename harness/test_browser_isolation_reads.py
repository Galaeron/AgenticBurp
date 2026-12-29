"""browser_isolation on real pages: what a script tag of another site reads, and the signs that tell
a stranger about a visitor (see test_browser_isolation for the framing part and the target)."""
import unittest

from harness.test_browser_isolation import _CHROMIUM, FREE, INCLUSION, LAX, LEAK, IsolationCase, module_temp_store
from harness.testing_fixtures import isolation_pages as ip
from harness.testing_fixtures.chromium import NOT_INSTALLED
from harness.validators import browser_isolation_validator as bi
from harness.validators import page_loads

setUpModule, tearDownModule = module_temp_store()


@unittest.skipUnless(_CHROMIUM, NOT_INSTALLED)
class InclusionTests(IsolationCase, unittest.TestCase):
    def test_scripts_that_give_a_stranger_the_users_data(self):
        for name, page in ip.SCRIPT_FLAWS.items():
            with self.subTest(script=name):
                result = self.judge(page, INCLUSION, "/me.js?callback=show")
                self.is_confirmed(result, INCLUSION)
                self.assertRegex(result.evidence, r"mail, .*name, .*orders|mail.*name.*orders")
                self.assertEqual(self.loads, 3 + 2 * bi.READ_REPEATS)

    def test_look_alikes_stay_unconfirmed(self):
        for name, page in ip.SCRIPT_SAFE.items():
            with self.subTest(script=name):
                result = self.judge(page, INCLUSION, "/me.js?callback=show")
                self.assertEqual(result.status, "not_confirmed", (result.summary, result.evidence))
                self.assertLessEqual(self.loads, 3)

    def test_a_lax_login_does_not_go_with_a_script_tag(self):
        result = self.judge(ip.SCRIPT_FLAWS["global"], INCLUSION, "/me.js", set_cookie=LAX)
        self.assertEqual(result.status, "not_confirmed", result.summary)

    def test_a_value_the_own_site_does_not_hold_is_not_the_users(self):
        # It gives its data to foreign sites only: the address opened on its own site shows nothing of it.
        page = ip.SCRIPT_FLAWS["global"]
        result = self.judge(lambda asked: page(asked) if asked.headers.get("sec-fetch-site") == "cross-site"
                            else ip.Answer("var profile = null;", ip.JS), INCLUSION, "/me.js", before=page)
        self.assertEqual(result.status, "not_confirmed", result.summary)


@unittest.skipUnless(_CHROMIUM, NOT_INSTALLED)
class LeakTests(IsolationCase, unittest.TestCase):
    def test_signs_that_follow_the_login_are_informational(self):
        for name, sign in (("frames", "frame: frames"), ("status", "script"), ("image_size", "image"),
                           ("message", "frame: messages"), ("cut_window", "window: closed")):
            with self.subTest(page=name):
                result = self.judge(ip.LEAK_FLAWS[name], LEAK)
                self.is_confirmed(result, LEAK)
                self.assertIn(f"{sign}: ", result.evidence)
                self.assertIn("is this visitor signed in", result.summary)
                self.assertEqual((result.severity, result.severity_cap), ("info", "info"))
                self.assertLessEqual(self.loads, 5 + 2 * bi.READ_REPEATS)

    def test_a_lax_login_is_seen_through_a_window_only(self):
        result = self.judge(ip.LEAK_FLAWS["frames"], LEAK, set_cookie=LAX)
        self.is_confirmed(result, LEAK)
        self.assertIn("window: frames: 3, else 0", result.evidence)
        self.assertEqual(self.judge(ip.LEAK_FLAWS["frames"], LEAK, set_cookie=LAX.replace("Lax", "Strict")).status,
                         "not_confirmed")

    def test_look_alikes_stay_unconfirmed(self):
        for name, page in ip.LEAK_SAFE.items():
            with self.subTest(page=name):
                self.assertEqual(self.judge(page, LEAK).status, "not_confirmed")
        self.assertIn(self.judge(ip.turning_frames(), LEAK).status, ("supported", "not_confirmed"))

    def test_a_redirect_the_run_may_not_follow_is_no_sign(self):
        result = self.judge(ip.leaves_the_scope(), LEAK)
        self.assertEqual(result.status, "inconclusive", result.summary)
        self.assertIn("where this run may not go", result.summary)

    def test_a_redirect_on_the_same_site_is_followed(self):
        def page(asked):
            if asked.path == "/sign-in" or asked.signed_in:
                return ip.LEAK_FLAWS["frames"](asked)
            return ip.Answer("", status=302, headers=(("Location", "/sign-in"),))
        result = self.judge(page, LEAK)
        self.is_confirmed(result, LEAK)
        self.assertIn("frame: frames: 3, else 0", result.evidence)
        self.assertEqual({a.headers.get("sec-fetch-site") for a in self.asked if a.path == "/sign-in"}, {"cross-site"})

    def test_an_object_of_the_user_against_one_that_does_not_exist(self):
        result = self.judge(ip.orders("leaks"), LEAK, "/orders/41", owner="alice")
        self.is_confirmed(result, LEAK)
        self.assertIn("does this visitor own the object in path segment 2 (41)", result.summary)
        self.assertEqual(result.severity, "low")
        self.assertTrue(any(p.startswith("/orders/9") for _, p in self.sent), "no missing object was asked for")

    def test_a_public_object_or_one_page_for_both_says_nothing_about_the_owner(self):
        self.assertEqual(self.judge(ip.orders("public"), LEAK, "/orders/41", owner="alice").status, "supported")
        self.assertEqual(self.judge(ip.orders("foreign"), LEAK, "/orders/41", owner="alice").status, "not_confirmed")

    def test_without_a_known_owner_only_the_login_is_asked_about(self):
        result = self.judge(ip.orders("leaks"), LEAK, "/orders/41")
        self.assertIn("is this visitor signed in", result.summary)
        self.assertEqual({p for _, p in self.sent}, {"/orders/41"})


@unittest.skipUnless(_CHROMIUM, NOT_INSTALLED)
class WhatTheVisitorSendsTests(IsolationCase, unittest.TestCase):
    def test_a_login_nobody_saw_being_set_is_not_tested(self):
        result = self.judge(ip.FRAME_FLAWS["form"], "framed_action", set_cookie=None)
        self.assertEqual((result.status, self.loads), ("skipped", 1), result.summary)
        self.assertIn("is not known", result.summary)

    def test_the_rule_may_come_with_the_pages_own_answer(self):
        page = ip.FRAME_FLAWS["form"]

        def renews(asked):
            answer = page(asked)
            return answer._replace(headers=(("Set-Cookie", FREE.replace("=x", "=c0ffee11")),)) if asked.signed_in else answer
        self.is_confirmed(self.judge(renews, "framed_action", set_cookie=None, before=page), "framed_action")

    def test_the_rule_may_come_with_any_answer_of_the_run(self):
        page = ip.FRAME_FLAWS["form"]

        def signs_in(asked):
            return ip.Answer("welcome", headers=(("Set-Cookie", FREE),)) if asked.path == "/enter" else page(asked)
        self.is_confirmed(self.judge(signs_in, "framed_action", set_cookie=None, before=page, first="/enter"), "framed_action")

    def test_the_other_site_never_sends_the_captured_headers(self):
        token = {"X-Auth-Token": "tok-9911", **{"Cookie": "session=c0ffee11; theme=dark"}}
        self.judge(ip.LEAK_SAFE["same_shape"], LEAK, headers=token)
        foreign = [a.headers for a in self.asked if a.headers.get("sec-fetch-site") == "cross-site"]
        self.assertTrue(foreign)
        for headers in foreign:
            self.assertNotIn("x-auth-token", headers)
            self.assertNotIn("theme", headers.get("cookie", ""))
            self.assertNotIn("referer", headers)

    def test_an_address_that_fails_on_its_own_site_is_no_verdict(self):
        gone = self.judge(lambda asked: ip.Answer("gone", status=500), LEAK, before=ip.LEAK_FLAWS["frames"])
        self.assertEqual((gone.status, self.loads), ("inconclusive", 1), gone.summary)


if __name__ == "__main__":
    unittest.main()
