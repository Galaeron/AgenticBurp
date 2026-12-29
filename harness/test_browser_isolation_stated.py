"""validators.browser_isolation.stated_cookies: how a site sets its login cookie, in the operator's words. It is
checked strictly, what was seen always wins, and what rests on it is a lead or not decided."""
import unittest

from harness import config_model
from harness import test_browser_isolation as pages
from harness import test_browser_isolation_rules as rules
from harness.browser_driver_isolation import cookie_rules
from harness.stated_cookies import StatedCookie, attributes, stated_for
from harness.testing_fixtures import isolation_pages as ip
from harness.testing_fixtures.chromium import NOT_INSTALLED
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators import browser_isolation_validator as bi
from harness.validators.factory import ValidatorFactory

setUpModule, tearDownModule = module_temp_store()
SITE = "https://shop.example"
NONE = StatedCookie(same_site="None", secure=True)
LAX = StatedCookie(same_site="Lax")


def section(stated):
    return {"validators": {"browser_isolation": {"stated_cookies": stated}}}


class SettingTests(unittest.TestCase):
    def test_shipped_empty(self):
        self.assertEqual(config_model.shipped_config()["validators"]["browser_isolation"]["stated_cookies"], {})

    def test_what_is_taken(self):
        for site in (SITE, "http://127.0.0.1:8080"):
            for rule in ({"same_site": "None", "secure": True}, {"same_site": "Strict"}, {"same_site": "Lax", "secure": False},
                         {"same_site": ""}, {"same_site": "None", "secure": True, "partitioned": True}):
                with self.subTest(site=site, rule=rule):
                    built = ValidatorFactory({"validators": {"browser_isolation": {
                        "enabled": True, "stated_cookies": {site: {"sid": rule}}}}}).build("browser_isolation")
                    self.assertEqual(stated_for(built.stated_cookies, site + "/account?x=1"), {"sid": StatedCookie(**rule)})
                    self.assertEqual(stated_for(built.stated_cookies, "https://other.example/"), {})

    def test_what_is_refused(self):
        good = {"same_site": "Lax"}
        for name, stated in {
                "a list": [SITE], "no cookie": {SITE: {}}, "no attributes": {SITE: {"sid": {}}}, "a word": {SITE: {"sid": "None"}},
                "no SameSite": {SITE: {"sid": {"secure": True}}}, "another word": {SITE: {"sid": {"same_site": "none"}}},
                "null": {SITE: {"sid": {"same_site": None}}}, "a text for a switch": {SITE: {"sid": {**good, "secure": "yes"}}},
                "a value": {SITE: {"sid": {**good, "value": "c0ffee"}}}, "None without Secure": {SITE: {"sid": {"same_site": "None"}}},
                "Partitioned without Secure": {SITE: {"sid": {**good, "partitioned": True}}},
                "a prefix without Secure": {SITE: {"__Host-sid": good}}, "a pair as a name": {SITE: {"sid=1": good}},
                "an empty name": {SITE: {"": good}}, "a host": {"shop.example": {"sid": good}}, "a path": {SITE + "/": {"sid": good}},
                "a query": {SITE + "?a": {"sid": good}}, "every host": {"https://*.example": {"sid": good}},
                "a login": {"https://a@shop.example": {"sid": good}}, "another scheme": {"ftp://shop.example": {"sid": good}},
                "one origin twice": {SITE: {"sid": good}, SITE + ":443": {"sid": good}}}.items():
            with self.subTest(name), self.assertRaises(config_model.ConfigError):
                config_model.build_config(section(stated))

    def test_a_statement_is_read_like_the_line_it_stands_for(self):
        for rule in (NONE, LAX, StatedCookie(same_site=""), StatedCookie(same_site="None", secure=True, partitioned=True)):
            self.assertEqual(attributes(rule.line("sid")), rule)
            self.assertTrue(cookie_rules([rule.line("sid")])["sid"].kept)
        self.assertEqual(cookie_rules([StatedCookie(same_site="None", secure=True, partitioned=True).line("sid")])["sid"].same_site,
                         "Lax")


class WeightTests(rules._RunCase, unittest.TestCase):
    """The driver's stand-in: every page follows the login."""
    SCRIPT = rules.ProofTests.SCRIPT
    URL = rules.URL.split("/", 3)
    ORIGIN = f"{URL[0]}//{URL[2]}"
    account = staticmethod(rules.ProofTests.account)
    without = rules.ProofTests.without

    def one(self, make, cls=bi.FRAMING, *, rule=NONE, name="sid", **capture):
        capture = rules._capture(**({"set_cookie": ""} | capture))
        self.judge(make, cls, capture=capture, stated={self.ORIGIN: {name: rule}})
        return self.result

    def test_a_proof_on_a_statement_is_a_lead(self):
        for cls, kw in ((bi.FRAMING, {}), (bi.LEAK, {}), (bi.INCLUSION, {"kind": "text/javascript", "body": "var profile = {};"})):
            with self.subTest(part=cls):
                result = self.one(lambda: self.account, cls, **kw)
                self.assertEqual((result.status, result.mechanism_classes, result.attack_artifact_id), ("supported", (), ""))
                self.assertIn("the operator states", result.summary)
                self.assertIn("this run did not see", result.summary)
                self.assertNotIn("confirmed:", result.summary)

    def test_a_negative_on_a_statement_is_not_decided(self):
        for name, changed in (("no frame", {"framed": {"framed": False, "lines": set()}}), ("no button", {"framed": {"act": ""}})):
            with self.subTest(name):
                result = self.one(self.without(**changed), rule=LAX)
                self.assertEqual((result.status, result.control_outcome), ("inconclusive", ""), result.summary)
                self.assertIn("the operator states", result.summary)

    def test_what_was_seen_wins(self):
        seen = "sid=1; Path=/; Secure; SameSite=None"
        result = self.one(lambda: self.account, set_cookie=seen)
        self.assertEqual(result.status, "confirmed")
        self.assertNotIn("operator", result.summary)
        for make, status in ((lambda: self.account, "confirmed"), (self.without(framed={"act": ""}), "not_confirmed")):
            result = self.one(make, set_cookie=seen, rule=LAX)
            self.assertEqual(result.status, status, result.summary)
            self.assertIn("The operator's statement was not used", result.summary)
            self.assertIn("SameSite=None, Secure", result.summary)

    def test_a_cookie_that_is_not_the_login_or_not_there_changes_nothing(self):
        headers = {"Cookie": "sid=1; theme=2"}
        result = self.one(lambda: self.account, name="theme", headers=headers, set_cookie="sid=1; Secure; SameSite=None")
        self.assertEqual(result.status, "confirmed")
        self.assertNotIn("operator", result.summary)
        self.assertEqual(self.one(lambda: self.account, name="other").status, "skipped")


@unittest.skipUnless(pages._CHROMIUM, NOT_INSTALLED)
class PageTests(pages.IsolationCase, unittest.TestCase):
    def test_the_browser_sends_the_login_as_stated(self):
        page = ip.FRAME_FLAWS["form"]
        result = self.judge(page, bi.FRAMING, set_cookie=None, stated={"session": NONE})
        self.assertEqual(result.status, "supported", result.summary)
        self.assertIn("the operator states", result.summary)
        self.assertIn("works in a frame of another site", result.summary)
        result = self.judge(page, bi.FRAMING, set_cookie=None, stated={"session": LAX})
        self.assertEqual(result.status, "inconclusive", result.summary)

    def test_a_line_seen_only_during_the_visits_ends_the_statement(self):
        """The site renews the cookie when another site asks, in another way than stated."""
        page = ip.FRAME_FLAWS["form"]

        def renews(asked):
            answer = page(asked)
            late = asked.signed_in and asked.headers.get("sec-fetch-site") == "cross-site"
            return answer._replace(headers=(*answer.headers, ("Set-Cookie", f"session={pages.SID}; Path=/; SameSite=Strict"))) \
                if late else answer
        result = self.judge(renews, bi.FRAMING, set_cookie=None, before=page, stated={"session": NONE})
        self.assertEqual(result.status, "inconclusive", result.summary)
        self.assertIn("that is not so", result.summary)


if __name__ == "__main__":
    unittest.main()
