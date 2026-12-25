"""Header injection and reflected XSS through the real dispatcher: the probe goes out as the
captured identity, the parameter the finding names is tested, and a probe that never reached
the page is no negative."""
from __future__ import annotations

import unittest
from unittest import mock
from urllib.parse import parse_qsl, unquote, urlsplit

from harness import browser_driver
from harness.testing_fixtures.clean_twin_run import StandInBrowser
from harness.testing_fixtures.dispatch import DispatchCase

_SESSION = {"Cookie": "sid=alice-1"}



class HeaderInjectionTests(DispatchCase, unittest.TestCase):
    def site(self, *, split=(), ended=False):
        """/go sets X-Lang from `lang` and X-Skin from `skin`; the ones in `split` let CR LF
        through. It needs the session cookie, which is `ended` right after the capture."""
        seen = []

        def handler(method, path, headers, body):
            seen.append(path)
            if headers.get("cookie") != _SESSION["Cookie"] or (ended and len(seen) > 1):
                return 302, {"Location": "/login?next=/go"}, ""
            query, out = dict(parse_qsl(urlsplit(path).query, keep_blank_values=True)), {}
            for name in ("lang", "skin"):
                value, _, more = query.get(name, "").partition("\r\n")
                out[f"X-{name}"] = value
                if more and name in split:
                    key, _, text = more.partition(":")
                    out[key] = text.strip()
            return 200, out, "ok"
        self.start(handler)

    def run_leg(self, path="/go?lang=de%2Fat&note=a%26b&skin=x", **finding):
        exchange = self.capture(path, headers=_SESSION)
        origin = self.app.base

        def sessions(run):
            run.sessions.register("identity:alice", "alice", dict(_SESSION), allowed_origins=[origin],
                                  role="user", name="alice")
        (report,) = self.dispatch(exchange, "header_injection", ["header_injection"], sessions=sessions, **finding)
        return report

    def test_a_split_header_behind_the_login_confirms(self):
        self.site(split=("skin",))
        self.assertEqual(self.run_leg().status, "confirmed")
        for _m, path, _b in self.app.sent:      # every other parameter keeps its captured value
            query = dict(parse_qsl(urlsplit(path).query))
            self.assertTrue(query["note"].startswith("a&b"), path)
            self.assertTrue(query["lang"].startswith("de/at"), path)

    def test_a_page_that_keeps_the_header_whole_is_a_negative(self):
        self.site()
        report = self.run_leg()
        self.assertEqual((report.status, report.control_outcome), ("not_confirmed", ""))
        self.assertEqual(len(self.app.sent), 3)

    def test_a_session_that_ended_is_no_negative(self):
        self.site(split=("skin",), ended=True)
        report = self.run_leg()
        self.assertEqual(report.status, "inconclusive")
        self.assertIn("/login", report.summary)

    def test_the_named_parameter_is_among_the_first_five(self):
        self.site(split=("skin",))
        many = "/go?" + "&".join(f"p{i}=1" for i in range(7)) + "&skin=x"
        report = self.run_leg(many, parameter_name="skin", parameter_location="query")
        self.assertEqual(report.status, "confirmed")
        self.assertIn("skin=x%0d%0a", self.app.sent[0][1])
        self.assertEqual(len({path for _m, path, _b in self.app.sent}), 5)
        self.site()
        self.assertEqual(self.run_leg(many).control_outcome, "partial_coverage")
        report = self.run_leg(parameter_name="X-Host", parameter_location="header")
        self.assertEqual((report.status, report.control_outcome), ("not_confirmed", "named_parameter_untested"))


class ReflectedXssTests(DispatchCase, unittest.TestCase):
    def run_leg(self, path, raw=(), **finding):
        """A page that shows every parameter, those in `raw` as HTML."""
        def handler(method, path, headers, body):
            shown = [value if name in raw else value.replace("<", "&lt;").replace('"', "&quot;")
                     for name, value in parse_qsl(urlsplit(path).query)]
            return 200, {}, "<html><body>" + "<br>".join(shown) + "</body></html>"
        self.start(handler)
        exchange = self.capture(path)
        with mock.patch.object(browser_driver, "default_driver", lambda *a, **k: StandInBrowser()):
            (report,) = self.dispatch(exchange, "xss", ["browser_xss"], **finding)
        self.probed = [n for _m, p, _b in self.app.sent
                       for n, v in parse_qsl(urlsplit(p).query) if "*" in unquote(v)]
        return report

    PATH = "/find?a=1&b=2&c=3&d=4"

    def test_the_named_parameter_is_loaded_first_with_every_payload(self):
        self.assertEqual(self.run_leg(self.PATH, raw=("d",), parameter_name="d").status, "confirmed")
        report = self.run_leg(self.PATH, parameter_name="d", parameter_location="query")
        self.assertEqual((report.status, report.control_outcome), ("not_confirmed", ""))
        self.assertEqual(self.probed[:5], ["d"] * 5)
        self.assertEqual(len(self.probed), 8)

    def test_without_a_name_every_parameter_gets_a_turn(self):
        self.assertEqual(self.run_leg(self.PATH, raw=("c",)).status, "confirmed")
        report = self.run_leg(self.PATH)
        self.assertEqual(self.probed[:4], ["a", "b", "c", "d"])
        self.assertEqual((report.status, report.control_outcome), ("not_confirmed", "partial_coverage"))

    def test_a_named_input_outside_the_query_is_untested(self):
        report = self.run_leg(self.PATH, parameter_name="note", parameter_location="body")
        self.assertEqual((report.status, report.control_outcome), ("not_confirmed", "named_parameter_untested"))

    def test_one_parameter_is_covered_whole(self):
        report = self.run_leg("/find?a=1")
        self.assertEqual((report.status, report.control_outcome, len(self.probed)), ("not_confirmed", "", 5))


if __name__ == "__main__":
    unittest.main()
