"""SQL injection through Orchestrator.analyze: a difference another writer makes is no proof,
and a check that reached nothing does not read as "not detected"."""
from __future__ import annotations

import html
import itertools
import json
import re
import unittest
import urllib.error
import urllib.request
from unittest import mock
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from harness.testing_fixtures.dispatch import DispatchCase
from harness.validators.sqlmap_probes import _REPEAT_ORDERS

_ROWS = "<ul>" + "<li>a row of the list</li>" * 30 + "</ul>"
_NOTHING = "all tested parameters do not appear to be injectable"


def _predicate(text):
    """True or False for the harness's two payloads, None for any other value."""
    text = unquote_plus(text)
    return True if "'1'='1'" in text else False if "'1'='2'" in text else None


class _Proc:
    def __init__(self, stdout, returncode=1):
        self.stdout, self.stderr, self.returncode = stdout, "", returncode


class _SqlCase(DispatchCase, unittest.TestCase):
    def run_leg(self, handler, path="/find?q=a", *, tool=None, method="GET", body="", settings=None):
        """`handler(method, path, headers, body)`; the first call is the capture. Without
        `tool` (output of a fake sqlmap, which sends 5 requests first) none is installed."""
        self.start(handler)
        self.command = []

        def launch(command, *_a, **_kw):
            self.command = list(command)
            if tool is None:
                raise FileNotFoundError("sqlmap")
            url = command[command.index("-u") + 1]
            for n in range(5):
                try:
                    urllib.request.urlopen(url.replace("q=", f"q={n}"), timeout=5).close()
                except urllib.error.HTTPError:
                    pass
            return _Proc(tool)
        exchange = self.capture(path, method, body)
        with mock.patch("harness.tool_runner.run_process", launch):
            reports = self.dispatch(exchange, "sqli", ["sqlmap"], settings=settings)
        self.assertEqual(len(reports), 1, reports)
        self.report = reports[0]
        self.sent = [m for m, _p, _b in self.app.sent]
        return self.report.status

    def assert_open(self, status):
        """Neither proven nor called clean."""
        self.assertIn(status, ("inconclusive", "skipped"), self.report.summary)


class InterferenceTests(_SqlCase, unittest.TestCase):
    @staticmethod
    def _profile(interferes):
        """A form that shows the stored value; `interferes(n)` says when another writer
        replaces it between the n-th write and its answer."""
        numbers = itertools.count(-1)       # the capture is -1

        def handler(method, path, headers, body):
            value = json.loads(body)["email"]
            if (n := next(numbers)) >= 0 and interferes(n):
                value = "x" * 160 + "@shop.invalid"
            return 200, {}, f"<form><input name=email value='{html.escape(value)}'></form>"
        return handler

    def _write(self, interferes):
        return self.run_leg(self._profile(interferes), "/profile", method="POST",
                            body='{"email": "a@shop.invalid"}')

    def test_a_writer_that_covers_two_sends_of_four_is_no_proof(self):
        for covered in ((1, 2), (0, 3), (1, 3), (0, 1)):
            with self.subTest(covered=covered):
                self.assertNotEqual(self._write(lambda n, c=covered: n % 4 in c), "confirmed")

    def test_no_regular_or_lasting_change_matches_an_order(self):
        self.assertGreater(len(_REPEAT_ORDERS), 10)
        for order in _REPEAT_ORDERS:
            full = "AB" + order
            self.assertEqual((len(full), full.count("A")), (8, 4))
            for period in (1, 2, 3, 4):
                self.assertNotEqual(full, (full[:period] * 8)[:8])
            self.assertGreaterEqual(len(re.findall(r"A+|B+", full)), 5)

    def test_the_difference_was_seen_so_it_is_a_lead(self):
        self.assertEqual(self._write(lambda n: n % 4 in (1, 2)), "inconclusive")
        self.assertIn("not every time", self.report.summary)

    def test_an_undisturbed_form_is_a_negative(self):
        self.assertEqual(self._write(lambda n: False), "not_confirmed")


class VulnerableTests(_SqlCase, unittest.TestCase):
    @staticmethod
    def _search(odd=()):
        numbers = itertools.count(-1)

        def handler(method, path, headers, body):
            n, hit = next(numbers), _predicate(path + body)
            if n in odd:
                hit = not hit
            return 200, {}, _ROWS if hit else "<p>none</p>"
        return handler

    def test_a_real_injection_confirms_and_names_the_order(self):
        self.assertEqual(self.run_leg(self._search()), "confirmed")
        self.assertEqual(len(self.sent), 17)     # twice 8 and the original value
        said = re.search(r"every one of 16 sends agreed \(order (AB[AB]{6}) (AB[AB]{6}),", self.report.evidence)
        self.assertTrue(said, self.report.evidence)
        order = ["A" if _predicate(p) else "B" for _m, p, _b in self.app.sent[:16]]
        self.assertEqual("".join(order), said[1] + said[2])
        self.assertNotEqual(said[1], said[2])
        markers = [re.search(r"zq[0-9a-f]{8}", p)[0] for _m, p, _b in self.app.sent[:16]]
        self.assertEqual([len(set(markers[:8])), len(set(markers[8:])), len(set(markers))], [1, 1, 2])

    def test_a_difference_that_holds_once_is_a_lead(self):
        """Other checks write to the page meanwhile; by chance the first 8 answers fit."""
        for odd, says in (({9}, "not the repeat with a new marker"), ({8, 11, 12}, "not the repeat with a new marker"),
                          (set(range(8, 16)), "answered in two ways")):
            with self.subTest(odd=sorted(odd)):
                self.assertEqual(self.run_leg(self._search(odd), "/find", method="POST", body='{"q": "a"}'),
                                 "inconclusive")
                self.assertIn(says, self.report.evidence)

    def test_a_difference_that_ends_after_the_first_comparison_is_a_lead(self):
        numbers, real = itertools.count(-1), self._search()

        def handler(*request):
            return real(*request) if next(numbers) < 8 else (200, {}, "<p>none</p>")
        self.assertEqual(self.run_leg(handler, "/find", method="POST", body='{"q": "a"}'), "inconclusive")
        self.assertIn("both payloads were answered alike", self.report.evidence)

    def test_a_noisy_one_is_a_lead_not_a_negative(self):
        for odd in range(2, 8):
            with self.subTest(odd=odd):
                self.assertEqual(self.run_leg(self._search({odd}), "/find", method="POST",
                                              body='{"q": "a"}'), "inconclusive")
                self.assertIn("did not answer as its payload had before", self.report.evidence)
        # On a GET the scan follows: what it misses does not undo the difference that was seen.
        self.assertEqual(self.run_leg(self._search({4}), tool=_NOTHING), "inconclusive")

    def test_a_third_kind_of_answer_on_a_repeat_is_a_lead(self):
        # Unlike the other payload's answer, but unlike its own payload's first one too.
        for odd in range(2, 8):
            with self.subTest(odd=odd):
                numbers, real = itertools.count(-1), self._search()

                def handler(*request, odd=odd, numbers=numbers, real=real):
                    return (200, {}, "<p>back in a minute</p>" * 15) if next(numbers) == odd else real(*request)
                self.assertEqual(self.run_leg(handler, "/find", method="POST", body='{"q": "a"}'), "inconclusive")
                self.assertIn(f"send {odd + 1} ", self.report.evidence)

    def test_a_write_pays_for_its_repeats_from_its_ceiling(self):
        for ceiling, status, writes in ((None, "inconclusive", 2), (5, "inconclusive", 2), (6, "confirmed", 9),
                                        (13, "confirmed", 9), (14, "confirmed", 17)):
            with self.subTest(ceiling=ceiling):
                settings = {"mutating_ceiling_by_check": {"sqlmap_tool": ceiling}} if ceiling else {}
                self.assertEqual(self.run_leg(self._search(), "/items/7", method="PUT", body='{"q": "a"}',
                                              settings=settings), status, self.report.summary)
                self.assertEqual(self.sent, ["PUT"] * writes)
        self.assertEqual(self.run_leg(self._search(), "/items/7", method="PUT", body='{"q": "a"}'), "inconclusive")
        self.assertIn("ceiling", self.report.evidence)


class TurnedAwayTests(_SqlCase, unittest.TestCase):
    @staticmethod
    def _refuses(answer, *, from_send=1):
        numbers = itertools.count()
        return lambda *_a: answer if next(numbers) >= from_send else (200, {}, _ROWS)

    REFUSALS = {"filter": (403, {}, "blocked"), "session": (401, {}, "sign in"), "limiter": (429, {}, "slow"),
                "login": (302, {"Location": "/account/login?next=/find"}, "")}

    def test_probes_that_are_all_refused_are_no_negative(self):
        for name, answer in self.REFUSALS.items():
            for tool in (None, _NOTHING)[:1 if name == "limiter" else 2]:   # a limiter also pauses the run
                with self.subTest(name, tool=bool(tool)):
                    self.assert_open(self.run_leg(self._refuses(answer), tool=tool))
                    self.assertIn("not a negative", self.report.summary)

    def test_a_tool_that_sent_nothing_is_no_negative(self):
        with mock.patch.object(urllib.request, "urlopen"):
            self.assert_open(self.run_leg(lambda *_a: (200, {}, _ROWS), tool="[INFO] ending"))

    def test_answered_probes_are_a_negative(self):
        for tool in (None, _NOTHING):
            self.assertEqual(self.run_leg(lambda *_a: (200, {}, _ROWS), tool=tool), "not_confirmed")

    def test_a_login_that_refuses_a_wrong_name_is_a_negative(self):
        def login(method, path, headers, body):
            ok = json.loads(body).get("username") == "alice"
            return (200, {}, "welcome") if ok else (401, {}, "wrong name or password")
        self.assertEqual(self.run_leg(login, "/login", method="POST",
                                      body='{"username": "alice", "password": "pw"}'), "not_confirmed")

    def test_a_nested_input_the_probe_does_not_reach_is_named_as_left_out(self):
        page = lambda *_a: (200, {}, _ROWS)     # noqa: E731
        for body, outcome in (('{"q": "a"}', ""), ('{"q": "a", "filter": {"name": "x"}}', "partial_coverage")):
            self.assertEqual(self.run_leg(page, "/find", method="POST", body=body), "not_confirmed")
            self.assertEqual(self.report.control_outcome, outcome)

    def test_a_request_without_an_input_is_untested(self):
        from harness.validators.sqlmap import SqlmapValidator
        real = SqlmapValidator.__init__

        def quick(leg, *args, **kwargs):
            real(leg, *args, **{**kwargs, "quick_only": True})
        with mock.patch.object(SqlmapValidator, "__init__", quick):
            self.assert_open(self.run_leg(lambda *_a: (200, {}, _ROWS), "/find"))


class StarTests(_SqlCase, unittest.TestCase):
    def test_a_star_in_the_request_is_text_not_a_mark(self):
        page = lambda *_a: (200, {}, _ROWS)     # noqa: E731
        self.run_leg(page, "/find?q=a*b&id=5", tool=_NOTHING)
        self.assertEqual(self.command[self.command.index("--answers") + 1], "found in option=n")
        self.assertIn("a*b", unquote_plus(urlsplit(self.command[self.command.index("-u") + 1]).query))
        self.run_leg(page, "/find", method="POST", body='{"q": "2*3"}', tool=_NOTHING)
        self.assertIn("--answers", self.command)
        self.run_leg(page, "/find?q=ab&id=5", tool=_NOTHING)
        self.assertNotIn("--answers", self.command)

    def test_a_path_point_keeps_its_own_mark_only(self):
        from harness.validators.sqlmap import SqlmapValidator
        from harness.models import HttpExchange
        from harness.testing_fixtures.fake_run import make_run
        leg = SqlmapValidator(allowed_hosts=["127.0.0.1"], run_context=make_run())
        limits = mock.Mock(create_reason="", cap=0)
        exchange = HttpExchange(url="http://127.0.0.1/o/7?q=a*b", method="GET")
        command, url = leg._request_step_command(exchange, [("path", "object_id")], limits)
        self.assertEqual((url, "--answers" in command), ("http://127.0.0.1/o/7*?q=a%2Ab", False))
        self.assertEqual(dict(parse_qsl(urlsplit(url).query)), {"q": "a*b"})


if __name__ == "__main__":
    unittest.main()
