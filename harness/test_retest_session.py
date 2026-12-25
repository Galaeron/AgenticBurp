"""A retest checks its session first (retest_session.py).

Through issue_retest.retest_issue against a loopback application, with the outcome recorded as
the command line prints it: a session that ended gives "could not test" and no validator
request, whatever the application says to one; a live one gives still present or fixed."""
import asyncio
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

from harness import issue_retest, issues, retest_session, store
from harness.models import HttpExchange
from harness.test_withheld_sends import ReplayValidator
from harness.testing_fixtures.fake_store import module_temp_store

setUpModule, tearDownModule = module_temp_store()

LOGIN_PAGE = "<html><title>Shop</title><form><input name=u><input type='password' name=p></form></html>"
DEAD = {"401": (401, {}, "no"), "407": (407, {}, "no"), "a redirect to the login": (302, {"Location": "/login?next=/o"}, ""),
        "a login page": (200, {}, LOGIN_PAGE), "a refusal about the session": (403, {}, "your session has expired"),
        "a 200 that says so": (200, {}, '{"success": false, "message": "please log in"}')}


class App:
    """/orders/7 for alice's live session, refused to it once `fixed`; `dead` is what a
    session that ended gets everywhere."""

    def __init__(self, test: unittest.TestCase):
        self.received: list[tuple[str, str]] = []
        self.fixed, self.dead = (403, {}, "refused"), None
        self.vulnerable = True
        app = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                app.received.append((self.command, self.path))
                own = self.path == "/me"
                status, headers, body = app.dead or ((200, {}, "alice's page") if own else
                                                     (200, {}, "order 7") if app.vulnerable else app.fixed)
                self.send_response(status)
                for name, value in {**headers, "Content-Length": str(len(body.encode()))}.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body.encode())
            do_GET = do_POST = _answer

            def log_message(self, *args):
                pass
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{server.server_port}"
        threading.Thread(target=server.serve_forever, daemon=True).start()
        test.addCleanup(server.server_close)
        test.addCleanup(server.shutdown)


class SessionCheckTests(unittest.TestCase):
    def setUp(self):
        self.app = App(self)

    def _retest(self, *, method="GET", headers=None, probe=None, url="/orders/7", seen="order 7", capture="cap"):
        captured = HttpExchange(url=self.app.base + url, method=method, request_body="a=1" if method == "POST" else "",
                                request_headers={"Cookie": "sid=old"} if headers is None else headers,
                                response_status=200, response_body=seen, capture_id=capture)
        recorded = store.record_observation(captured)
        member = {"url": captured.url, "method": method, "vulnerability_class": "idor", "severity": "high", "confidence": 0.9,
                  "summary": "s", "evidence": "e", "suggested_test": "", "basis": "derived", "confirmed": True,
                  "validator": "replay", "finding_id": "f", "case_id": "", "run_id": "r", "principal_id": "alice",
                  "exchange_id": recorded["exchange_id"]}
        registry = SimpleNamespace(validators={"replay": ReplayValidator()}, active_enabled=True,
                                   bind_run_context=lambda validators, ctx: [v.bind(ctx) for v in validators])
        self.app.received.clear()
        return asyncio.run(issue_retest.retest_issue(
            issues.group_findings_into_issues([member])[0], registry=registry, allowed_hosts=["127.0.0.1"],
            config={"validators": {"active_enabled": True, "allow_mutating_replay": True},
                    "transport": {"session_probe": probe} if probe else {}},
            session_headers={"Cookie": "sid=live"})).to_dict()

    def test_a_session_that_ended_never_reads_fixed(self):
        for name, answer in DEAD.items():
            for probe in (None, {"path": "/me"}):
                with self.subTest(name, probe=probe):
                    self.app.dead = answer
                    out = self._retest(probe=probe)
                    self.assertEqual(out["outcome"], issue_retest.COULD_NOT_TEST)
                    self.assertTrue(out["reason"].startswith("could not test: the session no longer works ("), out["reason"])
                    self.assertEqual((out["session_check"], out["session_check_requests"]), ("refused", 1))
                    self.assertEqual(self.app.received, [("GET", "/me" if probe else "/orders/7")])   # and nothing else

    def test_a_live_session_is_checked_once_and_the_validator_decides(self):
        for probe in (None, {"path": "/me"}):
            out = self._retest(probe=probe)
            self.assertEqual((out["outcome"], out["session_check"], out["session_check_requests"]), (issue_retest.STILL_PRESENT, "works", 1))
            self.assertEqual(len(self.app.received), 2)
        self.app.vulnerable = False
        out = self._retest(probe={"path": "/me"})
        self.assertEqual((out["outcome"], out["session_check"]), (issue_retest.FIXED, "works"))
        self.assertEqual(self.app.received, [("GET", "/me"), ("GET", "/orders/7")])

    def test_a_refusal_that_may_be_the_defence_is_not_called_fixed_without_a_probe(self):
        self.app.vulnerable = False
        out = self._retest()
        self.assertEqual((out["outcome"], out["session_check"]), (issue_retest.COULD_NOT_TEST, "unclear"))
        self.assertIn("HTTP 403", out["reason"])
        self.assertIn("transport.session_probe.path", out["reason"])

    def test_a_recorded_write_is_not_repeated_for_the_check(self):
        out = self._retest(method="POST")
        self.assertEqual(self.app.received, [("GET", "/orders/7"), ("POST", "/orders/7")])
        # What a GET shows says little about the write; the issue is still confirmed by it.
        self.assertEqual((out["outcome"], out["session_check"]), (issue_retest.STILL_PRESENT, "unclear"))

    def test_an_address_that_acts_when_read_is_not_requested_for_the_check(self):
        for method, url in (("POST", "/orders/7/delete"), ("POST", "/orders/approve"), ("GET", "/logout"),
                            ("GET", "/orders/7/cancel"), ("POST", "/api?action=delete&id=7")):
            with self.subTest(method=method, url=url):
                self.app.vulnerable = True
                out = self._retest(method=method, url=url, capture=f"cap {method} {url}")
                self.assertEqual(self.app.received, [(method, url)])   # the validator's own, no other
                self.assertEqual((out["outcome"], out["session_check"], out["session_check_requests"]),
                                 (issue_retest.STILL_PRESENT, "unclear", 0))
                self.app.vulnerable = False
                out = self._retest(method=method, url=url, capture=f"cap {method} {url}")
                self.assertEqual(out["outcome"], issue_retest.COULD_NOT_TEST)
                self.assertIn("may change something", out["reason"])
                # A named probe page is still read.
                self._retest(method=method, url=url, capture=f"cap {method} {url}", probe={"path": "/me"})
                self.assertEqual(self.app.received, [("GET", "/me"), (method, url)])

    def test_an_issue_that_needed_no_session_gets_no_check(self):
        out = self._retest(headers={})
        self.assertEqual((out["outcome"], out["session_check"], out["session_check_requests"]), (issue_retest.STILL_PRESENT, "", 0))
        self.assertEqual(self.app.received, [("GET", "/orders/7")])
        self.app.vulnerable = False
        self.assertEqual(self._retest(headers={})["outcome"], issue_retest.FIXED)

    def test_a_probe_status_the_operator_did_not_name_is_a_refusal(self):
        self.app.dead = (403, {}, "refused")
        self.assertEqual(self._retest(probe={"path": "/me"})["session_check"], "refused")
        self.assertEqual(self._retest(probe={"path": "/me", "expect_status": [403]})["session_check"], "works")

    def test_an_answer_that_is_no_answer_is_unclear(self):
        recorded = HttpExchange(url="http://t.invalid/o", method="GET", response_status=200, response_body="Log in to see offers")
        def judge(status, body="", expected=None):
            return retest_session._judge(status, {}, body, recorded.url, expected=expected, recorded=recorded)[0]
        for status in (None, 429, 500, 503):
            self.assertEqual((judge(status), judge(status, expected=(200,))), ("unclear", "unclear"))
        self.assertEqual(judge(200, "Log in to see offers"), "works")   # the captured page said that too
        recorded.response_body = "orders"
        self.assertEqual((judge(200, "Log in to see offers"), judge(200, "a coupon that expired"), judge(200, "orders")),
                         ("refused", "unclear", "works"))
        recorded.response_body = LOGIN_PAGE
        self.assertEqual(judge(200, LOGIN_PAGE), "works")   # the recorded page has the form itself


if __name__ == "__main__":
    unittest.main()
