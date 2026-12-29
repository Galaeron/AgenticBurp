"""Session fixation F2 (session adoption) and URL session ids, caller level (fixation-20261201).

Every test drives `Orchestrator._validate_findings` against an owned 127.0.0.1 login app whose
root issues NO pre-login cookie, so the only way to plant an id is to present one the server never
issued. Each confirmation has its negative control:

- "adopt":    the login binds whatever sid is presented            -> confirmed
- "fresh":    the login ignores the presented sid, issues its own  -> held control
- "echo":     the login echoes the presented sid but binds a separate `auth` cookie -> candidate
- "url-adopt": no cookies; the id rides in `;jsessionid=`, and a presented one is adopted -> confirmed
- "url-own":  no cookies; the login always issues its own `;jsessionid=`  -> not adopted (owner
              answer 5: no fixation lead; its exposure confirms as session_id_in_url)
- "url-500":  as url-own, but an unknown URL id answers HTTP 500 (the SESS-04 control fails)
- "fresh-url": as fresh (cookie session, held control), and the login's redirect also carries
              an id of its own in `;jsessionid=` that the account page ignores

Plus: the gate (no allow_mutating_replay, nothing sent), the made-up id shape, and that no
session id value or password reaches a summary, evidence, raw output or a log record.
"""
from __future__ import annotations

import logging
import secrets
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl

import harness.coverage_manifest as cm
from harness import global_throttle
from harness.coverage_evidence_case import EvidenceCase, evidence_for
from harness.models import HttpExchange
from harness.orchestrator import Orchestrator
from harness.security import is_session_id_param, redact_session_ids_in_url
from harness.test_default_history_caller import _config, _RecordingModel
from harness.test_confirmation_soundness_rve import _CallerBase, _finding, _verdicts
from harness.testing_fixtures.fake_run import bind_run
from harness.validators.auth_fixation_probes import (_made_up_id, _url_session_id,
                                                     _with_url_session_id, _without_url_session_id)
from harness.validators.auth_sequence_validator import AuthSequenceValidator

_PASSWORD = "correct-horse-fixation"


class _AdoptionApp:
    """POST /login (alice / _PASSWORD) then GET /my-account; see the module docstring."""

    def __init__(self, mode: str):
        self.mode = mode
        self.sessions: dict[str, str] = {}
        self.issued: list[str] = []
        self.received: list[dict] = []
        app = self

        class Handler(BaseHTTPRequestHandler):
            def _cookies(self):
                out = {}
                for part in (self.headers.get("Cookie") or "").split(";"):
                    if "=" in part:
                        k, _, v = part.strip().partition("=")
                        out[k] = v
                return out

            def _split(self):
                path = self.path.split("?", 1)[0]
                path, _, param = path.partition(";")
                name, _, value = param.partition("=")
                return path, (value if name.lower() == "jsessionid" else "")

            def _send(self, status, body="", headers=()):
                data = body.encode("utf-8")
                self.send_response(status)
                for k, v in headers:
                    self.send_header(k, v)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _fresh(self):
                value = secrets.token_hex(16)
                app.issued.append(value)
                return value

            def do_GET(self):
                path, url_id = self._split()
                c = self._cookies()
                app.received.append({"method": "GET", "path": path, "cookies": c, "url_id": url_id})
                if path == "/":
                    return self._send(200, "<html>Welcome</html>")
                if path == "/my-account":
                    key = url_id if app.mode.startswith("url") else c.get(
                        "auth" if app.mode == "echo" else "sid", "")
                    user = app.sessions.get(key or "")
                    if not user and url_id and app.mode == "url-500":
                        return self._send(500, "internal error")
                    if user:
                        return self._send(200, f"<html><h1>My account</h1><p>Signed in as {user}</p>"
                                               f"<a href='/logout'>Log out</a></html>")
                    return self._send(302, "", [("Location", "/login")])
                self._send(404, "not found")

            def do_POST(self):
                path, url_id = self._split()
                c = self._cookies()
                n = int(self.headers.get("Content-Length") or 0)
                fields = dict(parse_qsl(self.rfile.read(n).decode("utf-8")))
                app.received.append({"method": "POST", "path": path, "cookies": c, "url_id": url_id})
                if fields.get("username") != "alice" or fields.get("password") != _PASSWORD:
                    return self._send(401, "Invalid credentials")
                presented = c.get("sid", "")
                if app.mode in ("url-adopt", "url-own", "url-500"):
                    sid = url_id if (app.mode == "url-adopt" and url_id) else self._fresh()
                    app.sessions[sid] = "alice"
                    return self._send(302, "", [("Location", f"/my-account;jsessionid={sid}")])
                hdrs = [("Location", "/my-account")]
                if app.mode == "adopt":
                    sid = presented or self._fresh()
                    app.sessions[sid] = "alice"
                    hdrs.append(("Set-Cookie", f"sid={sid}; Path=/"))
                elif app.mode in ("fresh", "fresh-url"):
                    sid = self._fresh()
                    app.sessions[sid] = "alice"
                    hdrs.append(("Set-Cookie", f"sid={sid}; Path=/"))
                    if app.mode == "fresh-url":
                        hdrs[0] = ("Location", f"/my-account;jsessionid={self._fresh()}")
                else:  # echo: sid echoed (never bound), the account lives in `auth`
                    auth = self._fresh()
                    app.sessions[auth] = "alice"
                    hdrs += [("Set-Cookie", f"sid={presented or self._fresh()}; Path=/"),
                             ("Set-Cookie", f"auth={auth}; Path=/")]
                self._send(302, "", hdrs)

            def log_message(self, *args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()

    def url(self, path):
        return f"http://127.0.0.1:{self.httpd.server_address[1]}{path}"

    def logins(self):
        return [r for r in self.received if r["method"] == "POST"]

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self._thread.join(5)


# unittest.TestCase is listed explicitly so the static no-orphan check sees these classes.
class _Base(_CallerBase, unittest.TestCase):
    mutating = True

    def _orch(self, hosts=("shop.invalid",)):
        cfg = _config()
        cfg["server"]["allowed_hosts"] = list(hosts)
        cfg["validators"].update(active_enabled=True, allow_mutating_replay=self.mutating,
                                 mutating_ceiling_by_check={"auth_sequence": 3})
        orch = Orchestrator(cfg)
        model = _RecordingModel()
        orch.ollama = model
        for agent in orch.agent_manager.agents.values():
            agent.ollama = model
        global_throttle.configure(0)
        return orch

    def _app(self, mode):
        app = _AdoptionApp(mode)
        self.addCleanup(app.close)
        return app

    def _login(self, app):
        return HttpExchange(url=app.url("/login"), method="POST",
                            request_headers={"Content-Type": "application/x-www-form-urlencoded"},
                            request_body=f"username=alice&password={_PASSWORD}")

    def _run(self, app, cls="session_fixation"):
        return self._validate("auth_sequence", AuthSequenceValidator(allowed_hosts=["127.0.0.1"]),
                              _finding(cls), self._login(app), hosts=("127.0.0.1",))

    def _presented(self, app):
        """The ids the leg presented at its second (adoption) login."""
        second = app.logins()[1]
        return [v for v in list(second["cookies"].values()) + [second["url_id"]] if v]


class SessionFixationProbeCallerTests(EvidenceCase, _Base):
    @evidence_for(**cm.caller_evidence("fixation_adopt_confirm"))
    def test_login_adopting_a_made_up_sid_confirms(self):
        app = self._app("adopt")
        reports = self._run(app)
        self.assertEqual([r.status for r in reports], ["confirmed"], _verdicts(reports))
        self.assertTrue(reports[0].summary.startswith("Session fixation confirmed"), reports[0].summary)
        self.assertIn("adopted a client-chosen session id", reports[0].summary)
        # One extra login (F2), and it presented an id the server never issued.
        self.assertEqual(2, len(app.logins()), app.received)
        made = self._presented(app)
        self.assertEqual(1, len(made))
        self.assertNotIn(made[0], app.issued)
        self.assertEqual(32, len(made[0]))  # shaped like the 32-hex sid the server issues
        self.assertTrue(all(ch in "0123456789abcdef" for ch in made[0]))

    @evidence_for(**cm.caller_evidence("fixation_adopt_control"))
    def test_login_replacing_a_made_up_sid_is_a_held_control(self):
        app = self._app("fresh")
        reports = self._run(app)
        self.assertFalse(any(r.confirmed for r in reports), _verdicts(reports))
        self.assertEqual([r.status for r in reports], ["not_confirmed"], _verdicts(reports))
        self.assertEqual(reports[0].control_outcome, "control_held", _verdicts(reports))
        self.assertIn("no session adoption", reports[0].summary)
        # The made-up sid itself was sent to the account page and denied there.
        made = self._presented(app)[0]
        self.assertTrue(any(r["path"] == "/my-account" and r["cookies"].get("sid") == made
                            for r in app.received), app.received)

    def test_login_echoing_a_made_up_sid_it_does_not_bind_is_a_candidate(self):
        app = self._app("echo")
        reports = self._run(app)
        self.assertFalse(any(r.confirmed for r in reports), _verdicts(reports))
        self.assertEqual([r.status for r in reports], ["inconclusive"], _verdicts(reports))
        self.assertIn("kept a client-chosen sid", reports[0].summary)
        self.assertEqual(reports[0].control_outcome, "")

    @evidence_for(**cm.caller_evidence("fixation_url_confirm"))
    def test_login_adopting_a_made_up_url_id_confirms(self):
        app = self._app("url-adopt")
        reports = self._run(app)
        self.assertEqual([r.status for r in reports], ["confirmed"], _verdicts(reports))
        self.assertTrue(reports[0].summary.startswith("Session fixation confirmed"), reports[0].summary)
        self.assertIn("jsessionid", reports[0].summary)
        self.assertEqual(2, len(app.logins()), app.received)
        self.assertNotIn(app.logins()[1]["url_id"], app.issued)

    def test_login_issuing_its_own_url_id_is_no_fixation_lead(self):
        # Owner answer 5 (2026-12-02): was an inconclusive "(a lead)" candidate. The URL id
        # the login did not adopt is now neither a fixation lead nor a held control; its
        # exposure is its own finding (session_id_in_url, below).
        app = self._app("url-own")
        reports = self._run(app)
        self.assertFalse(any(r.confirmed for r in reports), _verdicts(reports))
        self.assertEqual([r.status for r in reports], ["not_confirmed"], _verdicts(reports))
        self.assertIn("was not adopted at login", reports[0].summary)
        self.assertIn("WSTG-SESS-04 session_id_in_url", reports[0].summary)
        self.assertNotIn("Candidate only", reports[0].summary)
        self.assertEqual(reports[0].control_outcome, "")
        self.assertEqual(reports[0].finding_class, "session_fixation")

    def test_url_id_beside_a_held_cookie_control_no_longer_blocks_it(self):
        # Owner answer 5: the cookie probe (F2) holds; the URL id the login did not adopt
        # used to turn the whole check into a candidate.
        app = self._app("fresh-url")
        reports = self._run(app)
        self.assertEqual([r.status for r in reports], ["not_confirmed"], _verdicts(reports))
        self.assertEqual(reports[0].control_outcome, "control_held", _verdicts(reports))
        self.assertIn("no session adoption", reports[0].summary)
        self.assertIn("was not adopted at login", reports[0].summary)
        # The URL probe ran: a third login carrying a made-up URL id.
        self.assertEqual(3, len(app.logins()), app.received)
        self.assertTrue(app.logins()[2]["url_id"])
        self.assertNotIn(app.logins()[2]["url_id"], app.issued)

    def test_no_session_id_value_or_password_is_reported_or_logged(self):
        for mode in ("adopt", "fresh", "url-adopt", "url-own"):
            with self.subTest(mode=mode):
                app = self._app(mode)
                with self.assertLogs(level="INFO") as logs:
                    logging.getLogger("harness.test").info("capture start")
                    reports = self._run(app)
                secrets_seen = set(app.issued) | set(self._presented(app)) | {_PASSWORD}
                # The whole stored report (summary, evidence and every other field).
                text = "\n".join(logs.output) + "\n" + "\n".join(r.model_dump_json() for r in reports)
                self.assertTrue(any("safety_gate" in line for line in logs.output), "nothing captured")
                for value in secrets_seen:
                    self.assertNotIn(value, text, f"{mode}: a secret value leaked")


class SessionIdInUrlCallerTests(_Base):
    """Owner answer 5: a session id exposed in the URL (WSTG-SESS-04, CWE-598, low)."""

    def _direct(self, app, exchange=None, *, writes=True):
        import asyncio
        from harness import safety_gate
        safety_gate.reset_default_gate()
        safety_gate.get_default_gate({"active_enabled": True, "allow_mutating_replay": writes,
                                      "allowed_hosts": ["127.0.0.1"],
                                      "max_mutating_requests_per_finding": 4})
        global_throttle.configure(0)
        validator = AuthSequenceValidator(allowed_hosts=["127.0.0.1"])
        bind_run(self, validator, gate_config={"active_enabled": True, "allow_mutating_replay": writes})
        return asyncio.run(validator.validate(_finding("session_id_in_url"),
                                              exchange or self._login(app)))

    def test_live_url_id_with_a_denied_made_up_id_confirms(self):
        app = self._app("url-own")
        reports = self._run(app, "session_id_in_url")
        self.assertEqual([r.status for r in reports], ["confirmed"], _verdicts(reports))
        self.assertEqual(reports[0].finding_class, "session_id_in_url")
        self.assertTrue(reports[0].summary.startswith("Session id exposed in the URL"), reports[0].summary)
        self.assertIn("jsessionid", reports[0].summary)
        self.assertIn("made-up jsessionid in the URL was denied", reports[0].evidence)
        # One login replay, then GETs carrying the live id, the anonymous control and a
        # made-up URL id; never a cookie.
        self.assertEqual(1, len(app.logins()), app.received)
        gets = [r for r in app.received if r["method"] == "GET" and r["path"] == "/my-account"]
        self.assertIn(app.issued[0], [r["url_id"] for r in gets])
        self.assertTrue(any(r["url_id"] and r["url_id"] not in app.issued for r in gets), gets)
        self.assertTrue(all(not r["cookies"] for r in app.received), app.received)

    def test_confirmed_result_is_low_cwe_598_and_names_its_class(self):
        import json
        result = self._direct(self._app("url-own"))
        self.assertEqual(result.status, "confirmed")
        self.assertEqual(result.severity, "low")
        self.assertEqual(result.mechanism_classes, ("session_id_in_url",))
        self.assertFalse(result.observation)
        raw = json.loads(result.raw_output)
        self.assertEqual((raw["cwe"], raw["wstg"]), ("CWE-598", "WSTG-SESS-04"))
        from harness.cwe_ids import cwe_for_class
        self.assertEqual(cwe_for_class("session_id_in_url").id, "CWE-598")

    def test_a_get_that_changes_something_is_not_a_read(self):
        from harness.validators.auth_sequence_support import _reads_only
        base = "http://127.0.0.1/"
        for path in ("my-account;jsessionid=1", "address/list?sid=1"):
            self.assertTrue(_reads_only("GET", base + path), path)
        for path in ("user/change-password?new=b&sid=1", "logout?sid=1", "users/7/delete", "password?sid=1"):
            self.assertFalse(_reads_only("GET", base + path), path)
        self.assertFalse(_reads_only("POST", base + "my-account"))

    def test_a_captured_get_is_tested_without_write_permission(self):
        # Owner answer 2026-12-24 (9): the id is in the captured URL, so only GETs are needed.
        app = self._app("url-own")
        app.sessions["live-id-0123456789abcdef"] = "alice"
        page = HttpExchange(url=app.url("/my-account;jsessionid=live-id-0123456789abcdef"), method="GET")
        result = self._direct(app, page, writes=False)
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertEqual({r["method"] for r in app.received}, {"GET"})
        # Negative controls: a login capture is a write, and a logout link is not a read.
        for exchange in (self._login(app),
                         HttpExchange(url=app.url("/logout;jsessionid=live-id-0123456789abcdef"),
                                      method="GET")):
            app.received.clear()
            result = self._direct(app, exchange, writes=False)
            self.assertEqual(result.status, "skipped", result.summary)
            self.assertEqual(result.guardrail["code"], "mutating_replay_off")
            self.assertEqual(app.received, [])

    def test_the_coverage_row_is_ready_for_a_captured_get_without_write_permission(self):
        from harness.coverage_model import CHECKS_BY_ID
        from harness.run_context import RunContext
        from harness.safety_gate import reset_default_gate
        from harness.validators.registry import ValidatorRegistry
        cfg = _config()
        cfg["validators"].update(active_enabled=True, allow_mutating_replay=False)
        self.addCleanup(reset_default_gate)
        registry, check = ValidatorRegistry(cfg), CHECKS_BY_ID["WSTG-SESS-04"]
        run = RunContext.create(allowed_hosts=["127.0.0.1"], gate_config={
            "active_enabled": True, "allow_mutating_replay": False})
        page = HttpExchange(url="http://127.0.0.1:1/my-account;jsessionid=0123456789abcdef", method="GET")
        ready = registry.capability_for_check(check, page, run_context=run)
        self.assertEqual(ready["status"], "ready", ready)
        for exchange in (page.model_copy(update={"method": "POST"}), page.model_copy(
                update={"url": "http://127.0.0.1:1/logout;jsessionid=0123456789abcdef"})):
            refused = registry.capability_for_check(check, exchange, run_context=run)
            self.assertEqual(refused["reason_code"], "mutating_policy_denied", refused)

    def test_control_not_held_is_an_observation_never_a_negative(self):
        app = self._app("url-500")
        reports = self._run(app, "session_id_in_url")
        self.assertEqual([r.status for r in reports], ["inconclusive"], _verdicts(reports))
        self.assertIn("Observation, not confirmed", reports[0].summary)
        self.assertIn("control with a made-up URL id did not hold", reports[0].summary)
        self.assertEqual(reports[0].control_outcome, "")
        result = self._direct(self._app("url-500"))
        self.assertTrue(result.observation)
        self.assertFalse(result.confirmed)
        self.assertEqual(result.control_outcome, "")

    def test_no_url_id_gives_no_finding(self):
        # Negative control: a cookie-only login carries no URL id.
        app = self._app("fresh")
        reports = self._run(app, "session_id_in_url")
        self.assertEqual([r.status for r in reports], ["skipped"], _verdicts(reports))
        self.assertIn("no session id in the URL", reports[0].summary)
        self.assertFalse(any(r.confirmed for r in reports))
        self.assertEqual(reports[0].control_outcome, "")
        # Nothing but the one login replay that looked for an id in its redirect.
        self.assertEqual(1, len(app.logins()))
        self.assertEqual([], [r for r in app.received if r["method"] == "GET"])

    def test_captured_page_carrying_the_id_reads_without_a_login(self):
        app = self._app("url-own")
        self._direct(app)  # one login: the server now knows alice's URL id
        live = app.issued[0]
        page = HttpExchange(url=app.url(f"/my-account;jsessionid={live}"), method="GET")
        before = len(app.logins())
        reports = self._validate("auth_sequence", AuthSequenceValidator(allowed_hosts=["127.0.0.1"]),
                                 _finding("session_id_in_url"), page, hosts=("127.0.0.1",))
        self.assertEqual([r.status for r in reports], ["confirmed"], _verdicts(reports))
        self.assertEqual(before, len(app.logins()), "a captured URL id needs no login")
        self.assertNotIn(live, reports[0].summary + reports[0].evidence)

    def test_catalog_row_and_predicate(self):
        from harness.coverage_model import CHECKS_BY_ID, _carries_url_session_id
        row = CHECKS_BY_ID["WSTG-SESS-04"]
        self.assertEqual((row.vulnerability_class, row.confirmation), ("session_id_in_url", "auth_sequence"))
        self.assertTrue(_carries_url_session_id({"path": "/acct;jsessionid=AB12"})[0])
        self.assertTrue(_carries_url_session_id(
            {"path": "/login", "response_headers": {"Location": "/home?PHPSESSID=abc"}})[0])
        # control: no session id in the URL or its redirect
        self.assertFalse(_carries_url_session_id({"path": "/login", "response_headers": {
            "Location": "/home", "Set-Cookie": "sid=1"}})[0])
        self.assertFalse(_carries_url_session_id({"path": "/search?q=session"})[0])

    def test_identity_drift_lead_has_a_lead_queue_change(self):
        from harness.leads import _change_for
        change, expected = _change_for("account_identity_confusion", "", "", "")
        self.assertIn("variant address", change)
        self.assertIn("other account", expected["positive"])


class SessionFixationProbeGateTests(_Base):
    mutating = False

    def test_without_mutating_replay_no_login_is_sent(self):
        app = self._app("adopt")
        reports = self._run(app)
        self.assertEqual([r.status for r in reports], ["skipped"], _verdicts(reports))
        self.assertIn("allow_mutating_replay", reports[0].summary)
        self.assertEqual([], app.received)


class SessionFixationHelperTests(unittest.TestCase):
    def test_made_up_id_matches_length_and_alphabet_and_is_never_issued(self):
        for like, alphabet in (("0f" * 16, "0123456789abcdef"), ("A1B2C3D4E5F6A7B8", "0123456789ABCDEF"),
                               ("Ab3dEf9hIj", None), ("ab-_cd" * 4, None)):
            made = _made_up_id(like, {like})
            self.assertEqual(len(like), len(made))
            self.assertNotEqual(like, made)
            if alphabet:
                self.assertTrue(set(made) <= set(alphabet), made)

    def test_url_session_id_detection_insertion_and_redaction(self):
        sid = _url_session_id("http://h/acct;jsessionid=ABC123?x=1")
        self.assertEqual(("path", "jsessionid", "ABC123"), tuple(sid))
        self.assertEqual("http://h/acct?x=1", _without_url_session_id("http://h/acct;jsessionid=ABC123?x=1", sid))
        self.assertEqual("http://h/my;jsessionid=Z9", _with_url_session_id("http://h/my", sid, "Z9"))
        q = _url_session_id("http://h/a?PHPSESSID=abc&y=2")
        self.assertEqual(("query", "PHPSESSID", "abc"), tuple(q))
        self.assertEqual("http://h/a?y=2&PHPSESSID=new", _with_url_session_id("http://h/a?PHPSESSID=abc&y=2", q, "new"))
        # Not a session id: a CSRF token, a search term, a password reset token.
        for url in ("http://h/a?csrf=1", "http://h/a?consider=1", "http://h/reset?token=abc"):
            self.assertIsNone(_url_session_id(url), url)
        self.assertTrue(is_session_id_param("session_id"))
        self.assertFalse(is_session_id_param("token"))
        red = redact_session_ids_in_url("http://h/a;jsessionid=SECRET1?sid=SECRET2&q=keep")
        self.assertNotIn("SECRET1", red)
        self.assertNotIn("SECRET2", red)
        self.assertIn("q=keep", red)


if __name__ == "__main__":
    unittest.main()
