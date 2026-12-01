"""Session fixation F2 (session adoption) and URL session ids, caller level (fixation-20261201).

Every test drives `Orchestrator._validate_findings` against an owned 127.0.0.1 login app whose
root issues NO pre-login cookie, so the only way to plant an id is to present one the server never
issued. Each confirmation has its negative control:

- "adopt":    the login binds whatever sid is presented            -> confirmed
- "fresh":    the login ignores the presented sid, issues its own  -> held control
- "echo":     the login echoes the presented sid but binds a separate `auth` cookie -> candidate
- "url-adopt": no cookies; the id rides in `;jsessionid=`, and a presented one is adopted -> confirmed
- "url-own":  no cookies; the login always issues its own `;jsessionid=`              -> lead only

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
                if app.mode in ("url-adopt", "url-own"):
                    sid = url_id if (app.mode == "url-adopt" and url_id) else self._fresh()
                    app.sessions[sid] = "alice"
                    return self._send(302, "", [("Location", f"/my-account;jsessionid={sid}")])
                hdrs = [("Location", "/my-account")]
                if app.mode == "adopt":
                    sid = presented or self._fresh()
                    app.sessions[sid] = "alice"
                    hdrs.append(("Set-Cookie", f"sid={sid}; Path=/"))
                elif app.mode == "fresh":
                    sid = self._fresh()
                    app.sessions[sid] = "alice"
                    hdrs.append(("Set-Cookie", f"sid={sid}; Path=/"))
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
        cfg["validators"].update(active_enabled=True, allow_mutating_replay=self.mutating)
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

    def _run(self, app):
        ex = HttpExchange(url=app.url("/login"), method="POST",
                          request_headers={"Content-Type": "application/x-www-form-urlencoded"},
                          request_body=f"username=alice&password={_PASSWORD}")
        return self._validate("auth_sequence", AuthSequenceValidator(allowed_hosts=["127.0.0.1"]),
                              _finding("session_fixation"), ex, hosts=("127.0.0.1",))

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

    def test_login_issuing_its_own_url_id_is_a_lead_not_a_confirmation(self):
        app = self._app("url-own")
        reports = self._run(app)
        self.assertFalse(any(r.confirmed for r in reports), _verdicts(reports))
        self.assertEqual([r.status for r in reports], ["inconclusive"], _verdicts(reports))
        self.assertIn("Candidate only", reports[0].summary)
        self.assertIn("(a lead)", reports[0].summary)
        self.assertEqual(reports[0].control_outcome, "")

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
