"""race-unique-otc-20261201: the uniqueness race (R2, uniqueness_race) and one-time
credential reuse (R3a TOTP codes, R3b rotated refresh tokens; one_time_credential), each
through the real dispatch (Orchestrator._validate_findings -> validators/registry.py inside
an entered RunContext) against owned 127.0.0.1 fixtures, each confirm with a negative.

Concurrency is made deterministic by the fixtures: the racy app checks uniqueness (or a
code's or a token's use), then holds the request for a window (0.4 s) before it acts, so
copies released together all pass the check and a copy sent after the first has acted
never does; the safe app does the same check and act under one lock.
"""
import asyncio
import json
import logging
import re
import secrets
import threading
import time
import sys
import unittest
from unittest import mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from harness.models import Finding, HttpExchange
from harness.test_r11_8b_session_legs import _LegBase
from harness.validators.business_flow_support import totp_code

_WINDOW = 0.4
_SECRET = "JBSWY3DPEHPK3PXP"
_PASSWORD = "Pw-ann-" + "s3cret-value"
_STEP = 2
# The TOTP clock the fixture server checks codes against (TotpReuseTests patches it and
# the leg's _now/_sleep with one _FakeClock).
_totp_clock = time.time


class _FakeClock:
    """The one TOTP clock the leg and the fixture server read. It moves only when the leg
    waits (its `_sleep`), so a slow runner cannot roll a step over between the first and
    the second use of a code. CI on Windows failed that way with the wall clock: the
    2-second step ended between the two uses and the strict server's held refusal read as
    `inconclusive`. A rollover still happens where the leg itself waits for the next step."""

    def __init__(self, start: float):
        self.now = float(start)

    def time(self) -> float:
        return self.now

    async def sleep(self, seconds) -> None:
        self.now += max(0.0, float(seconds))
        await asyncio.sleep(0)


class _Server:
    """A loopback JSON app; `handle(method, path, body, headers)` -> (status, doc)."""

    def __init__(self, handle):
        self.received = []
        app = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _serve(self):
                size = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(size).decode() if size else ""
                path = urlsplit(self.path).path
                app.received.append((self.command, path, body))
                status, doc = handle(self.command, path, body, self.headers)
                raw = json.dumps(doc).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            do_GET = do_POST = do_DELETE = _serve

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.server.daemon_threads = True
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def posts(self, path=None):
        return [r for r in self.received if r[0] == "POST" and (path is None or r[1] == path)]


def _exchange(url, body, method="POST", headers=None):
    return HttpExchange(url=url, method=method,
                        request_headers={"Content-Type": "application/json", **(headers or {})},
                        request_body=json.dumps(body), response_status=200,
                        response_headers={"Content-Type": "application/json"}, response_body="{}")


def _finding(cls):
    return Finding(vulnerability_class=cls, confidence=0.6, severity="medium", summary=cls,
                   evidence="", suggested_test="", basis="derived")


# ---------------------------------------------------------------------------------- R2
class _Users:
    """mode: "window" (check, wait, insert), "atomic" (check and insert under one lock),
    "none" (no uniqueness check at all)."""

    def __init__(self, mode):
        self.mode, self.users, self.next_id = mode, [], 1
        self.lock = threading.Lock()

    def _insert(self, doc):
        with self.lock:
            uid, self.next_id = self.next_id, self.next_id + 1
            self.users.append({"id": uid, **doc})
        return uid

    def handle(self, method, path, body, _headers):
        if path == "/api/users" and method == "GET":
            return 200, {"data": [{"id": u["id"], "email": u["email"], "name": u["name"]}
                                  for u in self.users]}
        if path == "/api/users" and method == "POST":
            doc = json.loads(body)
            taken = lambda: any(u["email"].lower() == doc["email"].lower() for u in self.users)  # noqa: E731
            if self.mode == "atomic":
                with self.lock:
                    if taken():
                        return 409, {"error": "email taken"}
                    time.sleep(_WINDOW)
                    uid, self.next_id = self.next_id, self.next_id + 1
                    self.users.append({"id": uid, **doc})
                return 201, {"id": uid}
            if self.mode == "window" and taken():
                return 409, {"error": "email taken"}
            if self.mode == "window":
                time.sleep(_WINDOW)
            return 201, {"id": self._insert(doc)}
        m = re.fullmatch(r"/api/users/(\d+)", path)
        if m:
            uid = int(m.group(1))
            with self.lock:
                if method == "DELETE":
                    self.users = [u for u in self.users if u["id"] != uid]
                    return 200, {}
                user = next((u for u in self.users if u["id"] == uid), None)
            return (200, user) if user else (404, {"error": "not found"})
        return 404, {}


class UniquenessRaceTests(_LegBase, unittest.TestCase):   # named for the static checks
    def run_race(self, mode, *, restore=True, gate=None, body=None, setup_extra=None, **leg):
        users = _Users(mode)
        app = _Server(users.handle)
        self.addCleanup(app.close)
        orch = self.orch("uniqueness_race", enabled=True, **leg)
        if restore:
            orch.validator_registry.validators["uniqueness_race"].restore_routes = (
                "DELETE /api/users/{id}",)
        g = {"mutating_ceiling_by_check": {"uniqueness_race": 20}}
        g.update(gate or {})
        report = self.run_finding(orch, _exchange(app.origin + "/api/users",
                                                  body or {"email": "ann@example.test", "name": "Ann"}),
                                  _finding("race_condition"), gate=g, setup=setup_extra)
        return report, app, users

    def test_app_level_check_with_a_window_confirms_and_deletes_everything(self):
        report, app, users = self.run_race("window")
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertEqual(report.finding_class, "uniqueness_race")
        self.assertIn("Uniqueness race confirmed", report.summary)
        self.assertIn("burst_sync=gather", report.evidence)
        self.assertEqual(users.users, [], "a created object was left behind")
        self.assertIn("removal verified", report.summary)
        self.assertEqual(len(app.posts()), 2 + 5)   # control, sequential duplicate, burst of 5
        self.assertTrue(any(r[0] == "DELETE" for r in app.received))

    def test_last_byte_burst_confirms_and_records_the_mode(self):
        def last_byte(run):
            run.config = {**(run.config or {}), "transport": {**((run.config or {}).get("transport") or {}),
                                                              "burst_sync": "last_byte"}}
        report, app, users = self.run_race("window", setup_extra=last_byte)
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertIn("burst_sync=last_byte", report.evidence)
        self.assertEqual(users.users, [])

    def test_atomic_unique_constraint_holds(self):
        report, app, users = self.run_race("atomic")
        self.assertEqual(report.status, "not_confirmed", report.summary)
        self.assertEqual(report.control_outcome, "control_held")
        self.assertFalse(report.confirmed)
        self.assertEqual(users.users, [])
        self.assertEqual(len(app.posts()), 7)

    def test_sequential_duplicate_accepted_is_not_this_legs_finding(self):
        report, app, users = self.run_race("none")
        self.assertEqual(report.status, "inconclusive", report.summary)
        self.assertIn("write_integrity", report.summary)
        self.assertFalse(report.confirmed)
        self.assertEqual(len(app.posts()), 2, "the burst was sent after a sequential duplicate")
        self.assertEqual(users.users, [], "the control objects were not deleted")

    def test_no_delete_route_sends_no_attack(self):
        report, app, users = self.run_race("window", restore=False)
        self.assertEqual(report.status, "skipped", report.summary)
        self.assertIn("NOT sent", report.summary)
        self.assertEqual(app.posts(), [])

    def test_registration_on_a_listed_mail_domain_runs_and_is_left_in_place(self):
        report, app, users = self.run_race(
            "window", restore=False, mail_domains=["example.test"],
            body={"email": "ann@example.test", "name": "Ann", "password": _PASSWORD})
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertIn("LEFT IN PLACE", report.summary)
        self.assertFalse(any(r[0] == "DELETE" for r in app.received))
        self.assertGreaterEqual(len(users.users), 3)
        sent = " ".join(r[2] for r in app.posts())
        self.assertNotIn(_PASSWORD, sent, "the captured password was replayed")
        self.assertNotIn(_PASSWORD, report.summary + report.evidence)

    def test_each_gate_off_sends_no_write(self):
        for gate in ({"allow_mutating_replay": False}, {"active_enabled": False},
                     {"mutating_ceiling_by_check": {}}, {"max_burst_size": 1}):
            with self.subTest(gate=gate):
                report, app, _users = self.run_race("window", gate=gate)
                self.assertIn(report.status, ("skipped", "blocked"), report.summary)
                self.assertEqual([r for r in app.received if r[0] != "GET"], [])

    def test_off_by_default(self):
        from harness.validators.registry import ValidatorRegistry
        from harness.safety_gate import reset_default_gate
        try:
            reg = ValidatorRegistry({"validators": {}})
            self.assertNotIn("uniqueness_race", reg.validators)
            self.assertNotIn("one_time_credential", reg.validators)
        finally:
            reset_default_gate()


# --------------------------------------------------------------------------------- R3
class _Auth:
    """Login with a TOTP second factor and rotating refresh tokens.

    totp: "reuse" (a used code is not marked), "window" (marked after a window: sequential
    reuse refused, concurrent reuse lands), "strict" (checked and marked under one lock).
    refresh: "no_detect" (rotates; the old token stays valid), "detect" (rotates; a used
    token presented again revokes its family), "detect_all" (revokes every token of the
    account, the run's own session included), "static" (never rotates)."""

    def __init__(self, totp="strict", refresh="detect", two_factor=True):
        self.totp, self.refresh, self.two_factor = totp, refresh, two_factor
        self.lock = threading.Lock()
        self.used_steps, self.tmp, self.access = set(), set(), {"run-token-" + "a" * 24}
        self.families, self.codes_seen, self.tokens_out = {}, [], []
        self.on_accept = None   # called after a code is accepted (a test may move the clock)
        self.app = _Server(self.handle)

    def _issue_access(self):
        token = "acc-" + secrets.token_hex(16)
        self.access.add(token)
        self.tokens_out.append(token)
        return token

    def _issue_refresh(self, family):
        token = "ref-" + secrets.token_hex(16)
        self.families[token] = [family, False]
        self.tokens_out.append(token)
        return token

    def handle(self, method, path, body, headers):
        doc = json.loads(body) if body else {}
        if path == "/api/login" and method == "POST":
            if doc.get("password") != _PASSWORD:
                return 401, {"error": "bad credentials"}
            if self.two_factor:
                tmp = "tmp-" + secrets.token_hex(12)
                self.tmp.add(tmp)
                return 401, {"status": "totp_token_required", "data": {"tmpToken": tmp}}
            family = secrets.token_hex(4)
            return 200, {"access_token": self._issue_access(), "refresh_token": self._issue_refresh(family)}
        if path == "/api/2fa/verify" and method == "POST":
            code = str(doc.get("totpToken"))
            self.codes_seen.append(code)
            if doc.get("tmpToken") not in self.tmp:
                return 401, {"error": "no first factor"}
            now = _totp_clock()
            valid = {totp_code(_SECRET, now + d * _STEP, step=_STEP): int((now + d * _STEP) // _STEP)
                     for d in (-1, 0)}
            if code not in valid:
                return 401, {"error": "bad code"}
            step = valid[code]
            if self.totp == "strict":
                with self.lock:
                    if step in self.used_steps:
                        return 401, {"error": "code already used"}
                    self.used_steps.add(step)
            elif self.totp == "window":
                if step in self.used_steps:
                    return 401, {"error": "code already used"}
                time.sleep(_WINDOW)
                self.used_steps.add(step)
            if self.on_accept is not None:
                self.on_accept()
            return 200, {"authentication": {"token": self._issue_access()}}
        if path == "/api/token" and method == "POST":
            token = doc.get("refresh_token")
            with self.lock:
                state = self.families.get(token)
                if state is None:
                    return 401, {"error": "invalid_grant"}
                family, used = state
                if used and self.refresh in ("detect", "detect_all"):
                    for t, s in self.families.items():
                        if s[0] == family:
                            self.families[t] = [None, True]
                    if self.refresh == "detect_all":
                        self.access.clear()
                    return 401, {"error": "invalid_grant", "detail": "reuse detected"}
                if family is None:
                    return 401, {"error": "invalid_grant"}
                if self.refresh == "static":
                    return 200, {"access_token": self._issue_access(), "refresh_token": token}
                state[1] = True
            return 200, {"access_token": self._issue_access(), "refresh_token": self._issue_refresh(family)}
        if path == "/api/me" and method == "GET":
            auth = headers.get("Authorization") or ""
            if auth.startswith("Bearer ") and auth[7:] in self.access:
                return 200, {"id": 1, "email": "ann@example.test", "name": "Ann"}
            return 401, {"error": "login required"}
        return 404, {}


class _OtcBase(_LegBase, unittest.TestCase):   # named for the static checks
    def auth(self, **kw):
        a = _Auth(**kw)
        self.addCleanup(a.app.close)
        return a

    def run_otc(self, a, exchange, cls, *, gate=None, secret=True, probe=True, **leg):
        leg.setdefault("totp_margin_seconds", 0.3)
        orch = self.orch("one_time_credential", enabled=True, **leg)
        g = {"mutating_ceiling_by_check": {"one_time_credential": 20}, "max_burst_size": 3}
        g.update(gate or {})
        origin = a.app.origin

        def setup(run):
            run.sessions.register("s0", "ann", {"Authorization": "Bearer run-token-" + "a" * 24},
                                  allowed_origins=[origin], name="eval-user-1")
            login = {"method": "POST", "path": "/api/login",
                     "body": {"email": "ann@example.test", "password": _PASSWORD}}
            if secret:
                login.update(totp_secret=_SECRET, totp_step=_STEP)
            run.sessions.set_login("s0", login, origin)
            if probe:
                run.sessions.register_health_probe("s0", "GET", origin + "/api/me")

        with self.assertLogs(level="DEBUG") as logs:
            logging.getLogger("harness").debug("otc test start")
            report = self.run_finding(orch, exchange, _finding(cls), gate=g, setup=setup)
        self.assert_no_secrets(a, report, logs.output)
        return report

    def assert_no_secrets(self, a, report, log_lines):
        text = "\n".join([report.summary, report.evidence, getattr(report, "raw_output", "") or ""])
        logged = "\n".join(log_lines)
        for value in [_PASSWORD, _SECRET, *a.tokens_out, *a.tmp]:
            self.assertNotIn(value, text)
            self.assertNotIn(value, logged)
        for code in set(a.codes_seen):
            self.assertIsNone(re.search(rf"\b{code}\b", text), "a one-time code was reported")
            self.assertIsNone(re.search(rf"\b{code}\b", logged), "a one-time code was logged")


class TotpReuseTests(_OtcBase, unittest.TestCase):
    def setUp(self):
        super().setUp()
        from harness.validators import one_time_credential_validator as otc
        # Just after a step boundary: the positive control never waits for the margin.
        clock = _FakeClock((int(time.time() // _STEP) + 1) * _STEP + 0.05)
        for owner, name, value in ((otc, "_now", clock.time), (otc, "_sleep", clock.sleep),
                                   (sys.modules[__name__], "_totp_clock", clock.time)):
            patcher = mock.patch.object(owner, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.clock = clock

    def submit(self, a):
        return _exchange(a.app.origin + "/api/2fa/verify", {"tmpToken": "tmp-captured", "totpToken": "123456"})

    def test_code_not_marked_used_confirms_on_the_sequential_reuse(self):
        a = self.auth(totp="reuse")
        report = self.run_otc(a, self.submit(a), "otp_reuse")
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertEqual(report.finding_class, "otp_reuse")
        self.assertIn("One-time code reuse confirmed", report.summary)
        self.assertEqual(len(a.app.posts("/api/2fa/verify")), 2)

    def test_check_then_mark_window_confirms_on_the_concurrent_reuse(self):
        a = self.auth(totp="window")
        report = self.run_otc(a, self.submit(a), "otp_reuse")
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertIn("submitted one code together", report.summary)
        self.assertEqual(len(a.app.posts("/api/2fa/verify")), 2 + 3)
        # never brute-forced: only two distinct codes were ever submitted
        self.assertLessEqual(len(set(a.codes_seen)), 2)

    def test_correct_server_holds(self):
        a = self.auth(totp="strict")
        report = self.run_otc(a, self.submit(a), "otp_reuse")
        self.assertEqual(report.status, "not_confirmed", report.summary)
        self.assertEqual(report.control_outcome, "control_held")
        self.assertIn("authenticated 1 session", report.summary)

    def test_a_step_rollover_between_the_two_uses_is_inconclusive_not_held(self):
        # Control for the fake clock: when the step does roll over between the first and
        # the second use, the strict server's refusal may be the code's expiry, so the leg
        # must not count it as a held control.
        a = self.auth(totp="strict")
        a.on_accept = lambda: (setattr(self.clock, "now", self.clock.now + 2 * _STEP),
                               setattr(a, "on_accept", None))
        report = self.run_otc(a, self.submit(a), "otp_reuse")
        self.assertEqual(report.status, "inconclusive", report.summary)
        self.assertNotEqual(report.control_outcome, "control_held")
        self.assertIn("rolled over", report.summary)

    def test_max_burst_size_1_sends_no_concurrent_part(self):
        a = self.auth(totp="strict")
        report = self.run_otc(a, self.submit(a), "otp_reuse", gate={"max_burst_size": 1})
        self.assertEqual(report.status, "not_confirmed", report.summary)
        self.assertIn("max_burst_size", report.summary)
        self.assertEqual(len(a.app.posts("/api/2fa/verify")), 2)

    def test_no_declared_totp_secret_is_unavailable_and_sends_nothing(self):
        a = self.auth(totp="reuse")
        report = self.run_otc(a, self.submit(a), "otp_reuse", secret=False)
        self.assertEqual(report.status, "skipped", report.summary)
        self.assertIn("TOTP secret", report.summary)
        self.assertEqual(a.app.received, [])

    def test_each_gate_off_sends_no_write(self):
        for gate in ({"allow_mutating_replay": False}, {"active_enabled": False},
                     {"mutating_ceiling_by_check": {}}):
            with self.subTest(gate=gate):
                a = self.auth(totp="reuse")
                report = self.run_otc(a, self.submit(a), "otp_reuse", gate=gate)
                self.assertIn(report.status, ("skipped", "blocked"), report.summary)
                self.assertEqual(a.app.posts(), [])


class RefreshReuseTests(_OtcBase, unittest.TestCase):
    def refresh(self, a):
        return _exchange(a.app.origin + "/api/token",
                         {"grant_type": "refresh_token", "refresh_token": "captured-old-token"})

    def test_rotation_without_reuse_detection_confirms(self):
        a = self.auth(refresh="no_detect", two_factor=False)
        report = self.run_otc(a, self.refresh(a), "refresh_token_reuse")
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertEqual(report.finding_class, "refresh_token_reuse")
        self.assertIn("Refresh token reuse confirmed", report.summary)

    def test_rotation_with_reuse_detection_holds_and_names_the_family_revocation(self):
        a = self.auth(refresh="detect", two_factor=False)
        report = self.run_otc(a, self.refresh(a), "refresh_token_reuse")
        self.assertEqual(report.status, "not_confirmed", report.summary)
        self.assertEqual(report.control_outcome, "control_held")
        self.assertIn("revoked the token family", report.summary)
        self.assertNotIn("LEFT REVOKED", report.summary)

    def test_family_revocation_reaching_the_run_session_is_named_left_revoked(self):
        a = self.auth(refresh="detect_all", two_factor=False)
        report = self.run_otc(a, self.refresh(a), "refresh_token_reuse")
        self.assertEqual(report.status, "not_confirmed", report.summary)
        self.assertIn("LEFT REVOKED", report.summary)

    def test_no_rotation_is_not_a_reuse(self):
        a = self.auth(refresh="static", two_factor=False)
        report = self.run_otc(a, self.refresh(a), "refresh_token_reuse")
        self.assertEqual(report.status, "inconclusive", report.summary)
        self.assertIn("does not rotate", report.summary)

    def test_no_captured_refresh_request_is_unavailable(self):
        from harness.validators.one_time_credential_validator import (
            REFRESH_REUSE, OneTimeCredentialValidator, readiness)
        a = self.auth(refresh="no_detect", two_factor=False)
        login = _exchange(a.app.origin + "/api/login", {"email": "x", "password": "y"})
        status, code, why = readiness(REFRESH_REUSE, login, None)
        self.assertEqual((status, code), ("unsupported", "unsupported_boundary"))
        self.assertIn("refresh_token", why)
        self.assertFalse(OneTimeCredentialValidator().applies(_finding("refresh_token_reuse"), login))
        # and the drive's readiness names no refresh request for a refresh-shaped row
        from harness.coverage_model import CHECKS_BY_ID
        from harness.validators.registry import ValidatorRegistry
        from harness.safety_gate import reset_default_gate
        try:
            reg = ValidatorRegistry({"validators": {"active_enabled": True,
                                                    "one_time_credential": {"enabled": True}}})
            got = reg.capability_for_check(CHECKS_BY_ID["AV-REFRESH-REUSE-01"], login)
            self.assertEqual(got["status"], "unsupported", got)
        finally:
            reset_default_gate()
        self.assertEqual(a.app.received, [])

if __name__ == "__main__":
    unittest.main()
