"""Email and account identity drift (WSTG-IDNT-02, CWE-289) through the real dispatch
(Orchestrator._validate_findings -> validators/registry.py inside an entered RunContext)
against owned 127.0.0.1 fixtures, each case with a negative control.

The fixture is an account store with a registration, a login and a whoami read:
  - POST /api/register {email, password, passwordRepeat};
  - POST /rest/user/login {email, password} -> {"authentication": {"token": ...}};
  - GET  /rest/user/whoami (Bearer) -> {"user": {"id", "email"}};
  - GET  /rest/user/change-password?current&new&repeat (Bearer).
`fold` is NFKC + casefold with the domain's trailing dot dropped. Modes:
  upsert    registration upserts by the folded address (overwrites the password);
            login looks up the folded address.                       (vulnerable 1)
  newest    registration checks uniqueness on the exact string; login looks up the
            folded address and binds to the newest match.            (vulnerable 2)
  correct   both sides fold; registration refuses a folded duplicate.
  distinct  both sides compare the exact string (variants are distinct accounts).
  oldest    registration exact, login folds and binds to the oldest match (a
            duplicate account by equivalence, no takeover: the LEAD case).
  upsert-dot  as upsert, but the fold only drops the domain's trailing dot (letter case
            and Unicode forms are distinct accounts): the confirming variant is not a
            case-only one (CWE-289, owner answer 47).
  twin      as distinct, plus a second existing account at the upper-case-local address
            with the identity's own password (a different-account login, owner answer 48).
What it does not emulate: mail delivery, IDNA in the login, a real database collation.
"""
import json
import logging
import secrets
import threading
import unicodedata
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from harness.models import Finding, HttpExchange
from harness.test_r11_8b_session_legs import _LegBase

_KATE = "kate.sk@example.test"
_PW = "pw-kate-123"
_LOGIN = {"method": "POST", "path": "/rest/user/login",
          "body": {"email": _KATE, "password": _PW},
          "token_pointer": "/authentication/token"}
_GATE = {"mutating_ceiling_by_check": {"identity_drift": 6}, "max_burst_size": 12}
_LEG = {"enabled": True, "mail_domains": ["example.test"], "max_variants": 4}


def fold(address):
    return unicodedata.normalize("NFKC", address).casefold().rstrip(".")


class _Accounts:
    def __init__(self, mode):
        self.mode = mode
        self.rows = [{"id": 1, "email": _KATE, "password": _PW}]
        if mode == "twin":
            local, _, domain = _KATE.partition("@")
            self.rows.append({"id": 2, "email": f"{local.upper()}@{domain}", "password": _PW})
        self.tokens = {}
        self.received = []
        self.passwords_seen = set()
        app = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _serve(self):
                url = urlsplit(self.path)
                size = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(size).decode() if size else ""
                app.received.append((self.command, url.path, body))
                status, doc = app.handle(self.command, url.path, parse_qs(url.query), body,
                                         self.headers.get("Authorization", ""))
                raw = json.dumps(doc).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            do_GET = do_POST = do_PUT = _serve

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def _matches(self, email, folded):
        f = (lambda a: a.rstrip(".")) if self.mode == "upsert-dot" else fold
        return [r for r in self.rows if (f(r["email"]) == f(email) if folded
                                         else r["email"] == email)]

    def handle(self, method, path, query, body, auth):
        if path == "/api/register" and method == "POST":
            doc = json.loads(body or "{}")
            email, pw = doc.get("email", ""), doc.get("password", "")
            self.passwords_seen.add(pw)
            if pw != doc.get("passwordRepeat"):
                return 400, {"error": "Passwords do not match"}
            if self.mode in ("upsert", "upsert-dot"):
                hit = self._matches(email, True)
                if hit:
                    hit[0]["password"] = pw
                    return 201, {"status": "success", "data": {"id": hit[0]["id"]}}
            elif self.mode == "correct":
                if self._matches(email, True):
                    return 409, {"error": "Email already registered"}
                email = fold(email)
            elif self._matches(email, False):
                return 409, {"error": "Email already registered"}
            row = {"id": len(self.rows) + 1, "email": email, "password": pw}
            self.rows.append(row)
            return 201, {"status": "success", "data": {"id": row["id"]}}
        if path == "/rest/user/login" and method == "POST":
            doc = json.loads(body or "{}")
            email, pw = doc.get("email", ""), doc.get("password", "")
            hits = self._matches(email, self.mode not in ("distinct", "twin"))
            if self.mode == "newest":
                hits = hits[-1:]
            elif self.mode in ("oldest", "upsert", "upsert-dot", "correct"):
                hits = hits[:1]
            row = next((r for r in hits if r["password"] == pw), None)
            if row is None:
                return 401, {"error": "Invalid email or password."}
            token = secrets.token_hex(16)
            self.tokens[token] = row
            return 200, {"authentication": {"token": token}}
        row = self.tokens.get(auth.removeprefix("Bearer ").strip())
        if path == "/rest/user/whoami":
            return (200, {"user": {"id": row["id"], "email": row["email"]}}) if row else (401, {})
        if path == "/rest/user/change-password":
            q = {k: v[0] for k, v in query.items()} if method == "GET" else json.loads(body or "{}")
            if row is None or q.get("current") != row["password"] or q.get("new") != q.get("repeat"):
                return 401, {"error": "Current password is not correct."}
            row["password"] = q["new"]
            return 200, {"user": {"email": row["email"]}}
        return 404, {}


def _registration(origin, email=_KATE, status=201):
    body = json.dumps({"email": email, "password": _PW, "passwordRepeat": _PW})
    return HttpExchange(url=origin + "/api/register", method="POST",
                        request_headers={"Content-Type": "application/json"},
                        request_body=body, response_status=status,
                        response_headers={"Content-Type": "application/json"},
                        response_body=json.dumps({"status": "success"}))


def _change(origin, in_query=False):
    if in_query:
        return {"url": origin + "/rest/user/change-password?current=a&new=b&repeat=b",
                "method": "GET", "request_headers": {"Authorization": "Bearer x"},
                "request_body": "", "response_status": 200}
    return {"url": origin + "/rest/user/change-password", "method": "POST",
            "request_headers": {"Authorization": "Bearer x", "Content-Type": "application/json"},
            "request_body": json.dumps({"current": "a", "new": "b", "repeat": "b"}),
            "response_status": 200}


def _finding(cls="account_identity_confusion"):
    return Finding(vulnerability_class=cls, confidence=0.6, severity="high",
                   summary=cls, evidence="", suggested_test="", basis="derived")


class IdentityDriftDispatchTests(_LegBase, unittest.TestCase):   # named for the static checks
    def _run(self, mode, *, gate=_GATE, leg=_LEG, exchange=None, change=True, login=_LOGIN):
        app = _Accounts(mode)
        self.addCleanup(app.close)

        def setup(run):
            if login is not None:
                run.sessions.set_login("s0", login, app.origin)
            run.experiment_context = {"captured": [_change(app.origin, change == "query")]
                                      if change else []}

        report = self.run_finding(self.orch("identity_drift", **leg),
                                  (exchange(app.origin) if callable(exchange) else exchange)
                                  or _registration(app.origin), _finding(),
                                  identities=[_KATE], gate=dict(gate), setup=setup)
        return app, report

    def registrations(self, app):
        return [json.loads(b) for m, p, b in app.received if p == "/api/register"]

    def assertRedacted(self, app, report):
        text = " ".join(str(getattr(report, k, "") or "") for k in
                        ("summary", "evidence", "limitation", "manual_verification"))
        for secret in {_PW} | app.passwords_seen:
            self.assertNotIn(secret, text)
        for reg in self.registrations(app):
            self.assertNotIn(reg["email"], text)
        self.assertNotIn(_KATE, text)

    # -- vulnerable -------------------------------------------------------------------

    def test_upsert_by_normalised_address_confirms_and_restores_the_password(self):
        app, report = self._run("upsert")
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertTrue(report.confirmed)
        self.assertEqual(report.finding_class, "account_identity_confusion")
        # Owner answer 47: the confirming variant is the upper-case local part, so the
        # only difference that logged in is letter case.
        self.assertIn("CWE-178", report.summary)
        self.assertNotIn("CWE-289", report.summary)
        self.assertIn("Improper Handling of Case Sensitivity", report.evidence)
        self.assertIn("(iii)", report.summary)
        self.assertIn("(ii)", report.summary)
        self.assertIn("Restored", report.summary)
        self.assertIn("LEFT IN PLACE", report.evidence)
        self.assertIn("needs_follow_up", report.evidence)
        # Negative control inside the case: the fresh positive-control address made a
        # new, different account (id 2); the variant overwrote account 1.
        regs = self.registrations(app)
        self.assertEqual(len(regs), 2)
        self.assertTrue(regs[0]["email"].startswith("agb"))
        self.assertTrue(regs[0]["email"].endswith("@example.test"))
        self.assertNotEqual(regs[1]["email"], _KATE)
        self.assertEqual(fold(regs[1]["email"]), fold(_KATE))
        self.assertEqual([r["id"] for r in app.rows], [1, 2])
        self.assertEqual(app.rows[0]["password"], _PW, "the original password was not restored")
        self.assertRedacted(app, report)

    def test_non_case_alternate_spelling_confirms_as_cwe_289(self):
        # Owner answer 47: only the trailing-dot variant logs in (case and Unicode forms are
        # distinct accounts here), so the cause is an alternate name, not letter case.
        app, report = self._run("upsert-dot")
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertIn("CWE-289", report.summary)
        self.assertNotIn("CWE-178", report.summary)
        self.assertIn("a trailing dot on the domain", report.summary)
        self.assertIn("Authentication Bypass by Alternate Name", report.evidence)
        self.assertEqual(app.rows[0]["password"], _PW, "the original password was not restored")
        self.assertRedacted(app, report)

    def test_cwe_for_cause(self):
        from harness.validators.identity_drift_validator import cwe_for
        self.assertEqual(cwe_for(_KATE, [_KATE.upper()]), "CWE-178")
        self.assertEqual(cwe_for(_KATE, ["Kate.sk@example.test", "kate.sk@EXAMPLE.TEST"]), "CWE-178")
        for other in (_KATE + ".", "\u212aate.sk@example.test".encode().decode("unicode_escape"),
                      " " + _KATE, "kate.sk@xn--exmple-cua.test"):
            self.assertEqual(cwe_for(_KATE, [other]), "CWE-289", other)
        self.assertEqual(cwe_for(_KATE, [_KATE.upper(), _KATE + "."]), "CWE-289")
        self.assertEqual(cwe_for(_KATE, []), "CWE-289")

    def test_variant_logging_in_as_a_different_account_is_a_lead(self):
        # Owner answer 48: phase A's upper-case-local login selects account 2, not kate's.
        app, report = self._run("twin")
        self.assertEqual(report.status, "supported", report.summary)
        self.assertFalse(report.confirmed)
        self.assertEqual(report.control_outcome, "")
        self.assertIn("LEAD (not confirmed)", report.summary)
        self.assertIn("selected a different existing account", report.summary)
        self.assertIn("upper-case local part selects account #", report.summary)
        self.assertIn("the identity's own principal is account #", report.summary)
        self.assertIn("CWE-178", report.summary)
        # The rest of the check still ran and is kept as a clause: phase B's negative.
        self.assertIn("Rest of the check: No identity drift through registration", report.summary)
        self.assertNotIn("id:1", report.summary + report.evidence)
        self.assertNotIn("id:2", report.summary + report.evidence)
        self.assertNotIn(app.rows[1]["email"], report.summary + report.evidence)
        # Phase B still skips that variant: it never registered the twin's address.
        self.assertNotIn(app.rows[1]["email"], [r["email"] for r in self.registrations(app)])
        self.assertRedacted(app, report)

    def test_upsert_without_a_change_capture_is_named_left_changed(self):
        app, report = self._run("upsert", change=False)
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertIn("LEFT CHANGED", report.summary)
        self.assertIn("later logins of this identity", report.summary)
        self.assertNotEqual(app.rows[0]["password"], _PW)
        self.assertRedacted(app, report)

    def test_change_capture_with_passwords_in_the_url_is_not_used_to_restore(self):
        with self.assertLogs(level=logging.DEBUG) as logs:
            logging.getLogger("harness").debug("identity-drift log capture start")
            app, report = self._run("upsert", change="query")
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertIn("LEFT CHANGED", report.summary)
        self.assertIn("in its URL", report.summary)
        self.assertFalse(any(p == "/rest/user/change-password" for _m, p, _b in app.received))
        text = "\n".join(logs.output)
        for secret in {_PW} | app.passwords_seen:
            self.assertNotIn(secret, text)

    def test_exact_uniqueness_with_newest_folded_login_confirms_through_ii(self):
        app, report = self._run("newest")
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertIn("(ii)", report.summary)
        self.assertNotIn("(iii)", report.summary)
        self.assertIn("LEFT CHANGED", report.summary)
        # The original account keeps its password; a shadowing account was created.
        self.assertEqual(app.rows[0]["password"], _PW)
        self.assertEqual(len(app.rows), 3)
        self.assertRedacted(app, report)

    # -- negatives ----------------------------------------------------------------------

    def test_app_that_normalises_both_sides_and_refuses_the_duplicate_does_not_confirm(self):
        app, report = self._run("correct")
        self.assertEqual(report.status, "not_confirmed", report.summary)
        self.assertFalse(report.confirmed)
        self.assertEqual(len(app.rows), 2, "only the positive control registered")
        self.assertEqual(app.rows[0]["password"], _PW)
        self.assertEqual(len(self.registrations(app)), 5)
        self.assertEqual(report.evidence.count("selects the identity's own principal"), 4)
        # Negative control for owner answer 48: every variant selects the same account.
        self.assertNotIn("different existing account", report.summary)
        self.assertEqual(report.control_outcome, "control_held")
        self.assertRedacted(app, report)

    def test_distinct_accounts_without_a_lookup_equivalence_are_not_a_lead(self):
        app, report = self._run("distinct")
        self.assertEqual(report.status, "not_confirmed", report.summary)
        self.assertNotIn("LEAD", report.summary)
        self.assertEqual(len(app.rows), 6, "positive control and four distinct variants")
        self.assertEqual(app.rows[0]["password"], _PW)
        self.assertIn("LEFT IN PLACE", report.evidence)

    def test_distinct_account_the_lookup_folds_to_the_original_is_a_lead(self):
        app, report = self._run("oldest")
        self.assertEqual(report.status, "supported", report.summary)
        self.assertFalse(report.confirmed)
        self.assertIn("LEAD (not confirmed)", report.summary)
        self.assertIn("duplicate account by equivalence", report.summary)
        self.assertEqual(app.rows[0]["password"], _PW)
        self.assertRedacted(app, report)

    # -- missing inputs and gates -------------------------------------------------------

    def test_no_registration_capture_of_the_identity_sends_no_write(self):
        app = _Accounts("upsert")
        self.addCleanup(app.close)
        other = _registration(app.origin, email="someone@example.test")

        def setup(run):
            run.sessions.set_login("s0", _LOGIN, app.origin)

        report = self.run_finding(self.orch("identity_drift", **_LEG), other, _finding(),
                                  identities=[_KATE], gate=dict(_GATE), setup=setup)
        self.assertEqual(report.status, "inconclusive", report.summary)
        self.assertIn("phase B unavailable", report.summary)
        self.assertIn("captured no registration", report.summary)
        self.assertEqual(self.registrations(app), [])
        self.assertTrue(any(p == "/rest/user/login" for _m, p, _b in app.received))
        self.assertEqual(app.rows[0]["password"], _PW)

    def test_empty_mail_domains_makes_phase_b_unavailable(self):
        app, report = self._run("upsert", leg=dict(_LEG, mail_domains=[]))
        self.assertEqual(report.status, "inconclusive", report.summary)
        self.assertIn("mail_domains is empty", report.summary)
        self.assertEqual(self.registrations(app), [])

    def test_unlisted_mail_domain_makes_phase_b_unavailable(self):
        app, report = self._run("upsert", leg=dict(_LEG, mail_domains=["other.test"]))
        self.assertEqual(report.status, "inconclusive", report.summary)
        self.assertIn("not in validators.identity_drift.mail_domains", report.summary)
        self.assertEqual(self.registrations(app), [])

    def test_active_disabled_sends_nothing(self):
        app, report = self._run("upsert", gate=dict(_GATE, active_enabled=False))
        self.assertNotEqual(report.status, "confirmed")
        self.assertEqual(app.received, [])

    def test_declared_login_with_a_password_in_its_query_sends_nothing(self):
        # Owner answer 46: the same rule as password_change_session.
        login = dict(_LOGIN, path="/rest/user/login?password=" + _PW)
        app, report = self._run("upsert", login=login)
        self.assertEqual(report.status, "skipped", report.summary)
        self.assertIn("a password in the query string is never replayed", report.summary)
        self.assertEqual(app.received, [])

    def test_registration_with_a_password_in_its_query_registers_nothing(self):
        def reg(origin):
            capture = _registration(origin)
            capture.url += "?password=x"
            return capture

        app2, report = self._run("upsert", exchange=reg)
        self.assertEqual(report.status, "inconclusive", report.summary)
        self.assertIn("never replayed", report.summary)
        self.assertEqual(self.registrations(app2), [])
        self.assertTrue(any(p == "/rest/user/login" for _m, p, _b in app2.received))

    def test_without_mutating_replay_nothing_is_sent(self):
        app, report = self._run("upsert", gate=dict(_GATE, allow_mutating_replay=False))
        self.assertEqual(report.status, "skipped", report.summary)
        self.assertEqual(app.received, [])

    def test_without_a_ceiling_no_registration_is_sent(self):
        app, report = self._run("upsert", gate={"max_burst_size": 12})
        self.assertEqual(report.status, "inconclusive", report.summary)
        self.assertIn("mutating_ceiling_by_check.identity_drift", report.summary)
        self.assertEqual(self.registrations(app), [])
        self.assertEqual(app.rows[0]["password"], _PW)

    def test_failed_login_budget_bounds_the_lookups(self):
        app, report = self._run("distinct", gate=dict(_GATE, max_burst_size=2))
        self.assertEqual(report.status, "inconclusive", report.summary)
        self.assertIn("failed-login budget", report.summary)
        failed = [b for m, p, b in app.received if p == "/rest/user/login"
                  and json.loads(b)["email"] != _KATE]
        self.assertLessEqual(len(failed), 2)
        self.assertEqual(self.registrations(app), [])

    def test_no_password_reaches_the_logs(self):
        with self.assertLogs(level=logging.DEBUG) as logs:
            logging.getLogger("harness").debug("identity-drift log capture start")
            app, report = self._run("upsert")
        self.assertEqual(report.status, "confirmed", report.summary)
        text = "\n".join(logs.output)
        for secret in {_PW} | app.passwords_seen:
            self.assertNotIn(secret, text)
        self.assertRedacted(app, report)


class VariantTests(unittest.TestCase):
    def test_variants_are_bounded_distinct_and_on_the_own_domain(self):
        from harness.validators.identity_drift_validator import (
            MAX_VARIANTS_HARD, canonical_domain, derive_variants)
        many = derive_variants(_KATE, 99)
        self.assertLessEqual(len(many), MAX_VARIANTS_HARD)
        self.assertEqual(len(derive_variants(_KATE)), 4)
        self.assertEqual(len({v.address for v in many}), len(many))
        for v in many:
            self.assertNotEqual(v.address, _KATE)
            self.assertEqual(canonical_domain(v.address.rpartition("@")[2]), "example.test")
            self.assertEqual(fold(v.address), fold(_KATE), v.label)
            self.assertNotIn("@", v.label)
        self.assertTrue(any("KELVIN" in v.label for v in many))

    def test_idna_label_only_for_an_idn(self):
        from harness.validators.identity_drift_validator import derive_variants
        self.assertFalse(any("IDNA" in v.label for v in derive_variants(_KATE, 8)))
        u = derive_variants("ann@bücher.test", 8)
        self.assertEqual(u[0].label, "the domain's IDNA A-label")
        self.assertEqual(u[0].address, "ann@xn--bcher-kva.test")
        a = derive_variants("ann@xn--bcher-kva.test", 8)
        self.assertEqual(a[0].label, "the domain's IDNA U-label")
        self.assertEqual(a[0].address, "ann@bücher.test")

    def test_registration_shape_needs_path_email_password_and_2xx(self):
        from harness.validators.identity_drift_validator import registration_shape
        origin = "http://127.0.0.1:1"
        self.assertIsNotNone(registration_shape(_registration(origin)))
        self.assertIsNone(registration_shape(_registration(origin, status=400)))
        login = _registration(origin)
        login.url = origin + "/rest/user/login"
        self.assertIsNone(registration_shape(login))
        users = _registration(origin)
        users.url = origin + "/api/Users"
        self.assertIn("collection", registration_shape(users).how)
        nopw = _registration(origin)
        nopw.request_body = json.dumps({"email": _KATE})
        self.assertIsNone(registration_shape(nopw))

    def test_disabled_by_default_and_readiness_names_its_gates(self):
        from harness.test_default_history_caller import _config as load_config
        from harness.coverage_model import CHECKS_BY_ID
        from harness.run_context import RunContext
        from harness.validators.registry import ValidatorRegistry
        cfg = load_config()
        self.assertIs(cfg["validators"]["identity_drift"]["enabled"], False)
        self.assertEqual(cfg["validators"]["identity_drift"]["mail_domains"], [])
        self.assertNotIn("identity_drift", ValidatorRegistry(cfg).validators)
        cfg["validators"]["identity_drift"]["enabled"] = True
        cfg["validators"]["active_enabled"] = True
        reg = ValidatorRegistry(cfg)
        row = CHECKS_BY_ID["WSTG-IDNT-02"]
        run = RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=10,
                                gate_config={"active_enabled": True,
                                             "allow_mutating_replay": True})
        decision = reg.capability_for_check(row, _registration("http://127.0.0.1:1"),
                                            run_context=run)
        self.assertEqual(decision["status"], "policy_denied", decision)
        self.assertIn("identity_drift", decision["reason"])
        cfg["validators"]["identity_drift"]["mail_domains"] = ["example.test"]
        reg = ValidatorRegistry(cfg)
        ready = RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=10, gate_config={
            "active_enabled": True, "allow_mutating_replay": True,
            "mutating_ceiling_by_check": {"identity_drift": 2}})
        origin = "http://127.0.0.1:1"
        ready.sessions.register("s0", "p0", {"Authorization": "Bearer x"},
                                allowed_origins=[origin], name="eval-user-1")
        missing = reg.capability_for_check(row, _registration(origin), run_context=ready)
        self.assertEqual(missing["status"], "needs_prerequisite", missing)
        ready.sessions.set_login("s0", _LOGIN, origin)
        decision = reg.capability_for_check(row, _registration(origin), run_context=ready)
        self.assertEqual(decision["status"], "ready", decision)
        self.assertEqual(decision["finding_class"], "account_identity_confusion")
        self.assertEqual(decision["mechanism_id"], "identity_drift.registration_collision")


if __name__ == "__main__":
    unittest.main()
