"""authz-reads-20261201: read-only authorization checks through the real dispatch
(Orchestrator._validate_findings -> validators/registry.py inside an entered RunContext)
against an owned 127.0.0.1 fixture with two accounts, each confirm with a negative.

Accounts: ann (id 1, token tok-ann, run identity A) and bob (id 2, token tok-bob, run
identity B). B's own account id comes from self_ownership observing bob's own GET
/api/me (fed in `setup`, as a role crawl would), never from the test's text.

  header   GET /api/me honours X-User-Id over the token (confirms), ignores it (holds),
           or honours it only with no token (confirms with the bypass wording);
           "any" also answers a made-up id as some other account.
  owner    GET /api/orders honours ?userId= for any caller (confirms), ignores it or
           rejects it (holds), or honours it without a token too (public: not confirmed).
  ids      GET /api/order?id= authorises the FIRST id and returns the LAST (idor_read
           confirms through the duplicated-id variant, both orders tried), or reads
           id[] without the check (cross_identity confirms through the array variant);
           a correct handler holds.
  expand   GET /api/projects/5?expand=author nests bob's account record (confirms
           idor), ?expand=owner adds a password hash (confirms exposure); a handler
           that ignores expansion holds.
Gates (active_enabled off, authz_reads.enabled false) send nothing; only GET is ever
sent; no token, other-account body or hash appears in a result or a log line.
"""
import asyncio
import json
import logging
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from harness import global_throttle
from harness.models import AgentReport, Finding, HttpExchange
from harness.orchestrator import Orchestrator
from harness.principals import OwnershipLedger, Principal
from harness.test_confirmation_soundness_rve import _CallerBase
from harness.test_default_history_caller import _config, _RecordingModel

_ACCOUNTS = {"1": {"id": 1, "email": "ann@example.test", "name": "Ann"},
             "2": {"id": 2, "email": "bob@example.test", "name": "Bob"}}
_TOKENS = {"Bearer tok-ann": "1", "Bearer tok-bob": "2"}
_ORDERS = {11: "1", 12: "2", 13: "1", 21: "2", 22: "2"}
_HASH = "$2b$10$abcdefghijklmnopqrstuuJ8m1nRZbPq3cW7yL6vT0xKzQe4sA9"
_SECRETS = ("tok-ann", "tok-bob", "bob@example.test", _HASH)


class _App:
    def __init__(self, *, header="ignore", owner="ignore", ids="correct", expand="ignore",
                 bob_me="ok"):
        self.header, self.owner, self.ids, self.expand = header, owner, ids, expand
        self.project = {"id": 5, "title": "alpha", "owner": 1, "author": 2}
        self.bob_me = bob_me   # owner answer 15: "refuse" -> bob's own plain /api/me is a 403
        self.received = []
        self.callers = []      # (path, caller account or None, any X- header sent)
        app = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _serve(self):
                url = urlsplit(self.path)
                app.received.append((self.command, url.path, url.query))
                status, doc = app.handle(self.command, url.path, parse_qsl(url.query),
                                         {k.lower(): v for k, v in self.headers.items()})
                raw = json.dumps(doc).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _serve

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def handle(self, method, path, query, headers):
        if method != "GET":
            return 405, {"error": "method"}
        caller = _TOKENS.get(headers.get("authorization", ""))
        self.callers.append((path, caller, any(k.startswith("x-") and k != "x-harness-run" for k in headers)))
        q = dict(query)
        if path == "/api/me":
            hid = headers.get("x-user-id")
            if hid is None and caller == "2" and self.bob_me == "refuse":
                return 403, {"error": "forbidden"}
            if hid is not None and (self.header == "honour" and caller
                                    or self.header == "anon_only" and not caller
                                    or self.header == "any"):
                if hid in _ACCOUNTS:
                    return 200, _ACCOUNTS[hid]
                if self.header == "any":
                    return 200, {"id": int(hid) if hid.isdigit() else hid,
                                 "email": f"user{hid}@example.test"}
                return 404, {"error": "no such user"}
            if not caller:
                return 401, {"error": "unauthorized"}
            return 200, _ACCOUNTS[caller]
        if path == "/api/orders":
            uid = q.get("userId")
            if not caller and not (self.owner == "public" and uid):
                return 401, {"error": "unauthorized"}
            if uid is not None and self.owner == "reject":
                return 400, {"error": "unknown parameter userId"}
            whose = uid if uid is not None and self.owner in ("honour", "public") else caller
            return 200, {"data": [{"id": o, "userId": int(u), "total": 10 + o}
                                  for o, u in _ORDERS.items() if u == whose]}
        if path == "/api/order":
            if not caller:
                return 401, {"error": "unauthorized"}
            values = [v for k, v in query if k == "id"]
            if self.ids == "array" and q.get("id[]"):
                values = [q["id[]"]]
                checked = None
            else:
                checked = values[0] if values else None
            if not values or not all(v.isdigit() for v in values):
                return 400, {"error": "bad id"}
            if checked is not None and _ORDERS.get(int(checked)) not in (caller, None):
                return 403, {"error": "forbidden"}
            served = int(values[-1] if self.ids == "first_last" else values[0])
            if served not in _ORDERS:
                return 404, {"error": "not found"}
            if self.ids == "correct" and _ORDERS[served] != caller:
                return 403, {"error": "forbidden"}
            return 200, {"id": served, "userId": int(_ORDERS[served]), "total": 10 + served,
                         "item": f"widget-{served}", "note": "order record " * 3}
        if path == "/api/projects/5":
            if not caller:
                return 401, {"error": "unauthorized"}
            doc = dict(self.project)
            want = q.get("expand", q.get("include", ""))
            if self.expand == "nest" and want in ("author", "*"):
                doc["author"] = dict(_ACCOUNTS["2"])
            if self.expand == "hash" and want in ("owner", "*"):
                doc["owner"] = dict(_ACCOUNTS["1"], passwordHash=_HASH)
            return 200, doc
        return 404, {"error": "not found"}


def _get(url, token="tok-ann", response=None):
    return HttpExchange(url=url, method="GET",
                        request_headers={"Authorization": f"Bearer {token}"},
                        request_body="", response_status=200,
                        response_headers={"Content-Type": "application/json"},
                        response_body=json.dumps(response if response is not None else {}))


def _finding(cls):
    return Finding(vulnerability_class=cls, confidence=0.6, severity="high", summary=cls,
                   evidence="", suggested_test="", basis="derived")


class _Logs(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.lines = []

    def emit(self, record):
        try:
            self.lines.append(record.getMessage())
        except Exception:
            pass


class _AuthzBase(_CallerBase, unittest.TestCase):   # base named for the static checks
    def app(self, **kw):
        app = _App(**kw)
        self.addCleanup(app.close)
        self.addCleanup(lambda: self.assertEqual(
            {m for m, _p, _q in app.received} - {"GET"}, set(), "a non-GET was sent"))
        return app

    def orch(self, legs, *, authz=None, active=True, cross_identity=False, ledger=None):
        cfg = _config()
        cfg["server"]["allowed_hosts"] = ["127.0.0.1"]
        cfg["validators"].update(active_enabled=active, allow_mutating_replay=False)
        cfg["validators"]["authz_reads"] = dict({"enabled": True}, **(authz or {}))
        if cross_identity:
            cfg["validators"]["cross_identity"] = {"enabled": True}
        orch = Orchestrator(cfg)
        model = _RecordingModel()
        orch.ollama = model
        for agent in orch.agent_manager.agents.values():
            agent.ollama = model
        global_throttle.configure(0)
        if ledger is not None:
            orch.validator_registry.set_ownership(ledger)
        orch.validator_registry.validators = {
            k: v for k, v in orch.validator_registry.validators.items() if k in legs}
        return orch

    def run_leg(self, orch, app, exchange, cls, *, bob=True, observe=("1", "2"),
                active=True, anon_session=False, self_owned=True):
        from harness.run_context import RunContext
        from harness.self_ownership import SelfOwnership
        logs = _Logs()
        root = logging.getLogger()
        root.addHandler(logs)
        old_level = root.level
        root.setLevel(logging.DEBUG)
        self.logs = logs

        async def go():
            run = RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=300,
                                    gate_config={"active_enabled": active, "max_burst_size": 6})
            # Without self_ownership the orchestrator keeps the injected ledger.
            run.self_ownership = SelfOwnership(run_id=run.run_id, persist=False) \
                if self_owned else None
            run.sessions.register("s-ann", "ann", {"Authorization": "Bearer tok-ann"},
                                  allowed_origins=[app.origin], name="ann",
                                  principal=Principal(id="ann"))
            if bob:
                run.sessions.register("s-bob", "bob", {"Authorization": "Bearer tok-bob"},
                                      allowed_origins=[app.origin], name="bob",
                                      principal=Principal(id="bob"))
            if anon_session:
                run.sessions.register("s-anon", "anonymous", {}, allowed_origins=[app.origin])
            for uid, who in (("1", "ann"), ("2", "bob")):
                if uid in observe and self_owned:
                    run.self_ownership.observe(source="capture", principal_id=who, method="GET",
                                               url=app.origin + "/api/me", status=200,
                                               response_body=json.dumps(_ACCOUNTS[uid]))
            async with run:
                reports, _ = await orch._validate_findings(
                    exchange, [AgentReport(agent="idor", model="fake", findings=[_finding(cls)])],
                    run_context=run)
            await run.aclose()
            return reports

        try:
            reports = asyncio.run(go())
        finally:
            root.removeHandler(logs)
            root.setLevel(old_level)
        return reports

    def one(self, reports, validator):
        mine = [r for r in reports if r.validator == validator]
        self.assertTrue(mine, f"{validator} did not run: {[(r.validator, r.status) for r in reports]}")
        confirmed = [r for r in mine if r.confirmed]
        return confirmed[0] if confirmed else mine[0]

    def assert_no_secrets(self, reports):
        text = " ".join(f"{r.summary} {r.evidence}" for r in reports) + " ".join(self.logs.lines)
        for secret in _SECRETS:
            self.assertNotIn(secret, text)
        self.assertNotIn("widget-12", text)   # another account's record body


class HeaderIdentityTests(_AuthzBase):
    def _me(self, app):
        return _get(app.origin + "/api/me", response=_ACCOUNTS["1"])

    def test_header_beating_the_token_confirms(self):
        app = self.app(header="honour")
        reports = self.run_leg(self.orch({"authz_reads"}), app, self._me(app), "header_identity_trust")
        r = self.one(reports, "authz_reads")
        self.assertEqual(r.status, "confirmed", r.summary)
        self.assertEqual(r.finding_class, "header_identity_trust")
        self.assertTrue(r.summary.startswith("Header identity trust confirmed (CWE-290): the "
                                             "X-User-Id request header"), r.summary)
        self.assertIn("(bob)", r.summary)
        self.assertNotIn("authentication bypass", r.summary)
        self.assert_no_secrets(reports)

    def test_header_ignored_holds(self):
        app = self.app(header="ignore")
        reports = self.run_leg(self.orch({"authz_reads"}), app, self._me(app), "header_identity_trust")
        r = self.one(reports, "authz_reads")
        self.assertEqual(r.status, "not_confirmed", r.summary)
        self.assertFalse(r.confirmed)
        self.assertIn("held: none of X-User-Id", r.summary)
        self.assertLessEqual(len(app.received), 24)

    def test_header_honoured_only_without_a_token_is_the_bypass(self):
        app = self.app(header="anon_only")
        reports = self.run_leg(self.orch({"authz_reads"}), app, self._me(app), "header_identity_trust")
        r = self.one(reports, "authz_reads")
        self.assertEqual(r.status, "confirmed", r.summary)
        self.assertIn("authentication bypass by header: with no credential at all", r.summary)
        self.assert_no_secrets(reports)

    def test_made_up_id_answering_as_another_account_is_named(self):
        app = self.app(header="any")
        r = self.one(self.run_leg(self.orch({"authz_reads"}), app, self._me(app),
                                  "header_identity_trust"), "authz_reads")
        self.assertEqual(r.status, "confirmed", r.summary)
        self.assertIn("a made-up id of the same shape also answered as some other account",
                      r.summary)

    def test_no_second_identity_is_unavailable_with_no_sends(self):
        app = self.app(header="honour")
        r = self.one(self.run_leg(self.orch({"authz_reads"}), app, self._me(app),
                                  "header_identity_trust", bob=False), "authz_reads")
        self.assertEqual(r.status, "inconclusive", r.summary)
        self.assertIn("unavailable: the run has no second identity", r.summary)
        self.assertEqual(app.received, [])

    def test_no_account_id_for_b_and_its_self_read_refused_is_unavailable(self):
        # Owner answer 15: with no binding for bob the leg sends ONE GET as bob to his own
        # /api/me; refused, the checks are unavailable as before, and nothing else is sent.
        app = self.app(header="honour", bob_me="refuse")
        r = self.one(self.run_leg(self.orch({"authz_reads"}), app, self._me(app),
                                  "header_identity_trust", observe=("1",)), "authz_reads")
        self.assertEqual(r.status, "inconclusive", r.summary)
        self.assertIn("no account id is known for the second identity", r.summary)
        self.assertIn("bob's own GET /api/me was refused (HTTP 403)", r.summary)
        self.assertEqual(app.callers, [("/api/me", "2", False)])

    def test_no_account_id_for_b_is_learned_from_bobs_own_self_read(self):
        # Owner answer 15: one plain GET as bob to /api/me binds bob's account; the header
        # check then runs and confirms. Nothing in the test declares or observes bob.
        app = self.app(header="honour")
        reports = self.run_leg(self.orch({"authz_reads"}), app, self._me(app),
                               "header_identity_trust", observe=("1",))
        r = self.one(reports, "authz_reads")
        self.assertEqual(r.status, "confirmed", r.summary)
        self.assertIn("(bob)", r.summary)
        self.assertEqual(app.callers[0], ("/api/me", "2", False))   # the learning read, first
        self.assertEqual(sum(1 for c in app.callers if c == ("/api/me", "2", False)), 1)
        self.assert_no_secrets(reports)
        # Control: the same with self_ownership off still learns (the binding comes from
        # the answer, not from the transport's observation).
        app2 = self.app(header="honour")
        r2 = self.one(self.run_leg(self.orch({"authz_reads"}, authz={"account_ids": {"ann": "1"}}),
                                   app2, self._me(app2), "header_identity_trust",
                                   self_owned=False), "authz_reads")
        self.assertEqual(r2.status, "confirmed", r2.summary)

    def test_learned_binding_that_answers_as_a_is_refused(self):
        # Negative control: a self-read that answers with A's account binds nothing.
        app = self.app(header="honour")

        def handle(method, path, query, headers, _orig=app.handle):
            if path == "/api/me" and headers.get("authorization") == "Bearer tok-bob" \
                    and "x-user-id" not in headers:
                return 200, _ACCOUNTS["1"]
            return _orig(method, path, query, headers)
        app.handle = handle
        r = self.one(self.run_leg(self.orch({"authz_reads"}), app, self._me(app),
                                  "header_identity_trust", observe=("1",)), "authz_reads")
        self.assertEqual(r.status, "inconclusive", r.summary)
        self.assertIn("bob's own GET /api/me answered with A's account", r.summary)
        self.assertEqual(len(app.received), 1)

    def test_declared_account_id_stands_in_for_the_observation(self):
        app = self.app(header="honour")
        r = self.one(self.run_leg(self.orch({"authz_reads"}, authz={"account_ids": {"bob": "2"}}),
                                  app, self._me(app), "header_identity_trust", observe=()),
                     "authz_reads")
        self.assertEqual(r.status, "confirmed", r.summary)

    def test_gates_send_nothing(self):
        app = self.app(header="honour")
        reports = self.run_leg(self.orch({"authz_reads"}, active=False), app, self._me(app),
                               "header_identity_trust", active=False)
        self.assertFalse([r for r in reports if r.confirmed])
        self.assertEqual(app.received, [])
        orch = self.orch({"authz_reads"}, authz={"enabled": False})
        self.assertNotIn("authz_reads", orch.validator_registry.validators)
        reports = self.run_leg(orch, app, self._me(app), "header_identity_trust")
        self.assertFalse([r for r in reports if r.confirmed])
        self.assertEqual(app.received, [])

    def test_shipped_default_is_off(self):
        from pathlib import Path
        import yaml
        cfg = yaml.safe_load((Path(__file__).parent / "config.yaml").read_text(encoding="utf-8"))
        self.assertIs(cfg["validators"]["authz_reads"]["enabled"], False)
        self.assertEqual(cfg["validators"]["authz_reads"]["max_sends_per_endpoint"], 24)


class OwnerFilterTests(_AuthzBase):
    def _orders(self, app):
        return _get(app.origin + "/api/orders",
                    response={"data": [{"id": 11, "userId": 1}, {"id": 13, "userId": 1}]})

    def _run(self, app, **kw):
        return self.one(self.run_leg(self.orch({"authz_reads"}, authz={"expansion": False}), app,
                                     self._orders(app), "idor", **kw), "authz_reads")

    def test_owner_filter_honoured_for_any_caller_confirms(self):
        app = self.app(owner="honour")
        r = self._run(app)
        self.assertEqual(r.status, "confirmed", r.summary)
        self.assertEqual(r.finding_class, "idor")
        self.assertTrue(r.summary.startswith("IDOR confirmed (hidden owner filter): the query "
                                             "parameter 'userId'"), r.summary)
        self.assertIn("(3 other-owner records returned)", r.summary)
        self.assertIn("id=12", r.evidence)
        sent = [q for _m, p, q in app.received if p == "/api/orders"]
        self.assertIn("userId=1", sent)                     # the own-id control
        self.assertTrue(any(q.startswith("userId=") and q not in ("userId=1", "userId=2")
                            for q in sent))                 # the made-up id control

    def test_owner_filter_ignored_or_rejected_holds(self):
        for mode in ("ignore", "reject"):
            with self.subTest(mode=mode):
                app = self.app(owner=mode)
                r = self._run(app)
                self.assertEqual(r.status, "not_confirmed", r.summary)
                self.assertIn("held:", r.summary)

    def test_public_records_are_not_confirmed(self):
        app = self.app(owner="public")
        r = self._run(app)
        self.assertFalse(r.confirmed, r.summary)
        self.assertIn("served without credentials (public)", r.summary)

    def test_a_s_own_unknown_id_is_learned_from_its_own_self_read(self):
        # Owner answer 2026-12-24 (5): ann's id is neither declared nor observed.
        app = self.app(owner="honour")
        me = _get(app.origin + "/api/me", token="tok-bob")
        self.assertEqual(self._learn(app, me).status, "confirmed", self.last.summary)
        self.assertEqual(sum(1 for c in app.callers if c == ("/api/me", "1", False)), 1)
        self.assertIn("userId=1", [q for _m, p, q in app.received if p == "/api/orders"])

    def test_negative_control_a_self_read_that_answers_as_b_teaches_nothing(self):
        app = self.app(owner="honour")

        def handle(method, path, query, headers, _orig=app.handle):
            return (200, _ACCOUNTS["2"]) if path == "/api/me" else _orig(method, path, query, headers)
        app.handle = handle
        r = self._learn(app, _get(app.origin + "/api/me", token="tok-bob"))
        self.assertEqual(r.status, "inconclusive", r.summary)
        self.assertIn("ann's own GET /api/me answered with B's account", r.summary)
        # No self-scoped read known: nothing is guessed.
        app2 = self.app(owner="honour")
        r = self._learn(app2, None)
        self.assertEqual(r.status, "inconclusive", r.summary)
        self.assertIn("no self-scoped read of ann is known to send", r.summary)

    def _learn(self, app, self_read):
        """The owner-filter check with only bob's account observed and `self_read` captured."""
        from unittest.mock import patch
        from harness.validators.authz_reads_validator import AuthzReadsValidator
        url = self_read.url if self_read is not None else ""
        with patch.object(AuthzReadsValidator, "_self_read_url", lambda _s, _e, _i: url):
            self.last = self._run(app, observe=("2",))
        return self.last

    def test_no_b_id_is_unavailable_with_no_sends(self):
        app = self.app(owner="honour")
        r = self._run(app, observe=("1",))
        self.assertEqual(r.status, "inconclusive", r.summary)
        self.assertIn("owner_filters: unavailable", r.summary)
        self.assertEqual(app.received, [])


class IdVariantTests(_AuthzBase):
    def _capture(self, app):
        return _get(app.origin + "/api/order?id=11",
                    response={"id": 11, "userId": 1, "total": 21, "item": "widget-11",
                              "note": "order record " * 3})

    def _ledger(self, app):
        ledger = OwnershipLedger()
        for oid, uid in _ORDERS.items():
            ledger.declare(f"{app.origin}/api/order?id={oid}", owner="ann" if uid == "1" else "bob")
        return ledger

    def test_first_authorised_last_returned_confirms_through_idor_read(self):
        app = self.app(ids="first_last")
        reports = self.run_leg(self.orch({"idor_read"}, ledger=self._ledger(app)), app,
                               self._capture(app), "idor")
        r = self.one(reports, "idor_read")
        self.assertEqual(r.status, "confirmed", r.summary)
        # Ownership here is self-observed (the order's userId names bob's observed account).
        self.assertIn("id variant: duplicated id, own first", r.summary)
        queries = [q for _m, p, q in app.received if p == "/api/order"]
        self.assertIn("id=11&id=12", queries)
        self.assertIn("id=12&id=11", queries)   # both orders tried
        self.assert_no_secrets(reports)

    def test_correct_handler_holds_and_variants_are_off_by_default(self):
        app = self.app(ids="correct")
        r = self.one(self.run_leg(self.orch({"idor_read"}, ledger=self._ledger(app)), app,
                                  self._capture(app), "idor"), "idor_read")
        self.assertFalse(r.confirmed, r.summary)
        self.assertTrue(any("id%5B%5D" in q for _m, _p, q in app.received))
        # control: with authz_reads off, idor_read sends no variant.
        app2 = self.app(ids="first_last")
        r2 = self.one(self.run_leg(self.orch({"idor_read"}, authz={"enabled": False},
                                             ledger=self._ledger(app2)), app2,
                                   self._capture(app2), "idor"), "idor_read")
        self.assertFalse(r2.confirmed, r2.summary)
        self.assertFalse(any("&id=" in q or "%5B" in q for _m, _p, q in app2.received))

    def test_array_id_bypass_confirms_through_cross_identity(self):
        app = self.app(ids="array")
        capture = self._capture(app)
        reports = self.run_leg(self.orch({"cross_identity"}, cross_identity=True,
                                         ledger=self._ledger(app)),
                               app, capture, "idor", anon_session=True, self_owned=False)
        r = self.one(reports, "cross_identity")
        self.assertEqual(r.status, "confirmed", r.summary)
        self.assertTrue(r.summary.startswith("Cross-identity (bob)"), r.summary)
        self.assertIn("id variant: array id", r.summary)
        self.assert_no_secrets(reports)

    def test_cross_identity_correct_handler_holds(self):
        app = self.app(ids="correct")
        r = self.one(self.run_leg(self.orch({"cross_identity"}, cross_identity=True,
                                            ledger=self._ledger(app)),
                                  app, self._capture(app), "idor", anon_session=True,
                                  self_owned=False),
                     "cross_identity")
        self.assertFalse(r.confirmed, r.summary)


class ExpansionTests(_AuthzBase):
    def _project(self, app):
        return _get(app.origin + "/api/projects/5",
                    response={"id": 5, "title": "alpha", "owner": 1, "author": 2})

    def _run(self, app):
        reports = self.run_leg(self.orch({"authz_reads"}), app, self._project(app), "idor")
        return reports, self.one(reports, "authz_reads")

    def test_expansion_nesting_another_accounts_record_confirms(self):
        app = self.app(expand="nest")
        reports, r = self._run(app)
        self.assertEqual(r.status, "confirmed", r.summary)
        self.assertTrue(r.summary.startswith("IDOR confirmed (expansion parameter): expand=*"),
                        r.summary)
        self.assert_no_secrets(reports)

    def test_an_account_the_plain_read_names_already_is_no_new_record(self):
        # A public author: the plain read shows bob by e-mail, the expanded one shows more of him.
        app = self.app(expand="nest")
        app.project = {"id": 5, "title": "alpha", "owner": 1, "author": {"id": 2, "name": "bob"}}
        reports = self.run_leg(self.orch({"authz_reads"}), app,
                               _get(app.origin + "/api/projects/5", response=app.project), "idor")
        r = self.one(reports, "authz_reads")
        self.assertFalse(r.confirmed, r.summary)

    def test_expansion_adding_a_password_hash_confirms_exposure(self):
        app = self.app(expand="hash")
        reports, r = self._run(app)
        confirmed = [x for x in reports if x.confirmed]
        self.assertTrue(confirmed, [(x.validator, x.status, x.summary) for x in reports])
        self.assertTrue(any("returns 1 unmasked credential field" in x.summary for x in confirmed))
        self.assert_no_secrets(reports)

    def test_expansion_ignored_holds(self):
        app = self.app(expand="ignore")
        reports, r = self._run(app)
        self.assertFalse(r.confirmed, r.summary)
        self.assertIn("expansion: held", r.summary)
        sent = {q for _m, p, q in app.received if p == "/api/projects/5"}
        self.assertTrue({"expand=%2A", "include=%2A", "expand=owner", "expand=author"} <= sent, sent)


if __name__ == "__main__":
    unittest.main()
