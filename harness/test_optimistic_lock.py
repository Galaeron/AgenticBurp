"""Unenforced optimistic locking (AV-BUSL-LOCK-01, CWE-362) through the real dispatch
(Orchestrator._validate_findings -> validators/registry.py inside an entered
RunContext) against owned 127.0.0.1 fixtures, each confirmation with a matched negative.

The fixture is one document store (`/api/docs/7`, owned by the run identity ann) with a
version that every accepted write bumps. Its modes:
  - token "etag": the read carries `ETag: "v<version>"`; the write's If-Match is
    checked (`enforce=True`, 412 on a mismatch) or ignored (`enforce=False`);
  - token "field": the read and the write carry a body field `version`; checked
    (`enforce=True`, 409 on a mismatch) or ignored;
  - `bump=False`: the version never changes on a write (not a concurrency token);
  - `missing`: what a write with no token gets when the token is enforced: "accept"
    (the check is optional) or "refuse" (428 Precondition Required).
What it does not emulate: real concurrent editors, weak ETags, conditional GETs.
"""
import asyncio
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from harness.models import Finding, HttpExchange
from harness.test_r11_8b_session_legs import _LegBase
from harness.testing_fixtures.fake_run import bind_run

_TOKEN = "Bearer tok-ann-7f3a"
_AUTH = {"Authorization": _TOKEN}
_GATE = {"mutating_ceiling_by_check": {"optimistic_lock": 4}}
_SNAPSHOT = {"id": 7, "owner": "ann", "title": "Plan", "description": "first draft"}


class _DocStore:
    def __init__(self, token="etag", *, enforce=False, bump=True, missing="accept"):
        self.token, self.enforce, self.bump, self.missing = token, enforce, bump, missing
        self.doc = dict(_SNAPSHOT, version=3)
        self.received = []   # (method, path, if_match, body)
        app = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _serve(self):
                path = urlsplit(self.path).path
                size = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(size).decode() if size else ""
                app.received.append((self.command, path, self.headers.get("If-Match"), body))
                status, doc, extra = app.handle(self.command, path, self.headers, body)
                raw = json.dumps(doc).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                for k, v in extra.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            do_GET = do_PUT = do_PATCH = do_POST = _serve

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def etag(self):
        return f'"v{self.doc["version"]}"'

    def view(self):
        return dict(self.doc) if self.token == "field" else {
            k: v for k, v in self.doc.items() if k != "version"}

    def handle(self, method, path, headers, body):
        if path != "/api/docs/7":
            return 404, {"error": "not found"}, {}
        if headers.get("Authorization") != _TOKEN:
            return 401, {"error": "login required"}, {}
        tag = {"ETag": self.etag()} if self.token == "etag" else {}
        if method == "GET":
            return 200, self.view(), tag
        if method not in ("PUT", "PATCH"):
            return 405, {"error": "method"}, {}
        data = json.loads(body or "{}")
        sent = headers.get("If-Match") if self.token == "etag" else data.get("version")
        if self.enforce:
            if sent is None:
                if self.missing == "refuse":
                    return 428, {"error": "precondition required: send the version"}, {}
            elif str(sent) != (self.etag() if self.token == "etag" else str(self.doc["version"])):
                status = 412 if self.token == "etag" else 409
                return status, {"error": "version conflict: the document was modified"}, {}
        for key in ("title", "description"):
            if key in data:
                self.doc[key] = data[key]
        if self.bump:
            self.doc["version"] += 1
        tag = {"ETag": self.etag()} if self.token == "etag" else {}
        return 200, self.view(), tag


def _update(origin, token="etag", method="PUT", body=None, headers=None):
    hdrs = {"Content-Type": "application/json", **_AUTH, **(headers or {})}
    if token == "etag" and headers is None:
        hdrs["If-Match"] = '"v2"'
    if body is None:
        body = {"title": "Plan", "description": "second draft"}
        if token == "field":
            body["version"] = 2
    return HttpExchange(url=origin + "/api/docs/7", method=method, request_headers=hdrs,
                        request_body=json.dumps(body), response_status=200,
                        response_headers={"Content-Type": "application/json"},
                        response_body="{}")


def _finding(cls="lost update"):
    return Finding(vulnerability_class=cls, confidence=0.6, severity="medium",
                   summary=cls, evidence="", suggested_test="", basis="derived")


class OptimisticLockDispatchTests(_LegBase, unittest.TestCase):   # named for the static checks
    def store(self, *a, **kw):
        app = _DocStore(*a, **kw)
        self.addCleanup(app.close)
        return app

    def run_leg(self, app, token="etag", *, gate=_GATE, exchange=None, setup=None, **leg_cfg):
        orch = self.orch("optimistic_lock", enabled=True, **leg_cfg)
        return self.run_finding(orch, exchange or _update(app.origin, token), _finding(),
                                identities=[dict(_AUTH)], gate=dict(gate or {}), setup=setup)

    def writes(self, app):
        return [(m, im, json.loads(b)) for m, _p, im, b in app.received if m != "GET"]

    def assert_restored(self, app, version_before):
        view = {k: v for k, v in app.doc.items() if k != "version"}
        self.assertEqual(view, _SNAPSHOT)
        self.assertGreater(app.doc["version"], version_before)

    # -- ETag + If-Match --------------------------------------------------------------
    def test_etag_ignored_confirms_and_restores_the_snapshot(self):
        app = self.store("etag", enforce=False)
        holder = {}
        report = self.run_leg(app, setup=lambda run: holder.setdefault("run", run))
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertTrue(report.confirmed)
        self.assertEqual(report.finding_class, "lost_update")
        self.assertIn("CWE-362", report.summary)
        self.assertIn("stale ETag in If-Match was accepted", report.summary)
        self.assertNotIn("LEFT CHANGED", report.summary + report.evidence)
        writes = self.writes(app)
        # positive with V1 ("v3"), attack with the same stale V1, restore with the current.
        self.assertEqual([im for _m, im, _b in writes], ['"v3"', '"v3"', '"v5"'])
        self.assertTrue(writes[0][2]["description"].endswith("-p"))
        self.assertTrue(writes[1][2]["description"].endswith("-a"))
        self.assertEqual(writes[2][2]["description"], "first draft")
        # Only the benign field moved; the captured title and nothing else were sent.
        self.assertEqual({k for _m, _im, b in writes for k in b}, {"title", "description"})
        self.assert_restored(app, 3)
        self.assertEqual(holder["run"].change_log.failed_restores(), [])
        self.assertEqual(len(writes), 3, "no-token write is sent only after a held stale write")

    def test_etag_enforced_is_held(self):
        app = self.store("etag", enforce=True, missing="refuse")
        report = self.run_leg(app)
        self.assertEqual(report.status, "not_confirmed", report.summary)
        self.assertFalse(report.confirmed)
        self.assertEqual(report.control_outcome, "control_held")
        self.assertIn("HTTP 412", report.summary)
        writes = self.writes(app)
        # positive (v3), stale (v3, refused), no token (refused 428), restore (v4).
        self.assertEqual([im for _m, im, _b in writes], ['"v3"', '"v3"', None, '"v4"'])
        self.assert_restored(app, 3)

    # -- version field in the body ----------------------------------------------------
    def test_version_field_ignored_confirms(self):
        app = self.store("field", enforce=False)
        report = self.run_leg(app, "field")
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertIn("stale version field 'version' was accepted", report.summary)
        writes = self.writes(app)
        self.assertEqual([b["version"] for _m, _im, b in writes], [3, 3, 5])
        self.assertTrue(all(im is None for _m, im, _b in writes))
        self.assert_restored(app, 3)

    def test_version_field_enforced_is_held(self):
        app = self.store("field", enforce=True, missing="refuse")
        report = self.run_leg(app, "field")
        self.assertEqual(report.status, "not_confirmed", report.summary)
        self.assertEqual(report.control_outcome, "control_held")
        self.assertIn("HTTP 409", report.summary)
        writes = self.writes(app)
        self.assertEqual([b.get("version") for _m, _im, b in writes], [3, 3, None, 4])
        self.assertNotIn("version", writes[2][2])
        self.assert_restored(app, 3)

    # -- not applicable ---------------------------------------------------------------
    def test_version_that_never_changes_is_not_applicable(self):
        app = self.store("field", enforce=False, bump=False)
        report = self.run_leg(app, "field")
        self.assertEqual(report.status, "skipped", report.summary)
        self.assertFalse(report.confirmed)
        self.assertNotEqual(report.control_outcome, "control_held")
        self.assertIn("not applicable", report.summary)
        self.assertIn("not a concurrency token", report.summary)
        # positive control, then only the restore: no stale write was sent.
        self.assertEqual(len(self.writes(app)), 2)
        self.assertEqual({k: v for k, v in app.doc.items() if k != "version"}, _SNAPSHOT)

    def test_capture_without_a_token_sends_nothing_and_is_not_applicable(self):
        app = self.store("etag")
        bare = _update(app.origin, "etag", headers={})
        orch = self.orch("optimistic_lock", enabled=True)
        # The registry routes no finding to the leg (nothing is dispatched)...
        self.assertEqual(orch.validator_registry.for_finding(_finding(), bare), [])
        # ...and the leg itself, called directly, refuses before any send.
        leg = orch.validator_registry.validators["optimistic_lock"]
        bind_run(self, leg, ["127.0.0.1"])
        direct = asyncio.run(leg.validate(_finding(), bare))
        self.assertEqual(direct.status, "skipped", direct.summary)
        self.assertIn("not applicable: no version token", direct.summary)
        self.assertIs(json.loads(direct.raw_output)["applicable"], False)
        self.assertEqual(app.received, [])
        # Readiness marks the coverage cell not applicable, not a negative.
        from harness.coverage_model import CHECKS_BY_ID
        check = CHECKS_BY_ID["AV-BUSL-LOCK-01"]
        registry = orch.validator_registry
        decision = registry.capability_for_check(check, bare, run_context=None)
        self.assertEqual((decision["status"], decision["reason_code"]),
                         ("unsupported", "protocol_inapplicable"))
        ready = registry.capability_for_check(check, _update(app.origin), run_context=None)
        self.assertEqual(ready["status"], "policy_denied")   # no run gate: never ready
        from harness.run_context import RunContext
        for ceiling, want in ((4, "ready"), (2, "policy_denied")):
            run = RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=5,
                                    gate_config={"active_enabled": True,
                                                 "allow_mutating_replay": True,
                                                 "mutating_ceiling_by_check":
                                                     {"optimistic_lock": ceiling}})
            got = registry.capability_for_check(check, _update(app.origin), run_context=run)
            self.assertEqual(got["status"], want, got)
            if want == "ready":
                self.assertEqual(got["mechanism_id"], "optimistic_lock.stale_etag")
            asyncio.run(run.aclose())
        self.assertEqual(app.received, [])

    def test_read_without_an_etag_is_not_applicable(self):
        app = self.store("field")   # serves no ETag, but the capture claims If-Match
        report = self.run_leg(app, exchange=_update(app.origin, "etag",
                                                    body={"title": "Plan",
                                                          "description": "x"}))
        self.assertEqual(report.status, "skipped", report.summary)
        self.assertIn("no ETag header", report.summary)
        self.assertEqual([m for m, *_ in app.received], ["GET"])

    # -- the no-token lead --------------------------------------------------------------
    def test_no_token_accepted_while_stale_token_refused_is_a_lead(self):
        app = self.store("etag", enforce=True, missing="accept")
        report = self.run_leg(app)
        self.assertEqual(report.status, "not_confirmed", report.summary)
        self.assertFalse(report.confirmed)
        self.assertTrue(report.summary.startswith("Lead, not confirmed"), report.summary)
        self.assertNotEqual(report.control_outcome, "control_held")
        self.assertIn("token_required_paths", report.manual_verification)
        writes = self.writes(app)
        self.assertEqual([im for _m, im, _b in writes], ['"v3"', '"v3"', None, '"v5"'])
        self.assert_restored(app, 3)

    def test_no_token_accepted_confirms_when_the_token_is_declared_required(self):
        app = self.store("etag", enforce=True, missing="accept")
        report = self.run_leg(app, token_required_paths=["/api/docs/{id}"])
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertIn("the version token is declared required", report.summary)
        self.assert_restored(app, 3)

    # -- owner answer 2026-12-02 (q23): a 428 elsewhere in the capture advertises the token
    @staticmethod
    def _capture(*items):
        def setup(run):
            run.experiment_context = {"captured": list(items)}
        return setup

    @staticmethod
    def _captured_write(origin, path, status, headers=None):
        return HttpExchange(url=origin + path, method="PUT",
                            request_headers={"Content-Type": "application/json", **_AUTH,
                                             **(headers or {})},
                            request_body='{"title":"x"}', response_status=status,
                            response_body='{"error":"precondition required"}')

    def test_no_token_accepted_confirms_when_the_api_answers_428_elsewhere(self):
        app = self.store("etag", enforce=True, missing="accept")
        report = self.run_leg(app, setup=self._capture(
            self._captured_write(app.origin, "/api/profiles/3", 428)))
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertTrue(report.confirmed)
        self.assertIn("the version token is declared required by the API itself", report.summary)
        self.assertIn("428 Precondition Required to a token-less PUT /api/profiles/3",
                      report.summary)
        # The held control still ran first: the stale ETag was refused before the bare write.
        writes = self.writes(app)
        self.assertEqual([im for _m, im, _b in writes], ['"v3"', '"v3"', None, '"v5"'])
        self.assert_restored(app, 3)
        from harness import cvss_profiles
        row = {"vulnerability_class": "lost_update", "validator": "optimistic_lock",
               "proof_observed_result": report.summary, "principal_id": "p0", "method": "PUT"}
        self.assertEqual(cvss_profiles.proof_facts(row), ("required_token_omitted",))

    def test_no_428_in_the_capture_stays_a_lead(self):
        # Negative controls: no 428 at all; a 428 to a write that carried If-Match; a 428
        # from another origin; a 428 to a read. Each behaves as today: a lead.
        app = self.store("etag", enforce=True, missing="accept")
        for name, items in (
                ("no 428", [self._captured_write(app.origin, "/api/profiles/3", 200)]),
                ("428 with If-Match", [self._captured_write(app.origin, "/api/profiles/3", 428,
                                                            {"If-Match": '"v1"'})]),
                ("428 elsewhere", [self._captured_write("http://127.0.0.2:9", "/api/x", 428)]),
                ("428 to a GET", [HttpExchange(url=app.origin + "/api/x", method="GET",
                                               response_status=428)])):
            with self.subTest(capture=name):
                app.doc = dict(_SNAPSHOT, version=3)
                app.received.clear()
                report = self.run_leg(app, setup=self._capture(*items))
                self.assertEqual(report.status, "not_confirmed", report.summary)
                self.assertTrue(report.summary.startswith("Lead, not confirmed"), report.summary)
                self.assertNotIn("declared required by the API", report.summary)

    def test_a_428_does_not_confirm_in_field_mode(self):
        # The 428 speaks of conditional request headers; a body version field is not one.
        app = self.store("field", enforce=True, missing="accept")
        report = self.run_leg(app, "field", setup=self._capture(
            self._captured_write(app.origin, "/api/profiles/3", 428)))
        self.assertEqual(report.status, "not_confirmed", report.summary)
        self.assertTrue(report.summary.startswith("Lead, not confirmed"), report.summary)

    def test_ceiling_of_three_skips_the_no_token_write(self):
        app = self.store("etag", enforce=True, missing="accept")
        report = self.run_leg(app, gate={"mutating_ceiling_by_check": {"optimistic_lock": 3}})
        self.assertEqual(report.status, "not_confirmed", report.summary)
        self.assertEqual(report.control_outcome, "control_held")
        self.assertIn("not tried (ceiling below 4)", report.summary)
        self.assertEqual(len(self.writes(app)), 3)
        self.assert_restored(app, 3)

    # -- restore failure is named ------------------------------------------------------
    def test_failed_restore_is_named_left_changed(self):
        app = self.store("etag", enforce=False)
        original = app.handle

        def refuse_restore(method, path, headers, body):
            if method == "PUT" and json.loads(body or "{}").get("description") == "first draft":
                return 503, {"error": "busy"}, {}
            return original(method, path, headers, body)

        app.handle = refuse_restore
        holder = {}
        report = self.run_leg(app, setup=lambda run: holder.setdefault("run", run))
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertIn("LEFT CHANGED", report.summary)
        self.assertIn("'description'", report.summary)
        failed = holder["run"].change_log.failed_restores()
        self.assertTrue(failed)
        self.assertIn("LEFT CHANGED", failed[0]["restore_detail"])
        self.assertNotEqual(app.doc["description"], "first draft")

    # -- gates --------------------------------------------------------------------------
    def test_each_gate_off_sends_no_write(self):
        from harness import safety_gate
        cases = {
            "mutating_replay_off": dict(gate={"allow_mutating_replay": False, **_GATE}),
            "no_ceiling_entry": dict(gate={}),
            "ceiling_too_low": dict(gate={"mutating_ceiling_by_check": {"optimistic_lock": 2}}),
            "active_off": dict(gate={"active_enabled": False, **_GATE}),
        }
        for label, kw in cases.items():
            with self.subTest(gate=label):
                app = self.store("etag", enforce=False)
                safety_gate.reset_default_gate()
                report = self.run_leg(app, **kw)
                self.assertEqual(report.status, "skipped", report.summary)
                self.assertIn("nothing was sent", report.summary.lower())
                self.assertEqual(app.received, [], label)

    def test_disabled_by_default_registers_no_leg(self):
        from harness.validators.registry import ValidatorRegistry
        from harness.safety_gate import reset_default_gate
        try:
            reg = ValidatorRegistry({"validators": {"active_enabled": True}})
            self.assertNotIn("optimistic_lock", reg.validators)
        finally:
            reset_default_gate()
        import yaml
        from pathlib import Path
        shipped = yaml.safe_load((Path(__file__).resolve().parent / "config.yaml")
                                 .read_text(encoding="utf-8"))
        self.assertIs(shipped["validators"]["optimistic_lock"]["enabled"], False)

    def test_foreign_credentials_send_nothing(self):
        app = self.store("etag")
        orch = self.orch("optimistic_lock", enabled=True)
        report = self.run_finding(orch, _update(app.origin), _finding(),
                                  identities=[{"Authorization": "Bearer someone-else"}],
                                  gate=dict(_GATE))
        self.assertEqual(report.status, "skipped", report.summary)
        self.assertIn("no identity the run registered", report.summary)
        self.assertEqual(app.received, [])

    def test_one_attempt_per_object_per_run(self):
        from harness.run_context import RunContext
        app = self.store("etag", enforce=False)
        validator = self.orch("optimistic_lock", enabled=True).validator_registry.validators[
            "optimistic_lock"]

        async def go():
            run = RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=60,
                                    gate_config={"active_enabled": True,
                                                 "allow_mutating_replay": True, **_GATE})
            run.sessions.register("s0", "p0", dict(_AUTH), allowed_origins=[app.origin])
            async with run:
                bound = validator.__class__.__new__(validator.__class__)
                bound.__dict__.update(validator.__dict__)
                bound.run_context = run
                first = await bound.validate(_finding(), _update(app.origin))
                second = await bound.validate(_finding(), _update(app.origin))
            await run.aclose()
            return first, second

        first, second = asyncio.run(go())
        self.assertEqual(first.status, "confirmed", first.summary)
        self.assertEqual(second.status, "skipped", second.summary)
        self.assertIn("already checked", second.summary)
        self.assertEqual(len(self.writes(app)), 3)

    # -- routing and catalog ------------------------------------------------------------
    def test_routing_and_catalog_row(self):
        from harness.coverage_model import CHECKS_BY_ID, _is_object_update
        from harness.validators.optimistic_lock_validator import version_shape
        app = self.store("etag")
        self.assertEqual(version_shape(_update(app.origin))[0], "etag")
        self.assertEqual(version_shape(_update(app.origin, "field"))[0], "field")
        self.assertTrue(version_shape(_update(app.origin, headers={}))[1])
        post = _update(app.origin, method="POST")
        self.assertEqual(version_shape(post)[0], "")
        collection = HttpExchange(url=app.origin + "/api/docs", method="PUT",
                                  request_headers={"If-Match": '"v1"'}, request_body="{}",
                                  response_status=200, response_headers={}, response_body="{}")
        self.assertEqual(version_shape(collection)[0], "")
        row = CHECKS_BY_ID["AV-BUSL-LOCK-01"]
        self.assertEqual((row.vulnerability_class, row.confirmation),
                         ("lost_update", "optimistic_lock"))
        self.assertIn("CWE-362", {r.ref for r in row.external_refs})
        self.assertTrue(_is_object_update({"methods": ["PUT"], "path": "/api/docs/{id}"})[0])
        self.assertFalse(_is_object_update({"methods": ["GET"], "path": "/api/docs/{id}"})[0])
        self.assertFalse(_is_object_update({"methods": ["PUT"], "path": "/api/docs"})[0])
        self.assertEqual(app.received, [])


if __name__ == "__main__":
    unittest.main()
