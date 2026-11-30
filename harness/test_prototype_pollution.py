"""Server-side prototype pollution (WSTG-INJT-22, CWE-1321) through the real dispatch
(Orchestrator._validate_findings -> validators/registry.py inside an entered
RunContext) against owned 127.0.0.1 fixtures, each with a matched negative.

The fixture emulates an Express app in Python (no Node runtime is assumed):
  - `proto` stands for Object.prototype; `own_settings` for app.settings's own keys;
  - res.json reads "json spaces" from own_settings, else from proto (the inherited
    lookup), and renders like JSON.stringify(doc, null, n): compact
    (separators "," and ":") when n is absent or < 1, else indented by min(n, 10)
    with ": " (Python's json.dumps(indent=n, separators=(",", ": ")) is the same text);
  - PUT /api/profile merges the JSON body into the stored profile with a recursive
    merge. "vulnerable" follows a "__proto__" key into proto (as lodash.merge < 4.6.2
    or a hand-written merge does); "safe" drops __proto__/constructor/prototype keys;
    "sticky" is vulnerable but skips falsy values, so the revert (0) cannot land.
What it does not emulate: real JS semantics beyond this key lookup (other inherited
reads, getters, constructor.prototype paths, a Node process).
"""
import asyncio
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from harness.models import AgentReport, Finding, HttpExchange
from harness.test_r11_8b_session_legs import _LegBase

_CEILING = {"mutating_ceiling_by_check": {"prototype_pollution": 3}}


class _ExpressLike:
    def __init__(self, mode="vulnerable", *, write_reformats=False):
        self.mode = mode
        self.write_reformats = write_reformats   # any write switches formatting (control fails)
        self.proto, self.own_settings = {}, {}
        self.profile = {"name": "ann", "theme": "light", "prefs": {"lang": "en"}}
        self.received = []
        app = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _serve(self):
                path = urlsplit(self.path).path
                size = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(size).decode() if size else ""
                app.received.append((self.command, path, body))
                status, doc = app.handle(self.command, path, body)
                raw = app.render(doc).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            do_GET = do_PUT = do_POST = do_PATCH = _serve

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def render(self, doc):
        spaces = self.own_settings.get("json spaces", self.proto.get("json spaces"))
        if isinstance(spaces, (int, float)) and not isinstance(spaces, bool) and spaces >= 1:
            return json.dumps(doc, indent=min(int(spaces), 10), separators=(",", ": "))
        return json.dumps(doc, separators=(",", ":"))

    def merge(self, target, source):
        for key, value in source.items():
            if key in ("__proto__", "constructor", "prototype"):
                if self.mode == "safe":
                    continue
                if key == "__proto__" and isinstance(value, dict):
                    self.merge(self.proto, value)
                continue
            if self.mode == "sticky" and not value:
                continue
            if isinstance(value, dict):
                target[key] = self.merge(dict(target.get(key) or {}), value)
            else:
                target[key] = value
        return target

    def handle(self, method, path, body):
        if path != "/api/profile":
            return 404, {"error": "not found"}
        if method == "GET":
            return 200, self.profile
        if method in ("PUT", "PATCH"):
            self.merge(self.profile, json.loads(body or "{}"))
            if self.write_reformats:
                self.own_settings["json spaces"] = 2
            return 200, self.profile
        return 405, {"error": "method"}


def _write(origin, method="PUT", path="/api/profile", body=None):
    body = json.dumps(body if body is not None else {"theme": "dark"})
    return HttpExchange(url=origin + path, method=method,
                        request_headers={"Content-Type": "application/json"},
                        request_body=body, response_status=200,
                        response_headers={"Content-Type": "application/json"},
                        response_body="{}")


def _finding(cls="prototype pollution"):
    return Finding(vulnerability_class=cls, confidence=0.6, severity="medium",
                   summary=cls, evidence="", suggested_test="", basis="derived")


class PrototypePollutionDispatchTests(_LegBase, unittest.TestCase):   # named for the static checks
    def fixture(self, **kw):
        app = _ExpressLike(**kw)
        self.addCleanup(app.close)
        return app

    def run_leg(self, app, *, gate=_CEILING, exchange=None, setup=None):
        return self.run_finding(self.orch("prototype_pollution"),
                                exchange or _write(app.origin), _finding(),
                                gate=dict(gate or {}), setup=setup)

    def methods(self, app):
        return [m for m, _p, _b in app.received]

    def test_vulnerable_merge_confirms_and_revert_restores_the_baseline(self):
        app = self.fixture()
        report = self.run_leg(app)
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertTrue(report.confirmed)
        self.assertEqual(report.finding_class, "prototype_pollution")
        self.assertIn("CWE-1321", report.summary)
        self.assertIn('Object.prototype["json spaces"]', report.summary)
        self.assertNotIn("RESTORE FAILED", report.summary + report.evidence)
        self.assertIn("Reverted", report.evidence)
        # Baseline, control, probe and revert, each write read back by a GET.
        self.assertEqual(self.methods(app), ["GET", "PUT", "GET", "PUT", "GET", "PUT", "GET"])
        bodies = [json.loads(b) for m, _p, b in app.received if m == "PUT"]
        inert = [k for k in bodies[0] if k.startswith("agb_inert_")]
        self.assertEqual(len(inert), 1)
        self.assertNotIn("__proto__", bodies[0])
        width = bodies[0][inert[0]]["json spaces"]
        self.assertIn(width, (5, 7, 9))
        self.assertEqual(bodies[1]["__proto__"], {"json spaces": width})
        self.assertEqual(bodies[2]["__proto__"], {"json spaces": 0})
        # Only the formatting key ever reached the emulated prototype, set back to 0.
        self.assertEqual(app.proto, {"json spaces": 0})
        self.assertEqual(app.render(app.profile), json.dumps(app.profile, separators=(",", ":")))
        # The inert key the merge stored is named, not hidden.
        self.assertIn(inert[0], report.evidence)

    def test_inert_key_control_shows_no_change(self):
        """The held control alone: the same shape under a non-prototype key leaves the
        read compact (the confirmation above rests on it)."""
        app = self.fixture()
        self.run_leg(app)
        control_read = app.received[2]
        self.assertEqual(control_read[0], "GET")
        reads = [i for i, (m, _p, _b) in enumerate(app.received) if m == "GET"]
        self.assertEqual(len(reads), 4)

    def test_safe_merge_does_not_confirm(self):
        app = self.fixture(mode="safe")
        report = self.run_leg(app)
        self.assertEqual(report.status, "not_confirmed", report.summary)
        self.assertFalse(report.confirmed)
        self.assertEqual(app.proto, {})
        self.assertIn("not a proof of safety", report.summary)
        # The revert is sent whenever the probe was.
        self.assertEqual(self.methods(app).count("PUT"), 3)

    def test_mutating_replay_off_sends_nothing_and_says_why(self):
        app = self.fixture()
        orch = self.orch("prototype_pollution")
        orch.config["validators"]["allow_mutating_replay"] = False
        from harness import safety_gate
        safety_gate.reset_default_gate()
        report = self.run_finding(orch, _write(app.origin), _finding(),
                                  gate={"allow_mutating_replay": False, **_CEILING})
        self.assertEqual(report.status, "skipped", report.summary)
        self.assertIn("allow_mutating_replay", report.summary)
        self.assertIn("Nothing was sent", report.summary)
        self.assertEqual(app.received, [])

    def test_missing_ceiling_sends_nothing(self):
        app = self.fixture()
        report = self.run_leg(app, gate={})
        self.assertEqual(report.status, "skipped", report.summary)
        self.assertIn("mutating_ceiling_by_check.prototype_pollution", report.summary)
        self.assertEqual(app.received, [])

    def test_revert_that_fails_is_reported_by_name(self):
        app = self.fixture(mode="sticky")
        holder = {}
        report = self.run_leg(app, setup=lambda run: holder.setdefault("run", run))
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertIn("RESTORE FAILED", report.summary)
        self.assertIn('Object.prototype["json spaces"]', report.summary)
        self.assertIn("until that process restarts", report.summary)
        self.assertNotEqual(app.proto.get("json spaces"), 0)
        failed = holder["run"].change_log.failed_restores()
        self.assertEqual(len(failed), 1, holder["run"].change_log.entries())
        self.assertIn('Object.prototype["json spaces"]', failed[0]["restore_detail"])

    def test_control_that_changes_the_read_stops_before_the_probe(self):
        app = self.fixture(write_reformats=True)
        report = self.run_leg(app)
        self.assertEqual(report.status, "inconclusive", report.summary)
        self.assertFalse(report.confirmed)
        self.assertEqual(self.methods(app), ["GET", "PUT", "GET"])
        self.assertFalse(any("__proto__" in b for _m, _p, b in app.received))

    def test_collection_create_and_get_are_not_probed(self):
        from harness.validators.prototype_pollution_validator import (
            PrototypePollutionValidator, candidate_shape)
        v = PrototypePollutionValidator()
        app = self.fixture()
        self.assertTrue(candidate_shape(_write(app.origin, "POST", "/api/things")))
        self.assertEqual(candidate_shape(_write(app.origin, "POST", "/api/things/12")), "")
        get = HttpExchange(url=app.origin + "/api/profile", method="GET", request_headers={},
                           request_body="", response_status=200, response_headers={},
                           response_body="{}")
        self.assertFalse(v.applies(_finding(), get))
        self.assertTrue(v.applies(_finding(), _write(app.origin)))
        # Through the registry's routing, a collection create reaches no leg at all.
        registry = self.orch("prototype_pollution").validator_registry
        self.assertEqual(registry.for_finding(_finding(), _write(app.origin, "POST",
                                                                 "/api/things")), [])
        self.assertEqual(registry.for_finding(_finding(), get), [])
        self.assertEqual(app.received, [])

    def test_one_attempt_per_endpoint_per_run(self):
        from harness.run_context import RunContext
        app = self.fixture()
        validator = self.orch("prototype_pollution").validator_registry.validators[
            "prototype_pollution"]

        async def go():
            run = RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=50,
                                    gate_config={"active_enabled": True,
                                                 "allow_mutating_replay": True, **_CEILING})
            async with run:
                bound = validator.__class__.__new__(validator.__class__)
                bound.__dict__.update(validator.__dict__)
                bound.run_context = run
                first = await bound.validate(_finding(), _write(app.origin))
                second = await bound.validate(_finding(), _write(app.origin))
            await run.aclose()
            return first, second

        first, second = asyncio.run(go())
        self.assertEqual(first.status, "confirmed", first.summary)
        self.assertEqual(second.status, "skipped", second.summary)
        self.assertIn("already probed", second.summary)
        self.assertEqual(self.methods(app).count("PUT"), 3)


class PrototypePollutionRowTests(_LegBase, unittest.TestCase):
    def _run(self, **gate):
        from harness.run_context import RunContext
        return RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=10,
                                 gate_config={"active_enabled": True, **gate})

    def test_catalog_row_and_capability(self):
        from harness.categories import canonicalize
        from harness.coverage_model import CHECKS_BY_ID
        from harness.wstg_ids import WSTG_LATEST_TESTS
        row = CHECKS_BY_ID["WSTG-INJT-22"]
        self.assertEqual(WSTG_LATEST_TESTS[row.id], "Prototype Pollution")
        self.assertEqual(row.confirmation, "prototype_pollution")
        self.assertEqual(canonicalize("Server-side prototype pollution"), "prototype_pollution")
        self.assertIn("CWE-1321", {r.ref for r in row.external_refs})
        registry = self.orch("prototype_pollution").validator_registry
        ex = _write("http://127.0.0.1:1")
        ready = registry.capability_for_check(
            row, ex, run_context=self._run(allow_mutating_replay=True, **_CEILING))
        self.assertEqual(ready["status"], "ready", ready)
        self.assertEqual(ready["mechanism_id"], "prototype_pollution.json_spaces")
        denied = registry.capability_for_check(row, ex, run_context=self._run(**_CEILING))
        self.assertEqual(denied["status"], "policy_denied", denied)
        short = registry.capability_for_check(row, ex, run_context=self._run(
            allow_mutating_replay=True, mutating_ceiling_by_check={"prototype_pollution": 2}))
        self.assertEqual(short["status"], "policy_denied", short)
        create = registry.capability_for_check(
            row, _write("http://127.0.0.1:1", "POST", "/api/things"),
            run_context=self._run(allow_mutating_replay=True, **_CEILING))
        self.assertEqual(create["status"], "unsupported", create)

    def test_passive_only_profile_forces_the_leg_off(self):
        from harness.config_schema import resolve_operating_profile
        from harness.coverage_model import CHECKS_BY_ID
        from harness.safety_gate import reset_default_gate
        from harness.test_default_history_caller import _config
        from harness.validators.registry import ValidatorRegistry
        cfg = _config()
        cfg["validators"].update(active_enabled=True, allow_mutating_replay=True,
                                 mutating_ceiling_by_check={"prototype_pollution": 3})
        effective = resolve_operating_profile(cfg, "passive-only")
        self.assertFalse(effective["validators"]["active_enabled"])
        self.assertFalse(effective["validators"]["allow_mutating_replay"])
        try:
            registry = ValidatorRegistry(effective)
            decision = registry.capability_for_check(CHECKS_BY_ID["WSTG-INJT-22"],
                                                     _write("http://127.0.0.1:1"))
            self.assertEqual(decision["status"], "disabled", decision)
            self.assertEqual(decision["reason_code"], "active_disabled")
            self.assertEqual(registry.for_finding(_finding(), _write("http://127.0.0.1:1")), [])
        finally:
            reset_default_gate()

    def test_indentation_reader(self):
        from harness.validators.prototype_pollution_validator import indentation
        self.assertEqual(indentation('{"a":1}'), 0)
        self.assertEqual(indentation('{\n       "a": 1\n}'), 7)
        self.assertIsNone(indentation("{}"))
        self.assertIsNone(indentation("<html>"))


if __name__ == "__main__":
    unittest.main()
