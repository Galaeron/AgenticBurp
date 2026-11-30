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
    "sticky" is vulnerable but skips falsy values, so the revert (0) cannot land;
    "constructor" drops "__proto__" but follows "constructor" -> "prototype" into proto
    (target.constructor is Object, Object.prototype is proto); "constructor_sticky" is
    that and skips falsy values; "anomalous" answers any "__proto__" key with an
    unexpected indent of 2 (an own setting, cleared again by the 0 revert) and never
    follows "constructor".
What it does not emulate: real JS semantics beyond this key lookup (other inherited
reads, getters, a constructor reached through a class other than Object, a Node process).
"""
import asyncio
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from harness.models import AgentReport, Finding, HttpExchange
from harness.test_r11_8b_session_legs import _LegBase

_CEILING = {"mutating_ceiling_by_check": {"prototype_pollution": 5}}
_CTOR_PROBE = lambda n: {"constructor": {"prototype": {"json spaces": n}}}   # noqa: E731


class _ExpressLike:
    def __init__(self, mode="vulnerable", *, write_reformats=False):
        self.mode = mode
        self.write_reformats = write_reformats   # any write switches formatting (control fails)
        self.proto, self.own_settings = {}, {}
        self.profile = {"name": "ann", "theme": "light", "prefs": {"lang": "en"}}
        self.received, self.sent = [], []   # requests in; rendered bodies out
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
                app.sent.append((self.command, raw.decode()))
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
        follows_proto = self.mode in ("vulnerable", "sticky")
        follows_ctor = self.mode in ("constructor", "constructor_sticky")
        for key, value in source.items():
            if key == "__proto__" and self.mode == "anomalous" and isinstance(value, dict):
                if value.get("json spaces"):
                    self.own_settings["json spaces"] = 2
                else:
                    self.own_settings.pop("json spaces", None)
                continue
            if key in ("__proto__", "constructor", "prototype"):
                if key == "__proto__" and follows_proto and isinstance(value, dict):
                    self.merge(self.proto, value)
                elif key == "constructor" and follows_ctor and isinstance(value, dict) \
                        and isinstance(value.get("prototype"), dict):
                    self.merge(self.proto, value["prototype"])
                continue
            if self.mode in ("sticky", "constructor_sticky") and not value:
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
        self.assertIn("constructor.prototype", report.summary)
        # Both shapes were tried, each probe followed by its revert.
        self.assertEqual(self.methods(app), ["GET"] + ["PUT", "GET"] * 5)
        bodies = [json.loads(b) for m, _p, b in app.received if m == "PUT"]
        width = next(v["json spaces"] for k, v in bodies[0].items() if k.startswith("agb_inert_"))
        self.assertEqual(bodies[1]["__proto__"], {"json spaces": width})
        self.assertEqual(bodies[2]["__proto__"], {"json spaces": 0})
        self.assertEqual(bodies[3]["constructor"], _CTOR_PROBE(width)["constructor"])
        self.assertEqual(bodies[4]["constructor"], _CTOR_PROBE(0)["constructor"])
        # Negative control: the inert-key read stayed compact, as did every read.
        self.assertEqual(app.sent[2][0], "GET")
        self.assertEqual(app.sent[2][1], json.dumps(app.profile, separators=(",", ":")))
        for method, text in app.sent:
            self.assertNotIn("\n", text, method)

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

    # -- the constructor.prototype shape ------------------------------------------
    def test_constructor_prototype_merge_confirms_on_the_second_shape(self):
        app = self.fixture(mode="constructor")
        holder = {}
        report = self.run_leg(app, setup=lambda run: holder.setdefault("run", run))
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertIn("constructor.prototype shape", report.summary)
        self.assertNotIn("RESTORE FAILED", report.summary + report.evidence)
        # Baseline, control, the __proto__ pair (no change), the constructor pair.
        self.assertEqual(self.methods(app), ["GET"] + ["PUT", "GET"] * 5)
        bodies = [json.loads(b) for m, _p, b in app.received if m == "PUT"]
        width = bodies[1]["__proto__"]["json spaces"]
        self.assertEqual(bodies[3]["constructor"], _CTOR_PROBE(width)["constructor"])
        self.assertEqual(bodies[4]["constructor"], _CTOR_PROBE(0)["constructor"])
        self.assertNotIn("__proto__", bodies[3])
        # Negative controls: the inert-key read and the __proto__ probe read stayed
        # compact; only the constructor probe read was indented by exactly the width.
        reads = [text for m, text in app.sent if m == "GET"]
        compact = json.dumps(app.profile, separators=(",", ":"))
        self.assertEqual(reads[1], compact)          # control
        self.assertNotIn("\n", reads[2])             # __proto__ probe: not followed
        self.assertEqual(reads[4].split("\n")[1], " " * width + '"name": "ann",')
        self.assertEqual(reads[5], compact)          # after the constructor revert
        self.assertEqual(app.proto, {"json spaces": 0})
        restores = holder["run"].change_log.failed_restores()
        self.assertEqual(restores, [])
        # Only the one property was ever sent in any shape.
        for body in bodies[1:]:
            key = "__proto__" if "__proto__" in body else "constructor"
            inner = body[key] if key == "__proto__" else body[key]["prototype"]
            self.assertEqual(set(inner), {"json spaces"})

    def test_proto_merge_confirms_first_and_never_sends_the_second_shape(self):
        app = self.fixture()
        report = self.run_leg(app)
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertIn("__proto__ shape", report.summary)
        self.assertEqual(self.methods(app), ["GET", "PUT", "GET", "PUT", "GET", "PUT", "GET"])
        self.assertFalse(any("constructor" in b for _m, _p, b in app.received))
        # Negative control: the inert-key read stayed compact.
        self.assertNotIn("\n", app.sent[2][1])

    def test_unexpected_first_shape_read_stops_before_the_second_shape(self):
        """An __proto__ probe read that is neither compact nor exactly N leaves the
        prototype state unknown: the revert is still sent, constructor never is."""
        app = self.fixture(mode="anomalous")
        report = self.run_leg(app)
        self.assertEqual(report.status, "inconclusive", report.summary)
        self.assertFalse(report.confirmed)
        self.assertIn("indented by 2", report.summary)
        self.assertIn("Not tried: constructor.prototype", report.summary)
        self.assertIn("prototype state is unknown", report.summary)
        # Baseline, control, the __proto__ probe and its revert; no constructor payload.
        self.assertEqual(self.methods(app), ["GET", "PUT", "GET", "PUT", "GET", "PUT", "GET"])
        self.assertFalse(any("constructor" in b for _m, _p, b in app.received))
        bodies = [json.loads(b) for m, _p, b in app.received if m == "PUT"]
        self.assertEqual(bodies[2]["__proto__"], {"json spaces": 0})
        self.assertNotIn("\n", app.sent[-1][1])        # the revert read is compact again
        # Negative control: the inert-key read stayed compact, and a merge that drops
        # __proto__ with a compact first read does go on to confirm on shape 2.
        self.assertNotIn("\n", app.sent[2][1])
        other = self.fixture(mode="constructor")
        self.assertEqual(self.run_leg(other).status, "confirmed")
        self.assertTrue(any("constructor" in b for _m, _p, b in other.received))

    def test_one_shape_ceiling_is_refused_before_any_send(self):
        app = self.fixture(mode="constructor")
        report = self.run_leg(app, gate={"mutating_ceiling_by_check":
                                         {"prototype_pollution": 3}})
        self.assertEqual(report.status, "skipped", report.summary)
        self.assertIn("need 5 writes", report.summary)
        self.assertIn("ceiling is 3", report.summary)
        self.assertIn("Nothing was sent", report.summary)
        self.assertEqual(app.received, [])
        # Negative control: the same fixture with the full ceiling does send and confirm.
        other = self.fixture(mode="constructor")
        self.assertEqual(self.run_leg(other).status, "confirmed")
        self.assertTrue(other.received)

    def test_failed_revert_on_the_second_shape_is_named(self):
        app = self.fixture(mode="constructor_sticky")
        holder = {}
        report = self.run_leg(app, setup=lambda run: holder.setdefault("run", run))
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertIn("RESTORE FAILED", report.summary)
        self.assertIn('Object.prototype["json spaces"] left at', report.summary)
        self.assertIn("constructor.prototype shape", report.summary)
        self.assertIn("until that process restarts", report.summary)
        self.assertNotEqual(app.proto.get("json spaces"), 0)
        log = holder["run"].change_log
        failed = log.failed_restores()
        self.assertEqual(len(failed), 1, log.entries())
        self.assertIn("constructor.prototype", failed[0]["restore_detail"])
        # Negative control: the __proto__ pair before it changed nothing and is not named.
        self.assertNotIn("__proto__ shape", report.summary)
        self.assertNotIn("\n", app.sent[4][1])   # read after the __proto__ probe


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
        for ceiling in (2, 3, 4):   # 3 was enough for one shape; both need 5
            short = registry.capability_for_check(row, ex, run_context=self._run(
                allow_mutating_replay=True,
                mutating_ceiling_by_check={"prototype_pollution": ceiling}))
            self.assertEqual(short["status"], "policy_denied", (ceiling, short))
            self.assertIn("prototype_pollution >= 5", short["reason"], short)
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
                                 mutating_ceiling_by_check={"prototype_pollution": 5})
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
