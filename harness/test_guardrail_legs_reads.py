"""G2b caller-level tests: the injection, read and client legs report their own guardrail
refusals (guardrail-visibility-20261202, BATCH-legs.md requirement 5).

Each leg is driven through `validate()` inside a real RunContext (its gate is the ambient
gate, so GatedAsyncClient and the run transport both enforce it) against an owned
127.0.0.1 fixture that counts every request it receives. With the guardrail off, the
result carries `guardrail` with the matching code and setting and the fixture saw
nothing (or, for a partial run, only the cases the guardrail did not hold). Negative
control: with the gate on, no guardrail is set. A ledger test shows a leg's guardrail
skip reaches the coverage row's `guardrail` key and the run handoff's
`untested.guardrails`, not `leg_precondition_unmet` alone.
"""
from __future__ import annotations

import asyncio
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx

from harness import guardrails, run_handoff
from harness.models import Finding, HttpExchange
from harness.run_context import RunContext
from harness.testing_fixtures.fake_run import bind_run
from harness.safety_gate import reset_default_gate
from harness.testing_fixtures.fake_store import module_temp_store

# A run here persists its ledger events; keep them out of the real store.
setUpModule, tearDownModule = module_temp_store()

MUTATING = "validators.allow_mutating_replay"


class _Fixture(BaseHTTPRequestHandler):
    hits: list = []

    def _answer(self):
        type(self).hits.append((self.command, self.path))
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        body = b"<html><body>ok</body></html>"
        self.send_response(403 if self.path.startswith("/denied") else 200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_HEAD = _answer

    def log_message(self, *a):
        pass


def _finding(cls: str, **kw) -> Finding:
    return Finding(vulnerability_class=cls, severity="medium", confidence=0.5, summary="s",
                   evidence="", suggested_test="", basis="derived", **kw)


def _legs():
    from harness.validators.command_injection_validator import CommandInjectionValidator
    from harness.validators.csrf_validator import CsrfValidator
    from harness.validators.deserialization_oob_validator import DeserializationOobValidator
    from harness.validators.file_upload_validator import FileUploadValidator
    from harness.validators.nosql_validator import NosqlValidator
    from harness.validators.open_redirect_validator import OpenRedirectValidator
    from harness.validators.path_traversal_validator import PathTraversalValidator
    from harness.validators.query_injection_validator import QueryInjectionValidator
    from harness.validators.reset_token_validator import ResetTokenValidator
    from harness.validators.sqlmap import SqlmapValidator
    from harness.validators.ssti_validator import SstiValidator
    from harness.validators.stored_xss_validator import StoredXssValidator
    from harness.validators.xxe_validator import XxeValidator
    from harness.validators.authz_reads_validator import AuthzReadsValidator
    from harness.validators.api_security_validator import ApiSecurityValidator
    hosts = ["127.0.0.1"]
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    js = {"Content-Type": "application/json"}
    xml = {"Content-Type": "application/xml"}
    # name -> (build(rc), finding, exchange(base), gate config that holds it, code, setting)
    return {
        "csrf": (lambda rc: CsrfValidator(allowed_hosts=hosts, run_context=rc), _finding("csrf"),
                 lambda b: HttpExchange(url=b + "/profile", method="POST", request_headers=form,
                                        request_body="name=x"),
                 {"allow_mutating_replay": False}, "mutating_replay_off", MUTATING),
        "ssti": (lambda rc: SstiValidator(allowed_hosts=hosts, run_context=rc), _finding("ssti"),
                 lambda b: HttpExchange(url=b + "/render", method="POST", request_headers=form,
                                        request_body="name=x"),
                 {"allow_mutating_replay": False}, "mutating_replay_off", MUTATING),
        "xxe": (lambda rc: XxeValidator(allowed_hosts=hosts), _finding("xxe"),
                lambda b: HttpExchange(url=b + "/xml", method="POST", request_headers=xml,
                                       request_body="<a>1</a>"),
                {"allow_mutating_replay": False}, "mutating_replay_off", MUTATING),
        "command_injection": (
            lambda rc: CommandInjectionValidator(allowed_hosts=hosts, run_context=rc,
                                                 oob_callbacks_enabled=False),
            _finding("command_injection"),
            lambda b: HttpExchange(url=b + "/ping", method="POST", request_headers=form,
                                   request_body="host=x"),
            {"allow_mutating_replay": False}, "mutating_replay_off", MUTATING),
        "reset_token": (lambda rc: ResetTokenValidator(allowed_hosts=hosts), _finding("reset_token"),
                        lambda b: HttpExchange(url=b + "/reset", method="POST",
                                               request_headers=form, request_body="email=a@b.c"),
                        {"allow_mutating_replay": False}, "mutating_replay_off", MUTATING),
        "open_redirect": (lambda rc: OpenRedirectValidator(allowed_hosts=hosts),
                          _finding("open_redirect"),
                          lambda b: HttpExchange(url=b + "/go", method="POST", request_headers=form,
                                                 request_body="next=/home"),
                          {"allow_mutating_replay": False}, "mutating_replay_off", MUTATING),
        "path_traversal": (lambda rc: PathTraversalValidator(allowed_hosts=hosts, run_context=rc),
                           _finding("path_traversal"),
                           lambda b: HttpExchange(url=b + "/file", method="POST",
                                                  request_headers=form, request_body="file=a.txt"),
                           {"allow_mutating_replay": False}, "mutating_replay_off", MUTATING),
        "nosql": (lambda rc: NosqlValidator(allowed_hosts=hosts, run_context=rc), _finding("nosql"),
                  lambda b: HttpExchange(url=b + "/api/find", method="POST", request_headers=js,
                                         request_body='{"name": "x"}'),
                  {"allow_mutating_replay": False}, "mutating_replay_off", MUTATING),
        "stored_xss": (lambda rc: StoredXssValidator(allowed_hosts=hosts, run_context=rc),
                       _finding("stored_xss"),
                       lambda b: HttpExchange(url=b + "/api/notes", method="POST",
                                              request_headers=js, request_body='{"text": "x"}'),
                       {"allow_mutating_replay": False}, "mutating_replay_off", MUTATING),
        "file_upload": (lambda rc: FileUploadValidator(allowed_hosts=hosts, run_context=rc),
                        _finding("file_upload"),
                        lambda b: HttpExchange(url=b + "/upload", method="POST",
                                               request_headers=form, request_body="a=1"),
                        {"allow_mutating_replay": False}, "mutating_replay_off", MUTATING),
        "deserialization_oob": (lambda rc: DeserializationOobValidator(allowed_hosts=hosts),
                                _finding("deserialization"),
                                lambda b: HttpExchange(url=b + "/x", method="GET"),
                                {"allow_mutating_replay": False}, "mutating_replay_off", MUTATING),
        "query_injection (active off)": (
            lambda rc: QueryInjectionValidator(allowed_hosts=hosts, run_context=rc),
            _finding("query_injection"),
            lambda b: HttpExchange(url=b + "/search?q=x", method="GET"),
            {"active_enabled": False}, "active_disabled", "validators.active_enabled"),
        "query_injection (writes off)": (
            lambda rc: QueryInjectionValidator(allowed_hosts=hosts, run_context=rc),
            _finding("query_injection"),
            lambda b: HttpExchange(url=b + "/search", method="POST", request_headers=js,
                                   request_body='{"q": "x"}'),
            {"allow_mutating_replay": False}, "mutating_replay_off", MUTATING),
        "query_injection (no ceiling entry)": (
            lambda rc: QueryInjectionValidator(allowed_hosts=hosts, run_context=rc),
            _finding("query_injection", finding_id="f-qi"),
            lambda b: HttpExchange(url=b + "/search", method="POST", request_headers=js,
                                   request_body='{"q": "x"}'),
            {"allow_mutating_replay": True, "max_mutating_requests_per_finding": 1},
            "ceiling_missing", "validators.mutating_ceiling_by_check.query_injection"),
        "sqlmap": (lambda rc: SqlmapValidator(allowed_hosts=hosts, run_context=rc, quick_only=True),
                   _finding("sqli"),
                   lambda b: HttpExchange(url=b + "/login", method="POST", request_headers=form,
                                          request_body="user=a&pass=b"),
                   {"allow_mutating_replay": False}, "mutating_replay_off", MUTATING),
        "authz_reads (active off)": (
            lambda rc: AuthzReadsValidator(allowed_hosts=hosts, run_context=rc,
                                           config={"enabled": True, "max_sends_per_endpoint": 4}),
            _finding("authz_reads"),
            lambda b: HttpExchange(url=b + "/api/me", method="GET",
                                   request_headers={"Authorization": "Bearer t"},
                                   response_status=200, response_body='{"id": 1}'),
            {"active_enabled": False}, "active_disabled", "validators.active_enabled"),
        "authz_reads (leg off)": (
            lambda rc: AuthzReadsValidator(allowed_hosts=hosts, run_context=rc,
                                           config={"enabled": False, "max_sends_per_endpoint": 4}),
            _finding("authz_reads"),
            lambda b: HttpExchange(url=b + "/api/me", method="GET",
                                   request_headers={"Authorization": "Bearer t"},
                                   response_status=200, response_body='{"id": 1}'),
            {}, "check_disabled", "validators.authz_reads.enabled"),
        "api_security": (lambda rc: ApiSecurityValidator(), _finding("mass assignment"),
                         lambda b: HttpExchange(url=b + "/api/items/1", method="PUT",
                                                request_headers=js, request_body='{"name": "x"}'),
                         {"allow_mutating_replay": False}, "mutating_replay_off", MUTATING),
    }


# Legs whose held case is preceded by a read the guardrail does not hold (a partial run):
# leg -> the methods the fixture may see.
_READS_FIRST = {"api_security": {"GET"}}


class _Server(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Fixture)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        _Fixture.hits = []
        reset_default_gate()
        self.addCleanup(reset_default_gate)

    def drive(self, build, finding, exchange, gate):
        rc = RunContext.create(run_id="g2b", allowed_hosts=["127.0.0.1"], max_requests=200,
                               gate_config={"active_enabled": True, **gate}, config={})
        handoff = run_handoff.attach(rc, host="127.0.0.1", base_url=self.base)

        async def go():
            async with rc:
                leg = build(rc)
                leg.run_context = rc
                result = await asyncio.wait_for(leg.validate(finding, exchange), 60)
            await rc.aclose()
            return result
        result = asyncio.run(go())
        return result, list(_Fixture.hits), handoff.snapshot()["untested"]


class LegGuardrailTests(_Server):
    def test_each_leg_names_its_guardrail_and_sends_nothing_held(self):
        for name, (build, finding, exchange, gate, code, setting) in _legs().items():
            with self.subTest(name):
                _Fixture.hits = []
                result, hits, _ = self.drive(build, finding, exchange(self.base), gate)
                self.assertIsNotNone(result.guardrail, f"{name}: {result.status} {result.summary}")
                self.assertEqual((result.guardrail["code"], result.guardrail["setting"]),
                                 (code, setting), result.summary)
                self.assertFalse(result.confirmed)
                self.assertNotEqual(result.control_outcome, "control_held")
                allowed = _READS_FIRST.get(name.split(" ")[0], set())
                self.assertEqual([h for h in hits if h[0] not in allowed], [], name)
                self.assertTrue(result.guardrail["unlock"])

    def test_negative_control_gate_on_sets_no_guardrail(self):
        open_gate = {"active_enabled": True, "allow_mutating_replay": True,
                     "max_mutating_requests_per_finding": 20}
        for name, (build, finding, exchange, gate, code, setting) in _legs().items():
            if code in ("check_disabled", "ceiling_missing"):
                continue   # settings outside the gate; their controls are below
            with self.subTest(name):
                _Fixture.hits = []
                result, hits, _ = self.drive(build, finding, exchange(self.base), open_gate)
                if name == "command_injection":
                    # The fixture leg runs with callbacks off: only that half is held now.
                    self.assertEqual((result.guardrail["code"], result.guardrail["setting"]),
                                     ("callbacks_disabled", "validators.oob_callbacks_enabled"))
                    self.assertTrue(hits)
                    continue
                self.assertIsNone(result.guardrail, f"{name}: {result.status} {result.summary}")

    def test_ceiling_and_leg_switch_controls(self):
        legs = _legs()
        build, finding, exchange, _g, _c, _s = legs["query_injection (no ceiling entry)"]
        result, _, _ = self.drive(build, finding, exchange(self.base), {
            "allow_mutating_replay": True,
            "mutating_ceiling_by_check": {"query_injection": 20}})
        self.assertIsNone(result.guardrail, result.summary)
        result, _, _ = self.drive(build, finding, exchange(self.base), {
            "allow_mutating_replay": True, "mutating_ceiling_by_check": {"query_injection": 1}})
        self.assertEqual(result.guardrail["code"], "ceiling_too_low")
        self.assertGreater(result.guardrail["required"], 1)
        build, finding, exchange, _g, _c, _s = legs["authz_reads (leg off)"]
        on = lambda rc: build(rc).__class__(allowed_hosts=["127.0.0.1"], run_context=rc, config={
            "enabled": True, "max_sends_per_endpoint": 4})
        result, _, _ = self.drive(on, finding, exchange(self.base), {})
        self.assertIsNone(result.guardrail, result.summary)

    def test_scope_refusal_is_named(self):
        from harness.validators.cors_validator import CorsValidator
        from harness.validators.idor_read_validator import IdorReadValidator
        from harness.validators.ssrf_validator import SsrfValidator
        ex = HttpExchange(url="http://elsewhere.invalid/a?url=http://x/&id=5", method="GET")
        for leg in (CorsValidator(allowed_hosts=["127.0.0.1"]),
                    IdorReadValidator(allowed_hosts=["127.0.0.1"]),
                    SsrfValidator(allowed_hosts=["127.0.0.1"])):
            with self.subTest(leg.__class__.__name__):
                bind_run(self, leg)
                with patch.object(httpx.AsyncClient, "request",
                                  AsyncMock(side_effect=AssertionError("unexpected network"))):
                    result = asyncio.run(leg.validate(_finding("x"), ex))
                self.assertEqual(result.guardrail["code"], "scope")

    def test_oob_policy_off_is_named(self):
        from harness.validators.ssrf_validator import SsrfValidator
        result, hits, _ = self.drive(
            lambda rc: SsrfValidator(allowed_hosts=["127.0.0.1"], oob_callbacks_enabled=False),
            _finding("ssrf"), HttpExchange(url=self.base + "/fetch?url=http://example.com/",
                                           method="GET"), {})
        self.assertEqual(result.status, "inconclusive")
        self.assertEqual((result.guardrail["code"], result.guardrail["setting"]),
                         ("callbacks_disabled", "validators.oob_callbacks_enabled"))
        self.assertEqual(hits, [])


class PartialRunTests(_Server):
    def test_verb_tamper_reads_run_and_the_held_writes_are_named(self):
        from harness.validators.verb_tamper_validator import VerbTamperValidator
        build = lambda rc: VerbTamperValidator(allowed_hosts=["127.0.0.1"], run_context=rc,
                                               try_mutating_methods=True)
        ex = HttpExchange(url=self.base + "/denied/admin", method="GET", response_status=403)
        result, hits, untested = self.drive(build, _finding("verb tampering"), ex,
                                            {"allow_mutating_replay": False})
        self.assertTrue(hits)                                     # the safe cases ran
        self.assertFalse([h for h in hits if h[0] in ("PUT", "PATCH", "DELETE")])
        self.assertEqual(result.guardrail["code"], "mutating_replay_off")
        self.assertIn("not a negative result", result.summary)   # verdict from what ran
        # Control: writes allowed -> the same leg sets no guardrail.
        _Fixture.hits = []
        result, _, _ = self.drive(build, _finding("verb tampering"), ex,
                                  {"allow_mutating_replay": True})
        self.assertIsNone(result.guardrail, result.summary)


    def test_verb_tamper_mutating_methods_off_is_named_on_the_negative(self):
        from harness.validators.verb_tamper_validator import VerbTamperValidator
        ex = HttpExchange(url=self.base + "/denied/admin", method="GET", response_status=403)
        gate = {"allow_mutating_replay": True}
        build = lambda rc: VerbTamperValidator(allowed_hosts=["127.0.0.1"], run_context=rc)
        result, hits, _ = self.drive(build, _finding("verb tampering"), ex, gate)
        self.assertTrue(hits)                                     # the safe cases ran
        self.assertFalse([h for h in hits if h[0] in ("PUT", "PATCH", "DELETE")])
        self.assertEqual(result.status, "not_confirmed")         # verdict from what ran
        self.assertNotEqual(result.control_outcome, "control_held")
        self.assertEqual((result.guardrail["code"], result.guardrail["setting"]),
                         ("owner_flag", "validators.verb_tamper.try_mutating_methods"))
        self.assertIn("PUT/PATCH/DELETE were not tried", result.summary)
        # Control: the switch on -> the mutating methods are sent and no guardrail is set.
        _Fixture.hits = []
        build = lambda rc: VerbTamperValidator(allowed_hosts=["127.0.0.1"], run_context=rc,
                                               try_mutating_methods=True)
        result, hits, _ = self.drive(build, _finding("verb tampering"), ex, gate)
        self.assertTrue([h for h in hits if h[0] in ("PUT", "PATCH", "DELETE")])
        self.assertIsNone(result.guardrail, result.summary)
        self.assertNotIn("were not tried", result.summary)
        # Default config (writes off too): the result carries the first guardrail met,
        # and the owner flag still reaches the run handoff.
        _Fixture.hits = []
        build = lambda rc: VerbTamperValidator(allowed_hosts=["127.0.0.1"], run_context=rc)
        result, hits, untested = self.drive(build, _finding("verb tampering"), ex, {})
        self.assertEqual(result.guardrail["code"], "mutating_replay_off")
        self.assertIn("PUT/PATCH/DELETE were not tried", result.summary)
        self.assertIn("validators.verb_tamper.try_mutating_methods",
                      [g["setting"] for g in untested["guardrails"]])


class LedgerTests(_Server):
    def test_leg_guardrail_reaches_the_row_and_the_handoff(self):
        from harness.coverage_tracker import build_coverage_driven
        build, finding, exchange, gate, code, setting = _legs()["csrf"]
        result, hits, untested = self.drive(build, finding, exchange(self.base), gate)
        self.assertEqual(hits, [])
        # The run transport refused the leg's write: the handoff lists it by setting.
        group, = [g for g in untested["guardrails"] if g["setting"] == setting]
        self.assertEqual(group["code"], code)

        async def run_leg(*_a):
            return result
        state = SimpleNamespace(endpoints={"POST /search": SimpleNamespace(
            path="/search", method="POST", access={}, reachable_roles=[], object_scoped=False,
            findings=[], template=None)})
        with patch.object(httpx.AsyncClient, "request",
                          AsyncMock(side_effect=AssertionError("unexpected network"))):
            ledger = asyncio.run(build_coverage_driven(state, ["anonymous"], run_leg,
                                                       driveable={"sqlmap"}, budget=4))["phase_ledger"]
        rows = [r for r in ledger["cells"] if r["attempted"]]
        self.assertTrue(rows)
        for row in rows:
            self.assertEqual(row["terminal_reason"], "leg_precondition_unmet")
            self.assertEqual((row["guardrail"] or {}).get("code"), code)
        self.assertTrue(any(g["setting"] == setting for g in ledger["guardrails"]))
        self.assertIn(guardrails.HEADING, "\n".join(guardrails.render_lines(ledger["guardrails"])))
        json.dumps(ledger["guardrails"])   # serialisable as the job result carries it


if __name__ == "__main__":
    unittest.main()
