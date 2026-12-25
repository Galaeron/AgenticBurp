"""What the passive detectors may confirm, through their callers.

A page that only mentions an error, a variable name or a sample token confirms
nothing; a real stack trace, a real database error and a leaked signing secret of a
token the client sent still confirm (the negative controls). Orchestrator.analyze()
runs with the shipped (passive) config and only the model boundary stubbed.
"""
import asyncio
import json
import unittest
from types import SimpleNamespace

from harness.models import HttpExchange, Finding
from harness.target_errors import ServerErrorLedger
from harness.test_cache_hypothesis_reuse import (
    _build, _CountingStubOllama, _fresh_run_context, _HypothesisCacheTestBase, _wire_stub)
from harness.test_secret_disclosure import _make_jwt
from harness.validators.verbose_error_validator import VerboseErrorValidator, judge_scan

HOST = "docs.passive-proof.test"
HTML = {"Content-Type": "text/html; charset=utf-8"}
TRACE = ('Traceback (most recent call last):\n  File "/srv/app/views.py", line 42, in handle\n'
         "    raise ValueError('boom')\nValueError: boom\n")
SECRET = "sample-signing-secret-1234"

# Ordinary page text; each once matched a pattern.
ORDINARY = {
    "environment variable": "<p>Create a .env file with <code>API_KEY=your_key_here</code>.</p>",
    "link path": '<a href="/home/garden/">Home and garden</a>',
    "debug setting": "<p>Never deploy with DEBUG = True; set FLASK_DEBUG to 0.</p>",
    "engine names": "<p>MySQL reports an Error when mysqli_connect() fails; see ORA-00933.</p>",
    "time in brackets": "<p>We meet at noon (10:30:00) on Friday.</p>",
    "api name": "<p>Take a look at System.Console.WriteLine() first.</p>",
    "exception name": "<p>Rails raises ActionController::RoutingError for this.</p>",
    "error page name": "<p>Replace the Whitelabel Error Page and the Werkzeug Debugger.</p>",
    "quoted trace": f"<html><p>You will see:</p><pre><code>{TRACE}</code></pre></html>",
    "interface text": 'toast("There was an unexpected error. Try again.")',
    "client flag": '{"theme": "dark", "debug": true}',
    "trace marker": "<p>Look for Traceback (most recent call last): in the log.</p>",
}
# Output only a failing application produces.
GENUINE = {
    "python": (500, TRACE),
    "python in json": (500, json.dumps({"error": TRACE})),
    "python in a 200 api answer": (200, json.dumps({"errors": [{"trace": TRACE}]})),
    "java": (500, "java.lang.NullPointerException\n\tat com.app.Service.process(Service.java:123)"),
    "node": (500, "<pre>Error: x<br> &nbsp; &nbsp;at run (/srv/app/server.js:41:7)</pre>"),
    "dotnet": (500, "   at System.Data.SqlClient.SqlConnection.OnError(SqlException ex)\r\n"),
    "php": (200, "Warning: include(): failed in /var/www/html/index.php on line 12"),
    "ruby": (500, "app/models/user.rb:12:in `find_by_token'"),
    "werkzeug": (500, '<div class="debugger"><h1>ValueError</h1></div>'),
    "django": (500, "<tr><th>Django Version:</th><td>4.2.1</td></tr>"),
    "whitelabel": (500, "<html><body><h1>Whitelabel Error Page</h1></body></html>"),
    "mysql": (200, "You have an error in your SQL syntax; check the manual that corresponds to your "
                   "MySQL server version for the right syntax to use near ''1''' at line 1"),
    "oracle": (500, "ORA-00933: SQL command not properly ended"),
    "sqlite": (500, 'sqlite3.OperationalError: near "x": syntax error'),
}


def _ex(body, *, status=200, headers=None, request_headers=None, path="/guide", host=HOST, request_body=""):
    return HttpExchange(url=f"http://{host}{path}", method="GET", request_headers=request_headers or {},
                        request_body=request_body, response_status=status,
                        response_headers=HTML if headers is None else headers, response_body=body)


def _claim(vulnerability_class, summary):
    return {"vulnerability_class": vulnerability_class, "confidence": 0.8, "severity": "high",
            "summary": summary, "evidence": "e", "suggested_test": "t", "basis": "derived",
            "validation_hints": []}


class _ClaimingModel(_CountingStubOllama):
    """Every model call answers with the one claim (or none)."""

    def __init__(self, claim=None):
        super().__init__()
        self.claim = claim

    def _answer(self, system_prompt):
        return {"findings": [dict(self.claim)] if self.claim else [], "components": []}


class _AnalyzeCase(_HypothesisCacheTestBase, unittest.IsolatedAsyncioTestCase):
    async def _analyze(self, exchange, claim=None):
        orch, _ = _build(HOST, hypothesis_cache_enabled=False)
        self.assertFalse(orch.config["validators"].get("active_enabled"))
        _wire_stub(orch, _ClaimingModel(claim))
        response = await orch.analyze(exchange, run_context=_fresh_run_context(orch, HOST),
                                      engagement_id=HOST)
        return [(r.agent, f) for r in response.agent_reports for f in r.findings]


class VerboseErrorThroughAnalyzeTests(_AnalyzeCase, unittest.IsolatedAsyncioTestCase):
    async def test_ordinary_pages_confirm_nothing(self):
        for name, body in ORDINARY.items():
            with self.subTest(name):
                found = await self._analyze(_ex(body))
                self.assertEqual([(a, f.summary) for a, f in found if f.confirmed], [])

    async def test_a_weak_hint_stays_as_an_unconfirmed_low_observation(self):
        found = await self._analyze(_ex(ORDINARY["environment variable"]))
        (hint,) = [f for a, f in found if a == "verbose_error_detector"]
        self.assertFalse(hint.confirmed)
        self.assertEqual((hint.severity, hint.confirmed_by_leg), ("low", ""))
        self.assertIn("environment_variable_leak", hint.summary)

    async def test_control_genuine_error_output_is_still_confirmed(self):
        for name, (status, body) in GENUINE.items():
            with self.subTest(name):
                found = await self._analyze(_ex(body, status=status))
                (f,) = [f for a, f in found if a == "verbose_error_detector"]
                self.assertTrue(f.confirmed)
                self.assertEqual(f.confirmed_by_leg, "verbose_error_validator")

    async def test_a_hint_does_not_raise_the_severity_of_a_proven_trace(self):
        found = await self._analyze(_ex(TRACE + "SECRET_KEY=x", status=500))
        (f,) = [f for a, f in found if a == "verbose_error_detector"]
        self.assertEqual((f.confirmed, f.severity), (True, "medium"))
        self.assertIn("environment_variable_leak", f.evidence)

    async def _claims(self, exchange, vulnerability_class, summary):
        found = await self._analyze(exchange, _claim(vulnerability_class, summary))
        claims = [f for _, f in found if f.summary == summary]
        self.assertTrue(claims, "the stubbed claim never reached the validators")
        return {f.confirmed for f in claims}

    async def test_a_page_hint_does_not_confirm_a_model_claim(self):
        for body in (ORDINARY["environment variable"], ORDINARY["link path"]):
            for claim in (("Information Disclosure", "Customer email addresses are returned"),
                          ("verbose_error", "The response shows a verbose error")):
                with self.subTest(body=body, claim=claim):
                    self.assertEqual(await self._claims(_ex(body), *claim), {False})

    async def test_a_trace_confirms_only_the_claim_it_is_about(self):
        page = _ex(TRACE, status=500)
        self.assertEqual(await self._claims(
            page, "Information Disclosure", "Customer email addresses are returned"), {False})
        self.assertEqual(await self._claims(   # control
            page, "Information Disclosure", "The response contains a stack trace"), {True})


class ClaimMatchTests(unittest.TestCase):
    def _status(self, body, vulnerability_class, summary=""):
        finding = Finding(**{**_claim(vulnerability_class, summary), "basis": "derived"})
        return asyncio.run(VerboseErrorValidator().validate(finding, _ex(body, status=500))).status

    def test_each_kind_of_proof_answers_its_own_claim(self):
        debugger, oracle = GENUINE["werkzeug"][1], GENUINE["oracle"][1]
        self.assertEqual(self._status(TRACE, "debug_mode"), "skipped")
        self.assertEqual(self._status(debugger, "debug_mode"), "confirmed")
        self.assertEqual(self._status(oracle, "stack_trace"), "skipped")
        self.assertEqual(self._status(TRACE, "stack_trace"), "confirmed")
        self.assertEqual(self._status(TRACE, "Information Disclosure", "SQL error text is shown"), "skipped")
        self.assertEqual(self._status(oracle, "Information Disclosure", "SQL error text is shown"), "confirmed")
        self.assertEqual(self._status(TRACE, "verbose_error"), "confirmed")

    def test_error_output_does_not_confirm_another_class(self):
        for claimed in ("sql_injection", "path_traversal"):
            self.assertEqual(self._status(TRACE, claimed, "A stack trace is shown for this input"), "skipped")
        self.assertEqual(self._status(TRACE, "Information Disclosure",   # control
                                      "A stack trace is shown for this input"), "confirmed")

    def test_a_hint_is_undecided_and_a_clean_page_refutes(self):
        self.assertEqual(self._status("API_KEY=your_key_here", "verbose_error"), "skipped")
        self.assertEqual(self._status("ok", "verbose_error"), "not_confirmed")

    def test_the_plane_judges_with_the_same_rule(self):
        hint = judge_scan(_ex("API_KEY=your_key_here", status=500), "Verbose Error")
        self.assertFalse(hint.confirmed)
        self.assertTrue(judge_scan(_ex(TRACE, status=500), "Verbose Error").confirmed)  # control


class OtherCallerTests(unittest.TestCase):
    def _ledger(self, body):
        ledger = ServerErrorLedger()
        ledger.observe(method="GET", url=f"http://{HOST}/x", status=500, body_fn=lambda: body)
        return ledger

    def test_the_server_error_ledger_confirms_only_proof(self):
        hint = self._ledger("Cannot read /home/deploy/app; set API_KEY=x")
        self.assertEqual(hint.findings(), [])
        self.assertEqual(hint.report()["routes"][0]["disclosure"],   # still on record
                         ["environment_variable_leak", "internal_path_disclosure"])
        (found,) = self._ledger("API_KEY=x\n" + TRACE).findings()   # control
        self.assertEqual((found["confirmed"], found["severity"]), (True, "medium"))
        self.assertNotIn("environment_variable_leak", found["summary"])

    def test_the_engagement_header_audit_ingests_only_proof(self):
        from harness.orchestrator_review import universal_header_audit

        def audit(exchange):
            ingested = []
            registry = SimpleNamespace(header_audit_validators=lambda: [VerboseErrorValidator()])
            state = SimpleNamespace(ingest_findings=lambda url, method, fs: ingested.extend(fs))
            count = asyncio.run(universal_header_audit(
                SimpleNamespace(validator_registry=registry), state, [exchange]))
            return count, [f["confirmed"] for f in ingested]
        self.assertEqual(audit(_ex(ORDINARY["environment variable"])), (0, []))
        self.assertEqual(audit(_ex(TRACE, status=500)), (1, [True]))   # control


class SigningSecretThroughAnalyzeTests(_AnalyzeCase, unittest.IsolatedAsyncioTestCase):
    async def _found(self, exchange):
        return [f for a, f in await self._analyze(exchange) if a == "secret_disclosure"]

    async def test_a_documented_sample_token_and_secret_is_not_confirmed(self):
        page = (f"<h1>Signing tokens</h1><p>With the secret <code>{SECRET}</code> you get "
                f"<code>{_make_jwt(SECRET)}</code></p>")
        other = {"Authorization": f"Bearer {_make_jwt('the-real-server-key')}"}
        for request_headers in ({}, other):
            with self.subTest(request_headers=request_headers):
                (f,) = await self._found(_ex(page, request_headers=request_headers))
                self.assertEqual((f.confirmed, f.confirmed_by_leg, f.severity), (False, "", "low"))
                self.assertTrue(f.manual_verification)
                self.assertNotIn(SECRET, f.model_dump_json())

    async def test_control_the_secret_of_a_token_the_client_sent_is_confirmed(self):
        token = _make_jwt(SECRET)
        body = json.dumps({"config": {"jwt_secret": SECRET}, "sample": _make_jwt("other-sample-key")})
        for name, sent in {
                "header": {"request_headers": {"Authorization": f"Bearer {token}"}},
                "cookie": {"request_headers": {"Cookie": f"session={token}"}},
                "query": {"path": f"/debug?token={token}"},
                "body": {"request_body": json.dumps({"token": token})}}.items():
            with self.subTest(name):
                (f,) = await self._found(_ex(body, **sent))
                self.assertEqual((f.confirmed, f.severity), (True, "critical"))
                self.assertNotIn(SECRET, f.model_dump_json())

    async def test_control_the_secret_of_a_token_issued_in_a_response_header_is_confirmed(self):
        (f,) = await self._found(_ex(json.dumps({"jwt_secret": SECRET}), headers={
            "Content-Type": "application/json", "Set-Cookie": f"session={_make_jwt(SECRET)}; HttpOnly"}))
        self.assertTrue(f.confirmed)


if __name__ == "__main__":
    unittest.main()
