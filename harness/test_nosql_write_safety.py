"""The nosql leg on a write changes no object but the captured one, and leaves that one
as captured, through the orchestrator's validation step.

The loopback store holds five notes. `/notes` filters on `id` as a document store does
(an operator object is evaluated); `/records` stores whatever it is sent.
"""
import asyncio
import json
import unittest
from urllib.parse import parse_qsl, urlsplit

from harness import global_throttle
from harness.models import AgentReport, Finding, HttpExchange
from harness.orchestrator import Orchestrator
from harness.run_context import RunContext
from harness.test_engagement_transport_callers import _config
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.validators.injection_targets import protected_fields

setUpModule, tearDownModule = module_temp_store()

JSON = {"Content-Type": "application/json"}
FORM = {"Content-Type": "application/x-www-form-urlencoded"}


def _filter(raw, body, headers):
    """The `id` filter of a request: a value, or an operator object from JSON or `id[$op]`."""
    if "json" in headers.get("content-type", ""):
        return json.loads(body)["id"]
    ops = {}
    for k, v in parse_qsl(urlsplit(raw).query) + parse_qsl(body):
        if k == "id":
            return v
        if k.startswith("id["):
            op, _, array = k[3:].partition("]")
            ops[op] = [v] if array else v
    return ops


class NosqlWriteSafetyTests(unittest.TestCase):
    def setUp(self):
        global_throttle.configure(0)
        self.notes = {f"n{i}": 0 for i in range(1, 6)}       # id -> times changed
        self.record = {"city": "Springfield", "email": "ann@example.test", "password": "pw-one"}
        self.refuse_after = None    # /records answers 409 from this write on

    def app(self, method, raw, headers, body):
        if urlsplit(raw).path == "/records":
            writes = sum(m == method for m, _p, _b in self.target.sent)
            if self.refuse_after is not None and writes > self.refuse_after:
                return 409, JSON, "{}"
            self.record = json.loads(body)
            return 200, JSON, json.dumps({"saved": self.record})
        want = _filter(raw, body, headers)
        if isinstance(want, dict):
            [(op, value)] = want.items()
            tests = {"$ne": lambda i: i != value, "$eq": lambda i: i == value, "$in": lambda i: i in value}
            if op not in tests:
                return 500, JSON, json.dumps({"error": f"unknown operator: {op}"})
            hits = [i for i in self.notes if tests[op](i)]
        else:
            hits = [i for i in self.notes if i == want]
        for i in hits:
            if method == "DELETE":
                del self.notes[i]
            else:
                self.notes[i] += 1
        return 200, JSON, json.dumps({"matched": len(hits)})

    def drive(self, method, path, body="", headers=None, *, name="", location="body", ceiling=20):
        cfg = _config(mutating=True)
        orch = Orchestrator(cfg)
        orch.allowed_hosts = ["127.0.0.1"]
        registry = orch.validator_registry
        registry.validators = {"nosql": registry.validators["nosql"]}
        gate = {"active_enabled": True, "allow_mutating_replay": True,
                "mutating_ceiling_by_check": {"nosql": ceiling}}

        async def go(base):
            async with RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=200, gate_config=gate) as run:
                finding = Finding(vulnerability_class="nosql injection", confidence=0.5, severity="high",
                                  summary="s", evidence="e", suggested_test="t", basis="derived",
                                  parameter_name=name, parameter_location=location if name else "")
                capture = HttpExchange(url=base + path, method=method, request_headers=headers or {},
                                       request_body=body, response_status=200, response_body='{"matched": 1}')
                reports, _proofs = await orch._validate_findings(
                    capture, [AgentReport(agent="a", model="fake", findings=[finding])], run_context=run)
                self.changes = run.change_log
                return reports

        self.target = LoopbackApp(self.app)
        with self.target:
            reports = asyncio.run(go(self.target.base))
        self.sent = [s for s in self.target.sent if s[0] == method]
        self.assertEqual(len(reports), 1, "the validator was not dispatched")
        return reports[0]

    def test_a_delete_is_never_sent_whatever_the_ceiling(self):
        for path, body, headers in (("/notes", '{"id": "n2"}', JSON), ("/notes?id=n2", "", {}),
                                    ("/notes", "id=n2", FORM)):
            with self.subTest(path=path, body=body):
                report = self.drive("DELETE", path, body, headers, name="id", location="body" if body else "query")
                self.assertEqual(self.sent, [])
                self.assertEqual(sorted(self.notes), ["n1", "n2", "n3", "n4", "n5"])
                self.assertEqual(report.status, "skipped", report.summary)

    def test_an_evaluated_operator_is_confirmed_and_only_the_captured_object_changes(self):
        for method, path, body, headers in (
                ("PATCH", "/notes", '{"id": "n2", "message": "mine"}', JSON),
                ("PUT", "/notes?id=n2", '{"message": "mine"}', JSON | {"Content-Type": "text/plain"}),
                ("POST", "/notes", "id=n2&message=mine", FORM)):
            with self.subTest(method=method):
                self.setUp()
                report = self.drive(method, path, body, headers)
                self.assertEqual(report.status, "confirmed", report.summary)
                self.assertIn("'id'", report.summary)
                self.assertEqual({i for i, n in self.notes.items() if n}, {"n2"})
                self.assertEqual(self.sent[-1][1:], (path, body), "the captured write is sent last")

    def test_a_backend_that_stores_the_probe_ends_with_the_captured_value(self):
        captured = dict(self.record)
        report = self.drive("PUT", "/records", json.dumps(captured), JSON, name="city")
        self.assertEqual(report.status, "not_confirmed", report.summary)
        self.assertTrue([b for _m, _p, b in self.sent if isinstance(json.loads(b)["city"], dict)])
        self.assertEqual(self.record, captured)
        self.assertIn("written to city", report.summary)
        self.assertIn("sent again last and accepted", report.summary)
        self.assertEqual(self.changes.failed_restores(), [])

    def test_a_closing_write_that_is_refused_is_reported_not_called_clean(self):
        self.refuse_after = 2       # the captured write and one probe land, nothing after
        report = self.drive("PUT", "/records", json.dumps(self.record), JSON, name="city")
        self.assertEqual(json.loads(self.sent[-1][2])["city"], "Springfield", "the closing write was not tried")
        self.assertEqual(report.status, "error", report.summary)
        self.assertIn("'city' may still hold a probe value", report.summary)
        self.assertTrue(self.changes.failed_restores())

    def test_a_protected_field_is_never_probed_even_when_named(self):
        for name in ("email", "password"):
            with self.subTest(name=name):
                report = self.drive("PUT", "/records", json.dumps(self.record), JSON, name=name)
                self.assertEqual(self.sent, [])
                self.assertNotIn(report.status, ("confirmed", "not_confirmed"), report.summary)

    def test_a_ceiling_that_does_not_cover_the_closing_write_sends_nothing(self):
        report = self.drive("PUT", "/records", json.dumps(self.record), JSON, name="city", ceiling=5)
        self.assertEqual(self.sent, [])
        self.assertEqual(report.status, "skipped")
        self.assertNotIn("raise", report.summary)

    def test_a_captured_write_that_no_longer_succeeds_gets_no_operator(self):
        self.refuse_after = 0
        report = self.drive("PUT", "/records", json.dumps(self.record), JSON, name="city")
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(report.status, "inconclusive", report.summary)

    def test_protected_fields(self):
        self.assertEqual(protected_fields(["apiKey", "new_password2", "userName", "first_name", "e-mail", "workEmail",
                                           "role", "comment", "title", "city", "keyword", "productName"]),
                         {"apiKey", "new_password2", "userName", "first_name", "e-mail", "workEmail", "role"})
        self.assertEqual(protected_fields(["name", "price"]), set())
        self.assertEqual(protected_fields(["name", "email"]), {"name", "email"})


if __name__ == "__main__":
    unittest.main()
