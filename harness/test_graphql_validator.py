"""graphql leg on a loopback endpoint: introspection, credential fields, gate, negatives."""
import asyncio
import json
import unittest
from urllib.parse import parse_qs, urlsplit

import harness.coverage_manifest as cm
from harness import global_throttle
from harness.coverage_evidence_case import EvidenceCase, evidence_for
from harness.models import Finding, HttpExchange
from harness.run_context import RunContext
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.leg_fault import bound_test_names, outcomes_with_leg_severed
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.validators.graphql_validator import GraphqlValidator, is_graphql_request

# A run here persists its ledger events; keep them out of the real store.
setUpModule, tearDownModule = module_temp_store()

HASH = "$2b$12$" + "a" * 53


def scalar(name):
    return {"name": name, "args": [], "type": {"kind": "SCALAR", "name": "String"}}


def root(name, of, args=()):
    return {"name": name, "args": list(args), "type": {"kind": "LIST", "ofType": {"kind": "OBJECT", "name": of}}}


SCHEMA = {"queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"}, "types": [
    {"kind": "OBJECT", "name": "Query", "fields": [
        root("users", "User"), root("shops", "Shop"),
        root("userById", "User", [{"name": "id", "type": {"kind": "NON_NULL"}, "defaultValue": None}])]},
    {"kind": "OBJECT", "name": "Mutation", "fields": [root("deleteUser", "User")]},
    {"kind": "OBJECT", "name": "User", "fields": [scalar("name"), scalar("passwordHash")]},
    {"kind": "OBJECT", "name": "Shop", "fields": [scalar("name")]}]}


def app(*, introspection=True, get=True, password=HASH):
    def answer(query):
        if "__schema" in query:
            return {"data": {"__schema": SCHEMA}} if introspection else {
                "errors": [{"message": "introspection is disabled"}]}
        if query == "{users{passwordHash}}":
            return {"data": {"users": [{"passwordHash": password}]}}
        return {"data": {"__typename": "Query"}}

    def handler(method, raw, headers, body):
        if urlsplit(raw).path != "/graphql":
            return 200, {}, "<html>shop</html>"
        if method == "GET":
            if not get:
                return 405, {}, "POST only"
            out = answer(parse_qs(urlsplit(raw).query).get("query", [""])[0])
        else:
            doc = json.loads(body)
            out = [answer(d["query"]) for d in doc] if isinstance(doc, list) else answer(doc["query"])
        return 200, {"Content-Type": "application/json"}, json.dumps(out)
    return LoopbackApp(handler)


class GraphqlValidatorTests(EvidenceCase):
    def setUp(self):
        global_throttle.configure(0)

    def run_leg(self, target, *, path="/graphql", mutating=False):
        with target:
            ctx = RunContext.create(allowed_hosts=["127.0.0.1"], gate_config={
                "active_enabled": True, "allow_mutating_replay": mutating})
            finding = Finding(vulnerability_class="GraphQL Introspection", confidence=0.4, severity="low",
                              summary="s", evidence="e", suggested_test="t", basis="derived", finding_id="f")
            return asyncio.run(GraphqlValidator(run_context=ctx).validate(
                finding, HttpExchange(url=target.base + path, method="GET")))

    @evidence_for(**cm.caller_evidence("graphql_confirm"))
    def test_credential_fields_raise_the_severity_and_are_not_quoted(self):
        target = app()
        result = self.run_leg(target)
        self.assertEqual((True, "high"), (result.confirmed, result.severity), result.summary)
        self.assertIn("users{passwordHash}", result.summary)
        self.assertNotIn(HASH, result.summary + result.evidence + result.raw_output)
        self.assertNotIn("POST", [m for m, _, _ in target.sent])
        self.assertFalse([p for _, p, _ in target.sent if "deleteUser" in p or "userById" in p])

    def test_masked_or_absent_values_leave_introspection_only(self):
        for password in (None, "", "********"):
            result = self.run_leg(app(password=password))
            self.assertEqual((True, "low"), (result.confirmed, result.severity), result.summary)

    @evidence_for(**cm.caller_evidence("graphql_control"))
    def test_disabled_introspection_is_a_negative(self):
        self.assertEqual("not_confirmed", self.run_leg(app(introspection=False), mutating=True).status)

    def test_a_post_only_server_needs_the_write_gate(self):
        refused = app(get=False)
        self.assertEqual("skipped", self.run_leg(refused).status)
        self.assertEqual({"GET"}, {m for m, _, _ in refused.sent})
        allowed = self.run_leg(app(get=False), mutating=True)
        self.assertTrue(allowed.confirmed, allowed.summary)

    def test_other_requests_are_not_graphql(self):
        self.assertEqual("skipped", self.run_leg(app(), path="/shop").status)
        for url, body, expected in (("http://t/api?query={me{id}}", "", True),
                                    ("http://t/search?query=lamp", "", False),
                                    ("http://t/x", '{"query": "query Me { me { id } }"}', True),
                                    ("http://t/x", '{"query": "lamp"}', False),
                                    ("http://t/graphics", "", False)):
            self.assertEqual(expected, is_graphql_request(HttpExchange(url=url, method="POST", request_body=body)), url + body)

    def test_bound_aspects_fail_when_the_leg_is_disconnected(self):
        names = bound_test_names(type(self))
        self.assertEqual(len(names), 2, names)
        for name, outcome in outcomes_with_leg_severed(type(self), names).items():
            with self.subTest(test=name):
                self.assertNotEqual(outcome, "passed", f"{name} is not evidence")


if __name__ == "__main__":
    unittest.main()
