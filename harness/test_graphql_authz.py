"""graphql-authz-20261201: GraphQL object-level authorization through the real dispatch
(Orchestrator._validate_findings -> validators/registry.py inside an entered RunContext)
against an owned 127.0.0.1 GraphQL fixture, plus the safety gate's query-as-read
exception, each confirm with a negative control.

Fixture (/graphql; POST JSON, POST application/graphql, GET ?query=): `me`, `order(id:)`
and `node(id:)` (relay `Order:<id>`), hand-written resolvers over two accounts: ann
(tok-ann, orders 11 and 13) and bob (tok-bob, order 12). Modes per resolver:
  none        no object check: any logged-in caller reads any order
  correct     the order's owner only
  first_only  authorises only the FIRST order/node field of a request (a per-request
              check): a single foreign read is refused, several aliased ones are not
Denials answer HTTP 200 with the field null and an authorization error (anonymous:
"Unauthenticated"), the way GraphQL servers do. A mutation `cancelOrder` exists so the
fixture can assert none was ever received. Ownership is declared on the ledger at
<origin>/graphql/order/<id> (and /graphql/Order/<id> for relay ids).
"""
import asyncio
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import parse_qsl, urlsplit

from harness import global_throttle
from harness import graphql_document as gql
from harness.config_model import ConfigError
from harness.models import AgentReport, Finding, HttpExchange
from harness.orchestrator import Orchestrator
from harness.principals import OwnershipLedger, Principal
from harness.safety_gate import ActionRiskTier, SafetyGate, SafetyGateConfig
from harness.test_confirmation_soundness_rve import _CallerBase
from harness.test_default_history_caller import _config, _RecordingModel
from harness.validators import graphql_authz_validator as leg

_TOKENS = {"Bearer tok-ann": "ann", "Bearer tok-bob": "bob"}
_ORDERS = {11: "ann", 12: "bob", 13: "ann"}
_SECRET = ("tok-ann", "tok-bob", "widget-12")
_Q = "query Order($id: ID!) { order(id: $id) { id total item } }"


def _relay(n):
    return gql.encode_relay_id("Order", str(n))


class _App:
    def __init__(self, *, order="correct", node="correct", anon_status=200):
        self.order, self.node, self.anon_status = order, node, anon_status
        self.received = []      # (method, content type, operation types)
        app = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _serve(self):
                url = urlsplit(self.path)
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                status, doc = app.handle(self.command, url.path, url.query, raw,
                                         {k.lower(): v for k, v in self.headers.items()})
                body = json.dumps(doc).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_PUT = do_DELETE = _serve

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.url = self.origin + "/graphql"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def handle(self, method, path, query, raw, headers):
        if path != "/graphql":
            return 404, {"error": "not found"}
        if method == "GET":
            q = dict(parse_qsl(query))
            text, variables, opname = q.get("query", ""), json.loads(q.get("variables") or "{}"), \
                q.get("operationName")
        elif "application/graphql" in headers.get("content-type", ""):
            text, variables, opname = raw, {}, None
        else:
            obj = json.loads(raw)
            text, variables, opname = obj["query"], obj.get("variables") or {}, obj.get("operationName")
        try:
            doc = gql.parse(text)
        except gql.GraphQLSyntaxError:
            self.received.append((method, "unparsed"))
            return 400, {"errors": [{"message": "syntax"}]}
        self.received.append((method, tuple(o.type for o in doc.operations)))
        op = doc.operation(opname)
        caller = _TOKENS.get(headers.get("authorization", ""))
        if op.type != "query":
            return 200, {"errors": [{"message": "mutation refused by fixture"}]}
        if caller is None and self.anon_status != 200:
            return self.anon_status, {"errors": [{"message": "Unauthenticated"}]}
        data, errors, checked = {}, [], [False]
        for f in op.fields():
            key = f.response_key
            args = {k: (variables.get(v.name) if isinstance(v, gql.Variable) else v)
                    for k, v in f.arguments}
            if caller is None:
                data[key] = None
                errors.append({"message": "Unauthenticated: please log in", "path": [key]})
            elif f.name == "me":
                data[key] = {"id": caller}
            elif f.name in ("order", "node"):
                mode = self.order if f.name == "order" else self.node
                raw_id = args.get("id")
                if f.name == "node":
                    dec = gql.decode_relay_id(raw_id)
                    raw_id = dec[1] if dec and dec[0] == "Order" else None
                try:
                    oid = int(raw_id)
                except (TypeError, ValueError):
                    oid = None
                owner = _ORDERS.get(oid)
                if owner is None:
                    data[key] = None
                    errors.append({"message": "Not found", "path": [key]})
                    continue
                allowed = (mode == "none" or owner == caller
                           or (mode == "first_only" and checked[0]))
                if mode == "first_only" and not checked[0]:
                    checked[0] = owner == caller
                if not allowed:
                    data[key] = None
                    errors.append({"message": "Forbidden: not authorized for this order",
                                   "path": [key], "extensions": {"code": "FORBIDDEN"}})
                    continue
                obj = {"id": _relay(oid) if f.name == "node" else oid, "total": 10 + oid,
                       "item": f"widget-{oid}", "note": "order record " * 3}
                data[key] = obj
            else:
                data[key] = None
                errors.append({"message": "Cannot query field", "path": [key]})
        out = {"data": data}
        if errors:
            out["errors"] = errors
        return 200, out


def _post(app, oid, token="tok-ann", query=_Q, response=None):
    body = json.dumps({"query": query, "variables": {"id": str(oid)}, "operationName": "Order"})
    return HttpExchange(url=app.url, method="POST",
                        request_headers={"Authorization": f"Bearer {token}",
                                         "Content-Type": "application/json"},
                        request_body=body, response_status=200,
                        response_headers={"Content-Type": "application/json"},
                        response_body=json.dumps(response or {"data": {}}))


def _finding(cls="idor"):
    return Finding(vulnerability_class=cls, confidence=0.6, severity="high", summary=cls,
                   evidence="", suggested_test="", basis="derived")


def _ledger(app):
    ledger = OwnershipLedger()
    for oid, who in _ORDERS.items():
        ledger.declare(f"{app.url}/order/{oid}", owner=who)
        ledger.declare(f"{app.url}/Order/{oid}", owner=who)
    return ledger


class _Base(_CallerBase, unittest.TestCase):   # base named for the static checks
    def app(self, **kw):
        app = _App(**kw)
        self.addCleanup(app.close)
        # The leg never sends a mutation (or anything unparsed).
        self.addCleanup(lambda: self.assertEqual(
            [r for r in app.received if r[1] != ("query",)], [], "a non-query was received"))
        return app

    def run_leg(self, app, exchange, *, checks=None, ledger=True, query_as_read=True,
                allow_mutating=False, ceiling=None, active=True, bob=True, captured=(),
                cls="idor", extra=None):
        cfg = _config()
        cfg["server"]["allowed_hosts"] = ["127.0.0.1"]
        gq = {"enabled": True, "query_as_read": query_as_read}
        if checks is not None:
            gq["checks"] = list(checks)
        gq.update(extra or {})
        cfg["validators"].update(active_enabled=active, allow_mutating_replay=allow_mutating,
                                 graphql_authz=gq)
        if ceiling is not None:
            cfg["validators"]["mutating_ceiling_by_check"] = {"graphql_authz": ceiling}
        orch = Orchestrator(cfg)
        model = _RecordingModel()
        orch.ollama = model
        for agent in orch.agent_manager.agents.values():
            agent.ollama = model
        global_throttle.configure(0)
        if ledger:
            orch.validator_registry.set_ownership(_ledger(app))
        orch.validator_registry.validators = {
            k: v for k, v in orch.validator_registry.validators.items() if k == "graphql_authz"}
        if "graphql_authz" in orch.validator_registry.validators:
            orch.validator_registry.validators["graphql_authz"].captured = list(captured)

        async def go():
            from harness.run_context import RunContext
            gate_cfg = dict(cfg["validators"])
            run = RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=300,
                                    gate_config=gate_cfg)
            run.self_ownership = None
            run.sessions.register("s-ann", "ann", {"Authorization": "Bearer tok-ann"},
                                  allowed_origins=[app.origin], name="ann",
                                  principal=Principal(id="ann"))
            if bob:
                run.sessions.register("s-bob", "bob", {"Authorization": "Bearer tok-bob"},
                                      allowed_origins=[app.origin], name="bob",
                                      principal=Principal(id="bob"))
            async with run:
                reports, _ = await orch._validate_findings(
                    exchange, [AgentReport(agent="idor", model="fake", findings=[_finding(cls)])],
                    run_context=run)
            await run.aclose()
            return reports

        # The leg's own ValidationResults (the reports drop raw_output and artifacts).
        self.results = []
        real = leg.GraphQLAuthzValidator.validate

        async def spy(validator, finding, exchange):
            result = await real(validator, finding, exchange)
            self.results.append(result)
            return result

        with patch.object(leg.GraphQLAuthzValidator, "validate", spy):
            return asyncio.run(go())

    def one(self, reports):
        mine = [r for r in reports if r.validator == "graphql_authz"]
        self.assertTrue(mine, f"graphql_authz did not run: {[(r.validator, r.status) for r in reports]}")
        self.assertEqual(len(self.results), 1)
        self.assertEqual(self.results[0].status, mine[0].status)
        return self.results[0]

    def no_secrets(self, r):
        text = f"{r.summary} {r.evidence} {r.raw_output}"
        for s in _SECRET:
            self.assertNotIn(s, text)


class OrderResolverTests(_Base):
    def test_cross_identity_replay_confirms_on_a_resolver_with_no_object_check(self):
        app = self.app(order="none")
        r = self.one(self.run_leg(app, _post(app, 11), checks=["replay"]))
        self.assertEqual(r.status, "confirmed", r.summary)
        self.assertEqual(r.finding_class, "idor")
        self.assertTrue(r.summary.startswith("IDOR confirmed (GraphQL cross-identity replay): "
                                             "identity bob"), r.summary)
        self.assertTrue(r.baseline_artifact_id and r.attack_artifact_id)
        self.no_secrets(r)

    def test_cross_identity_replay_holds_on_a_correct_resolver(self):
        app = self.app(order="correct")
        r = self.one(self.run_leg(app, _post(app, 11), checks=["replay"]))
        self.assertEqual(r.status, "not_confirmed", r.summary)
        self.assertEqual(r.control_outcome, "control_held")
        # HTTP 200 with data.order null and a FORBIDDEN error is read as a denial.
        self.assertIn("null with an authorization error", r.summary)

    def test_replay_without_ownership_is_a_lead_not_a_confirmation(self):
        app = self.app(order="none")
        r = self.one(self.run_leg(app, _post(app, 11), checks=["replay"], ledger=False))
        self.assertEqual(r.status, "supported", r.summary)
        self.assertFalse(r.confirmed)

    def test_id_swap_confirms_on_a_resolver_with_no_object_check(self):
        app = self.app(order="none")
        r = self.one(self.run_leg(app, _post(app, 11), checks=["id_swap"]))
        self.assertEqual(r.status, "confirmed", r.summary)
        self.assertTrue(r.summary.startswith("IDOR confirmed (GraphQL id swap): the id argument "
                                             "of order"), r.summary)
        self.assertEqual(json.loads(r.raw_output)["foreign_id"], "12")
        self.assertEqual(len(r.control_artifact_ids), 2)   # absent id, anonymous replay
        self.no_secrets(r)

    def test_id_swap_holds_on_a_correct_resolver(self):
        app = self.app(order="correct")
        r = self.one(self.run_leg(app, _post(app, 11), checks=["id_swap"]))
        self.assertEqual(r.status, "not_confirmed", r.summary)
        self.assertIn("12: HTTP 200, data.order null with an authorization error", r.summary)

    def test_alias_batch_confirms_where_only_the_first_field_is_authorised(self):
        app = self.app(order="first_only")
        r = self.one(self.run_leg(app, _post(app, 11), checks=["id_swap", "alias_batch"]))
        self.assertEqual(r.status, "confirmed", r.summary)
        self.assertTrue(r.summary.startswith("IDOR confirmed (GraphQL alias batch): one request "
                                             "asking order"), r.summary)
        checks = json.loads(r.raw_output)["checks"]
        self.assertTrue(checks["id_swap"].startswith("held"), checks)

    def test_alias_batch_confirms_on_no_check_and_holds_on_a_correct_resolver(self):
        app = self.app(order="none")
        r = self.one(self.run_leg(app, _post(app, 11), checks=["alias_batch"]))
        self.assertEqual(r.status, "confirmed", r.summary)
        app2 = self.app(order="correct")
        r2 = self.one(self.run_leg(app2, _post(app2, 11), checks=["alias_batch"]))
        self.assertEqual(r2.status, "not_confirmed", r2.summary)

    def test_correct_resolver_holds_all_checks_within_the_cap(self):
        app = self.app(order="correct")
        r = self.one(self.run_leg(app, _post(app, 11)))
        self.assertEqual(r.status, "not_confirmed", r.summary)
        self.assertEqual(r.control_outcome, "control_held")
        raw = json.loads(r.raw_output)
        self.assertEqual(set(raw["checks"]), {"replay", "id_swap", "alias_batch"})
        self.assertEqual(raw["sends"], len(app.received))
        self.assertLessEqual(len(app.received), 16)

    def test_foreign_id_from_bobs_captured_read(self):
        app = self.app(order="none")
        theirs = _post(app, 12, token="tok-bob",
                       response={"data": {"order": {"id": 12, "total": 22}}})
        r = self.one(self.run_leg(app, _post(app, 11), checks=["id_swap"], ledger=False,
                                  captured=[theirs]))
        # Without ownership the protected foreign object stays a candidate.
        self.assertEqual(r.status, "inconclusive", r.summary)
        self.assertIn("12: a protected foreign object", r.summary)

    def test_anonymous_401_is_a_denial_too(self):
        app = self.app(order="none", anon_status=401)
        r = self.one(self.run_leg(app, _post(app, 11), checks=["replay"]))
        self.assertEqual(r.status, "confirmed", r.summary)


class RelayAndTransportTests(_Base):
    _NODE = 'query { node(id: "%s") { ... on Order { id total item } } }'

    def _node(self, app, n):
        return HttpExchange(url=app.url, method="POST",
                            request_headers={"Authorization": "Bearer tok-ann",
                                             "Content-Type": "application/json"},
                            request_body=json.dumps({"query": self._NODE % _relay(n)}),
                            response_status=200, response_body="{}")

    def test_relay_node_id_swap_confirms_with_a_reencoded_id(self):
        app = self.app(node="none")
        r = self.one(self.run_leg(app, self._node(app, 11), checks=["id_swap"]))
        self.assertEqual(r.status, "confirmed", r.summary)
        self.assertIn("Order 12", r.summary)
        raw = json.loads(r.raw_output)
        self.assertTrue(raw["relay"])
        self.assertIn("relay id, re-encoded", r.evidence)

    def test_relay_node_id_swap_holds_on_a_correct_resolver(self):
        app = self.app(node="correct")
        r = self.one(self.run_leg(app, self._node(app, 11), checks=["id_swap", "alias_batch"]))
        self.assertEqual(r.status, "not_confirmed", r.summary)

    def test_get_query_replay_confirms(self):
        app = self.app(order="none")
        from urllib.parse import urlencode
        url = app.url + "?" + urlencode({"query": _Q, "variables": json.dumps({"id": "11"}),
                                         "operationName": "Order"})
        ex = HttpExchange(url=url, method="GET", request_headers={"Authorization": "Bearer tok-ann"},
                          request_body="", response_status=200, response_body="{}")
        # GET is a read already: no query_as_read needed.
        r = self.one(self.run_leg(app, ex, checks=["replay"], query_as_read=False))
        self.assertEqual(r.status, "confirmed", r.summary)
        self.assertEqual({m for m, _t in app.received}, {"GET"})

    def test_raw_application_graphql_literal_id_swap(self):
        app = self.app(order="none")
        ex = HttpExchange(url=app.url, method="POST",
                          request_headers={"Authorization": "Bearer tok-ann",
                                           "Content-Type": "application/graphql"},
                          request_body='{ order(id: 11) { id total item } }',
                          response_status=200, response_body="{}")
        r = self.one(self.run_leg(app, ex, checks=["id_swap", "alias_batch"]))
        self.assertEqual(r.status, "confirmed", r.summary)


class GateTests(_Base):
    def test_post_is_not_sent_without_query_as_read_or_mutating_replay(self):
        app = self.app(order="none")
        r = self.one(self.run_leg(app, _post(app, 11), query_as_read=False))
        self.assertEqual(r.status, "skipped", r.summary)
        self.assertIn("MUTATING", r.summary)
        self.assertEqual(app.received, [])

    def test_mutating_replay_needs_a_ceiling_and_then_sends(self):
        app = self.app(order="none")
        r = self.one(self.run_leg(app, _post(app, 11), query_as_read=False, allow_mutating=True))
        self.assertEqual(r.status, "skipped", r.summary)     # default ceiling 1
        self.assertEqual(app.received, [])
        r = self.one(self.run_leg(app, _post(app, 11), query_as_read=False, allow_mutating=True,
                                  ceiling=16, checks=["id_swap"]))
        self.assertEqual(r.status, "confirmed", r.summary)

    def test_inactive_or_disabled_sends_nothing(self):
        app = self.app(order="none")
        reports = self.run_leg(app, _post(app, 11), active=False)
        self.assertFalse([r for r in reports if r.confirmed])
        self.assertEqual(app.received, [])
        cfg = _config()
        self.assertNotIn("graphql_authz", Orchestrator(cfg).validator_registry.validators)

    def test_a_captured_mutation_is_never_sent(self):
        app = self.app(order="none")
        ex = _post(app, 11, query='mutation Order($id: ID!) { cancelOrder(id: $id) { id } }')
        reports = self.run_leg(app, ex)
        mine = [r for r in reports if r.validator == "graphql_authz"]
        self.assertTrue(all(r.status == "skipped" for r in mine), mine)
        self.assertEqual(app.received, [])

    def test_shipped_config_is_off(self):
        import yaml
        from pathlib import Path
        cfg = yaml.safe_load((Path(__file__).parent / "config.yaml").read_text())
        self.assertEqual(cfg["validators"]["graphql_authz"]["enabled"], False)
        self.assertIs(cfg["validators"]["graphql_authz"]["query_as_read"], False)


def _gate(**kw):
    base = {"active_enabled": True, "graphql_authz": {"query_as_read": True},
            "allowed_hosts": ["127.0.0.1"]}
    base.update(kw)
    return SafetyGate(SafetyGateConfig.from_dict(base))


def _body(query, **extra):
    return json.dumps(dict({"query": query}, **extra))


class QueryAsReadGateTests(unittest.TestCase):
    URL = "http://127.0.0.1/graphql"

    def tier(self, gate, body, url=URL, name="graphql_authz", method="POST"):
        return gate.classify(method, body=body, url=url, validator_name=name)

    def test_off_by_default_every_post_is_mutating(self):
        gate = SafetyGate(SafetyGateConfig.from_dict({"active_enabled": True,
                                                      "allowed_hosts": ["127.0.0.1"]}))
        self.assertEqual(self.tier(gate, _body("{ me { id } }")), ActionRiskTier.MUTATING)
        d = gate.authorize(validator_name="graphql_authz", method="POST", url=self.URL,
                           body=_body("{ me { id } }"))
        self.assertFalse(d.allowed)
        with self.assertRaises(ConfigError):       # a quoted "true" is refused, never read as on
            SafetyGateConfig.from_dict(
                {"active_enabled": True, "graphql_authz": {"query_as_read": "true"}})

    def test_query_only_post_is_a_read_for_this_leg_only(self):
        gate = _gate()
        body = _body("query Q($id: ID!) { order(id: $id) { id } }", variables={"id": "1"},
                     operationName="Q")
        self.assertEqual(self.tier(gate, body), ActionRiskTier.SAFE)
        d = gate.authorize(validator_name="graphql_authz", method="POST", url=self.URL, body=body)
        self.assertTrue(d.allowed)
        self.assertIn("GraphQL query-only POST classified as a read", d.reason)
        self.assertEqual(self.tier(gate, "{ me { id } }"), ActionRiskTier.SAFE)   # raw body
        # Any other capability, method, or active testing off: MUTATING.
        self.assertEqual(self.tier(gate, body, name="cross_identity"), ActionRiskTier.MUTATING)
        self.assertEqual(self.tier(gate, body, name=None), ActionRiskTier.MUTATING)
        self.assertEqual(self.tier(gate, body, method="PUT"), ActionRiskTier.MUTATING)
        self.assertEqual(self.tier(_gate(active_enabled=False), body), ActionRiskTier.MUTATING)

    def test_mutations_subscriptions_and_unparseable_bodies_stay_mutating(self):
        gate = _gate()
        cases = {
            "mutation alone": _body("mutation { cancelOrder(id: 1) { id } }"),
            "mutation, raw body": "mutation { cancelOrder(id: 1) { id } }",
            "multi-operation with a mutation": _body(
                "query A { me { id } } mutation B { cancelOrder(id: 1) { id } }",
                operationName="A"),
            "batched array with a mutation": json.dumps(
                [{"query": "{ me { id } }"}, {"query": "mutation { cancelOrder(id: 1) { id } }"}]),
            "subscription": _body("subscription { orders { id } }"),
            "unparseable": _body("{ me { id }"),
            "garbage": "id=1&action=delete",
            "type definition": _body("type Query { me: User }"),
            "persisted hash without text": json.dumps(
                {"extensions": {"persistedQuery": {"version": 1, "sha256Hash": "ab" * 32}}}),
            "persisted hash with text": _body("{ me { id } }", extensions={
                "persistedQuery": {"version": 1, "sha256Hash": "ab" * 32}}),
            "stored document id": _body("{ me { id } }", documentId="cancel"),
            "operationName naming nothing": _body("query A { me { id } }", operationName="B"),
            "two queries, no operationName": _body("query A { me { id } } query B { me { id } }"),
            "empty batch": "[]",
            "variables not an object": _body("{ me { id } }", variables="x"),
            "JSON string": json.dumps("{ me { id } }"),
        }
        for label, body in cases.items():
            with self.subTest(label):
                self.assertEqual(self.tier(gate, body), ActionRiskTier.MUTATING)
        # A query-only body whose URL also names a GraphQL request parameter.
        self.assertEqual(self.tier(gate, _body("{ me { id } }"),
                                   url=self.URL + "?query=mutation%7Bx%7D"),
                         ActionRiskTier.MUTATING)

    def test_batched_queries_only_are_a_read(self):
        body = json.dumps([{"query": "{ me { id } }"}, {"query": "query A { me { id } }",
                                                        "operationName": "A"}])
        self.assertEqual(self.tier(_gate(), body), ActionRiskTier.SAFE)

    def test_hard_deny_patterns_still_win(self):
        body = _body('query { search(q: "x; DROP TABLE users") { id } }')
        self.assertEqual(self.tier(_gate(), body), ActionRiskTier.HARD_DENIED)
        d = _gate().authorize(validator_name="graphql_authz", method="POST", url=self.URL,
                              body=body)
        self.assertFalse(d.allowed)


class FieldOutcomeTests(unittest.TestCase):
    class _Out:
        def __init__(self, status, doc):
            self.status, self.body = status, json.dumps(doc)

    def test_denials_nulls_and_objects(self):
        fo = leg.field_outcome
        self.assertEqual(fo(self._Out(200, {"data": {"o": {"id": 1}}}), "o")[0], "object")
        self.assertEqual(fo(self._Out(200, {"data": {"o": None}, "errors": [
            {"message": "Not authorized", "path": ["o"]}]}), "o")[0], "denied")
        self.assertEqual(fo(self._Out(200, {"data": None, "errors": [
            {"message": "x", "extensions": {"code": "UNAUTHENTICATED"}}]}), "o")[0], "denied")
        self.assertEqual(fo(self._Out(200, {"data": {"o": None}, "errors": [
            {"message": "Not found", "path": ["o"]}]}), "o")[0], "null")
        # an authorization error on ANOTHER field is not this field's denial
        self.assertEqual(fo(self._Out(200, {"data": {"o": None}, "errors": [
            {"message": "Forbidden", "path": ["p"]}]}), "o")[0], "null")
        self.assertEqual(fo(self._Out(403, {}), "o")[0], "denied")
        self.assertEqual(fo(self._Out(500, {}), "o")[0], "error")
        self.assertEqual(fo(None, "o")[0], "unsent")

    def test_targets_and_rewrites(self):
        req, _ = gql.parse_request("POST", "http://h/graphql", json.dumps(
            {"query": "query Q($oid: ID!) { me { id } order(orderId: $oid) { id } }",
             "variables": {"oid": "11"}, "operationName": "Q"}))
        t = leg.find_target(req)
        self.assertEqual((t.field, t.arg, t.var, t.value), ("order", "orderId", "oid", "11"))
        text, variables, own, foreign = leg._alias_batch(req, t, "12")
        ok, _why = gql.document_is_query_only(text, "Q")
        self.assertTrue(ok)
        self.assertEqual(variables, {"oid": "11", "agbForeignId": "12"})
        self.assertIn("agbForeign: order(orderId: $agbForeignId)", text)
        self.assertEqual((own, foreign), ("agbOwn", "agbForeign"))
        self.assertIsNone(leg.find_target(gql.parse_request(
            "POST", "http://h/graphql", json.dumps({"query": "{ me { id } }"}))[0]))
        self.assertEqual(gql.decode_relay_id(_relay(12)), ("Order", "12", "std"))
        self.assertIsNone(gql.decode_relay_id("12"))
        self.assertIsNone(gql.decode_relay_id("aGVsbG8="))   # "hello": no Type:id


if __name__ == "__main__":
    unittest.main()
