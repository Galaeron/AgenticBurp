"""Owner answers O5 (2026-12-02) for graphql_authz, through the real dispatch
(Orchestrator._validate_findings -> validators/registry.py inside an entered RunContext)
against an owned 127.0.0.1 GraphQL fixture, each with a negative control:

  25  self_ownership's GraphQL rule: an identity bound from a `me { id }` answer (a
      capture first; a viewer query only when no capture answers), an object owned by
      the account its owner field names -- graphql_authz confirms without declarations.
  26  graphql_authz confirmations read as provisional (a per-leg tier), although its
      class idor is live-verified; its held controls do not refute an idor finding.
  27  ids inside input objects are swap targets; an admin-only query field sent as a
      lower-privilege identity is a function-level (bfla) check.

Fixture: test_graphql_authz's resolvers (ann orders 11 and 13, bob order 12) plus
`me`, an optional owner field (`userId`) on orders, `orderByInput(input: {orderId})`,
and `adminStats` (admin identity adm only, unless stats="none").
"""
import asyncio
import json
import unittest
from unittest.mock import patch

from harness import confirmation_gate, finding_triage, global_throttle
from harness import graphql_document as gql
from harness.models import AgentReport, Finding, HttpExchange, ValidationReport
from harness.orchestrator import Orchestrator
from harness.principals import Principal
from harness.self_ownership import SelfOwnership
from harness.test_default_history_caller import _config, _RecordingModel
from harness.test_graphql_authz import _App, _Base, _finding, _ledger, _post, _relay
from harness.validators import graphql_authz_validator as leg

_TOK = {"Bearer tok-ann": "ann", "Bearer tok-bob": "bob", "Bearer tok-adm": "adm"}
_ORDERS = {11: "ann", 12: "bob", 13: "ann"}
_INPUT_Q = ("query ByInput($input: OrderInput!) { orderByInput(input: $input) "
            "{ id total item } }")


def _value(v, variables):
    if isinstance(v, gql.Variable):
        return variables.get(v.name)
    if isinstance(v, gql.ObjectValue):
        return {k: _value(x, variables) for k, x in v.fields}
    if isinstance(v, gql.ListValue):
        return [_value(x, variables) for x in v.values]
    return v


class _OwnerApp(_App):
    """test_graphql_authz's fixture with the O5 fields; denials as there."""

    def __init__(self, *, order="none", owner_field=True, stats="correct", anon_stats="denied",
                 **kw):
        super().__init__(order=order, **kw)
        self.owner_field, self.stats, self.anon_stats = owner_field, stats, anon_stats
        self.texts = []          # (caller, document text)

    def handle(self, method, path, query, raw, headers):
        if path != "/graphql":
            return 404, {"error": "not found"}
        from urllib.parse import parse_qsl
        if method == "GET":
            q = dict(parse_qsl(query))
            text, variables, opname = q.get("query", ""), json.loads(q.get("variables") or "{}"), \
                q.get("operationName")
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
        caller = _TOK.get(headers.get("authorization", ""))
        self.texts.append((caller, text))
        if op.type != "query":
            return 200, {"errors": [{"message": "mutation refused by fixture"}]}
        data, errors = {}, []
        for f in op.fields():
            key = f.response_key
            args = {k: _value(v, variables) for k, v in f.arguments}
            if f.name == "adminStats":
                if caller is None and self.anon_stats == "public":
                    data[key] = {"users": 3}
                elif caller is None:
                    data[key] = None
                    errors.append({"message": "Unauthenticated: please log in" if
                                   self.anon_stats == "denied" else "Stats unavailable",
                                   "path": [key]})
                elif caller == "adm" or self.stats == "none":
                    data[key] = {"users": 3}
                else:
                    data[key] = None
                    errors.append({"message": "Forbidden: admin only", "path": [key]})
                continue
            if caller is None:
                data[key] = None
                errors.append({"message": "Unauthenticated: please log in", "path": [key]})
            elif f.name == "me":
                data[key] = {"id": caller}
            elif f.name in ("order", "orderByInput"):
                raw_id = args.get("id") if f.name == "order" else (args.get("input") or {}).get("orderId")
                try:
                    oid = int(raw_id)
                except (TypeError, ValueError):
                    oid = None
                owner = _ORDERS.get(oid)
                if owner is None:
                    data[key] = None
                    errors.append({"message": "Not found", "path": [key]})
                elif self.order == "none" or owner == caller:
                    obj = {"id": oid, "total": 10 + oid, "item": f"widget-{oid}"}
                    if self.owner_field:
                        obj["userId"] = owner
                    data[key] = obj
                else:
                    data[key] = None
                    errors.append({"message": "Forbidden: not authorized for this order",
                                   "path": [key], "extensions": {"code": "FORBIDDEN"}})
            else:
                data[key] = None
                errors.append({"message": "Cannot query field", "path": [key]})
        out = {"data": data}
        if errors:
            out["errors"] = errors
        return 200, out


_OQ = "query Order($id: ID!) { order(id: $id) { id total item userId } }"


def _ex(app, query, variables=None, token="tok-ann", response=None, opname=None):
    body = {"query": query}
    if variables is not None:
        body["variables"] = variables
    if opname:
        body["operationName"] = opname
    return HttpExchange(url=app.url, method="POST",
                        request_headers={"Authorization": f"Bearer {token}",
                                         "Content-Type": "application/json"},
                        request_body=json.dumps(body), response_status=200,
                        response_headers={"Content-Type": "application/json"},
                        response_body=json.dumps(response or {"data": {}}))


def _me(app, who):
    return _ex(app, "query Me { me { id } }", token=f"tok-{who}",
               response={"data": {"me": {"id": who}}}, opname="Me")


class _OwnerBase(_Base, unittest.TestCase):   # TestCase named for the static checks
    def oapp(self, **kw):
        app = _OwnerApp(**kw)
        self.addCleanup(app.close)
        self.addCleanup(lambda: self.assertEqual(
            [r for r in app.received if r[1] != ("query",)], [], "a non-query was received"))
        return app

    def run_owner(self, app, exchange, *, checks=None, ledger=False, so=True, query_as_read=True,
                  allow_mutating=False, ceiling=None, captured=(), admin=False, extra=None,
                  finding=None, owners=None):
        cfg = _config()
        cfg["server"]["allowed_hosts"] = ["127.0.0.1"]
        if owners:     # declared in config (with self_ownership on, the run loads these)
            cfg.setdefault("authz", {})["owners"] = {
                app.origin.split("//", 1)[1]: [{"path": p, "owner": o} for p, o in owners]}
        gq = {"enabled": True, "query_as_read": query_as_read}
        if checks is not None:
            gq["checks"] = list(checks)
        gq.update(extra or {})
        cfg["validators"].update(active_enabled=True, allow_mutating_replay=allow_mutating,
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
        self.finding = finding or _finding()

        async def go():
            from harness.run_context import RunContext
            run = RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=300,
                                    gate_config=dict(cfg["validators"]))
            run.self_ownership = SelfOwnership(run_id=run.run_id, persist=False) if so else None
            self.so = run.self_ownership
            for sid, pid, role in (("s-ann", "ann", "user"), ("s-bob", "bob", "user")) + (
                    (("s-adm", "adm", "admin"),) if admin else ()):
                run.sessions.register(sid, pid, {"Authorization": f"Bearer tok-{pid}"},
                                      allowed_origins=[app.origin], name=pid, role=role,
                                      principal=Principal(id=pid, role=role))
            async with run:
                reports, _ = await orch._validate_findings(
                    exchange, [AgentReport(agent="idor", model="fake", findings=[self.finding])],
                    run_context=run)
            await run.aclose()
            return reports

        self.results = []
        real = leg.GraphQLAuthzValidator.validate

        async def spy(validator, finding, exchange):
            result = await real(validator, finding, exchange)
            self.results.append(result)
            return result

        with patch.object(leg.GraphQLAuthzValidator, "validate", spy):
            return asyncio.run(go())

    def viewer_probes(self, app):
        return [t for _c, t in app.texts if "AgbViewer" in t]


class GraphQLOwnershipTests(_OwnerBase):
    """Owner question 25."""

    def test_replay_confirms_from_captured_me_bindings_without_declarations(self):
        app = self.oapp()
        r = self.one(self.run_owner(app, _ex(app, _OQ, {"id": "11"}, opname="Order"),
                                    checks=["replay"], captured=[_me(app, "ann"), _me(app, "bob")]))
        self.assertEqual(r.status, "confirmed", r.summary)
        self.assertIn("self-observed ownership", r.evidence)
        self.assertIn("owner field userId of GraphQL order", r.evidence)
        self.assertEqual(self.viewer_probes(app), [])      # bound passively from the capture
        raw = json.loads(r.raw_output)
        self.assertEqual(raw["ownership_binding"],
                         "every identity bound to its GraphQL account from the captures")
        self.assertEqual(self.so.account_keys("ann"), frozenset({"id@graphql:ann"}))
        self.no_secrets(r)

    def test_id_swap_confirms_from_a_captured_me_and_the_foreign_owner_field(self):
        app = self.oapp()
        r = self.one(self.run_owner(app, _ex(app, _OQ, {"id": "11"}, opname="Order"),
                                    checks=["id_swap"], captured=[_me(app, "ann"), _me(app, "bob")],
                                    extra={"candidate_ids": ["12"]}))
        self.assertEqual(r.status, "confirmed", r.summary)
        self.assertIn("self-observed ownership", r.evidence)
        self.assertEqual(self.viewer_probes(app), [])

    def test_correct_resolver_holds_with_the_binding(self):
        app = self.oapp(order="correct")
        r = self.one(self.run_owner(app, _ex(app, _OQ, {"id": "11"}, opname="Order"),
                                    checks=["replay"], captured=[_me(app, "ann"), _me(app, "bob")]))
        self.assertEqual(r.status, "not_confirmed", r.summary)
        self.assertEqual(r.control_outcome, "control_held")

    def test_no_me_in_the_capture_sends_one_viewer_query_per_identity(self):
        app = self.oapp()
        r = self.one(self.run_owner(app, _ex(app, _OQ, {"id": "11"}, opname="Order"),
                                    checks=["replay"]))
        self.assertEqual(r.status, "confirmed", r.summary)
        self.assertEqual([c for c, t in app.texts if "AgbViewer" in t], ["ann", "bob"])
        raw = json.loads(r.raw_output)
        self.assertEqual(raw["sends"], len(app.received))       # counted in the budget
        self.assertIn("ann: bound by a me { id } query", raw["ownership_binding"])

    def test_viewer_queries_are_writes_under_the_mutating_ceiling(self):
        app = self.oapp()
        # query_as_read false: allow_mutating_replay and a ceiling that fits every send.
        r = self.one(self.run_owner(app, _ex(app, _OQ, {"id": "11"}, opname="Order"),
                                    checks=["replay"], query_as_read=False, allow_mutating=True,
                                    ceiling=16))
        self.assertEqual(r.status, "confirmed", r.summary)
        self.assertEqual(len(self.viewer_probes(app)), 2)
        # A ceiling of 3 covers the baseline, its control and one probe only: nothing
        # confirms past it.
        app2 = self.oapp()
        r2 = self.one(self.run_owner(app2, _ex(app2, _OQ, {"id": "11"}, opname="Order"),
                                     checks=["replay"], query_as_read=False, allow_mutating=True,
                                     ceiling=3))
        self.assertNotEqual(r2.status, "confirmed", r2.summary)
        self.assertLessEqual(len(app2.received), 3)

    def test_negative_control_no_me_and_writes_off_is_todays_skip(self):
        app = self.oapp()
        r = self.one(self.run_owner(app, _ex(app, _OQ, {"id": "11"}, opname="Order"),
                                    checks=["replay"], query_as_read=False))
        self.assertEqual(r.status, "skipped", r.summary)
        self.assertIn("MUTATING", r.summary)
        self.assertEqual(app.received, [])

    def test_negative_control_without_self_ownership_stays_a_lead(self):
        app = self.oapp()
        r = self.one(self.run_owner(app, _ex(app, _OQ, {"id": "11"}, opname="Order"),
                                    checks=["replay"], so=False,
                                    captured=[_me(app, "ann"), _me(app, "bob")]))
        self.assertEqual(r.status, "supported", r.summary)
        self.assertEqual(self.viewer_probes(app), [])

    def test_negative_control_no_owner_field_stays_a_lead_and_sends_no_probe(self):
        app = self.oapp(owner_field=False)
        r = self.one(self.run_owner(app, _ex(app, _OQ, {"id": "11"}, opname="Order"),
                                    checks=["replay"]))
        self.assertEqual(r.status, "supported", r.summary)
        self.assertEqual(self.viewer_probes(app), [])

    def test_a_list_answer_s_owner_is_shown_but_decides_nothing(self):
        # Owner answer 2026-12-24 (8): informational. The replay stays a lead even though the
        # captured list names ann as the owner of the order bob just read.
        app = self.oapp(owner_field=False)
        listed = _ex(app, "query L { order { nodes { id userId } } }", response={
            "data": {"order": {"nodes": [{"id": 11, "userId": "ann"}]}}}, opname="L")
        r = self.one(self.run_owner(app, _ex(app, _OQ, {"id": "11"}, opname="Order"),
                                    checks=["replay"],
                                    captured=[_me(app, "ann"), _me(app, "bob"), listed]))
        self.assertEqual(r.status, "supported", r.summary)
        self.assertFalse(r.confirmed)
        self.assertIn("Informational: a GraphQL list answer names run identity ann as the owner "
                      "of order 11", r.evidence)
        self.assertIn("run identity ann", json.loads(r.raw_output)["listed_owner"])
        # Control: with no such list nothing is claimed.
        app2 = self.oapp(owner_field=False)
        r2 = self.one(self.run_owner(app2, _ex(app2, _OQ, {"id": "11"}, opname="Order"),
                                     checks=["replay"], captured=[_me(app2, "ann"), _me(app2, "bob")]))
        self.assertNotIn("Informational", r2.evidence)
        self.assertNotIn("listed_owner", json.loads(r2.raw_output))

    def test_declared_ownership_still_decides_and_needs_no_probe(self):
        app = self.oapp()
        r = self.one(self.run_owner(app, _ex(app, _OQ, {"id": "11"}, opname="Order"),
                                    checks=["replay"], owners=[("/graphql/order/11", "ann")]))
        self.assertEqual(r.status, "confirmed", r.summary)
        self.assertIn("declared ownership", r.evidence)
        self.assertEqual(self.viewer_probes(app), [])


class SendBoundTests(_OwnerBase):
    def test_every_default_check_with_viewer_queries_stays_within_the_cap(self):
        app = self.oapp(order="correct")
        r = self.one(self.run_owner(app, _ex(app, _OQ, {"id": "11"}, opname="Order"),
                                    extra={"candidate_ids": ["12", "14", "15"]}))
        self.assertEqual(r.status, "not_confirmed", r.summary)
        self.assertEqual(r.control_outcome, "control_held")
        raw = json.loads(r.raw_output)
        self.assertEqual(raw["sends"], len(app.received))
        self.assertLessEqual(len(app.received), 20)
        self.assertEqual(len(self.viewer_probes(app)), 2)


class SelfOwnershipGraphQLRuleTests(unittest.TestCase):
    URL = "http://h/graphql"

    def observe(self, so, who, query, data, method="POST", body=True):
        return so.observe(source="transport", principal_id=who, method=method, url=self.URL,
                          status=200, response_body=json.dumps({"data": data}),
                          request_body=json.dumps({"query": query}) if body else None)

    def test_viewer_binds_and_owner_field_owns(self):
        so = SelfOwnership(persist=False)
        self.assertTrue(self.observe(so, "ann", "{ me { id } }", {"me": {"id": _relay(5)}}))
        self.assertEqual(so.account_keys("ann"), frozenset({"id@graphql:5"}))   # relay decoded
        self.observe(so, "x", "{ order(id: 7) { id owner { id } } }",
                     {"order": {"id": 7, "owner": {"id": "9"}}})
        self.observe(so, "x", "{ order(id: 8) { id userId } }", {"order": {"id": 8, "userId": "5"}})
        ann, bob = Principal(id="ann"), Principal(id="bob")
        self.assertEqual(so.authorization(ann, "http://h/graphql/order/7")[0].value, "unauthorized")
        self.assertEqual(so.authorization(ann, "http://h/graphql/order/8")[0].value, "authorized")
        self.assertEqual(so.authorization(bob, "http://h/graphql/order/7")[0].value, "unknown")

    def test_negative_controls(self):
        so = SelfOwnership(persist=False)
        # A mutation, a viewer field with arguments, no request body, a list answer.
        self.assertEqual(self.observe(so, "ann", "mutation { me { id } }", {"me": {"id": "5"}}), [])
        self.assertEqual(self.observe(so, "ann", '{ me(as: "x") { id } }', {"me": {"id": "5"}}), [])
        self.assertEqual(self.observe(so, "ann", "{ me { id } }", {"me": {"id": "5"}}, body=False), [])
        self.assertEqual(self.observe(so, "x", "{ orders { id userId } }",
                                      {"orders": [{"id": 1, "userId": "5"}]}), [])
        # The list item is a hint for a person, never an ownership fact.
        self.assertIn("account 5 as the owner of order 1", so.listed_owner("order", "1"))
        self.assertEqual(so.authorization(Principal(id="ann"), "http://h/graphql/order/1")[0].value,
                         "unknown")
        self.assertEqual(so.listed_owner("order", "2"), "")
        self.assertEqual(so.account_keys("ann"), frozenset())
        # A REST /me still binds by its own rule.
        so.observe(source="transport", principal_id="ann", method="GET", url="http://h/api/me",
                   status=200, response_body=json.dumps({"id": 23}))
        self.assertEqual(so.account_keys("ann"), frozenset({"id:23"}))


class ProvisionalTierTests(_OwnerBase):
    """Owner question 26."""

    def test_leg_tier_is_per_leg(self):
        lt = finding_triage.leg_tier
        self.assertEqual(lt("idor"), "live")
        self.assertEqual(lt("idor", leg="graphql_authz"), "provisional")
        self.assertEqual(lt("idor", leg="cross_identity"), "live")         # negative control
        self.assertEqual(lt("xss", leg="graphql_authz"), "provisional")
        self.assertEqual(lt("info", leg="graphql_authz"), "none")
        promoted = finding_triage.LIVE_VERIFIED_MARKERS | {"graphql_authz"}
        self.assertEqual(lt("idor", promoted, leg="graphql_authz"), "live")
        triage = finding_triage.finding_triage
        self.assertEqual(triage({"confirmed": True, "vulnerability_class": "idor",
                                 "confirmed_by_leg": "graphql_authz"})["confirmation_tier"],
                         "provisional")
        self.assertEqual(triage({"confirmed": True, "vulnerability_class": "idor",
                                 "confirmed_by_leg": "cross_identity"})["confirmation_tier"], "live")
        self.assertEqual(triage({"confirmed": False, "vulnerability_class": "idor"})
                         ["confirmation_tier"], "")

    def test_a_graphql_confirmation_reads_provisional_through_the_dispatch(self):
        app = self.oapp()
        self.one(self.run_owner(app, _ex(app, _OQ, {"id": "11"}, opname="Order"),
                                checks=["replay"], ledger=True))
        f = self.finding
        self.assertTrue(f.confirmed)
        self.assertEqual(f.confirmed_by_leg, "graphql_authz")
        self.assertEqual(f.evidence_maturity, "confirmed")
        self.assertEqual(finding_triage.finding_triage(f)["confirmation_tier"], "provisional")
        from harness import report_generator
        row = report_generator._from_store_dict(
            {"vulnerability_class": "idor", "confirmed": True, "validator": "graphql_authz",
             "url": app.url, "severity": "high", "confidence": 0.9})
        self.assertEqual(row.confirmation_tier, "provisional")
        self.assertIn("(provisional leg: fixture-verified only)",
                      "\n".join(report_generator._render_finding(row)))
        other = report_generator._from_store_dict(
            {"vulnerability_class": "idor", "confirmed": True, "validator": "cross_identity",
             "url": app.url, "severity": "high", "confidence": 0.9})
        self.assertNotIn("provisional leg", "\n".join(report_generator._render_finding(other)))

    def test_its_held_control_does_not_refute_an_idor_finding(self):
        def gate(validator):
            f = Finding(vulnerability_class="idor", confidence=0.6, severity="high", summary="x",
                        evidence="", suggested_test="", basis="derived")
            vr = ValidationReport(validator=validator, status="not_confirmed", finding_class="idor",
                                  control_outcome="control_held")
            confirmation_gate.apply_confirmation_suppression(
                [AgentReport(agent="a", model="m", findings=[f])], [vr])
            return f.review_verdict
        self.assertEqual(gate("graphql_authz"), "inconclusive_unverified")
        self.assertEqual(gate("cross_identity"), "unconfirmed_hypothesis")   # negative control


class NestedIdTests(_OwnerBase):
    """Owner question 27: ids inside input objects."""

    def test_targets_and_rewrites(self):
        def req(query, variables=None):
            return gql.parse_request("POST", "http://h/graphql", json.dumps(
                {"query": query, "variables": variables or {}}))[0]
        lit = req("{ orderByInput(input: {orderId: 11, note: \"x\"}) { id } }")
        t = leg.find_target(lit)
        self.assertEqual((t.field, t.arg, t.top, t.path, t.var, t.value),
                         ("orderByInput", "input.orderId", "input", ("orderId",), None, 11))
        text, _v = leg._with_value(lit, t, 12)
        self.assertIn("orderByInput(input: {orderId: 12, note: \"x\"})", text)
        held = req(_INPUT_Q, {"input": {"orderId": "11", "note": "x"}})
        t = leg.find_target(held)
        self.assertEqual((t.arg, t.var, t.var_path, t.value), ("input.orderId", "input",
                                                               ("orderId",), "11"))
        text, variables = leg._with_value(held, t, "12")
        self.assertEqual(variables, {"input": {"orderId": "12", "note": "x"}})
        self.assertEqual(held.variables, {"input": {"orderId": "11", "note": "x"}})   # unchanged
        text, variables, own, foreign = leg._alias_batch(held, t, "12")
        self.assertIn("agbForeign: orderByInput(input: $agbForeignId)", text)
        self.assertIn("$agbForeignId: OrderInput!", text)
        self.assertEqual(variables["agbForeignId"], {"orderId": "12", "note": "x"})
        inner = req("query Q($o: ID!) { orderByInput(input: {orderId: $o}) { id } }", {"o": "11"})
        t = leg.find_target(inner)
        self.assertEqual((t.arg, t.var, t.path), ("input.orderId", "o", ("orderId",)))
        text, variables, _o, _f = leg._alias_batch(inner, t, "12")
        self.assertIn("agbForeign: orderByInput(input: {orderId: $agbForeignId})", text)
        # A top-level id still wins over a nested one (today's target).
        both = req("{ orderByInput(input: {orderId: 1}) { id } order(id: 11) { id } }")
        self.assertEqual(leg.find_target(both).arg, "id")
        # Negative control: no id-like key inside the input object.
        self.assertIsNone(leg.find_target(req('{ orderByInput(input: {note: "x"}) { id } }')))

    def test_nested_id_swap_confirms_and_holds(self):
        for mode, want in (("none", "confirmed"), ("correct", "not_confirmed")):
            with self.subTest(mode):
                app = self.oapp(order=mode)
                r = self.one(self.run_owner(
                    app, _ex(app, _INPUT_Q, {"input": {"orderId": "11"}}, opname="ByInput"),
                    checks=["id_swap", "alias_batch"], captured=[_me(app, "ann")],
                    extra={"candidate_ids": ["12"]}))
                self.assertEqual(r.status, want, r.summary)
                if want == "confirmed":
                    self.assertIn("the input.orderId argument of orderByInput", r.summary)

    def test_negative_control_no_nested_id_is_todays_skip(self):
        app = self.oapp()
        ex = _ex(app, 'query ByInput { orderByInput(input: {note: "x"}) { id } }')
        self.assertEqual(leg.candidate_shape(ex),
                         "no top-level field of the query takes an id-like argument")
        reports = self.run_owner(app, ex, checks=["id_swap"])
        self.assertFalse([r for r in reports if r.validator == "graphql_authz"])   # not dispatched
        self.assertEqual(app.received, [])


_STATS = "query Stats { adminStats { users } }"


class FunctionLevelTests(_OwnerBase):
    """Owner question 27: admin-only query fields sent as a lower-privilege identity."""

    def run_fl(self, app, **kw):
        kw.setdefault("checks", ["function_level"])
        kw.setdefault("admin", True)
        kw.setdefault("captured", [_ex(app, _OQ, {"id": "12"}, token="tok-bob", opname="Order")])
        return self.one(self.run_owner(app, _ex(app, _STATS, token="tok-adm", opname="Stats"),
                                       so=False, **kw))

    def test_confirms_bfla_when_a_user_reads_an_admin_only_field(self):
        app = self.oapp(stats="none")
        r = self.run_fl(app)
        self.assertEqual(r.status, "confirmed", r.summary)
        self.assertEqual(r.finding_class, "bfla")
        self.assertTrue(r.summary.startswith("BFLA confirmed (GraphQL function-level field): "
                                             "identity ann"), r.summary)
        self.assertIn("the anonymous replay was refused", r.summary)
        self.assertEqual(json.loads(r.raw_output)["function_field"], "adminStats")
        self.assertLessEqual(len(app.received), 4)
        self.no_secrets(r)
        # Owner answer 2026-12-24 (7): a CVSS fact of its own. Other wording gives none.
        from harness import cvss_profiles
        row = {"vulnerability_class": "bfla", "validator": "graphql_authz", "principal_id": "ann",
               "proof_observed_result": r.summary}
        derived = cvss_profiles.derive(row, confirmed=True)
        self.assertEqual(derived.facts, ("graphql_function_field",))
        self.assertEqual(derived.score, 4.3)
        row["proof_observed_result"] = "BFLA candidate (unconfirmed, GraphQL function-level field)"
        self.assertEqual(cvss_profiles.derive(row, confirmed=True).facts, ())

    def test_unknown_field_control_when_the_anonymous_answer_is_no_denial(self):
        app = self.oapp(stats="none", anon_stats="null")
        r = self.run_fl(app)
        self.assertEqual(r.status, "confirmed", r.summary)
        self.assertIn("unknown field name was refused", r.summary)
        self.assertTrue(any("agbNoSuchField" in t for _c, t in app.texts))

    def test_held_on_a_correct_resolver(self):
        app = self.oapp(stats="correct")
        r = self.run_fl(app)
        self.assertEqual(r.status, "not_confirmed", r.summary)
        self.assertEqual(r.control_outcome, "control_held")

    def test_negative_controls(self):
        # A public field holds.
        app = self.oapp(stats="none", anon_stats="public")
        r = self.run_fl(app)
        self.assertNotEqual(r.status, "confirmed", r.summary)
        self.assertIn("public", r.summary)
        # A field a lower-privilege identity's capture asks for is not admin-only.
        app = self.oapp(stats="none")
        r = self.run_fl(app, captured=[_ex(app, _STATS, token="tok-bob", opname="Stats")])
        self.assertNotEqual(r.status, "confirmed", r.summary)
        self.assertEqual([c for c, _t in app.texts], ["adm", None])   # baseline, anonymous only
        # A non-admin captured identity: nothing beyond the baseline.
        app = self.oapp(stats="none")
        r = self.one(self.run_owner(app, _ex(app, _STATS, token="tok-ann", opname="Stats"),
                                    checks=["function_level"], admin=True, so=False))
        self.assertNotEqual(r.status, "confirmed", r.summary)
        self.assertIn("not an admin identity", r.summary)
        # function_level off (the default checks): an id-less query is not a candidate,
        # as today.
        app = self.oapp(stats="none")
        ex = _ex(app, _STATS, token="tok-adm", opname="Stats")
        self.assertTrue(leg.candidate_shape(ex))
        self.assertEqual(leg.candidate_shape(ex, ["function_level"]), "")
        reports = self.run_owner(app, ex, admin=True, so=False)
        self.assertFalse([r for r in reports if r.validator == "graphql_authz"])
        self.assertEqual(app.received, [])

    def test_shipped_defaults(self):
        self.assertNotIn("function_level", leg.settings({})["checks"])
        import yaml
        from pathlib import Path
        cfg = yaml.safe_load((Path(__file__).parent / "config.yaml").read_text())["validators"]
        self.assertNotIn("function_level", cfg["graphql_authz"]["checks"])
        self.assertIs(cfg["graphql_authz"]["query_as_read"], False)
        self.assertLessEqual(cfg["graphql_authz"]["max_sends_per_operation"], 20)


if __name__ == "__main__":
    unittest.main()
