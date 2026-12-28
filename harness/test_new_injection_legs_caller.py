"""Caller level: Orchestrator.investigate_engagement reaches the inband_injection,
access_bypass and graphql legs, by an agent's label and by the request's shape, and each
safe twin leaves the finding unconfirmed. Everything is sent to a loopback app."""
import asyncio
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, quote, urlsplit

import yaml

from harness import (
    cache, engagement_builder, global_throttle, role_crawl, store, worklist_investigator)
from harness.chain_stage_patch import chain_patch
from harness.engagement import EngagementState
from harness.models import Finding, HttpExchange
from harness.orchestrator import Orchestrator
from harness.orchestrator_helpers import shape_precondition_findings
from harness.validators.access_bypass_validator import names_request_spelling_bypass
from harness.role_crawl import RoleSession
from harness.run_context import RunContext
from harness.test_access_bypass import ADMIN, REPORT, USER, clean
from harness.test_graphql_validator import HASH, SCHEMA
from harness.test_inband_injection import handler as query_handler
from harness.testing_fixtures import graphql_server
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.validators.base import ValidationResult
from harness.validators.graphql_validator import names_graphql
from harness.validators.registry import ValidatorRegistry


def handler(method, raw, headers, body):
    parts = urlsplit(raw)
    value = parse_qs(parts.query).get("name", [""])[0]
    if parts.path in ("/sql", "/safe"):
        db = sqlite3.connect(":memory:")
        try:
            db.execute("create table t (name text)")
            db.executemany("insert into t values (?)", [("lamp",), ("desk",)])
            rows = (db.execute(f"select * from t where name = '{value}'") if parts.path == "/sql"
                    else db.execute("select * from t where name = ?", (value,))).fetchall()
            return 200, {}, json.dumps(rows)
        except sqlite3.Error:
            return 500, {}, "error"
        finally:
            db.close()
    if parts.path == "/people":
        return query_handler(method, "/ldap/search?q=" + quote(value), headers, body)
    if parts.path == "/graphql":
        return 200, {}, json.dumps({"data": {"__schema": SCHEMA}})
    if clean(parts.path) == "/admin/report":
        if parts.path.startswith("/admin") and headers.get("authorization") != ADMIN["Authorization"]:
            return 403, {}, "Forbidden"
        return 200, {}, REPORT
    return 404, {}, "not found"


def config():
    cfg = yaml.safe_load(Path(__file__).with_name("config.yaml").read_text("utf-8"))
    cfg["coordinator"]["cloud_primary"] = False
    cfg.setdefault("critique", {})["enabled"] = False
    cfg["validators"].update(active_enabled=True, allow_mutating_replay=False)
    cfg["engagement"].update(auto_escalate=False, feature_crawl=False, coverage_drive_legs=False)
    cfg.setdefault("server", {})["allowed_hosts"] = ["127.0.0.1"]
    return cfg


class DispatchTests(unittest.TestCase):
    def setUp(self):
        global_throttle.configure(0)
        tmp = tempfile.TemporaryDirectory(prefix="new_legs_", ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.addCleanup(setattr, store, "_DB_PATH", store._DB_PATH)
        self.addCleanup(setattr, cache, "_cache", cache._cache)
        store._DB_PATH = Path(tmp.name) / "state.db"
        cache.init_cache(db_path=str(Path(tmp.name) / "cache.db"))

    def engage(self, path, *, label=None, roles=(("anonymous", {}),), cfg=None, access=None):
        """One worklist node: the agent's `label` through _confirm, or the shape legs."""
        with LoopbackApp(handler) as app:
            node = {"method": "GET", "path": urlsplit(path).path, "reachable_roles": ["anonymous"],
                    "template": {"method": "GET", "query": urlsplit(path).query, "body": "",
                                 "content_type": "", "object_id": None}}
            if access:
                node.update(access=access, reachable_roles=[r for r, s in access.items() if s == 200])

            async def build(base_url, roles, **kwargs):
                state = EngagementState(host="127.0.0.1")
                state.ingest_role_crawl({"endpoints": [{
                    "method": "GET", "path": node["path"], "by_role": {"anonymous": 200},
                    "reachable_roles": ["anonymous"], "object_scoped": False,
                    "template": node["template"]}]})
                return state, role_crawl.RoleCrawlResult(base_url=base_url)

            async def investigate(*args, **kwargs):
                exchange = worklist_investigator._seed_exchange(
                    app.base + "/", node, dict(roles[0][1]), "1")
                if label:
                    finding = {"vulnerability_class": label, "confidence": 0.6, "severity": "high",
                               "summary": "model hypothesis", "evidence": "", "suggested_test": "",
                               "basis": "agent"}
                    await kwargs["confirm_fn"](finding, exchange)
                    found = [finding]
                else:
                    found = await kwargs["precondition_fn"](node, exchange)
                return [{"path": node["path"], "method": "GET", "findings_detail": found,
                         "confirmed": any(f.get("confirmed") for f in found)}]

            async def no_sqlmap(self, finding, exchange):
                raise OSError("no docker")

            async def quiet(self, finding, exchange):
                return ValidationResult(self.name, "skipped", finding.vulnerability_class)
            orch = Orchestrator(cfg or config())

            async def go():
                run = RunContext.create(allowed_hosts=["127.0.0.1"], config=orch.config,
                                        gate_config={"active_enabled": True})
                for name, headers in roles:
                    run.sessions.register(name, name, headers, allowed_origins=[app.base], role=name)
                async with run:
                    return await orch.investigate_engagement(
                        app.base + "/", [RoleSession(n, h) for n, h in roles], max_nodes=1,
                        max_chain_rounds=0, discovery_max_probes=1, run_context=run)
            with patch.object(engagement_builder, "build_engagement", new=build), \
                    patch.object(worklist_investigator, "investigate_worklist", new=investigate), \
                    patch("harness.validators.sqlmap.SqlmapValidator.validate", no_sqlmap), \
                    patch("harness.validators.command_injection_validator."
                          "CommandInjectionValidator.validate", quiet), \
                    patch("harness.browser_driver.default_driver", return_value=None), \
                    patch.object(orch, "_persist_confirmation_proof",
                                 new=AsyncMock(return_value=(False, None, "test"))):
                result = asyncio.run(go())
        return {f.get("confirmed_by_leg"): f for f in result["outcomes"][0]["findings_detail"]
                if f.get("confirmed")}

    def test_shape_reaches_sql_injection_without_sqlmap(self):
        self.assertIn("inband_injection", self.engage("/sql?name=lamp"))
        self.assertEqual({}, self.engage("/safe?name=lamp"))

    def test_an_ldap_label_reaches_the_ldap_check(self):
        self.assertIn("inband_injection", self.engage("/people?name=ann", label="LDAP Injection"))
        self.assertEqual({}, self.engage("/safe?name=lamp", label="LDAP Injection"))

    def test_a_flaw_on_a_graphql_or_normalized_path_keeps_its_own_check(self):
        self.assertTrue(names_graphql("GraphQL Introspection Enabled"))
        self.assertTrue(names_request_spelling_bypass("403 bypass"))
        for label in ("GraphQL SQL Injection", "GraphQL IDOR"):
            self.assertFalse(names_graphql(label), label)
        self.assertFalse(names_request_spelling_bypass("path traversal via path normalization"))
        self.assertIn("inband_injection", self.engage("/sql?name=lamp", label="GraphQL SQL Injection"))

    def test_the_config_switch_turns_the_leg_off(self):
        cfg = config()
        cfg["validators"]["inband_injection"]["enabled"] = False
        self.assertEqual({}, self.engage("/sql?name=lamp", cfg=cfg))

    def drive(self, path, check_id, *, roles=(("anonymous", {}),), by_role=None):
        """The coverage drive alone: every leg but this file's three is off."""
        from harness.coverage_model import CoverageMatrix
        from harness.test_param_dispatch_caller import _OTHER_LEGS
        cfg = config()
        for name in _OTHER_LEGS + ("ssti", "open_redirect"):
            cfg["validators"].setdefault(name, {})["enabled"] = False
        for name in ("inband_injection", "access_bypass", "graphql"):
            cfg["validators"][name]["enabled"] = True
        by_role = by_role or {"anonymous": 200}

        async def go(app, orch):
            route = urlsplit(path).path

            async def build(base_url, _roles, **kwargs):
                state = EngagementState(host="127.0.0.1")
                state.ingest_role_crawl({"endpoints": [{
                    "method": "GET", "path": route, "by_role": by_role,
                    "reachable_roles": [r for r, s in by_role.items() if s == 200],
                    "object_scoped": False}]})
                state.record_template(app.base + path, "GET", HttpExchange(
                    url=app.base + path, method="GET", response_status=by_role[roles[-1][0]],
                    request_headers=dict(roles[-1][1]), response_body="{}"))
                return state, role_crawl.RoleCrawlResult(base_url=base_url)
            run = RunContext.create(allowed_hosts=["127.0.0.1"], config=orch.config,
                                    gate_config={"active_enabled": True})
            for name, headers in roles:
                run.sessions.register(name, name, headers, allowed_origins=[app.base], role=name)
            with patch.object(engagement_builder, "build_engagement", new=build), \
                    chain_patch("shape_precondition_legs", return_value=[]), \
                    patch("harness.browser_driver.default_driver", return_value=None):
                async with run:
                    return await orch.investigate_engagement(
                        app.base + "/", [RoleSession(n, h) for n, h in roles], max_nodes=0,
                        max_chain_rounds=0, discovery_max_probes=1, run_context=run)
        orch = Orchestrator(cfg)
        orch.engagement_coverage_drive = orch.engagement_coverage_case_drive = True
        with LoopbackApp(handler) as app:
            coverage = asyncio.run(go(app, orch))["coverage"]
        matrix = CoverageMatrix.from_dict(coverage["checkpoint"]["matrix"])
        principal = roles[0][0] if not roles[0][1] else RoleSession(*roles[0]).principal_id()
        return matrix.get(principal, f"GET {urlsplit(path).path}", check_id)

    def test_the_coverage_drive_runs_each_new_row(self):
        for path, check, status in (("/sql?name=lamp", "AV-INJT-SQL-01", "confirmed"),
                                    ("/safe?name=lamp", "AV-INJT-SQL-01", "not_detected"),
                                    ("/safe?name=lamp", "AV-INJT-LDAP-01", "not_detected"),
                                    ("/safe?name=lamp", "AV-INJT-XPATH-01", "not_detected"),
                                    ("/graphql", "AV-APIT-INTRO-01", "confirmed"),
                                    ("/safe?name=lamp", "AV-APIT-INTRO-01", "not_applicable")):
            with self.subTest(path=path, check=check):
                cell = self.drive(path, check)
                self.assertEqual(status, cell.status.value, cell.reason)
                self.assertEqual(status != "not_applicable", cell.executed)

    def test_the_coverage_drive_replays_a_denied_read(self):
        roles = (("user", USER), ("admin", ADMIN))
        cell = self.drive("/admin/report", "AV-ATHZ-SPELL-01", roles=roles,
                          by_role={"user": 403, "admin": 200})
        self.assertEqual("confirmed", cell.status.value, cell.reason)

    def test_shape_reaches_graphql(self):
        self.assertIn("graphql", self.engage("/graphql"))

    def test_a_denied_read_label_reaches_access_bypass(self):
        roles = (("user", USER), ("admin", ADMIN))
        self.assertIn("access_bypass", self.engage(
            "/admin/report", label="Access Control Bypass", roles=roles))
        self.assertEqual({}, self.engage(
            "/missing/report", label="Access Control Bypass", roles=roles))

    def test_the_access_matrix_reaches_access_bypass_without_a_label(self):
        roles = (("user", USER), ("admin", ADMIN))
        self.assertIn("access_bypass", self.engage(
            "/admin/report", roles=roles, access={"user": 403, "admin": 200}))
        # Everyone reads it, or nobody does: there is no refusal to compare with.
        for access in ({"user": 200, "admin": 200}, {"user": 403, "admin": 403}):
            self.assertEqual({}, self.engage("/admin/report", roles=roles, access=access))


class GraphqlSuggestionEngagementTests(unittest.TestCase):
    """The engagement with validators.graphql.suggestions on, storing what it proves: the server
    refuses introspection, a model claims introspection, and the request's shape brings the leg."""
    setUp = DispatchTests.setUp

    def engage(self, stored, *, on=True):
        fields = {"Query": {"users": ("User", [{}])}, "User": {"name": "ann", "passwordHash": stored}}

        def serve(method, raw, headers, body):
            parts = urlsplit(raw)
            if parts.path != "/graphql":
                return 404, {}, "not found"
            return 200, {"Content-Type": "application/json"}, json.dumps(
                graphql_server.answer(parse_qs(parts.query).get("query", ["{__typename}"])[0], fields))
        cfg = config()
        cfg["validators"]["graphql"]["suggestions"] = on
        orch = Orchestrator(cfg)
        node = {"method": "GET", "path": "/graphql", "reachable_roles": ["anonymous"],
                "template": {"method": "GET", "query": "query=%7B__typename%7D", "body": "",
                             "content_type": "", "object_id": None}}

        async def build(base_url, roles, **kwargs):
            state = EngagementState(host="127.0.0.1")
            state.ingest_role_crawl({"endpoints": [{
                "method": "GET", "path": "/graphql", "by_role": {"anonymous": 200},
                "reachable_roles": ["anonymous"], "object_scoped": False, "template": node["template"]}]})
            return state, role_crawl.RoleCrawlResult(base_url=base_url)

        async def investigate(*args, **kwargs):
            exchange = worklist_investigator._seed_exchange(app.base + "/", node, {}, "1")
            claimed = {"vulnerability_class": "GraphQL Introspection", "confidence": 0.6, "severity": "high",
                       "summary": "model hypothesis", "evidence": "", "suggested_test": "", "basis": "agent"}
            await kwargs["confirm_fn"](claimed, exchange)
            found = [claimed] + await kwargs["precondition_fn"](node, exchange)
            return [{"path": "/graphql", "method": "GET", "findings_detail": found,
                     "confirmed": any(f.get("confirmed") for f in found)}]

        async def go():
            async with RunContext.create(allowed_hosts=["127.0.0.1"], config=orch.config,
                                         gate_config={"active_enabled": True}) as run:
                run.sessions.register("anonymous", "anonymous", {}, allowed_origins=[app.base], role="anonymous")
                result = await orch.investigate_engagement(
                    app.base + "/", [RoleSession("anonymous", {})], max_nodes=1, max_chain_rounds=0,
                    discovery_max_probes=1, run_context=run)
                return result, store.proofs_for_run(run.run_id)
        with LoopbackApp(serve) as app, \
                patch.object(engagement_builder, "build_engagement", new=build), \
                patch.object(worklist_investigator, "investigate_worklist", new=investigate), \
                patch("harness.browser_driver.default_driver", return_value=None):
            result, proofs = asyncio.run(go())
            rows = store.all_host_findings(app.base)
        return result["outcomes"][0]["findings_detail"], rows, proofs

    def test_a_proof_is_stored_once_under_its_own_class(self):
        detail, rows, proofs = self.engage(HASH)
        self.assertEqual({"GraphQL Introspection": False, "graphql": True},
                         {f["vulnerability_class"]: bool(f.get("confirmed")) for f in detail})
        self.assertEqual([("graphql", True, "high")],
                         [(r["vulnerability_class"], r["confirmed"], r["severity"]) for r in rows])
        self.assertEqual([("graphql", "confirmed", rows[0]["proof_id"])],
                         [(p["validator"], p["verdict"], p["proof_id"]) for p in proofs])
        self.assertTrue(store.stored_proof_artifacts_resolve(proofs[0]))
        self.assertNotIn(HASH, json.dumps([detail, rows, proofs], default=str))

    def test_an_empty_field_and_the_switch_off_store_nothing(self):
        for stored, on in ((None, True), ("[REDACTED]", True), (HASH, False)):
            with self.subTest(stored=stored, on=on):
                detail, rows, proofs = self.engage(stored, on=on)
                self.assertFalse([f for f in detail if f.get("confirmed")])
                self.assertEqual(([], []), (rows, proofs))


class RoutingTests(unittest.TestCase):
    def test_registry_routes_each_class(self):
        registry = ValidatorRegistry(config())
        exchange = HttpExchange(url="http://127.0.0.1/people?uid=ann", method="GET", response_status=200)
        for label, leg in (("SQL Injection", "inband_injection"), ("LDAP Injection", "inband_injection"),
                           ("xpath_injection", "inband_injection"), ("GraphQL Introspection", "graphql"),
                           ("access control bypass", "access_bypass")):
            finding = Finding(vulnerability_class=label, confidence=0.4, severity="high", summary="s",
                              evidence="e", suggested_test="t", basis="derived")
            with self.subTest(label):
                self.assertIn(leg, [v.name for v in registry.for_finding(finding, exchange)])
        nosql = Finding(vulnerability_class="NoSQL Injection", confidence=0.4, severity="high", summary="s",
                        evidence="e", suggested_test="t", basis="derived")
        self.assertNotIn("inband_injection", [v.name for v in registry.for_finding(nosql, exchange)])

    def test_capture_shapes(self):
        def classes(url, **kw):
            return {f.vulnerability_class for f in shape_precondition_findings(
                HttpExchange(url=url, method="GET", **{"response_status": 200, **kw}))}
        self.assertIn("ldap_injection", classes("http://t/directory?uid=ann"))
        self.assertIn("xpath_injection", classes("http://t/q?id=1", response_body="<?xml version='1.0'?><a/>"))
        self.assertIn("access_control_bypass", classes("http://t/admin", response_status=403))
        self.assertIn("graphql", classes("http://t/api/graphql"))
        self.assertFalse({"ldap_injection", "xpath_injection", "graphql", "access_control_bypass"}
                         & classes("http://t/shop?page=2"))


if __name__ == "__main__":
    unittest.main()
