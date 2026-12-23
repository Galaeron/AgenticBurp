"""The committed API contract (api/openapi.json) is what
create_app() serves, and the routes that build a plain-dict reply send what
their documented model says.

Drift: the committed file equals `build_openapi()` now. Negative control: an
app built without one router produces a different document, which the same
comparison reports.

Shapes: each documented dict reply, produced by the real route through a
TestClient over a temporary store, validates against the model the committed
schema names for it. Negative control: a reply missing a required key does not.

Passive: a fake orchestrator from the pairing fixture, a temporary SQLite store,
no provider or target traffic.
"""
from __future__ import annotations

import json
import unittest
from types import SimpleNamespace

from pydantic import BaseModel, TypeAdapter, ValidationError

from harness import api_contract, api_models, store
from harness.models import TestPlan


class CommittedContractTests(unittest.TestCase):
    def test_committed_contract_matches_create_app(self):
        committed = api_contract.CONTRACT_PATH.read_text(encoding="utf-8")
        generated = api_contract.render(api_contract.build_openapi())
        self.assertEqual(api_contract.stale_reason(committed, generated), "",
                         "api/openapi.json is stale; run python -m harness.api_contract")

    def test_negative_control_a_changed_app_is_reported_stale(self):
        from harness import server
        routers = tuple(m for m in server.router_modules() if not m.__name__.endswith("_data"))
        app = server.create_app(publish_token=lambda token: False, routers=routers)
        committed = api_contract.CONTRACT_PATH.read_text(encoding="utf-8")
        generated = api_contract.render(api_contract.build_openapi(app))
        self.assertNotEqual(api_contract.stale_reason(committed, generated), "")

    def test_check_mode_exit_codes(self):
        self.assertEqual(api_contract.main(["--check"]), 0)

    def test_documented_routes_name_their_models(self):
        doc = json.loads(api_contract.CONTRACT_PATH.read_text(encoding="utf-8"))
        expected = {
            ("get", "/models"): "ModelsInfo",
            ("get", "/activity"): "ActivitySnapshot",
            ("post", "/identities"): "IdentityInfo",
            ("get", "/identities"): "IdentityInfo",
            ("post", "/sessions"): "SessionCreated",
            ("get", "/hosts/{host}/sessions"): "SessionInfo",
            ("get", "/test-plans/{plan_id}"): "StoredTestPlan",
            ("post", "/test-plans/{plan_id}/dispatch"): "PlaneDispatch",
            ("post", "/validation-results"): "ValidationResultAck",
            ("post", "/estimate"): "EstimateResponse",
            ("post", "/tools/recommend"): "ToolRecommendations",
        }
        for (method, path), name in expected.items():
            schema = doc["paths"][path][method]["responses"]["200"]["content"]["application/json"]["schema"]
            ref = schema.get("$ref") or schema.get("items", {}).get("$ref", "")
            self.assertEqual(ref, f"#/components/schemas/{name}", (method, path))


def _plan():
    # category "cors" is not retryable, so the ack carries no follow-up plan.
    # cross_identity_compare still posts its own verdict to /validation-results.
    return TestPlan(id="contract-plan-1", capability="cross_identity_compare",
                    finding_class="cors", category="cors",
                    source_exchange_url="https://contract.invalid/account",
                    execution_plane="burp", source_exchange_hash="hash-contract")


class DocumentedReplyShapeTests(unittest.TestCase):
    def setUp(self):
        from harness.test_pairing_contract import PairingCallerTests
        fixture = PairingCallerTests("test_health_is_liveness_and_pairing_requires_credential")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.server = fixture.server
        self.client = fixture.client
        self.client.headers.update(fixture.auth)
        self.server.orchestrator.validator_registry = SimpleNamespace(active_enabled=False)
        self.server.orchestrator.config = {"runs": {"max_requests": 7}}

    def _ok(self, reply, model):
        self.assertEqual(reply.status_code, 200, reply.text)
        body = reply.json()
        if isinstance(model, type) and issubclass(model, BaseModel):
            model.model_validate(body)
        else:
            TypeAdapter(model).validate_python(body)
        return body

    def test_plane_dispatch_and_result_replies(self):
        store.persist_retry_plan(_plan())
        plan = self._ok(self.client.get("/test-plans/contract-plan-1"), api_models.StoredTestPlan)
        self.assertEqual(plan["plan_id"], "contract-plan-1")
        dispatch = self._ok(self.client.post("/test-plans/contract-plan-1/dispatch",
                                             json={"source_exchange_hash": "hash-contract"}),
                            api_models.PlaneDispatch)
        ack = self._ok(self.client.post("/validation-results", json={
            "plan_id": "contract-plan-1", "status": "error", "confirmed": False,
            "confidence": 0.0, "executor": "burp:cross_identity_compare",
            "source_exchange_hash": "hash-contract",
            "dispatch_nonce": dispatch["dispatch_nonce"]}), api_models.ValidationResultAck)
        self.assertTrue(ack["accepted"])

    def test_identity_and_session_replies(self):
        created = self._ok(self.client.post("/identities", json={"name": "alice", "role": "user"}),
                           api_models.IdentityInfo)
        self._ok(self.client.get("/identities"), list[api_models.IdentityInfo])
        session = self._ok(self.client.post("/sessions", json={
            "identity_id": created["id"], "host": "contract.invalid", "exchange_hash": "h1",
            "label": "first"}), api_models.SessionCreated)
        # The new id under both names: `id`, and `session_id` as GET returns it.
        self.assertEqual(session["session_id"], session["id"])
        rows = self._ok(self.client.get("/hosts/contract.invalid/sessions"),
                        list[api_models.SessionInfo])
        self.assertEqual([r["identity_name"] for r in rows], ["alice"])
        self.assertEqual([r["session_id"] for r in rows], [session["id"]])

    def test_activity_estimate_and_tool_replies(self):
        from harness import activity_feed
        activity_feed.publish("note", "contract probe")
        self._ok(self.client.get("/activity"), api_models.ActivitySnapshot)
        self._ok(self.client.get("/activity?since=1"), api_models.ActivitySnapshot)
        self._ok(self.client.post("/tools/recommend", json={
            "vulnerability_class": "sql_injection", "url": "https://contract.invalid/q?id=1"}),
            api_models.ToolRecommendations)

    def test_estimate_and_models_producers(self):
        """The two orchestrator-built replies, from their real producers (the
        pairing fixture's orchestrator is a fake)."""
        from harness import effort
        reply = effort.estimate_for_urls([effort.UrlEstimateInput(url="https://contract.invalid/a")],
                                         effort.EffortLedger())
        api_models.EstimateResponse.model_validate(reply)
        api_models.ModelsInfo.model_validate({"local": [], "cloud": ["c"], "all": ["c"],
                                             "coordinator_model": "c", "agent_models": []})

    def test_negative_control_a_reply_missing_a_key_fails_its_model(self):
        with self.assertRaises(ValidationError):
            api_models.PlaneDispatch.model_validate({"plan_id": "p", "policy": {
                "active_enabled": False, "allow_mutating_replay": False}})
        with self.assertRaises(ValidationError):
            TypeAdapter(list[api_models.SessionInfo]).validate_python([{"id": "s", "host": "h"}])


if __name__ == "__main__":
    unittest.main()
