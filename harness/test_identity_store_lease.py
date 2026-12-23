"""investigate_engagement registers each role's headers as a cross-identity replay
identity in the process-global identity_headers store. Those registrations belong
to the engagement: they must be gone once it ends (returned, raised or cancelled),
so a later engagement on the same host never sees an earlier one's roles as "other
identities", and an overlapping engagement never loses (or sees) another's.

Caller-level: the real Orchestrator.investigate_engagement, with the model
silenced and discovery/worklist replaced by in-memory fixtures (the
test_engagement_chain_relink pattern). The fake worklist runs inside the
engagement, after registration, and records what a store reader there sees --
the same `identities_for_host` call the cross-identity leg makes, under the lease
the engagement's run carries (`lease_of(run)`, passed explicitly). Tokens are
synthetic; no header value is ever printed.
"""
from __future__ import annotations

import asyncio
import unittest
from unittest.mock import AsyncMock, patch

from harness import engagement_builder
from harness import identity_headers
from harness import safety_gate
from harness import worklist_investigator
from harness.models import Finding, HttpExchange
from harness.orchestrator import Orchestrator
from harness.run_context import RunContext
from harness.role_crawl import RoleSession
from harness.test_engagement_chain_relink import (
    BASE_URL, HOST, _config, _fake_build_engagement, _install_silent_model)
from harness.testing_fixtures.fake_store import module_temp_store

# Its tests reach the store (a RunContext's ledger and proof writes, the exchange
# cache) without a temp_store of their own: a temporary one for the whole module.
setUpModule, tearDownModule = module_temp_store()


def _roles(name: str) -> list:
    return [RoleSession("anonymous", {}),
            RoleSession("user", {"Authorization": f"Bearer synthetic-{name}"}, name=name)]


def _names(run=None) -> list:
    lease = identity_headers.lease_of(run)
    return sorted(i["name"] for i in identity_headers.identities_for_host(HOST, lease=lease))


class IdentityStoreLeaseTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        identity_headers.clear()
        self.seen: dict[str, list] = {}
        self.hooks: dict = {}
        self.runs: dict = {}
        cfg = _config()
        cfg["validators"]["allow_mutating_replay"] = False
        self.cfg = cfg
        safety_gate.reset_default_gate()
        patches = [
            patch.object(engagement_builder, "build_engagement", new=_fake_build_engagement),
            patch.object(worklist_investigator, "investigate_worklist", new=self._worklist),
            patch("harness.second_order.auto_confirm_candidates", new=AsyncMock(return_value=[])),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        identity_headers.clear()
        safety_gate.reset_default_gate()

    async def _worklist(self, probe, state, base_url, roles, **kwargs):
        who = roles[-1].principal_id()
        record = lambda: self.seen.setdefault(who, []).append(_names(self.runs[who]))
        record()
        hook = self.hooks.get(who)
        if hook is not None:
            await hook(record)
        return []

    async def _engage(self, name: str, run=None) -> dict:
        orch = Orchestrator(self.cfg)
        orch.allowed_hosts = [HOST]
        _install_silent_model(orch)
        self.orch = orch
        run = run or RunContext.create(allowed_hosts=[HOST], config=self.cfg)
        self.runs[_roles(name)[-1].principal_id()] = run
        try:
            return await orch.investigate_engagement(
                BASE_URL, _roles(name), max_nodes=2, step_budget=2,
                max_chain_rounds=1, discovery_max_probes=10, run_context=run)
        finally:
            await run.aclose()

    async def test_sequential_engagement_sees_only_its_own_roles(self):
        await self._engage("alice")
        await self._engage("bob")
        self.assertEqual(self.seen["alice"], [["alice"]])
        self.assertEqual(self.seen["bob"], [["bob"]],
                         "the earlier engagement's role leaked into the later one")
        self.assertEqual(_names(), [])
        self.assertFalse(identity_headers.has_identities(HOST))

    async def test_registrations_released_when_engagement_raises(self):
        async def boom(record):
            raise RuntimeError("synthetic worklist failure")
        self.hooks["alice"] = boom
        with self.assertRaises(RuntimeError):
            await self._engage("alice")
        self.assertEqual(self.seen["alice"], [["alice"]])
        self.assertEqual(_names(), [])

    async def test_registrations_released_when_engagement_cancelled(self):
        entered = asyncio.Event()

        async def hang(record):
            entered.set()
            await asyncio.Event().wait()
        self.hooks["alice"] = hang
        task = asyncio.create_task(self._engage("alice"))
        await asyncio.wait_for(entered.wait(), 30)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertEqual(self.seen["alice"], [["alice"]])
        self.assertEqual(_names(), [])

    async def test_overlapping_engagements_keep_their_own_live_registrations(self):
        bob_registered, alice_done = asyncio.Event(), asyncio.Event()

        async def alice_hook(record):
            await bob_registered.wait()
            record()

        async def bob_hook(record):
            bob_registered.set()
            await alice_done.wait()
            record()   # alice's engagement has ended and released its lease
        self.hooks.update(alice=alice_hook, bob=bob_hook)

        async def alice_then_signal():
            try:
                return await self._engage("alice")
            finally:
                alice_done.set()
        await asyncio.wait_for(asyncio.gather(alice_then_signal(), self._engage("bob")), 60)
        self.assertEqual(self.seen["alice"], [["alice"], ["alice"]])
        self.assertEqual(self.seen["bob"], [["bob"], ["bob"]],
                         "alice's release removed bob's live registration, or they saw each other")
        self.assertEqual(_names(), [])

    async def test_single_engagement_and_operator_identities_unchanged(self):
        """Control: the engagement's role is visible inside it; operator-fed
        identities (registered outside any engagement) stay visible throughout and
        survive it, and one the engagement shadows by name is restored after."""
        identity_headers.set_identity(HOST, "carol", {"Authorization": "Bearer synthetic-op-carol"}, "user")
        identity_headers.set_identity(HOST, "alice", {"Authorization": "Bearer synthetic-op-alice"}, "admin")

        async def check_shadow(record):
            lease = identity_headers.lease_of(self.runs["alice"])
            alice = [i for i in identity_headers.identities_for_host(HOST, lease=lease)
                     if i["name"] == "alice"]
            self.assertEqual(alice[0]["role"], "user")
        self.hooks["alice"] = check_shadow
        result = await self._engage("alice")
        self.assertIn("assessment", result)
        self.assertEqual(self.seen["alice"], [["alice", "carol"]])
        self.assertEqual(_names(), ["alice", "carol"])
        alice = [i for i in identity_headers.identities_for_host(HOST) if i["name"] == "alice"]
        self.assertEqual(alice[0]["role"], "admin")

    async def test_analysis_on_the_engagement_run_arms_cross_identity_other_runs_do_not(self):
        """The lease is passed explicitly: the confirm path inside the engagement
        routes a finding through the registry with the engagement's run, whose lease
        shows the roles the engagement registered, so cross-identity is auto-armed.
        Negative controls: a different run (no lease) sees no identity and arms
        nothing; the engagement's run after the engagement ended carries no lease."""
        finding = Finding(vulnerability_class="IDOR", confidence=0.9, severity="high",
                          summary="another user's note", evidence="id in path",
                          suggested_test="replay as another identity", basis="derived")
        exchange = HttpExchange(url=f"{BASE_URL}api/notes/2", method="GET",
                                request_headers={}, request_body="", response_status=200,
                                response_headers={}, response_body="{}")
        armed: dict = {}

        def names(run) -> list:
            return [v.name for v in self.orch.validator_registry.for_finding(
                finding, exchange, run_context=run)]

        async def probe(record):
            self.orch.validator_registry.active_enabled = True
            other = RunContext.create(allowed_hosts=[HOST], config=self.cfg)
            armed["engagement_run"] = names(self.runs["alice"])
            armed["other_run"] = names(other)
            armed["other_run_identities"] = _names(other)
            await other.aclose()
        self.hooks["alice"] = probe
        await self._engage("alice")
        self.assertIn("cross_identity", armed["engagement_run"])
        self.assertNotIn("cross_identity", armed["other_run"])
        self.assertEqual(armed["other_run_identities"], [])
        self.assertIsNone(identity_headers.lease_of(self.runs["alice"]))
        self.assertNotIn("cross_identity", names(self.runs["alice"]))

    async def test_nested_engagement_on_a_borrowed_run_still_sees_the_outer_roles(self):
        """An engagement reusing a run an outer engagement leased sees the outer roles
        and its own; when it ends, the run carries the outer lease again."""
        outer = identity_headers.Lease(None)
        identity_headers.set_identity(HOST, "outer", {"Authorization": "Bearer synthetic-o"},
                                      lease=outer)
        run = RunContext.create(allowed_hosts=[HOST], config=self.cfg)
        run.identity_lease = outer
        await self._engage("alice", run=run)
        self.assertEqual(self.seen["alice"], [["alice", "outer"]])
        self.assertIs(identity_headers.lease_of(run), outer)
        self.assertEqual(_names(run), ["outer"])
        self.assertEqual(_names(), [], "a leased identity leaked to an unleased reader")


if __name__ == "__main__":
    unittest.main()
