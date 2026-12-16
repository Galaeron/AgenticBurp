"""Item 4 (G part 8, slice A): a ledger row names the analysis that emitted it.

`store._CURRENT_ENGAGEMENT` / `_CURRENT_CAPTURED_PRINCIPAL` are gone. analyze()
builds one frozen `evidence_ledger.LedgerAttribution(engagement_id, principal)`
and passes it down: to the agents (HYPOTHESIS rows), to validation (each case is
registered with it on the run before its validators send, so the transport's
PLANNED_ACTION/EXECUTION rows find it by case ref) and to VALIDATION_DECISION.

Two analyze() calls run concurrently on ONE RunContext with different captured
credentials; every row of each analysis' finding carries that analysis' own
principal. Control: with the case registration dropped the transport rows fall
back to "" while the agent rows keep theirs, so the lookup is what attributes them.
"""
from __future__ import annotations

import asyncio
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

import httpx

from harness import cache, store
from harness.models import HttpExchange
from harness.ollama_client import OllamaResult
from harness.run_context import RunContext
from harness.test_evidence_ledger_wiring import _EchoValidator, _NoopRegistry, _mock_transport
from harness.test_run_summary_ledger import _build, _InertStubOllama

_HOST = "run-summary.test"
_TRANSPORT_ROWS = {"planned_action", "execution"}


class _IdorProvider(_InertStubOllama):
    """Every agent call reports one idor finding named after the path it was shown."""

    async def chat_json_metered(self, model, system_prompt, user_prompt, temperature=0.1, seed=None):
        if "coordinator in a security-testing harness" in system_prompt:
            return await super().chat_json_metered(model, system_prompt, user_prompt, temperature)
        marker = "alpha" if "/alpha" in user_prompt else "beta"
        return OllamaResult({"findings": [{
            "vulnerability_class": "idor", "severity": "medium", "confidence": 0.6,
            "summary": f"record readable cross-user {marker}", "evidence": f"id in path {marker}",
            "suggested_test": "swap the id", "basis": "derived"}], "components": []}, 5, 5)


class _DroppedRegistration(dict):
    """The control: _validate_findings' registration of a case never lands."""

    def __setitem__(self, key, value):
        pass


class LedgerAttributionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self._tmp = tempfile.mkdtemp(prefix="ledger_attribution_")
        self._orig_db, self._orig_cache = store._DB_PATH, cache._cache
        store._DB_PATH = Path(self._tmp) / "state.db"
        cache.init_cache(db_path=str(Path(self._tmp) / "cache.db"))

    def tearDown(self):
        store.drain_deferred_writes()
        store._DB_PATH, cache._cache = self._orig_db, self._orig_cache
        shutil.rmtree(self._tmp, ignore_errors=True)

    async def _analyze_both(self, *, drop_registration: bool = False) -> dict:
        orch = _build(_IdorProvider())
        run = RunContext.create(allowed_hosts=[_HOST], config={})
        if drop_registration:
            run.case_attribution = _DroppedRegistration()
        run._default_client = httpx.AsyncClient(transport=_mock_transport(b"other-users-data"))
        orch.validator_registry = _NoopRegistry(_EchoValidator(run))
        exchanges = {marker: HttpExchange(
            url=f"http://{_HOST}/{marker}/1", method="GET",
            request_headers={"Cookie": f"session={marker}-secret"},
            response_status=200, response_body="ok") for marker in ("alpha", "beta")}
        try:
            responses = await asyncio.gather(*(
                orch.analyze(exchange, force_agents=["idor"], bypass_cache=True,
                             engagement_id="eng-A", run_context=run)
                for exchange in exchanges.values()))
        finally:
            await run.aclose()
        store.drain_deferred_writes()
        return dict(zip(exchanges, responses))

    def _rows(self) -> list[tuple]:
        conn = sqlite3.connect(store._DB_PATH)
        try:
            return conn.execute("SELECT finding_ref, event_type, engagement_id, captured_principal_id "
                                "FROM ledger_events").fetchall()
        finally:
            conn.close()

    def _rows_by_analysis(self, responses: dict) -> dict:
        refs = {marker: {f.finding_id for r in response.agent_reports for f in r.findings}
                for marker, response in responses.items()}
        out: dict = {marker: [] for marker in responses}
        for ref, kind, engagement, principal in self._rows():
            for marker, owned in refs.items():
                if ref in owned:
                    out[marker].append((kind, engagement, principal))
        return out

    async def test_concurrent_analyses_on_one_run_each_attribute_their_own_principal(self):
        responses = await self._analyze_both()
        principals = {marker: r.captured_principal_id for marker, r in responses.items()}
        self.assertEqual(len(set(principals.values())), 2, principals)
        self.assertNotIn("", principals.values())
        partition = store._engagement_partition("eng-A")
        rows = self._rows_by_analysis(responses)
        for marker, owned in rows.items():
            kinds = {kind for kind, _, _ in owned}
            for kind in ("hypothesis", "validation_decision", *_TRANSPORT_ROWS):
                self.assertIn(kind, kinds, f"{marker}: no {kind} row")
            self.assertEqual({(e, p) for _, e, p in owned}, {(partition, principals[marker])},
                             f"{marker}: rows of another owner: {owned}")

    async def test_control_dropped_case_registration_leaves_transport_rows_unowned(self):
        responses = await self._analyze_both(drop_registration=True)
        rows = self._rows_by_analysis(responses)
        for marker, owned in rows.items():
            principal = responses[marker].captured_principal_id
            transport = {p for kind, _, p in owned if kind in _TRANSPORT_ROWS}
            hypotheses = {p for kind, _, p in owned if kind == "hypothesis"}
            self.assertEqual(transport, {""}, f"{marker}: {owned}")
            self.assertEqual(hypotheses, {principal})

    def test_control_a_write_outside_an_analysis_is_unowned(self):
        from harness import evidence_ledger
        evidence_ledger.emit(evidence_ledger.EventType.OBSERVATION, "f-outside", "no analysis")
        self.assertEqual([r[2:] for r in self._rows() if r[0] == "f-outside"], [("", "")])


if __name__ == "__main__":
    unittest.main()
