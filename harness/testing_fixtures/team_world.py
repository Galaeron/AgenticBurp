"""Two clients on one harness: an app with team.enabled, an account for each, and the same
kinds of stored data for a host of each client. Text of a host carries its marker, so an
answer that shows one client the other's data is found by a plain text search.
"""
from __future__ import annotations

import json
import time
from datetime import date, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

ACME, BETA, NOBODY = "app.acme.example", "app.beta.example", "app.nobody.example"
MARK = {ACME: "MARK-ACME", BETA: "MARK-BETA", NOBODY: "MARK-NOBODY"}
SOON = (date.today() + timedelta(days=30)).isoformat()


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


class TeamWorld:
    """`self.server`, `self.client`, `self.owner` (headers of the operator's token),
    `self.reader`, `self.tester`, `self.beta` (headers of three accounts) and `self.ids[host]`."""

    def build_world(self: Any, *, enabled: bool = True) -> None:
        from harness import run_manifest, team_accounts
        from harness.test_pairing_contract import PairingCallerTests
        from harness.testing_fixtures.fake_run import stub_marker_start_check
        from harness.testing_fixtures.server_app import set_section
        self.fixture = PairingCallerTests("test_health_is_liveness_and_pairing_requires_credential")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.server = self.fixture.server
        orch = self.server.orchestrator
        orch.allowed_hosts = [ACME, BETA]
        orch.config = self.server.config
        orch.validator_registry = SimpleNamespace(active_enabled=True)
        orch.agent_manager.agents = {}
        self.output = Path(self.fixture.tmp.name) / "runs"
        self.output.mkdir()
        set_section(self.server, "runs", {"output_dir": str(self.output)})
        set_section(self.server, "team", {"enabled": enabled})
        self.client = self.fixture.client
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        stub_marker_start_check(self)
        for guarded in (patch("harness.run_context.TargetTransport.execute",
                              side_effect=AssertionError("no target I/O")),
                        patch.object(run_manifest, "_git_state", return_value=(None, None))):
            guarded.start()
            self.addCleanup(guarded.stop)
        self.owner = dict(self.fixture.auth)
        team_accounts.assign(ACME, "acme-2027")
        team_accounts.assign(BETA, "beta-2027")
        self.reader = bearer(team_accounts.add("alice", "reader", ["acme-2027"], SOON)[1])
        self.tester = bearer(team_accounts.add("tom", "tester", ["acme-2027"], SOON)[1])
        self.beta = bearer(team_accounts.add("bob", "reader", ["beta-2027"], SOON)[1])
        self.ids = {host: self._stored(host) for host in (ACME, BETA, NOBODY)}

    def _stored(self: Any, host: str) -> dict[str, str]:
        """One finding, engagement, merge, suppression, session, observation, plan, ledger
        event, past run, stored job and analysis job of `host`."""
        from harness import store
        from harness.identity import Identity, IdentityRole, Session
        from harness.models import Finding, HttpExchange, TestPlan
        mark, short = MARK[host], host.split(".")[1]
        exchange = HttpExchange(url=f"https://{host}/app/{short}", method="GET", response_status=200,
                                response_body=f"<p>{mark}</p>")
        kept = [Finding(vulnerability_class="information_disclosure", severity="low", confidence=0.6,
                        summary=f"{mark} {word}", evidence="ordinary", suggested_test="Review", basis="derived",
                        parameter_name=word) for word in ("shown", "dismissed")]
        store.persist_findings(exchange, "synthetic", kept, run_id=f"run-{short}")
        rows = {r["summary"].split()[-1]: r for r in store.all_host_findings(exchange.url)}
        store.suppress_finding(rows["dismissed"]["fingerprint"], f"{mark} reason")
        store.save_engagement(host, {"host": host, "note": mark})
        store.record_issue_merge(host, f"{mark}-a", f"{mark}-b")
        person = Identity(name=mark, role=IdentityRole.USER, notes="")
        store.save_identity(person)
        store.save_session(Session(identity_id=person.id, host=host, exchange_hash="0" * 64, label=mark))
        seen = store.record_observation(exchange)
        plan = store.persist_test_plans(exchange, [TestPlan(
            id=f"plan-{short}", capability="burp.active_scan", finding_class="xss", source_exchange_url=exchange.url,
            source_exchange_hash=str(rows["shown"]["fingerprint"]), mutation={"note": mark})])[0]
        ref = rows["shown"]["finding_id"] or rows["shown"]["fingerprint"]
        picture = store.put_evidence_blob(b"\x89PNG\r\n\x1a\n" + mark.encode())
        store.persist_ledger_event({
            "event_id": f"event-{short}", "event_type": "observation", "finding_ref": ref, "case_ref": "",
            "summary": mark, "data": {"response_blob": picture}, "provenance": {}, "created_at": time.time()})
        (self.output / f"past-{short}.json").write_text(json.dumps({
            "schema_version": 1, "run_id": f"past-{short}", "target_identifier": host, "config": {"note": mark},
            "started_at": 1000.0, "finished_at": 1090.0, "completion_status": "done", "stop_reason": mark}), "utf-8")
        (self.output / f"past-{short}.handoff.json").write_text(json.dumps({
            "run_id": f"past-{short}", "base_url": f"https://{host}/", "host": host, "note": mark}), "utf-8")
        job = {"job_id": f"job{short}", "host": host, "base_url": f"https://{host}/", "status": "running",
               "started_at": time.time(), "attempt_run_ids": [f"run-{short}"]}
        jobs = self.server._job_store()
        jobs.create(job)
        jobs.update({**job, "status": "done", "finished_at": time.time(), "result": {"note": mark}})
        self.server._ANALYSIS_JOBS[f"analysis-{short}"] = {
            "job_id": f"analysis-{short}", "host": host, "url": f"{exchange.url}?{mark}", "status": "done", "task": None,
            "started_at": time.time(), "finished_at": time.time(), "error": None, "error_status": None,
            "result": None}
        return {"finding_ref": ref, "picture": picture, "fingerprint": rows["shown"]["fingerprint"],
                "dismissed": rows["dismissed"]["fingerprint"], "observation_id": seen["observation_id"],
                "plan_id": plan.id, "job_id": f"job{short}",
                "past_id": f"past-{short}", "analysis_id": f"analysis-{short}"}

