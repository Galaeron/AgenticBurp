"""One run through the server's HTTP routes to a finished report.

create_app() builds the server over a temporary store, cache and output folder; the
target is the loopback notes fixture of test_pipeline_gate (it advertises its own
surface, so discovery is real), and the model is silent. Everything goes through
HTTP (TestClient): POST /engagement/{host}/investigate starts the job, its status
route is polled to `done`, the result route returns the stored result, and
GET /report and GET /engagement/{host}/writeups read the report.

Checks: the passive defaults refuse the run before the fixture sees one request;
an armed run on the vulnerable fixture confirms the IDOR on GET /api/notes/{id}
with its proof fields, and the report names it; reading the job and the report
sends nothing; nothing is written under harness/run-output. Negative control: the
patched fixture (ownership enforced) gives the same route and no confirmed finding.

Only loopback traffic: the model is a silent stub, ffuf is off, and any request
outside 127.0.0.1 fails the test.
"""
from __future__ import annotations

import base64
import json
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from harness import cache, evidence_ledger, global_throttle, run_manifest
from harness.test_pipeline_gate import ALLOWED, ROLES, _install_silent_model
from harness.testing_fixtures.discovery_pipeline import DiscoveryPipelineFixture
from harness.testing_fixtures.fake_store import temp_store
from harness.testing_fixtures.server_app import auth_client, make_app, server_of, set_section

HARNESS = Path(__file__).resolve().parent
RUN_OUTPUT = HARNESS / "run-output"
POLL_SECONDS = 50.0
OBJECT_ROUTE = "/api/notes/{id}"


def _tree(folder: Path) -> set[str]:
    """Every file path under `folder` (empty when it does not exist)."""
    if not folder.is_dir():
        return set()
    return {str(p.relative_to(folder)) for p in folder.rglob("*") if p.is_file()}


def _config(*, active: bool) -> dict:
    """Overrides merged over config.yaml. active=False keeps validators.active_enabled
    at config.yaml's default; the rest only turns off what would leave loopback."""
    cfg: dict = {
        "coordinator": {"cloud_primary": False},
        "critique": {"enabled": False},
        "iterative_agent": {"enabled": True},
        "engagement": {"auto_escalate": False, "feature_crawl": False},
        "server": {"allowed_hosts": list(ALLOWED)},
    }
    for key in ("autonomous_discovery", "github_advisories", "kev_check", "package_registry_checks"):
        cfg[key] = {"enabled": False}
    if active:
        cfg["validators"] = {"active_enabled": True, "allow_mutating_replay": True}
    return cfg


def _role_dicts() -> list[dict]:
    """The gate's principals as the investigate route takes them."""
    return [{"role": r.role, "headers": dict(r.headers), **({"name": r.name} if r.name else {})}
            for r in ROLES]


def _owners(fx: DiscoveryPipelineFixture) -> list[dict]:
    """The operator's declaration of who owns each note (authz.owners entries)."""
    return [{"path": f"/api/notes/{nid}", "owner": note["owner"]} for nid, note in fx.notes.items()]


class _ServerRun:
    """The server app of one test, over a temporary store, cache and output folder,
    with the silent model installed and ffuf off."""

    def __init__(self, test: unittest.TestCase, *, active: bool):
        self.test = test
        temp_store(test)
        tmp = tempfile.mkdtemp(prefix="server_run_e2e_")
        test.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        self.output_dir = Path(tmp) / "run-output"
        orig_cache = cache._cache
        cache.init_cache(db_path=os.path.join(tmp, "cache.db"))
        test.addCleanup(setattr, cache, "_cache", orig_cache)
        # A loopback sweep is not paced to a live-target rate (as in the gate).
        stats = global_throttle.throttle.stats()
        prev = (stats["rate_per_second"] if stats["enabled"] else 0.0,
                stats["burst"] if stats["enabled"] else None)
        global_throttle.configure(0)
        test.addCleanup(global_throttle.configure, *prev)
        failures = evidence_ledger._PERSISTENCE_FAILURES
        evidence_ledger._PERSISTENCE_FAILURES = 0
        test.addCleanup(lambda: setattr(evidence_ledger, "_PERSISTENCE_FAILURES",
                                        failures + evidence_ledger._PERSISTENCE_FAILURES))
        for patcher in (
                patch("harness.ffuf_runner.ffuf_available", return_value=(False, "ffuf off in this test")),
                patch.object(run_manifest, "_git_state", return_value=(None, None))):
            patcher.start()
            test.addCleanup(patcher.stop)

        self.app = make_app(_config(active=active))
        self.srv = server_of(self.app)
        set_section(self.srv, "runs", {"output_dir": str(self.output_dir)})
        orch = self.srv.orchestrator
        orch.allowed_hosts = list(ALLOWED)
        _install_silent_model(orch)
        orch.run_active_probe = AsyncMock(return_value={
            "iterative_result": {"stop_reason": "gave_up", "findings": []}, "integration": {}})
        self.client = auth_client(self.app)
        self.client.__enter__()
        test.addCleanup(self.client.__exit__, None, None, None)

    def start(self, fx: DiscoveryPipelineFixture):
        return self.client.post("/engagement/127.0.0.1/investigate", json={
            "base_url": fx.base, "roles": _role_dicts(), "owners": _owners(fx),
            "max_nodes": 8, "step_budget": 4, "max_chain_rounds": 0,
            "discovery_max_probes": 80})

    def poll(self, job_id: str) -> dict:
        deadline = time.monotonic() + POLL_SECONDS
        while True:
            reply = self.client.get(f"/engagement/127.0.0.1/investigate/{job_id}")
            self.test.assertEqual(reply.status_code, 200, reply.text)
            body = reply.json()
            if body["status"] not in ("running", "cancelling"):
                return body
            if time.monotonic() >= deadline:
                self.test.fail(f"job {job_id} did not finish in {POLL_SECONDS}s: {body['status']}")
            time.sleep(0.05)

    def stored_result(self, job_id: str) -> dict:
        """The job's stored result, read in chunks through the result route."""
        data, offset = b"", 0
        while offset is not None:
            reply = self.client.get(f"/engagement/127.0.0.1/investigate/{job_id}/result",
                                    params={"offset": offset})
            self.test.assertEqual(reply.status_code, 200, reply.text)
            chunk = reply.json()
            data += base64.b64decode(chunk["data"])
            offset = chunk["next_offset"]
        return json.loads(data)


class ServerRunEndToEndTest(unittest.TestCase):

    def setUp(self):
        self.run_output_before = _tree(RUN_OUTPUT)
        # Only loopback leaves this process: a request anywhere else fails the test.
        import httpx
        real_async = httpx.AsyncHTTPTransport.handle_async_request
        real_sync = httpx.HTTPTransport.handle_request

        def _loopback_only(request):
            host = request.url.host
            if host not in ("127.0.0.1", "localhost", "testserver"):
                raise AssertionError(f"request outside loopback: {request.url}")

        async def guarded_async(transport, request):
            _loopback_only(request)
            return await real_async(transport, request)

        def guarded_sync(transport, request):
            _loopback_only(request)
            return real_sync(transport, request)
        for target, new in (("httpx.AsyncHTTPTransport.handle_async_request", guarded_async),
                            ("httpx.HTTPTransport.handle_request", guarded_sync)):
            patcher = patch(target, new=new)
            patcher.start()
            self.addCleanup(patcher.stop)

    def tearDown(self):
        self.assertEqual(_tree(RUN_OUTPUT) - self.run_output_before, set(),
                         "the test wrote under harness/run-output")

    def _fixture(self, mode: str) -> DiscoveryPipelineFixture:
        fx = DiscoveryPipelineFixture(mode)
        self.addCleanup(fx.close)
        return fx

    def test_passive_defaults_refuse_the_run_before_any_target_request(self):
        run = _ServerRun(self, active=False)
        fx = self._fixture("vulnerable")
        self.assertFalse(run.srv.orchestrator.validator_registry.active_enabled,
                         "precondition: config.yaml keeps active operations off")
        reply = run.start(fx)
        self.assertEqual(reply.status_code, 403, reply.text)
        self.assertIn("active operations are disabled", reply.text)
        self.assertEqual(fx.received, [], "a refused run sent requests to the target")
        listed = run.client.get("/engagement/127.0.0.1/investigate")
        self.assertEqual(listed.status_code, 200, listed.text)
        self.assertEqual(listed.json()["jobs"], [], "a refused run left a job behind")
        self.assertEqual(_tree(run.output_dir), set(), "a refused run wrote a manifest")

    def test_armed_run_confirms_the_idor_and_the_report_names_it(self):
        run = _ServerRun(self, active=True)
        fx = self._fixture("vulnerable")
        reply = run.start(fx)
        self.assertEqual(reply.status_code, 200, reply.text)
        job_id = reply.json()["job_id"]
        job = run.poll(job_id)
        self.assertEqual(job["status"], "done", job.get("error"))
        result = job["result"]
        self.assertTrue(job["result_available"])

        # The stored result is the one the status route returned.
        stored = run.stored_result(job_id)
        self.assertEqual(stored.get("run_id"), job_id)
        self.assertEqual(stored.get("confirmed_issues"), result.get("confirmed_issues"))

        # The confirmed IDOR on the discovered object route, with its proof fields.
        nodes = [ep for ep in result.get("worklist", []) if OBJECT_ROUTE in (ep.get("path") or "")]
        self.assertTrue(nodes, f"discovery dropped {OBJECT_ROUTE}")
        confirmed = [f for ep in nodes for f in ep.get("findings", []) or [] if f.get("confirmed")]
        self.assertTrue(confirmed, f"no confirmed finding on {OBJECT_ROUTE}: {nodes}")
        finding = confirmed[0]
        self.assertIn("idor", (finding.get("vulnerability_class") or "").lower() + " "
                      + (finding.get("check_id") or "").lower())
        self.assertTrue(finding.get("case_id"), finding)
        self.assertTrue(finding.get("proof_id"), finding)
        self.assertGreaterEqual(result["confirmed_issues"], 1, result.get("finding_summary"))
        self.assertGreaterEqual(result["finding_summary"]["proof_bound_confirmed_cases"], 1)
        self.assertTrue(fx.requests_for("/api/notes/1"), "the run never read the object route")

        # The evidence route reconstructs the case from the durable store: what was
        # sent, what came back and why it was concluded.
        evidence = run.client.get(f"/findings/{finding['case_id']}/evidence")
        self.assertEqual(evidence.status_code, 200, evidence.text)
        recon = evidence.json()["reconstruction"]
        self.assertTrue(recon["complete"], recon)
        for field in ("what_sent", "what_came_back", "why_concluded"):
            self.assertTrue(recon[field], f"{field} is empty: {recon}")
        # The job's proof-bound count holds this case, bound to the same proof.
        refs = {(r.get("case_id"), r.get("proof_id")) for r in result["confirmed_issue_refs"]}
        self.assertIn((finding["case_id"], finding["proof_id"]), refs, result["confirmed_issue_refs"])

        # The report names the confirmed finding; reading it sends nothing.
        sent = len(fx.received)
        report = run.client.get("/report", params={"url": fx.base})
        self.assertEqual(report.status_code, 200, report.text)
        text = report.text
        self.assertIn("/api/notes/", text)
        self.assertRegex(text.lower(), r"idor|insecure direct object|object.level authori")
        writeups = run.client.get("/engagement/127.0.0.1/writeups")
        self.assertEqual(writeups.status_code, 200, writeups.text)
        self.assertFalse(writeups.json()["sends_traffic"])
        self.assertEqual(len(fx.received), sent, "reading the job or the report sent requests")

        # The manifest went to the test's own output folder.
        self.assertTrue(Path(job["manifest_path"]).is_relative_to(run.output_dir), job["manifest_path"])
        self.assertTrue(Path(job["manifest_path"]).is_file())

    def test_patched_fixture_gives_no_confirmed_finding(self):
        run = _ServerRun(self, active=True)
        fx = self._fixture("patched")
        reply = run.start(fx)
        self.assertEqual(reply.status_code, 200, reply.text)
        job = run.poll(reply.json()["job_id"])
        self.assertEqual(job["status"], "done", job.get("error"))
        result = job["result"]
        nodes = [ep for ep in result.get("worklist", []) if OBJECT_ROUTE in (ep.get("path") or "")]
        self.assertTrue(nodes, f"precondition: {OBJECT_ROUTE} is still discovered")
        self.assertTrue(fx.requests_for("/api/notes/1"), "precondition: the leg read the object route")
        confirmed = [f for ep in nodes for f in ep.get("findings", []) or [] if f.get("confirmed")]
        self.assertEqual(confirmed, [])
        self.assertEqual(result["confirmed_issues"], 0, result.get("finding_summary"))
        report = run.client.get("/report", params={"url": fx.base})
        self.assertEqual(report.status_code, 200, report.text)
        self.assertNotRegex(report.text.lower(), r"confirmed[^\n]*idor")


if __name__ == "__main__":
    unittest.main()
