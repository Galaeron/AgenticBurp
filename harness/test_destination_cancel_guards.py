"""Never-allowed destinations, the model endpoint guard, and the named cancel cause.

1. A run's send is refused before any socket opens when its destination is, or
   carries, a refused range: IP literals (once connected as written) and names
   alike; NAT64, carrier-grade NAT, v4-mapped and v4-compatible forms, 6to4 and
   Teredo. Controls: a loopback literal and a loopback name still reach an owned
   server on 127.0.0.1, and private and public answers are still pinned.
2. A model base_url that is or resolves to a link-local or metadata address is
   refused at run start (409 at the API, nothing reaches the model server) and on
   the client's model call. Control: localhost Ollama is admitted.
3. `CancelToken.cancel(reason=...)` records the first named cause; it reaches the
   run's events, the cancelled job's result and its manifest. Controls: a finished
   job records no cause, and a bare cancel() still cancels ("unspecified").
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from harness import events, model_egress
from harness import test_job_status_passive as _durable
from harness.address_ranges import metadata_reason, special_purpose_reason
from harness.config_model import refresh_settings
from harness.ollama_client import ModelEndpointRefusedError, OllamaClient
from harness.run_context import AddressPins, CancelToken, DestinationBlocked, RunContext
from harness.test_destination_policy_callers import _DestinationFixture, _Resolver
from harness.testing_fixtures.polling import wait_until
from harness.testing_fixtures.fake_store import module_temp_store

REFUSED = ("169.254.169.254", "100.64.0.1", "100.100.100.200", "fd00:ec2::254",
           "64:ff9b::a9fe:a9fe", "64:ff9b:1:a9fe:a9:fe00::", "::ffff:169.254.169.254",
           "::ffff:100.64.0.1", "::a9fe:a9fe", "2002:a9fe:a9fe::1",
           "2001:0:4136:e378:8000:63bf:5601:5601")     # Teredo client 169.254.169.254
ALLOWED = ("127.0.0.1", "::1", "::ffff:127.0.0.1", "10.0.0.5", "192.168.1.20",
           "172.16.0.9", "8.8.8.8", "2002:808:808::1")


setUpModule, tearDownModule = module_temp_store()   # a wipe opens the exchange cache


class AddressRuleTests(unittest.TestCase):
    def test_refused_ranges_and_their_ipv6_spellings(self):
        for ip in REFUSED:
            with self.subTest(ip=ip):
                self.assertTrue(special_purpose_reason(ip))
                with self.assertRaises(DestinationBlocked):     # through a name
                    asyncio.run(AddressPins(lambda h, ip=ip: ip).address_for("meta.test"))
                with self.assertRaises(DestinationBlocked):     # as an IP literal
                    asyncio.run(AddressPins().address_for(ip))

    def test_control_lab_and_public_addresses_still_pass(self):
        for ip in ALLOWED:
            with self.subTest(ip=ip):
                self.assertEqual(special_purpose_reason(ip), "")
                self.assertEqual(asyncio.run(AddressPins(lambda h, ip=ip: ip).address_for("lab.test")), ip)
                self.assertEqual(asyncio.run(AddressPins().address_for(ip)), ip)


class TargetSendTests(_DestinationFixture, unittest.TestCase):
    def test_metadata_literal_is_blocked_before_any_connect(self):
        for host in ("169.254.169.254", "[64:ff9b::a9fe:a9fe]", "[::ffff:a9fe:a9fe]", "100.100.100.200"):
            with self.subTest(host=host):
                literal = host.strip("[]")
                outs = self._sends([f"http://{host}/latest/meta-data/"], hosts=[literal],
                                   resolver=_Resolver({}), timeout=1.0)
                self.assertEqual(outs[0].outcome, "blocked", outs)
                self.assertFalse(outs[0].executed)
                self.assertIn("special-purpose", outs[0].error)

    def test_name_answering_nat64_or_cgnat_is_blocked(self):
        for ip in ("64:ff9b::a9fe:a9fe", "100.64.3.4", "2002:a9fe:a9fe::1"):
            with self.subTest(ip=ip):
                outs = self._sends(["http://meta.test/latest"], hosts=["meta.test"],
                                   resolver=_Resolver({"meta.test": [ip]}), timeout=1.0)
                self.assertEqual(outs[0].outcome, "blocked", outs)

    def test_control_loopback_literal_and_name_still_reach_the_lab(self):
        server = self._server("127.0.0.1")
        outs = self._sends([f"http://127.0.0.1:{server.port}/a", f"http://lab.test:{server.port}/b"],
                           hosts=["127.0.0.1", "lab.test"],
                           resolver=_Resolver({"lab.test": ["127.0.0.1"]}))
        self.assertEqual([o.outcome for o in outs], ["ok", "ok"], outs)
        self.assertEqual([path for path, _ in server.requests], ["/a", "/b"])


class ModelEndpointTests(unittest.TestCase):
    def test_run_start_refuses_a_base_url_resolving_to_metadata(self):
        for url, answer in (("http://169.254.169.254:11434", None), ("http://[fd00:ec2::254]/", None),
                            ("http://ollama.test:11434", "169.254.169.254"),
                            ("http://ollama.test:11434", "100.100.100.200")):
            with self.subTest(url=url, answer=answer):
                cfg = {"ollama": {"base_url": url}}
                with self.assertRaises(ModelEndpointRefusedError) as caught:
                    model_egress.refuse_cloud_models(cfg, resolver=lambda h, a=answer: [a])
                self.assertIn("ollama.base_url", str(caught.exception))
                self.assertIn("metadata", str(caught.exception) + metadata_reason(answer or "169.254.169.254"))

    def test_control_localhost_and_lan_ollama_are_admitted(self):
        for url, answer in (("http://localhost:11434", None), ("http://127.0.0.1:11434", None),
                            ("http://gpu.test:11434", "192.168.1.30")):
            with self.subTest(url=url):
                state = model_egress.refuse_cloud_models(
                    {"ollama": {"base_url": url, "own_hosts": ["gpu.test"]}},
                    resolver=lambda h, a=answer: [a or "127.0.0.1"])
                self.assertFalse(state["refused"])

    def test_localhost_model_server_is_never_looked_up(self):
        """A passive analysis makes no DNS lookup for a local model server; any other
        name still goes to the resolver (control)."""
        def no_dns(host):
            raise AssertionError(f"looked up {host}")
        for url in ("http://localhost:11434", "http://LOCALHOST.:11434", "http://ollama.localhost:11434"):
            with self.subTest(url=url):
                state = model_egress.refuse_cloud_models({"ollama": {"base_url": url}}, resolver=no_dns)
                self.assertFalse(state["refused"])
        with self.assertRaises(AssertionError):
            model_egress.refuse_cloud_models({"ollama": {"base_url": "http://ollama.test:11434"}},
                                             resolver=no_dns)

    def test_remote_provider_base_url_is_checked(self):
        cfg = {"coordinator": {"provider": "openai", "base_url": "http://meta.test/v1"}}
        with self.assertRaises(ModelEndpointRefusedError) as caught:
            model_egress.refuse_cloud_models(
                cfg, resolver=lambda h: ["169.254.169.254"] if h == "meta.test" else ["127.0.0.1"])
        self.assertIn("coordinator.base_url", str(caught.exception))
        from harness.llm_provider import ProviderConfigError, build_provider
        with patch.dict(os.environ, {"OPENAI_API_KEY": "test-key"}):
            with self.assertRaises(ProviderConfigError):
                build_provider({"provider": "openai", "base_url": "http://169.254.169.254/v1"},
                               ollama_client=OllamaClient("http://localhost:11434"))
            build_provider({"provider": "openai", "base_url": "http://127.0.0.1:8000/v1"},
                           ollama_client=OllamaClient("http://localhost:11434"))   # control

    def test_client_with_a_metadata_base_url_sends_nothing(self):
        client = OllamaClient("http://169.254.169.254:11434")
        with patch("httpx.AsyncClient.post", side_effect=AssertionError("sent")) as post:
            with self.assertRaises(ModelEndpointRefusedError):
                asyncio.run(client._chat("qwen3:8b", "s", "u"))
        post.assert_not_called()
        self.assertEqual(OllamaClient("http://localhost:11434").endpoint_refusal, "")   # control


class ModelEndpointServerTests(unittest.TestCase):
    """The API refuses the run (409 with the reason) before a job exists."""

    def setUp(self):
        from harness import test_model_egress
        self.fixture = test_model_egress.ServerRefusalTests("test_control_local_slots_are_admitted")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    @contextlib.contextmanager
    def _base_url(self, url):
        orch = self.fixture.server.orchestrator
        try:
            with patch.dict(orch.config["ollama"], {"base_url": url}):
                refresh_settings(orch)
                yield
        finally:
            refresh_settings(orch)

    def _investigate(self):
        self.fixture._arm_active()
        run = AsyncMock(return_value={"summary": {}})
        with patch.object(self.fixture.server.orchestrator, "investigate_engagement", run):
            resp = self.fixture.client.post("/engagement/shop.test/investigate",
                                            json={"base_url": "http://shop.test:5002", "roles": []})
        return resp, run

    def test_metadata_base_url_is_409_before_a_job_exists(self):
        with self._base_url("http://169.254.169.254:11434"):
            resp, run = self._investigate()
        self.assertEqual(resp.status_code, 409, resp.text)
        self.assertIn("metadata", resp.json()["detail"])
        run.assert_not_called()
        self.assertEqual(self.fixture.fake.paths, [])

    def test_control_localhost_base_url_is_admitted(self):
        with self._base_url("http://localhost:11434"):
            resp, run = self._investigate()
        self.assertEqual(resp.status_code, 200, resp.text)


class CancelTokenTests(unittest.TestCase):
    def test_first_cause_holds_and_reaches_the_run_events(self):
        seen = []
        remove = events.tap(seen.append)
        self.addCleanup(remove)
        ctx = RunContext.create(run_id="cancel-cause", allowed_hosts=["app.test"])
        ctx.cancel.cancel(reason="deadline")
        ctx.cancel.cancel(reason="operator_cancel")
        self.assertTrue(ctx.cancel.cancelled)
        self.assertEqual(ctx.cancel.reason, "deadline")
        report = ctx.health_report()
        self.assertEqual(report["cancel"]["reason"], "deadline")
        self.assertEqual([(e["kind"], e["reason"]) for e in report["events"]],
                         [("run.cancelled", "deadline")])
        mine = [e for e in seen if e.kind == "run.cancelled" and e.run_id == "cancel-cause"]
        self.assertEqual([e.payload["reason"] for e in mine], ["deadline"])
        asyncio.run(ctx.aclose())

    def test_control_bare_cancel_still_cancels_and_an_uncancelled_run_has_no_cause(self):
        token = CancelToken()
        self.assertEqual(token.state(), {"cancelled": False, "reason": None, "at": None})
        token.cancel()
        self.assertTrue(token.cancelled)
        self.assertEqual(token.reason, "unspecified")
        ctx = RunContext.create(allowed_hosts=["app.test"])
        self.assertEqual(ctx.health_report()["events"], [])
        ctx.cancel.cancel(reason="e_stop")

        async def go():
            return await ctx.target_transport().send("GET", "http://app.test/a", capability="t")
        out = asyncio.run(go())
        self.assertEqual(out.outcome, "cancelled")
        asyncio.run(ctx.aclose())


class CancelledJobCauseTests(_durable.DurableJobCallerTests, unittest.TestCase):
    def _hold(self):
        async def stub(*args, **kwargs):
            self.calls += 1
            self.run = kwargs["run_context"]
            await asyncio.Event().wait()
        self.server.orchestrator.investigate_engagement = stub

    def _manifest(self, job):
        return json.loads(Path(job["manifest_path"]).read_text())

    def test_operator_cancel_names_its_cause_in_result_and_manifest(self):
        self._hold()
        job_id = self.start()
        wait_until(lambda: self.calls)
        reply = self.client.post(f"/engagement/captured.example/investigate/{job_id}/cancel")
        self.assertEqual(reply.status_code, 200, reply.text)
        job = self.poll(job_id, "cancelled")
        self.assertEqual(job["result"]["cancel_reason"], "operator_cancel")
        self.assertEqual(self._manifest(job)["cancel"]["reason"], "operator_cancel")
        self.assertEqual([e["reason"] for e in self.run.health.events() if e["kind"] == "run.cancelled"],
                         ["operator_cancel"])

    def test_a_task_cancelled_without_an_operator_cancel_is_a_shutdown(self):
        self._hold()
        job_id = self.start()
        wait_until(lambda: self.calls)
        task = self.server._INVESTIGATE_JOBS[job_id]["task"]
        task.get_loop().call_soon_threadsafe(task.cancel)
        job = self.poll(job_id, "cancelled")
        self.assertEqual(job["result"]["cancel_reason"], "shutdown")
        self.assertEqual(self._manifest(job)["cancel"]["reason"], "shutdown")

    def test_a_failed_job_records_error_as_the_cause(self):
        async def boom(*args, **kwargs):
            self.calls += 1
            raise RuntimeError("engagement failed")
        self.server.orchestrator.investigate_engagement = boom
        job = self.poll(self.start(), "error")
        self.assertEqual(self._manifest(job)["cancel"]["reason"], "error")

    def test_control_a_finished_job_records_no_cause(self):
        job = self.poll(self.start(), "done")
        self.assertEqual(self._manifest(job)["cancel"], {"cancelled": False, "reason": None, "at": None})


if __name__ == "__main__":
    unittest.main()
