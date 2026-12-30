"""Backup models (backup_models.py): asked for a named reason only, written down, shown in
the report, and never a way off this machine the operator did not allow."""
import asyncio
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from harness import backup_models, model_egress, report_generator, run_handoff, store
from harness.agents.base_agent import BaseAgent
from harness.circuit_breaker import CircuitOpenError, OllamaCircuitBreaker, reset_ollama_circuit_breaker
from harness.config_model import ConfigError, build_config
from harness.models import HttpExchange
from harness.ollama_client import OllamaClient, OllamaError, backend_options, staged
from harness.ollama_client_errors import (ModelCostLimitError, ModelServiceRefusedError, OllamaCloudModelRefusedError,
                                          OllamaPacerTimeoutError, OllamaTransientError)
from harness.testing_fixtures.fake_store import temp_store


class ModelServer:
    """An Ollama server whose models answer, are missing, over their limit, down or babble."""

    def __init__(self, test, **says):
        self.says, self.asked = says, []
        server = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                sent = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.path != "/api/chat":        # the window lookup
                    return self.reply(404, {})
                server.asked.append((sent["model"], sent["messages"]))
                says = server.says.get(sent["model"], 404)
                if isinstance(says, int):
                    return self.reply(says, {"error": "no"}, {"Retry-After": "90"} if says == 429 else {})
                content = says if isinstance(says, str) else json.dumps(says)
                self.reply(200, {"message": {"content": content}, "prompt_eval_count": 5, "eval_count": 5,
                                 "done_reason": "stop"})

            def reply(self, status, doc, headers=None):
                raw = json.dumps(doc).encode()
                self.send_response(status)
                for k, v in {"Content-Length": str(len(raw)), **(headers or {})}.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *_):
                pass
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.http.server_address[1]}"
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        test.addCleanup(self.http.server_close)
        test.addCleanup(self.http.shutdown)

    @property
    def models(self):
        return [m for m, _ in self.asked]


def client_of(server, backups=None, **ollama):
    config = {"ollama": {"base_url": server.url, "transient_retries": 0, **ollama}}
    if backups is not None:
        config["model_backups"] = backups
    settings = build_config(config).typed
    client = OllamaClient(base_url=server.url, transient_retries=0, **backend_options(settings.ollama))
    return backup_models.attach(client, settings)


class SwitchTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        reset_ollama_circuit_breaker()
        self.addCleanup(reset_ollama_circuit_breaker)

    async def ask(self, client, stage="iterative", breaker=None):
        return await staged(client, stage).chat_json(model="own", system_prompt="s", user_prompt="u",
                                                     **({"breaker": breaker} if breaker else {}))

    async def test_without_a_list_the_error_stands(self):
        for backups in (None, {}, {"agents": ["spare"]}):     # none, none, and one for another role
            server = ModelServer(self, own=429, spare={"a": 1})
            client = client_of(server, backups)
            with self.assertRaises(OllamaError):
                await self.ask(client)
            self.assertEqual(server.models, ["own"])
        self.assertIsNone(client_of(server, {}).backups)

    async def test_the_own_model_answers_and_no_other_is_asked(self):
        server = ModelServer(self, own={"a": 0}, spare={"a": 1})
        with backup_models.watch() as switches:
            self.assertEqual(await self.ask(client_of(server, {"iterative": ["spare"]})), {"a": 0})
        self.assertEqual((server.models, switches), (["own"], []))

    async def test_each_reason_is_named_and_the_order_kept(self):
        for status, reason in ((429, "limit"), (503, "not_reachable"), (404, "not_reachable")):
            server = ModelServer(self, own=status, first=503, second={"a": 2}, third={"a": 3})
            breaker = OllamaCircuitBreaker(run_id=f"run-{status}")
            with backup_models.watch() as switches:
                answer = await self.ask(client_of(server, {"iterative": ["first", "second", "third"]}),
                                        breaker=breaker)
            self.assertEqual((answer, server.models), ({"a": 2}, ["own", "first", "second"]))
            self.assertEqual([(s["from"], s["to"], s["reason"], s["answered"]) for s in switches],
                             [("own", "first", reason, False), ("own", "second", reason, True)])
            self.assertRegex(switches[1]["at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00$")
            self.assertEqual(backup_models.for_run(f"run-{status}")["count"], 2)

    async def test_an_open_breaker_of_the_own_model_leaves_the_backup_a_way(self):
        server = ModelServer(self, own=503, spare={"a": 1})
        client, breaker = client_of(server, {"iterative": ["spare"]}), OllamaCircuitBreaker(run_id="r-open")
        await asyncio.to_thread(breaker.force_open)
        self.assertEqual(await self.ask(client, breaker=breaker), {"a": 1})
        self.assertEqual(server.models, ["spare"])
        self.assertTrue(breaker.is_open)

    async def test_what_is_no_reason(self):
        for error in (ModelCostLimitError("spent"), ModelServiceRefusedError(kind="key_refused"),
                      OllamaPacerTimeoutError("busy"), OllamaCloudModelRefusedError("no"), ValueError("x")):
            self.assertEqual(backup_models.reason_of(error), "")
        self.assertEqual(backup_models.reason_of(ModelServiceRefusedError(kind="out_of_credit")), "limit")
        self.assertEqual(backup_models.reason_of(CircuitOpenError("open")), "not_reachable")
        server = ModelServer(self, own="this is no json", spare={"a": 1})
        with self.assertRaises(OllamaError):
            await self.ask(client_of(server, {"iterative": ["spare"]}))
        self.assertEqual(server.models, ["own"])

    async def test_when_none_answers_the_own_models_error_stands(self):
        server = ModelServer(self, own=429, spare=503)
        with self.assertRaises(OllamaError) as caught:
            await self.ask(client_of(server, {"iterative": ["spare"]}))
        self.assertEqual(backup_models.reason_of(caught.exception), "limit")

    async def test_nothing_leaves_this_machine_unless_the_model_is_named(self):
        there = "https://models.example.org"
        for backups, options in (
                ({"iterative": ["big-cloud"]}, {"allow_cloud_models": True}),
                ({"iterative": [{"model": "big", "base_url": there}]}, {"allow_cloud_models": True}),
                # the operator's own server is not this machine either
                ({"iterative": [{"model": "big", "base_url": there}]}, {"own_hosts": ["models.example.org"]}),
                # named, but the other condition does not hold
                ({"iterative": ["big-cloud"], "off_machine_allowed": ["big-cloud"]}, {})):
            reset_ollama_circuit_breaker()
            server = ModelServer(self, own=503, **{"big-cloud": {"a": 1}})
            client = client_of(server, backups, **options)
            with mock.patch.object(OllamaClient, "_send_once", autospec=True,
                                   side_effect=OllamaClient._send_once) as sends, self.assertRaises(OllamaError):
                await self.ask(client)
            self.assertEqual([c.args[1] for c in sends.call_args_list], [server.url + "/api/chat"])
            self.assertEqual(server.models, ["own"])

    async def test_an_allowed_model_elsewhere_gets_a_masked_prompt(self):
        server = ModelServer(self, own=503, **{"big-cloud": {"a": 1}})
        client = client_of(server, {"iterative": ["big-cloud"], "off_machine_allowed": ["big-cloud"]},
                           allow_cloud_models=True)
        with mock.patch("harness.cloud_redaction.redact_pair", return_value=("masked", "masked", {})) as mask:
            self.assertEqual(await self.ask(client), {"a": 1})
        mask.assert_called_once()
        texts = {model: [m["content"] for m in messages] for model, messages in server.asked}
        self.assertEqual(texts, {"own": ["s", "u"], "big-cloud": ["masked", "masked"]})

    async def test_another_server_takes_over(self):
        down, other = ModelServer(self, own=503), ModelServer(self, spare={"a": 1})
        client = client_of(down, {"iterative": [{"model": "spare", "base_url": other.url}]})
        self.assertEqual(await self.ask(client), {"a": 1})
        self.assertEqual((down.models, other.models), (["own"], ["spare"]))

    async def test_every_step_outwards_needs_the_operators_word(self):
        there = {"model": "big", "base_url": "https://models.example.org", "price_per_million": {"input": 1, "output": 1}}
        for named, asked in (([], 0), (["big"], 1)):
            server = ModelServer(self, own=503)
            reset_ollama_circuit_breaker()
            config = build_config({"ollama": {"base_url": "http://gpu.lan:11434", "own_hosts": ["gpu.lan"], "transient_retries": 0,
                                              "allow_cloud_models": True},
                                   "model_backups": {"iterative": [there], "off_machine_allowed": named}}).typed
            client = OllamaClient(base_url="http://gpu.lan:11434", **backend_options(config.ollama))
            backup_models.attach(client, config)
            down = OllamaTransientError("down")
            with mock.patch.object(OllamaClient, "_chat", autospec=True, side_effect=down) as chat, \
                    self.assertRaises(OllamaTransientError):
                await self.ask(client)
            self.assertEqual([c.args[1] for c in chat.call_args_list], ["own"] + ["big"] * asked)
            self.assertEqual(server.models, [])

    async def test_a_backups_own_fault_does_not_replace_the_error(self):
        server = ModelServer(self, own=503, last={"a": 9})
        client = client_of(server, {"iterative": ["broken", "last"]})
        real = client._chat

        async def chat(model, *a, **k):
            if model == "broken":
                raise ValueError("a fault of ours")
            return await real(model, *a, **k)
        with mock.patch.object(client, "_chat", chat):
            self.assertEqual(await self.ask(client), {"a": 9})

    def test_a_backup_that_cannot_be_used_stops_the_start(self):
        server = ModelServer(self)
        with mock.patch.dict("os.environ"):
            for entry, limit in (({"model": "m", "base_url": "https://h.test", "api_key_env": "NO_SUCH_KEY_HERE"}, None),
                                 ({"model": "m", "base_url": "http://169.254.169.254"}, None),
                                 ({"model": "m", "base_url": "https://h.test"}, 5), ("big-cloud", 5)):
                with self.assertRaises(ValueError, msg=str(entry)):
                    client_of(server, {"iterative": [entry]}, allow_cloud_models=True, max_cost_usd=limit,
                              price_per_million={"input": 0, "output": 0})
        priced = {"model": "m", "base_url": "https://h.test", "price_per_million": {"input": 3, "output": 15}}
        client = client_of(server, {"iterative": [priced]}, max_cost_usd=5, price_per_million={"input": 0, "output": 0})
        self.assertEqual(client.backups._client(client, client.backups.ranked["iterative"][0]).cost.price, (3.0, 15.0))

    async def test_tasks_do_not_see_each_others_switches(self):
        server = ModelServer(self, own=503, spare={"a": 1})
        client = client_of(server, {"iterative": ["spare"]})

        async def one(asks):
            with backup_models.watch() as switches:
                for _ in range(asks):
                    await self.ask(client)
            return len(switches)
        self.assertEqual(await asyncio.gather(one(1), one(2), one(0)), [1, 2, 0])


class _Agent(BaseAgent):
    name = "sqli"
    specialty_prompt = "find it"


class ReportTests(unittest.IsolatedAsyncioTestCase):
    FINDING = {"vulnerability_class": "sqli", "confidence": 0.6, "severity": "high", "summary": "s",
               "evidence": "e", "suggested_test": "t", "basis": "derived"}

    async def _report(self, **says):
        temp_store(self, loop_guard="off")
        server = ModelServer(self, spare={"findings": [self.FINDING]}, **says)
        exchange = HttpExchange(url="http://shop.test/a?id=1", method="GET", request_headers={}, request_body="",
                                response_status=200, response_body="x")
        report = await _Agent(client_of(server, {"agents": ["spare"]}), "own").run(exchange, 1000)
        self.assertIsNone(report.raw_error)
        await asyncio.to_thread(store.persist_findings, exchange, "sqli", report.findings, report.model)
        rows = await asyncio.to_thread(store.all_host_findings, exchange.url)
        return report, report_generator.generate_markdown_report("shop.test", rows)

    async def test_a_switch_stands_beside_the_finding(self):
        report, text = await self._report(own=429)
        self.assertRegex(report.model, r"^own; backup model spare answered 1 call\(s\) for own \(limit, first at 2")
        self.assertIn("**Model:** own; backup model spare answered 1 call(s) for own (limit, first at", text)

    async def test_control_without_a_switch_the_report_is_as_before(self):
        report, text = await self._report(own={"findings": [self.FINDING]})
        self.assertEqual(report.model, "own")
        self.assertNotIn("**Model:**", text)

    async def test_the_handoff_lists_the_runs_switches(self):
        self.assertNotIn("model_switches", run_handoff.RunHandoff("r-none").snapshot())
        server = ModelServer(self, own=503, spare={"a": 1})
        await staged(client_of(server, {"iterative": ["spare"]}), "iterative").chat_json(
            model="own", system_prompt="s", user_prompt="u", breaker=OllamaCircuitBreaker(run_id="r-kept"))
        kept = run_handoff.RunHandoff("r-kept").snapshot()
        self.assertEqual(kept["model_switches"]["switches"][0]["to"], "spare")
        self.assertIn("iterative: `spare` for `own` (not_reachable)",
                      run_handoff.render_markdown({"handoff": kept}))


class SettingsTests(unittest.TestCase):
    def test_shipped_empty(self):
        self.assertEqual(backup_models.of_settings(build_config({}).typed), {})

    def test_what_cannot_be_read_stops_the_start(self):
        for section in ({"agent": ["x"]}, {"agents": "x"}, {"agents": [""]}, {"agents": [{"base_url": "http://h"}]},
                        {"agents": [{"model": "m", "key": "k"}]}, {"agents": [{"model": "m", "api_key_env": "K"}]},
                        {"agents": [{"model": "m", "base_url": "ftp://x"}]}, {"agents": [{"model": "m", "base_url": "http://u:p@h"}]},
                        {"agents": [{"model": "m", "price_per_million": {"input": 1}}]}):
            with self.assertRaises(ConfigError, msg=str(section)):
                build_config({"model_backups": section})

    def test_the_run_start_check_knows_the_backups(self):
        off = {"model_backups": {"agents": ["big-cloud"]}}
        self.assertTrue(model_egress.egress_state(off)["refused"])
        self.assertIn({"slot": "model_backups.agents[0]", "model": "big-cloud"},
                      model_egress.egress_state(off)["cloud_slots"])
        with self.assertRaises(OllamaCloudModelRefusedError):
            model_egress.refuse_model_endpoints(
                {"model_backups": {"agents": [{"model": "m", "base_url": "http://169.254.169.254"}]}})


if __name__ == "__main__":
    unittest.main()
