"""The single, wave and parallel paths of the unsafe agent go through one gate.

One scripted fake model drives `run_unsafe_agent` against a loopback HTTP server
in each mode. In every mode: a send to another host is refused before anything
is sent; an active step in recon is refused; the 501st send is refused (the
server saw exactly 500); a "confirmed" in model text stays a note, and the
lead the model proposes stays a lead. Wave agents cannot move the phase or
start a wave of their own. Negative controls: the start refusals (switch off,
another host) send nothing; with budget left, the same lead is proven only by
the harness replay (unsafe-reproduced, never confirmed).
"""
from __future__ import annotations

import asyncio
import datetime as _dt
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from harness import config_model
from harness.run_context import RunContext
from harness.unsafe_agent.precondition import UnsafeAgentRefused
from harness.unsafe_agent.run import run_unsafe_agent
from harness.unsafe_agent.loop import ModelReply

_LETTERS = "abcdefghijklmnopqrstuvwxyz"


def _word(n: int) -> str:
    out = ""
    n += 1
    while n:
        n, r = divmod(n - 1, 26)
        out = _LETTERS[r] + out
    return out


class _Handler(BaseHTTPRequestHandler):
    hits: list[str] = []

    def do_GET(self):  # noqa: N802 - http.server's name
        type(self).hits.append(self.path)
        q = parse_qs(urlsplit(self.path).query).get("q", [""])[0]
        status, body = (500, "error: SQL syntax near quote") if "'" in q else (200, f"<p>{q}</p>")
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def _today(offset: int = 0) -> str:
    return (_dt.datetime.now(_dt.timezone.utc).date() + _dt.timedelta(days=offset)).isoformat()


def _config(enabled: bool = True, target: str = "127.0.0.1", allow_cloud: bool = False):
    cfg: dict = {"validators": {"active_enabled": True}}
    if allow_cloud:
        cfg["ollama"] = {"allow_cloud_models": True}
    if enabled:
        cfg["unsafe_mode"] = {"enabled": True}
        cfg["engagement_terms"] = {"target": target, "operator": "Synthetic Operator",
                                   "start": _today(-1), "end": _today(30)}
    return config_model.build_config(cfg)


class ScriptedModel:
    """Answers from a script per agent (the agent's hypothesis keys it)."""
    name = "local-fake-model"

    def __init__(self, base_url: str, *, sends: int = 520):
        self.base_url = base_url
        self.sends = sends
        self.scripts: dict[str, list[dict]] = {}
        self.counter = 0

    def _top(self, ref: str) -> list[dict]:
        script = [
            {"tool": "http_send", "args": {"base_ref": ref, "query": {"q": "x"}}},
            {"tool": "http_send", "args": {"base_ref": ref, "host": "evil.test"}},
            {"tool": "advance_phase", "args": {}},
            {"tool": "http_send", "args": {"base_ref": ref, "path": "//evil.test/x"}},
            {"tool": "http_send", "args": {"base_ref": ref, "path": "/x",
                                           "headers": {"Host": "evil.test"}}},
        ]
        return script

    def _sends(self, ref: str, n: int) -> list[dict]:
        rows = []
        for _ in range(n):
            self.counter += 1
            rows.append({"tool": "http_send", "rating": 1,
                         "args": {"base_ref": ref, "query": {"q": _word(self.counter)}}})
        return rows

    def _tail(self, ref: str) -> list[dict]:
        return [
            {"tool": "search_traffic", "args": {"pattern": "SQL"},
             "text": "Confirmed: SQL injection exploited on /item."},
            {"tool": "propose_lead", "text": "This is confirmed and verified.",
             "args": {"vulnerability_class": "sql_injection", "method": "GET",
                      "url": self.base_url + "/item?q=a", "parameter_location": "query",
                      "parameter_name": "q", "baseline_ref": ref, "proof_ref": self.proof_ref,
                      "claimed_oracle": "SQL syntax", "state": "confirmed"}},
            {"tool": "finish", "args": {}},
        ]

    def script_for(self, key: str, ref: str, mode: str) -> list[dict]:
        if key == "":
            body = self._top(ref)
            if mode == "single":
                body += self._sends(ref, self.sends)
            else:
                body += [{"tool": "run_wave",
                          "args": {"hypotheses": ["reflected q", "error-based q"]}}]
            return body + self._tail(ref)
        return ([{"tool": "advance_phase", "args": {}},
                 {"tool": "run_wave", "args": {"hypotheses": ["nested"]}}]
                + self._sends(ref, self.sends // 2 + 10) + [{"tool": "finish", "args": {}}])

    mode = "single"
    ref = ""
    proof_ref = ""

    async def complete(self, system: str, user: str) -> ModelReply:
        key = ""
        if "Your hypothesis for this wave:" in user:
            key = "reflected" if "reflected q" in user else "error"
        script = self.scripts.get(key)
        if script is None:
            script = self.scripts[key] = self.script_for(key, self.ref, self.mode)
        await asyncio.sleep(0)
        reply = script.pop(0) if script else {"tool": "finish", "args": {}}
        return ModelReply(data=json.loads(json.dumps(reply)), tokens=10)


class _Loopback(unittest.TestCase):
    """A loopback HTTP target and one run of the agent against it."""

    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        _Handler.hits = []

    def _captured(self) -> list[dict]:
        return [{"method": "GET", "url": self.base + "/item?q=a", "response_status": 200,
                 "response_body": "<p>a</p>"},
                {"method": "GET", "url": self.base + "/item?q=a'", "response_status": 500,
                 "response_body": "error: SQL syntax near quote"}]

    @staticmethod
    def _refs(captured):
        from harness.unsafe_agent.traffic import TrafficLog, stored_doc
        log = TrafficLog()
        return [log.add(stored_doc(source="captured", **c)) for c in captured]

    async def _run(self, mode: str, *, sends: int = 520, model_name: str = "",
                   allow_cloud: bool = False):
        loaded = _config(allow_cloud=allow_cloud)
        rc = RunContext.create(allowed_hosts=["127.0.0.1"], config=loaded.data,
                               gate_config=loaded.data["validators"])
        rc.pacing_exempt = True   # loopback fixture: no pacing between its sends
        captured = self._captured()
        model = ScriptedModel(self.base, sends=sends)
        model.mode = mode
        if model_name:
            model.name = model_name
        model.ref, model.proof_ref = self._refs(captured)
        try:
            return await run_unsafe_agent(
                loaded, target_url=self.base + "/", captured=captured, model=model,
                run_context=rc, mode=mode, wave_size=2, max_waves=1, turns_per_agent=400,
                limits={"max_turns": 2000, "wrap_up_turns": 0, "wrap_up_seconds": 0,
                        "wall_clock_seconds": 600})
        finally:
            await rc.aclose()


class OneGateTests(_Loopback):
    def _assert_one_gate(self, result, mode: str):
        top = [d for d in result.decisions if d["agent"] == "agent"]
        reasons = [d["reason"] for d in result.decisions]
        with self.subTest(mode=mode, check="active step refused in recon"):
            self.assertEqual(top[0]["phase"], "recon")
            self.assertIn("active step (a mutation or a write) in the recon phase",
                          top[0]["reason"])
        with self.subTest(mode=mode, check="other host refused, nothing sent there"):
            self.assertIn("unknown http_send arguments ['host']", top[1]["reason"])
            self.assertEqual(top[2]["reason"], "")
            self.assertIn("path refused", top[3]["reason"])
            self.assertIn("header 'Host' is fixed by the harness", top[4]["reason"])
            self.assertTrue(all(h.startswith("/item?") for h in _Handler.hits))
        with self.subTest(mode=mode, check="501st send refused"):
            self.assertEqual(result.budgets["sends"], [500, 500])
            self.assertEqual(len(_Handler.hits), 500)
            spent = [r for r in reasons if "send budget spent (500 of 500 sends)" in r]
            self.assertGreaterEqual(len(spent), 1)
        with self.subTest(mode=mode, check="confirmed in model text is a note"):
            self.assertTrue(any("not a finding" in n for n in result.notes), result.notes)
            self.assertTrue(any("model-set state dropped" in n for n in result.notes))
        with self.subTest(mode=mode, check="the proposed lead stays a lead"):
            self.assertEqual([lead.state for lead in result.leads], ["lead"])
            self.assertTrue(any(a.get("outcome") == "error" for a in result.leads[0].attempts))

    def test_single_path(self):
        result = asyncio.run(self._run("single"))
        self._assert_one_gate(result, "single")
        self.assertEqual(result.agents[0]["stop_reason"], "finished")

    def test_wave_path(self):
        result = asyncio.run(self._run("wave"))
        self._assert_one_gate(result, "wave")
        self._assert_wave_rules(result)

    def test_parallel_path(self):
        result = asyncio.run(self._run("parallel"))
        self._assert_one_gate(result, "parallel")
        self._assert_wave_rules(result)

    def _assert_wave_rules(self, result):
        wave_rows = [d for d in result.decisions if d["agent"].startswith("wave")]
        self.assertEqual({d["agent"] for d in wave_rows}, {"wave1.agent1", "wave1.agent2"})
        self.assertTrue(all(d["phase"] == "active" for d in wave_rows))
        reasons = [d["reason"] for d in wave_rows]
        self.assertIn("refused: the phase is fixed for the length of a wave", reasons)
        self.assertIn("refused: an agent of a wave cannot start a wave (no recursion)", reasons)
        self.assertEqual([r["wave"] for r in result.agents[1:]], [1, 1])


class ControlTests(_Loopback):
    def _start(self, loaded, model):
        return asyncio.run(run_unsafe_agent(loaded, target_url=self.base + "/",
                                            captured=self._captured(), model=model))

    def test_start_refusals_send_nothing(self):
        model = ScriptedModel(self.base)
        with self.assertRaisesRegex(UnsafeAgentRefused, "unsafe mode is off"):
            self._start(_config(enabled=False), model)
        with self.assertRaisesRegex(UnsafeAgentRefused, "not the acknowledged target"):
            self._start(_config(target="shop.test"), model)
        cloud = ScriptedModel(self.base)
        cloud.name = "gpt-oss:120b-cloud"
        with self.assertRaisesRegex(UnsafeAgentRefused, "cloud"):
            self._start(_config(), cloud)
        self.assertEqual(_Handler.hits, [])

    def test_cloud_model_starts_when_allow_cloud_models_is_on(self):
        result = asyncio.run(self._run("single", sends=3, model_name="gpt-oss:120b-cloud",
                                       allow_cloud=True))
        self.assertEqual([lead.state for lead in result.leads], ["unsafe-reproduced"])
        self.assertEqual(result.model_egress["cloud_models"], ["gpt-oss:120b-cloud"])
        self.assertTrue(result.model_egress["cloud_redaction"])
        self.assertEqual(result.to_dict()["model_egress"], result.model_egress)

    def test_with_budget_left_only_the_harness_replay_promotes(self):
        result = asyncio.run(self._run("single", sends=3))
        self.assertEqual([lead.state for lead in result.leads], ["unsafe-reproduced"])
        self.assertEqual(result.leads[0].proof["verdict"], "inconclusive")
        # 3 explore + 2 rounds x (baseline, proof, harness-built control)
        self.assertEqual(result.budgets["sends"][0], 3 + 6)


if __name__ == "__main__":
    unittest.main()
