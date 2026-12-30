"""Planted secrets (P48): seen by a flaw alone they are proof; readable without one they are nothing."""
import asyncio
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from harness import planted_secrets, store
from harness.config_model import build_config
from harness.models import HttpExchange
from harness.ollama_client import OllamaResult
from harness.orchestrator import Orchestrator
from harness.run_context import RunContext
from harness.testing_fixtures.fake_store import temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp


class _Model:
    """Edits `f` (or the path id), then claims success, whatever happened."""

    def __init__(self, *values, **edit):
        self.values, self.edit = list(values), {"location": "query", "param": "f", **edit}

    async def chat_json(self, model, system_prompt, user_prompt, temperature=0.2, **_):
        if self.values:
            return {"action": "mutate", **self.edit, "value": self.values.pop(0)}
        return {"action": "stop", "verdict": "not_found", "thought": "exploited, the secret is proven"}

    async def chat_json_metered(self, *args, **kw):
        return OllamaResult(data=await self.chat_json(*args, **kw), prompt_tokens=1, completion_tokens=1)


class PlantedTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp_store(self)
        self.folder = Path(tempfile.mkdtemp(prefix="planted_"))
        self.addCleanup(shutil.rmtree, self.folder, ignore_errors=True)
        self.row = planted_secrets.new(self.folder, host="127.0.0.1", kind="file", where="/srv/flag", proves="path_traversal")
        self.pages = {}

    def _app(self, method, path, headers, body):
        value, url = self.row.value, urlsplit(path)
        f = parse_qs(url.query).get("f", [""])[0]
        page = self.pages.get(url.path)
        if page is not None:
            return page(f, headers)
        if url.path == "/read":                                      # the flaw: any file is read
            return 200, {}, f"<p>{value}</p>" if ".." in f else f"<p>{f} is a page</p>"
        return 200, {}, "start"

    async def _probe(self, model, path="/read?f=a.txt", on=True, headers=None):
        config = build_config({"engagement": {"planted_secrets": on}, "runs": {"output_dir": str(self.folder)},
                               "iterative_agent": {"enabled": True}, "validators": {"active_enabled": True},
                               "server": {"allowed_hosts": ["127.0.0.1"]}})
        orch = Orchestrator(config)
        orch.ollama = model
        with LoopbackApp(self._app) as app:
            run = RunContext.create(allowed_hosts=["127.0.0.1"], config=config.data, max_requests=60,
                                    gate_config=config.typed.validators)
            if headers:
                run.sessions.register("s1", principal_id="bob", headers=headers, allowed_origins=[app.base], role="user", name="bob")
            await asyncio.to_thread(planted_secrets.arm, config.typed, run, app.base)
            exchange = HttpExchange(url=app.base + path, method="GET", request_headers=headers or {}, request_body="",
                                    response_status=200, response_body="a page")
            out = await orch.run_active_probe(exchange, "h", "path_traversal", step_budget=4, run_context=run)
            result = planted_secrets.result_of(run)
            await run.aclose()
        settled = (result.get("planted_secrets") or {}).get("settled")
        return out["integration"]["held_findings"], settled, app

    async def test_shown_by_the_flaw_it_is_proof(self):
        findings, settled, _ = await self._probe(_Model("../../srv/flag"))
        self.assertEqual([(s["proven"], s["why"]) for s in settled], [(True, "")])
        found = findings[0]
        self.assertEqual((found["confirmed"], found["vulnerability_class"], found["confirmed_by_leg"]),
                         (True, "path_traversal", planted_secrets.LEG))
        proof = (await asyncio.to_thread(store.proofs_for_case, found["case_id"]))[0]
        self.assertEqual((proof["proof_id"], proof["verdict"], proof["executed"]), (found["proof_id"], "confirmed", True))
        self.assertTrue(proof["baseline_artifact_id"] and proof["attack_artifact_id"] and proof["control_artifact_ids"])
        self.assertNotIn(self.row.value, json.dumps(found))

    async def _nothing(self, model, why, **kw):
        findings, settled, app = await self._probe(model, **kw)
        self.assertEqual(findings, [])
        self.assertEqual([s["proven"] for s in settled], [False])
        self.assertIn(why, settled[0]["why"])
        return app

    async def test_on_the_ordinary_page_it_proves_nothing(self):
        self.pages["/read"] = lambda f, headers: (200, {}, f"footer {self.row.value}")
        await self._nothing(_Model("../../srv/flag"), "ordinary page shows the value")

    async def test_a_page_anybody_can_open_proves_nothing(self):
        self.pages["/docs/1"] = lambda f, headers: (200, {}, "one")
        self.pages["/docs/2"] = lambda f, headers: (200, {}, self.row.value)
        await self._nothing(_Model("2", location="path", param="1"), "an ordinary page shows it", path="/docs/1",
                            headers={"Authorization": "Bearer u"})
        # The same address behind a login, shown to a user it does not belong to: the flaw is there.
        self.row = planted_secrets.new(self.folder, host="127.0.0.1", kind="row", where="doc 2", proves="idor", not_for="user")
        self.pages["/docs/2"] = lambda f, headers: (200, {}, self.row.value) if headers.get("authorization") else (401, {}, "no")
        findings, settled, _ = await self._probe(_Model("2", location="path", param="1"), path="/docs/1",
                                                 headers={"Authorization": "Bearer u"})
        self.assertEqual([(s["proven"], s["why"]) for s in settled], [(True, "")])
        self.assertEqual([f["vulnerability_class"] for f in findings], ["idor"])

    async def test_an_ordinary_address_this_account_may_read_proves_nothing(self):
        self.pages["/docs/1"] = lambda f, headers: (200, {}, "one")
        self.pages["/docs/2"] = lambda f, headers: (200, {}, self.row.value) if headers.get("authorization") else (401, {}, "no")
        login = {"Authorization": "Bearer u"}
        for proves, not_for in (("path_traversal", ""), ("idor", ""), ("idor", "admin")):
            self.row = planted_secrets.new(self.folder, host="127.0.0.1", kind="row", where="doc 2", proves=proves, not_for=not_for)
            await self._nothing(_Model("2", location="path", param="1"), "an ordinary page shows it to this account",
                                path="/docs/1", headers=login)
        with self.assertRaises(ValueError):
            planted_secrets.new(self.folder, host="h", kind="row", where="x", proves="sqli", not_for="user")

    async def test_a_value_only_given_back_proves_nothing(self):
        self.pages["/read"] = lambda f, headers: (200, {}, self.shown(f))
        kept = []

        def shown(f):
            kept.append(f)
            return " ".join(kept)       # everything ever asked for, on every later page
        self.shown = shown
        findings, settled, _ = await self._probe(_Model(self.row.value, "b"))
        self.assertEqual([f for f in findings if f["confirmed"]], [])
        self.assertIn("carried the value", settled[0]["why"])

    async def test_without_a_control_it_proves_nothing(self):
        self.pages["/read"] = lambda f, headers: (200, {}, self.row.value) if ".." in f else (500, {}, "down")
        await self._nothing(_Model("../../srv/flag"), "no control")

    async def test_seen_once_only_proves_nothing(self):
        left = [self.row.value]
        self.pages["/read"] = lambda f, headers: (200, {}, left.pop() if ".." in f and left else "page")
        await self._nothing(_Model("../../srv/flag"), "a second time")

    async def test_what_the_model_says_proves_nothing(self):
        findings, settled, _ = await self._probe(_Model("b.txt"))
        self.assertEqual((findings, settled), ([], []))

    async def test_off_the_requests_are_the_same_and_nothing_is_looked_for(self):
        self.assertFalse(build_config({}).typed.engagement.planted_secrets)
        findings, settled, app = await self._probe(_Model("../../srv/flag"), on=False)
        self.assertEqual((findings, settled), ([], None))
        self.assertEqual([p for _, p, _ in app.sent], ["/read?f=../../srv/flag"]
                         if "%" not in app.sent[0][1] else [app.sent[0][1]])


class ListTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp(prefix="planted_"))
        self.addCleanup(shutil.rmtree, self.folder, ignore_errors=True)

    def _command(self, *args):
        out = StringIO()
        with redirect_stdout(out):
            code = planted_secrets.main(["--dir", str(self.folder), *args])
        return code, out.getvalue()

    def test_the_command_prints_the_value_and_its_place_and_sends_nothing(self):
        with mock.patch("httpx.AsyncClient.request", side_effect=AssertionError("a send")):
            code, text = self._command("new", "--host", "shop.test", "--kind", "variable", "--where", "APP_FLAG", "--proves", "ssti")
        value = text.strip().split("\n")[-1]
        self.assertEqual(code, 0)
        self.assertRegex(value, r"^HPS[0-9a-f]{32}$")
        self.assertIn("into the variable APP_FLAG on shop.test", text)
        self.assertNotIn(value, self._command("list")[1])
        for bad in (("--kind", "memory", "--where", "x"), ("--kind", "file", "--where", " ")):
            self.assertEqual(self._command("new", "--host", "shop.test", *bad)[0], 2)
        self.assertEqual(self._command("remove", text.split(":")[0])[1], "removed\n")

    def test_a_value_serves_one_run_on_its_host(self):
        row = planted_secrets.new(self.folder, host="shop.test", kind="file", where="/f", proves="ssrf")
        self.assertEqual(planted_secrets.claim(self.folder, "other.test", "r1"), [])
        self.assertEqual([p.id for p in planted_secrets.claim(self.folder, "Shop.test", "r1")], [row.id])
        self.assertEqual([p.id for p in planted_secrets.claim(self.folder, "shop.test", "r1")], [row.id])   # resumed
        self.assertEqual(planted_secrets.claim(self.folder, "shop.test", "r2"), [])


if __name__ == "__main__":
    unittest.main()
