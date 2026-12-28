"""The unsafe agent's own tools (toolbox.SPECS), each with a case that must be refused.

Every step goes through `Executor.execute` on a real run context against a loopback
site that records what reached it, so a refusal is checked where it counts: at the
target. Covered: crawl and browse stay on the target, send no write, keep to the send
budget and follow the operator's approval rules; fuzz stops at the budget and asks once
for writes; run_check, callbacks, identities and the notebook refuse what they should;
no credential reaches the model.
"""
from __future__ import annotations

import asyncio
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from harness import browser_driver, identity_headers
from harness.run_context import RunContext
from harness.unsafe_agent import approvals, precondition
from harness.unsafe_agent.executor import TOOLS, Executor, StepContext
from harness.unsafe_agent.gates import Budgets, Limits, PhaseGate, ToolGate
from harness.unsafe_agent.identities import Identities
from harness.unsafe_agent.loop import render_state, system_prompt
from harness.unsafe_agent.traffic import TrafficLog, stored_doc

SECRET = "s3cr3t-session-value"
TOKEN = "tok-abcdefgh-12345678"
PAGES = {
    "/": '<a href="/about">a</a><a href="/logout">out</a><a href="/admin/users">adm</a>'
         '<a href="/go">go</a><a href="/leave">leave</a>'
         '<form method="post" action="/login"><input name="user"><input name="pw"></form>',
    "/about": "<p>about</p>", "/logout": "<p>bye</p>", "/admin/users": "<p>users</p>",
    "/app": "<body><script>fetch('/api/read');fetch('/admin/users');"
            "fetch('/api/write',{method:'POST',body:'a=1'});</script></body>",
}


class _Site(BaseHTTPRequestHandler):
    hits: list[str] = []
    cookies: list[str] = []
    elsewhere = ""

    def _answer(self):
        parts = urlsplit(self.path)
        type(self).hits.append(f"{self.command} {parts.path}")
        type(self).cookies.append(self.headers.get("Cookie", ""))
        length = int(self.headers.get("Content-Length") or 0)
        sent = self.rfile.read(length).decode() if length else ""
        status, headers, body = 200, {"Content-Type": "text/html"}, PAGES.get(parts.path, "")
        if parts.path == "/go":
            status, headers["Location"] = 302, "/logout"
        elif parts.path == "/leave":
            status, headers["Location"] = 302, type(self).elsewhere + "/stolen"
        elif parts.path == "/login":
            headers["Set-Cookie"] = f"sid={SECRET}; Path=/; HttpOnly"
            body = json.dumps({"data": {"token": TOKEN}})
        elif parts.path == "/me":
            body = "alice" if SECRET in self.headers.get("Cookie", "") else "nobody"
        elif parts.path == "/item":
            q = (parse_qs(parts.query) or parse_qs(sent)).get("q", [""])[0]
            status, body = (500, "error: SQL syntax") if "'" in q else (200, f"<p>{q}</p>")
        data = body.encode()
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_DELETE = _answer  # noqa: N815 - http.server's names

    def log_message(self, *args):
        pass


class _Other(_Site):
    """A second origin on the same host: another port, so not the pinned target."""
    hits: list[str] = []


def _rules(*rows: dict) -> approvals.RuleSet:
    return approvals.RuleSet.from_mapping({"rules": list(rows)})


class _Asked:
    def __init__(self, answer: bool = True):
        self.answer, self.requests = answer, []

    def ask(self, request):
        self.requests.append(request)
        return self.answer


class _Tools(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.servers = [ThreadingHTTPServer(("127.0.0.1", 0), h) for h in (_Site, _Other)]
        for server in cls.servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        cls.base, _Site.elsewhere = (f"http://127.0.0.1:{s.server_address[1]}" for s in cls.servers)

    @classmethod
    def tearDownClass(cls):
        for server in cls.servers:
            server.shutdown()
            server.server_close()

    def setUp(self):
        _Site.hits, _Site.cookies, _Other.hits = [], [], []

    def executor(self, *, active: bool = True, approver=None, rules=None, registry=None,
                 config: dict | None = None, **limits) -> Executor:
        bounds = Limits(**{"max_sends": 200, "recon_steps": 50, **limits})
        gate = {"active_enabled": True, "allow_mutating_replay": True}
        run = RunContext.create(allowed_hosts=["127.0.0.1"], gate_config=gate,
                                config=config or {"validators": gate}, max_requests=1000)
        self.addAsyncCleanup(run.aclose)
        target = precondition.PinnedTarget.from_url(self.base + "/")
        lease = identity_headers.Lease(None)
        self.addCleanup(identity_headers._release, lease)
        ex = Executor(target=target, transport=run.target_transport(), traffic=TrafficLog(),
                      budgets=Budgets(limits=bounds), phase_gate=PhaseGate(active_enabled=True),
                      tool_gate=ToolGate(known=TOOLS, approver=approver, rules=rules),
                      run_context=run, registry=registry, run_id=run.run_id,
                      identities=Identities(origin=target.origin, sessions=run.sessions,
                                            lease=lease))
        if active:
            ex.phase.advance()
        return ex

    def base_ref(self, ex: Executor, method: str = "GET", path: str = "/item", **over) -> str:
        return ex.traffic.add(stored_doc(**{
            "method": method, "url": self.base + path + ("?q=a" if method == "GET" else ""),
            "request_body": "q=a" if method != "GET" else "", "response_status": 200,
            "response_body": "<p>a</p>", "source": "captured", **over}))

    async def step(self, ex: Executor, tool: str, args: dict | None = None,
                   ctx: StepContext | None = None) -> dict:
        return (await ex.execute(tool, args or {}, ctx)).result


class CrawlTests(_Tools):
    async def test_crawl_reads_the_target_only_and_lists_what_it_did_not_follow(self):
        ex = self.executor(active=False)
        found = await self.step(ex, "crawl")
        self.assertIn("GET /about", _Site.hits)                 # control: it does crawl
        self.assertEqual(_Other.hits, [], "a redirect off the target was followed")
        self.assertNotIn("GET /logout", _Site.hits, "a redirect to a logout was followed")
        self.assertFalse([h for h in _Site.hits if not h.startswith("GET ")])
        self.assertIn("/logout", " ".join(found["not_followed"]))
        self.assertIn("POST /login", found["requests_in_forms_and_scripts"])
        self.assertEqual(ex.budgets.sends, len(_Site.hits))     # each fetch is one send

    async def test_crawl_stops_at_the_send_budget(self):
        ex = self.executor(max_sends=3)
        await self.step(ex, "crawl")
        self.assertEqual((len(_Site.hits), ex.budgets.sends), (3, 3))

    async def test_crawl_of_a_state_changing_path_or_another_host_is_refused(self):
        ex = self.executor()
        for path in ("/logout", "//evil.test/", "http://evil.test/"):
            with self.subTest(path=path):
                self.assertIn("refused", await self.step(ex, "crawl", {"path": path}))
        self.assertEqual(_Site.hits, [])

    async def test_an_operator_rule_holds_for_every_page_of_a_crawl(self):
        for tool in ("http_send", "*", "crawl"):
            with self.subTest(rule_for=tool):
                _Site.hits = []
                ex = self.executor(rules=_rules({"tool": tool, "path_prefix": "/admin",
                                                 "decision": "deny"}))
                self.assertIn("denies", (await self.step(ex, "crawl", {"path": "/admin/users"}))["refused"])
                await self.step(ex, "crawl")
                self.assertIn("GET /about", _Site.hits)
                self.assertNotIn("GET /admin/users", _Site.hits)

    async def test_a_confirmed_crawl_reads_the_paths_the_operator_approved(self):
        rule = {"tool": "http_send", "path_prefix": "/admin", "decision": "confirm"}
        asked = _Asked()
        ex = self.executor(approver=asked, rules=_rules(rule))
        await self.step(ex, "crawl", {"path": "/admin/users"})
        self.assertIn("GET /admin/users", _Site.hits)
        self.assertEqual([r.path for r in asked.requests], ["/admin/users"])
        _Site.hits = []     # a crawl from elsewhere never asked, so it does not go there
        await self.step(self.executor(approver=asked, rules=_rules(rule)), "crawl")
        self.assertNotIn("GET /admin/users", _Site.hits)
        self.assertEqual(len(asked.requests), 1)


@unittest.skipUnless(browser_driver.playwright_available(), "Playwright is not installed")
class BrowseTests(_Tools):
    async def test_a_page_write_is_never_sent_even_when_the_run_allows_writes(self):
        for args in ({"path": "/app"}, {"path": "/app", "explore": True}):
            with self.subTest(args=args):
                _Site.hits = []
                ex = self.executor(active=False)
                result = await self.step(ex, "browse", args)
                self.assertIn("GET /api/read", _Site.hits)      # control: the page ran
                self.assertNotIn("POST /api/write", _Site.hits)
                self.assertIn("POST /api/write", result["held_writes"])
                self.assertIn("POST /api/write", ex.surface)
                self.assertEqual(ex.budgets.sends, len(_Site.hits))

    async def test_a_page_read_follows_the_operators_rules(self):
        ex = self.executor(rules=_rules({"tool": "http_send", "path_prefix": "/admin",
                                         "decision": "deny"}))
        await self.step(ex, "browse", {"path": "/app"})
        self.assertIn("GET /api/read", _Site.hits)
        self.assertNotIn("GET /admin/users", _Site.hits)
        self.assertIn("denies", (await self.step(ex, "browse", {"path": "/admin/users"}))["refused"])

    async def test_browse_stops_at_the_send_budget(self):
        ex = self.executor(max_sends=2)
        await self.step(ex, "browse", {"path": "/app"})
        self.assertEqual((len(_Site.hits), ex.budgets.sends), (2, 2))

    async def test_a_state_changing_path_is_not_a_recon_step(self):
        ex = self.executor(active=False)
        for args in ({"path": "/logout"}, {"path": "/about", "query": {"q": "x"}}):
            with self.subTest(args=args):
                self.assertIn("recon phase", (await self.step(ex, "browse", args))["refused"])
        self.assertEqual(_Site.hits, [])


class FuzzTests(_Tools):
    async def test_fuzz_groups_the_answers_and_counts_every_send(self):
        ex = self.executor()
        got = await self.step(ex, "fuzz", {"base_ref": self.base_ref(ex), "name": "q",
                                           "values": ["b", "b", "'", "c"]})
        self.assertEqual((got["values"], len(_Site.hits), ex.budgets.sends), (3, 3, 3))
        self.assertIn("'", [r["value"] for r in got["rows"] if r["status"] == 500])

    async def test_fuzz_stops_at_the_budget_and_says_so(self):
        ex = self.executor(max_sends=4)
        got = await self.step(ex, "fuzz", {"base_ref": self.base_ref(ex), "name": "q", "range": [1, 90]})
        self.assertEqual((len(_Site.hits), ex.budgets.sends), (4, 4))
        self.assertIn("send budget spent", got["stopped"])

    async def test_fuzz_waits_for_the_active_phase(self):
        ex = self.executor(active=False)
        got = await self.step(ex, "fuzz", {"base_ref": self.base_ref(ex), "name": "q", "values": ["1"]})
        self.assertIn("recon phase", got["refused"])
        self.assertEqual(_Site.hits, [])

    async def test_writes_are_asked_for_once_and_a_denial_sends_none(self):
        for answer, sent in ((False, 0), (True, 3)):
            with self.subTest(answer=answer):
                _Site.hits = []
                asked = _Asked(answer)
                ex = self.executor(approver=asked)
                got = await self.step(ex, "fuzz", {"base_ref": self.base_ref(ex, "POST"), "location": "body",
                                                   "name": "q", "values": ["1", "2", "3"]})
                self.assertEqual((len(asked.requests), asked.requests[0].sends), (1, 3))
                self.assertEqual(_Site.hits, ["POST /item"] * sent)
                self.assertEqual("refused" in got, not answer)

    async def test_the_host_and_credentials_cannot_be_fuzzed(self):
        ex = self.executor()
        ref = self.base_ref(ex)
        for args in ({"location": "header", "name": "Host", "values": ["evil.test"]},
                     {"location": "header", "name": "Cookie", "values": ["sid=1"]},
                     {"location": "path", "path": "/FUZZ", "values": ["/evil.test/"]},
                     {"location": "cookie", "name": "sid", "values": ["1"]}):
            with self.subTest(args=args):
                self.assertIn("refused", await self.step(ex, "fuzz", {"base_ref": ref, **args}))
        self.assertEqual(_Site.hits, [])

    async def test_a_fuzzed_path_cannot_reach_what_a_rule_denies(self):
        for value in ("admin/users", "%61dmin/users", "about/../admin/users"):
            with self.subTest(value=value):
                ex = self.executor(rules=_rules({"tool": "http_send", "path_prefix": "/admin",
                                                 "decision": "deny"}))
                got = await self.step(ex, "fuzz", {"path": "/FUZZ", "location": "path",
                                                   "values": ["about", value]})
                self.assertIn("denies", got["refused"])
                self.assertEqual(_Site.hits, [])
        self.assertEqual((await self.step(ex, "fuzz", {"path": "/FUZZ", "location": "path",
                                                       "values": ["about"]}))["answers"], 1)


class RulePathTests(unittest.TestCase):
    """A path prefix is compared with the path as a server reads it."""

    def _match(self, path: str, *rows: dict):
        rule = _rules(*rows).match(approvals.request_of("http_send", {"path": path}, agent="a"))
        return rule.decision.value if rule else ""

    def test_another_spelling_of_a_denied_path_is_denied(self):
        deny = {"tool": "http_send", "path_prefix": "/admin", "decision": "deny"}
        for path in ("/admin/x", "/%61dmin/x", "/%2561dmin", "/a/../admin/x", "/./admin", "/a/%2e%2e/admin"):
            with self.subTest(path=path):
                self.assertEqual(self._match(path, deny), "deny")
        self.assertEqual(self._match("/about/admin", deny), "")

    def test_an_allow_rule_is_not_reached_by_climbing_out_of_it(self):
        rows = ({"tool": "http_send", "path_prefix": "/admin/public", "decision": "allow"},
                {"tool": "http_send", "path_prefix": "/admin", "decision": "deny"})
        self.assertEqual(self._match("/admin/public/x", *rows), "allow")
        self.assertEqual(self._match("/admin/public/../users", *rows), "deny")


class CheckAndCallbackTests(_Tools):
    class _Leg:
        """A coded check that sends one write through its run."""
        name = "leg"
        run_context = None

        async def validate(self, finding, exchange):
            out = await self.run_context.target_transport().send(
                "POST", exchange.url, capability=self.name, body="q=b")
            raise RuntimeError(out.outcome)

    class _Registry:
        """A registry with one coded check, and a callback listener."""
        def __init__(self):
            self.collaborator = mock.Mock(**{"token.return_value": "t1", "was_hit.return_value": False,
                                             "url.return_value": "http://127.0.0.1:9/t1"})

        def for_lead(self, lead, exchange, run_context=None):
            leg = CheckAndCallbackTests._Leg()
            leg.run_context = run_context
            return [leg] if lead.vulnerability_class == "sql_injection" else []

    async def test_run_check_refuses_without_an_exchange_a_check_or_budget(self):
        ex = self.executor(registry=self._Registry(), max_sends=1)
        ref = self.base_ref(ex)
        with mock.patch.object(ex, "prove_with_checks") as prove:
            self.assertIn("base_ref", (await self.step(ex, "run_check", {"class": "sql_injection"}))["refused"])
            self.assertIn("no coded check", (await self.step(ex, "run_check", {
                "base_ref": ref, "class": "clickjacking"}))["outcome"])
            ex.budgets.take_send()
            self.assertIn("send budget spent", (await self.step(ex, "run_check", {
                "base_ref": ref, "class": "sql_injection"}))["refused"])
            prove.assert_not_called()

    async def test_run_check_on_a_write_asks_first(self):
        asked = _Asked(False)
        ex = self.executor(registry=self._Registry(), approver=asked)
        got = await self.step(ex, "run_check", {"base_ref": self.base_ref(ex, "POST"), "class": "sql_injection"})
        self.assertIn("declined", got["refused"])
        self.assertEqual([(r.tool, r.method) for r in asked.requests], [("run_check", "POST")])
        self.assertEqual((asked.requests[0].requests[0].body, _Site.hits), ("q=b", []))

    async def test_callbacks_need_a_listener_and_the_operators_setting(self):
        self.assertIn("no callback listener", (await self.step(self.executor(), "callback_url"))["refused"])
        off = self.executor(registry=self._Registry(), config={"validators": {"oob_callbacks_enabled": False}})
        self.assertIn("oob_callbacks_enabled", (await self.step(off, "callback_url"))["refused"])
        off.registry.collaborator.url.assert_not_called()
        on = self.executor(registry=self._Registry())
        self.assertIn("no callback URL", (await self.step(on, "callback_check"))["refused"])
        self.assertEqual((await self.step(on, "callback_url", {"for": "ssrf"}))["token"], "t1")
        self.assertEqual((await self.step(on, "callback_check"))["callbacks"],
                         [{"token": "t1", "for": "ssrf", "hit": False}])


class IdentityTests(_Tools):
    async def _login(self, ex: Executor) -> str:
        return (await self.step(ex, "http_send", {"path": "/login", "method": "POST", "body": "u=a"}))["ref"]

    async def test_an_adopted_session_is_used_and_never_shown(self):
        ex = self.executor(approver=_Asked())
        ref = await self._login(ex)
        got = await self.step(ex, "adopt_session", {"name": "alice", "ref": ref})
        self.assertEqual((got["identity"], got["holds"]), ("alice", ["Cookie"]))
        ref = (await self.step(ex, "http_send", {"path": "/me", "identity": "alice"}))["ref"]
        self.assertEqual(ex.traffic.get(ref)["response_body"], "alice")         # it was sent as alice
        self.assertIn(SECRET, _Site.cookies[-1])
        # A send without the name, and one as nobody, carry no session (control).
        for args in ({"path": "/me", "identity": "anonymous"}, {"path": "/me"}):
            await self.step(ex, "http_send", args)
            self.assertEqual(_Site.cookies[-1], "")
        ctx = StepContext()
        shown = [system_prompt(ex, ctx), render_state(ex, ctx, "", None), json.dumps(got),
                 json.dumps(ex.traces.search("", reader="other")), json.dumps(ex.decisions)]
        for part in ("request", "response_headers"):
            for r in ex.traffic.refs():
                shown.append(json.dumps(await self.step(ex, "read_exchange", {"ref": r, "part": part})))
        self.assertNotIn(SECRET, "\n".join(shown))

    async def test_a_token_field_is_adopted_and_a_missing_one_refused(self):
        ex = self.executor(approver=_Asked())
        ref = await self._login(ex)
        self.assertIn("no token", (await self.step(ex, "adopt_session", {
            "name": "bob", "ref": ref, "token_field": "data.nope"}))["refused"])
        got = await self.step(ex, "adopt_session", {"name": "bob", "ref": ref, "token_field": "data.token"})
        self.assertEqual(got["holds"], ["Authorization", "Cookie"])
        self.assertNotIn(TOKEN, json.dumps(got))

    async def test_unknown_reserved_and_operator_identities_are_refused(self):
        ex = self.executor(approver=_Asked())
        ref = await self._login(ex)
        ex.identities.add("admin", {"Cookie": "sid=op"}, source="operator")
        for name in ("admin", "default", "anonymous", "a b", ""):
            with self.subTest(name=name):
                self.assertIn("refused", await self.step(ex, "adopt_session", {"name": name, "ref": ref}))
        before = list(_Site.hits)
        self.assertIn("no identity", (await self.step(ex, "http_send", {"path": "/me", "identity": "eve"}))["refused"])
        self.assertIn("refused", await self.step(ex, "crawl", {"identity": "eve"}))
        self.assertEqual(_Site.hits, before)

    async def test_an_answer_without_a_session_gives_none(self):
        ex = self.executor()
        ref = (await self.step(ex, "http_send", {"path": "/about"}))["ref"]
        self.assertIn("set no cookie", (await self.step(ex, "adopt_session", {"name": "x", "ref": ref}))["refused"])
        self.assertIn("no exchange", (await self.step(ex, "adopt_session", {"name": "x", "ref": "0" * 64}))["refused"])


class ReadingAndNotebookTests(_Tools):
    async def test_read_exchange_pages_and_refuses_an_unknown_one(self):
        ex = self.executor()
        ref = self.base_ref(ex, response_body="x" * 7000)
        first = await self.step(ex, "read_exchange", {"ref": ref[:12]})
        rest = await self.step(ex, "read_exchange", {"ref": ref, "offset": first["next_offset"]})
        self.assertEqual(len(first["text"]) + len(rest["text"]), 7000)
        self.assertNotIn("next_offset", rest)
        self.assertIn("refused", await self.step(ex, "read_exchange", {"ref": "0" * 64}))
        self.assertIn("refused", await self.step(ex, "read_exchange", {"ref": ref, "part": "raw"}))

    async def test_site_map_counts_what_nobody_tested(self):
        ex = self.executor()
        self.base_ref(ex)
        ex.surface.add("POST /login")
        self.assertEqual((await self.step(ex, "site_map"))["untested"], 2)
        await self.step(ex, "coverage", {"endpoint": "GET /item", "class": "sqli", "outcome": "testing"})
        got = await self.step(ex, "site_map")
        self.assertEqual((got["total"], got["untested"]), (2, 1))

    async def test_a_guide_is_loaded_and_an_unknown_one_refused(self):
        ex = self.executor()
        self.assertIn("refused", await self.step(ex, "load_skill", {"name": "../../config"}))
        name = (await self.step(ex, "load_skill", {"name": "nope"}))["skills"][0]
        self.assertEqual((await self.step(ex, "load_skill", {"name": name}))["loaded"], [name])
        self.assertIn(f"== {name} ==", system_prompt(ex, StepContext()))
        self.assertNotIn(f"== {name} ==", system_prompt(ex, StepContext(agent="other")))

    async def test_a_model_row_never_replaces_what_a_coded_check_recorded(self):
        ex = self.executor()
        ex.notebook.cover("GET /item", "sqli", "lead", by="harness")
        row = {"endpoint": "GET /item", "class": "sqli", "outcome": "clean", "detail": "looked fine"}
        self.assertIn("coded check", (await self.step(ex, "coverage", row))["refused"])
        self.assertIn("needs a detail", (await self.step(ex, "coverage", {
            "endpoint": "GET /b", "class": "sqli", "outcome": "clean"}))["refused"])
        self.assertIn("refused", await self.step(ex, "coverage", {"endpoint": "GET /b", "class": "x", "outcome": "proven"}))

    async def test_a_todo_belongs_to_the_agent_that_wrote_it(self):
        ex = self.executor()
        await self.step(ex, "todo", {"add": ["check /item"]}, StepContext(agent="one"))
        await self.step(ex, "todo", {"done": [1]}, StepContext(agent="two"))
        self.assertEqual(ex.notebook.open_todos("one"), [{"id": 1, "text": "check /item"}])
        await self.step(ex, "todo", {"done": [1]}, StepContext(agent="one"))
        self.assertEqual(ex.notebook.open_todos("one"), [])

    async def test_the_pool_tools_are_refused_outside_mode_auto(self):
        ex = self.executor()
        for tool in ("start_agent", "message_agent", "wait_agents", "view_agents"):
            with self.subTest(tool=tool):
                self.assertIn("mode auto", (await self.step(ex, tool, {"task": "x"}))["refused"])
        self.assertNotIn("start_agent", system_prompt(ex, StepContext()))


if __name__ == "__main__":
    unittest.main()
