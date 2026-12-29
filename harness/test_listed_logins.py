"""The address of a login in engagement_terms.password_accounts is kept from the senders that have a way of their
own: sqlmap and ffuf, the unsafe agent's shell and the harness's browser. Real sockets on 127.0.0.1; beside each
refusal stands an address that is not listed and still gets its request."""
import asyncio
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from harness import browser_driver_storage, config_model, engagement_terms, ffuf_runner, tool_runner
from harness import test_browser_storage_form as form
from harness import test_discovery_ffuf_in_run as ffuf_run
from harness import test_target_policy_every_sender as every
from harness.api_surface_discovery import SurfaceResult
from harness.browser_driver import PlaywrightDriver, playwright_available
from harness.engagement_terms import EngagementTerms
from harness.models import Finding, HttpExchange
from harness.run_context import RunContext
from harness.target_request_policy import TargetRequestPolicy
from harness.testing_fixtures import login_pages as lp
from harness.testing_fixtures import storage_pages as sp
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators.sqlmap import SqlmapValidator

setUpModule, tearDownModule = module_temp_store()
WHY = "the password check alone"
LISTED = ("/login", "/LOGIN/", "//login", "/a/../login", "/%6cogin", "/%256cogin", "/login;x=1", "/a;x/../login", "/login?next=%2F",
          "/login#x", "/login.", "/login%00.md")
OTHERS = ("/logins", "/login/help", "/", "/account?to=/login")


def section(*logins: str, account: str = "zoe") -> dict:
    return {"password_accounts": [{"login": login, "account": f"{account}{i or ''}"} for i, login in enumerate(logins)]}


def terms(*logins: str) -> EngagementTerms:
    return EngagementTerms.from_mapping(section(*logins))


class PlainDataTests(unittest.TestCase):
    def test_the_addresses_travel_without_a_name(self):
        sent = TargetRequestPolicy(terms=terms("http://B\u00fccher.test:80/%4Cogin;x=1", "http://t.test/caf\u00e9%3Fa"))
        text = json.dumps(sent.to_plain())
        self.assertTrue(text.isascii())
        self.assertNotIn("zoe", text)
        got = TargetRequestPolicy.from_plain(json.loads(text))
        self.assertEqual((got.terms.listed_logins, got.terms.password_accounts), (sent.terms.listed_logins, ()))
        self.assertEqual(got.to_plain(), sent.to_plain())
        self.assertFalse(got.restricts)
        self.assertTrue(got.listed_login_denial("http://xn--bcher-kva.test/login"))

    def test_the_names_of_one_origin(self):
        for listed, same, apart in (
                ("http://localhost:8080/login", ("http://127.0.0.1:8080/login", "http://[::1]:8080/login", "http://LOCALHOST.:8080/login"),
                 ("http://127.0.0.1:8081/login", "http://localhost/login", "https://localhost:8080/login", "http://127.0.0.2:8080/login")),
                ("https://t.test/login", ("http://t.test/login", "http://t.test:80/login", "https://t.test:443/login"),
                 ("http://t.test:443/login", "https://t.test:80/login", "http://t.test:8080/login", "http://u.test/login"))):
            sent = TargetRequestPolicy.from_plain(TargetRequestPolicy(terms=terms(listed)).to_plain())
            for url in (listed, *same):
                self.assertTrue(sent.listed_login_denial(url), url)
                self.assertTrue(terms(url).tool_denial(category="sql_injection", target_url=listed), url)
            for url in apart:
                self.assertEqual(sent.listed_login_denial(url), "", url)
        with self.assertRaises(ValueError):     # one account of one host
            EngagementTerms.from_mapping({"password_accounts": [{"login": f"http://{h}/login", "account": "zoe"} for h in ("localhost", "[::1]")]})

    def test_an_empty_list_adds_nothing(self):
        self.assertNotIn("listed_logins", EngagementTerms().to_mapping())
        self.assertEqual(EngagementTerms().tool_denial(category="sql_injection", target_url="http://t.test/login"), "")

    def test_the_key_is_the_process_s_own(self):
        for bad in ("http://t.test/", [7], ["/login"], {}):
            with self.subTest(bad), self.assertRaises(ValueError):
                EngagementTerms.from_mapping({"listed_logins": bad})
        with self.assertRaises(ValueError):
            config_model.build_config({"engagement_terms": {"listed_logins": ["http://t.test/login"]}})


class ToolTests(unittest.TestCase):
    def test_a_launch_is_refused_before_a_process_starts(self):
        token = engagement_terms.bind(terms("http://127.0.0.1:9/login"))
        self.addCleanup(engagement_terms.unbind, token)
        with patch("subprocess.Popen", side_effect=AssertionError("started")), patch.object(tool_runner, "_force_remove", return_value=True):
            for run in (lambda url: tool_runner.run_process(["tool"], timeout=5, category="sql_injection", target_url=url),
                        lambda url: tool_runner.run("image", [], timeout=5, category="sql_injection", target_url=url)):
                with self.assertRaisesRegex(tool_runner.ToolRefusedByTerms, f"not tested: {WHY}"):
                    run("http://127.0.0.1:9/Login/?user=a")
                with self.assertRaisesRegex(AssertionError, "started"):
                    run("http://127.0.0.1:9/logins")
            found = ffuf_runner.run_sync("http://127.0.0.1:9/login/", state_changing=True)
        self.assertIn(WHY, found.error)

    def test_sqlmap_in_a_run(self):
        origin = every._Origin("127.0.0.1", {p: every._html("ok") for p in ("/login", "/other")}.get)
        self.addCleanup(origin.close)

        async def scan(path, logins):
            started = []

            async def launch(_self, cmd, *_a, **_kw):
                started.append(cmd)
                raise FileNotFoundError
            async with RunContext.create(allowed_hosts=["127.0.0.1"], config={"engagement_terms": section(*logins)},
                                         gate_config={"active_enabled": True}) as run:
                check = SqlmapValidator(allowed_hosts=["127.0.0.1"], run_context=run)
                exchange = HttpExchange(url=f"{origin.origin}{path}?id=1", method="GET", response_status=200, response_body="ok")
                with patch.object(SqlmapValidator, "_launch", launch):
                    result = await check.validate(Finding(vulnerability_class="sqli", confidence=0.9, severity="high", summary="s",
                                                          evidence="e", suggested_test="t", basis="inferred"), exchange)
            return result, len(started)
        login = origin.origin + "/login"
        result, started = asyncio.run(scan("/login", [login]))
        self.assertEqual((result.status, started), ("skipped", 0), result.summary)
        self.assertIn(f"not tested: {WHY}", result.summary)
        self.assertEqual(asyncio.run(scan("/other", [login]))[1], 1)
        self.assertEqual(asyncio.run(scan("/login", []))[1], 1)


class FfufRunTests(ffuf_run.FfufInRunTests, unittest.TestCase):
    """Only the listed directory of several is left out."""

    def test_one_directory_is_left_out(self):
        async def go():
            async with RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=500,
                                         config={"engagement_terms": section(self.target.base + "/login")}) as run:
                disc = ffuf_run.SurfaceDiscovery(self.target.base, allowed_hosts=["127.0.0.1"], run_context=run, ffuf_in_runs=True)
                return [(await disc._ffuf_through_run(SurfaceResult(self.target.base), at, 5, ffuf_run._IMAGE_ID, "pinned"))[0].error
                        for at in ("/login/", "/files/")]
        listed, other = asyncio.run(go())
        self.assertIn(f"not tested: {WHY}", listed)
        self.assertNotIn(WHY, other or "")
        self.assertEqual(len(self.launched), 1)


# The inherited cases have a module of their own.
for _name in [n for n in dir(ffuf_run.FfufInRunTests) if n.startswith("test_")]:
    setattr(FfufRunTests, _name, None)


class EgressTests(every.EgressProxyTests, unittest.IsolatedAsyncioTestCase):
    """Its set-up: the proxy between a client and a server, both on real sockets."""

    async def test_a_listed_login_gets_nothing(self):
        plain = TargetRequestPolicy.from_plain(TargetRequestPolicy(terms=terms(every.ORIGIN + "/login")).to_plain())
        self.limit(plain, approved=True, allow_writes=True)
        for method in ("GET", "POST"):
            for target in LISTED:
                self.assertEqual(await self.ask(target, method, body=b"a=b"), 403, target)
            for target in ("/login", "http://shop.test/%6cogin"):
                self.assertEqual(await self.ask("/", method, headers=f"X-Original-URL: {target}\r\n"), 403, target)
        self.assertEqual(self.upstream.requests, [])
        self.assertTrue(all(WHY in r for r in self.reasons() if r.startswith("target_policy")))
        self.assertNotIn("zoe", self.log.getvalue())
        for target in OTHERS:
            self.assertEqual(await self.ask(target, "POST", body=b"a=b"), 200, target)
        self.assertEqual(len(self.upstream.requests), len(OTHERS))
        self.limit(TargetRequestPolicy(terms=terms()), approved=True, allow_writes=True)
        self.assertEqual(await self.ask("/login", "POST"), 200)

    async def test_another_name_of_the_server(self):
        self.limit(TargetRequestPolicy(terms=terms("http://shop.test/login")))
        self.proxy.agent.origin = "http://127.0.0.1:8080"
        self.assertEqual(await self.ask("/login"), 403)
        self.assertEqual(await self.ask("/other"), 200)


for _name in [n for n in dir(every.EgressProxyTests) if n.startswith("test_")]:
    setattr(EgressTests, _name, None)


class ShellTests(every.ShellTests, unittest.IsolatedAsyncioTestCase):
    async def test_the_page_tool_and_the_command(self):
        for target in ("http://shop.test:8080/", "http://127.0.0.1:8080/"):
            tools = self.shell(TargetRequestPolicy(terms=terms(target + "login", target)), target=target)
            self.assertIn(WHY, (await self.run_tool(tools, "browser", {"path": "/%6cogin"}))["refused"])
            self.assertEqual(self.calls, [])
            # A command names no address: the proxy judges each request, also where the site's root is a listed login.
            for tool, args in (("bash", None), ("browser", {"path": "/account"})):
                self.assertNotIn("refused", await self.run_tool(tools, tool, args))
            sent = self.calls[0]["policy"].to_plain()["terms"]["listed_logins"]
            named = target.replace("127.0.0.1", "localhost")        # the one form of this machine's names
            self.assertEqual((sent, self.calls[0]["origin"]), ([named + "login", named], target.rstrip("/")))
            engaged = self.calls[0]["policy"].terms
            self.assertEqual(engaged.tool_denial(category="agent_shell", target_url=target), "")


for _name in [n for n in dir(every.ShellTests) if n.startswith("test_")]:
    setattr(ShellTests, _name, None)


@unittest.skipUnless(playwright_available(), "Playwright's Chromium is not installed")
class BrowserTests(unittest.TestCase):
    def test_a_page_s_write(self):
        page = every._html("<script>for (const [p, m] of [['/login', 'POST'], ['/LOGIN;a', 'PUT'], ['/other', 'POST'], ['/login', 'GET']])"
                           " fetch(p, {method: m, body: m === 'GET' ? undefined : 'a=b'})</script>")
        origin = every._Origin("127.0.0.1", lambda path: page if path == "/" else every._html("ok"))
        self.addCleanup(origin.close)

        async def go(logins):
            async with RunContext.create(allowed_hosts=["127.0.0.1"], config={"engagement_terms": section(*logins)},
                                         gate_config={"active_enabled": True, "allow_mutating_replay": True}) as run:
                return await PlaywrightDriver().visit(origin.origin + "/", wait_ms=800, scope=run.scope, gate=run.gate,
                                                      budget=run.budget, run_context=run)
        seen = asyncio.run(go([origin.origin + "/login"]))
        self.assertEqual(sum(WHY in reason for reason in seen.blocked_requests), 2, seen.blocked_requests)
        self.assertEqual(sorted(p for p in origin.paths() if p != "/"), ["/login", "/other"])
        asyncio.run(go([]))
        self.assertEqual(origin.paths().count("/login"), 3)     # the read of the first visit, the read and the write of this one


    def test_a_read_that_names_a_listed_account(self):
        asked = ["/login?user=zoe&password=x", "/LOGIN?next=a&user=ZOE", "/login?user=amy&password=x", "/login", "/other?user=zoe"]
        page = every._html(f"<script>for (const p of {json.dumps(asked)}) fetch(p)</script>")
        origin = every._Origin("127.0.0.1", lambda path: page if path == "/" else every._html("ok"))
        self.addCleanup(origin.close)

        async def admit(*_a, **_kw):
            return None

        async def go(url, in_run=True, admission=None):
            async with RunContext.create(allowed_hosts=["127.0.0.1"], config={"engagement_terms": section(listed)},
                                         gate_config={"active_enabled": True}) as run:
                run.admission = admission
                return await PlaywrightDriver().visit(url, wait_ms=800, scope=run.scope, gate=run.gate, budget=run.budget,
                                                      run_context=run if in_run else None)
        listed = origin.origin.replace("127.0.0.1", "localhost") + "/login"
        seen = asyncio.run(go(origin.origin + "/"))
        self.assertEqual(sum(WHY in reason for reason in seen.blocked_requests), 2, seen.blocked_requests)
        self.assertEqual(len([p for p in origin.paths() if p != "/"]), 3, origin.paths())
        before = len(origin.paths())
        # A visit without a run has the list from its gate; an unsafe agent's run asks its admission step too.
        for how in ((True,), (False,), (True, SimpleNamespace(admit=admit, give_back=lambda: None))):
            asyncio.run(go(origin.origin + asked[0], *how))
        self.assertEqual(len(origin.paths()), before)
        asyncio.run(go(origin.origin + "/login"))
        self.assertEqual(len(origin.paths()), before + 1)


@unittest.skipUnless(form.base._CHROMIUM, form.NOT_INSTALLED)
class OwnLoginTests(form.FormCase, unittest.TestCase):
    """The declared login a check types into a page."""

    def typed(self, account: str, *, marked: bool = True, declared: str = ""):
        create, send = RunContext.create, browser_driver_storage.TunnelSeat.send_own

        def with_list(**kw):
            return create(**kw, config={"engagement_terms": section(self.at + "/login", account=account)})

        async def send_own(seat, *args, own_login=False):
            if declared:
                seat.router.run_context.sessions.set_login("alice", {**form.base.LOGIN, "body": {
                    **form.base.LOGIN["body"], "password": declared}}, self.at)
            return await send(seat, *args, own_login=own_login and marked)
        enter = form.base.Target.__enter__

        def entered(target):
            out = enter(target)
            self.at = target.base
            return out
        with patch.object(RunContext, "create", with_list), patch.object(form.base.Target, "__enter__", entered), \
                patch.object(browser_driver_storage.TunnelSeat, "send_own", send_own):
            return self.judge("token")

    def test_only_the_marked_login_with_its_own_password(self):
        self.assertIn("token", lp.FOUND)
        for kw, logins in (({"account": "zoe"}, 1), ({"account": sp.USER}, 1), ({"account": "zoe", "marked": False}, 0),
                           ({"account": sp.USER, "declared": "another"}, 0)):
            with self.subTest(**kw):
                result, shop, _ = self.typed(**kw)
                self.assertEqual((result.status, shop.logins), ("confirmed" if logins else "skipped", logins), result.summary)
                self.assertEqual(WHY in result.summary, not logins)


if __name__ == "__main__":
    unittest.main()
