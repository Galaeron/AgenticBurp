"""The engagement's limits hold for the senders that are not the Python transport: the
unsafe agent's start and its container's egress proxy, test plans that Burp runs, and the
mitmproxy addon.

One policy decides everywhere (`TargetRequestPolicy.denial_reason`). A table that the Java
tests read too, and random spellings, show that the raw request targets a proxy reads get
its answer. Each refusal has a control that passes; with nothing set nothing is refused.
"""
from __future__ import annotations

import ast
import asyncio
import datetime as dt
import io
import json
import logging
import random
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from harness import (config_model, egress_proxy as ep, engagement_terms, ffuf_runner, plane_limits,
                     request_meaning, store, target_request_policy, tool_runner, wire_raw)
from harness.browser_driver import PlaywrightDriver, evaluate_browser_request, playwright_available
from harness.engagement_terms import EngagementTerms
from harness.models import Finding, HttpExchange
from harness.run_context import RunContext
from harness.target_request_policy import TargetRequestPolicy, bound, unjudged_tool_denial
from harness.test_browser_credential_isolation_callers import _html, _Origin
from harness.test_egress_proxy import _Resolver, _send, _Upstream
from harness.test_plane_dispatch import _PlaneRouteFixture, _query
from harness.testing_fixtures.fake_store import module_temp_store
from harness.unsafe_agent import operations, precondition, shell
from harness.unsafe_agent.gates import Budgets, Limits
from harness.unsafe_agent.loop import ModelReply
from harness.unsafe_agent.run import _shell_for, run_unsafe_agent
from harness.validators.sqlmap import SqlmapValidator

setUpModule, tearDownModule = module_temp_store()

ROOT = Path(__file__).resolve().parent.parent
CASES = ROOT / "burp-extension/src/test/resources/excluded_path_cases.txt"
ORIGIN = "http://shop.test"
NOON = dt.datetime(2027, 1, 15, 12, 0, tzinfo=dt.timezone.utc)
CLOSED = {"start": "2020-01-01", "end": "2020-01-02"}


def cases() -> list[tuple[bool, str, str]]:
    """(denied, excluded prefix, request target) rows of the shared table."""
    rows = [line.split(" ") for line in CASES.read_text(encoding="utf-8").splitlines()
            if line and not line.startswith("//")]
    return [(verdict == "denied", prefix, target) for verdict, prefix, target in rows]


def policy(*prefixes: str, **terms) -> TargetRequestPolicy:
    return TargetRequestPolicy(excluded_path_prefixes=prefixes,
                               terms=EngagementTerms.from_mapping(terms))


def around_now(*, open_now: bool) -> str:
    """daily_hours (UTC) that are open, or closed, for hours on both sides of now."""
    hour = dt.datetime.now(dt.timezone.utc).hour
    first, last = (hour - 3) % 24, (hour + 3) % 24
    return f"{first:02d}:00-{last:02d}:00" if open_now else f"{last:02d}:00-{first:02d}:00"


# -- one meaning -----------------------------------------------------------------

class OneMeaningTests(unittest.TestCase):
    def test_the_table_is_what_denial_reason_says(self):
        self.assertGreater(len(cases()), 60)
        for denied, prefix, target in cases():
            with self.subTest(prefix=prefix, target=target):
                limits = policy(prefix)
                self.assertEqual(bool(limits.wire_denial(ORIGIN, target)), denied)
                if "#" not in target:       # a URL's own fragment is never sent
                    self.assertEqual(limits.wire_denial(ORIGIN, target),
                                     limits.denial_reason(ORIGIN + target))

    def test_random_spellings_get_the_answer_of_denial_reason(self):
        rng = random.Random(20270115)
        limits = policy("/logout", "/admin/delete")
        pieces = ["/", "//", "/./", "/../", "%2f", "%2F", "%252f", "%2e%2e", "..", "\\", "%5c",
                  "%00", "%zz", "%", "?", ";", "%3b", ";x=1", "a", "logout", "Logout", ".", "%20", "%6cogout", "%256cogout",
                  "admin", "delete", "%64elete", "%c3%a9", "%ff", "-help", "%20", "+"]
        plain = TargetRequestPolicy.from_plain(json.loads(json.dumps(limits.to_plain())))
        agent = ep.AgentPolicy(max_requests=1, policy=plain, origin=ORIGIN)
        denied = 0
        for _ in range(6000):
            target = "/" + "".join(rng.choice(pieces) for _ in range(rng.randint(1, 7)))
            expected = limits.denial_reason(ORIGIN + target)
            self.assertEqual(limits.wire_denial(ORIGIN, target), expected, target)
            got = agent.refusal("GET", "HTTP://SHOP.test:80" + target)
            self.assertEqual(got, f"target_policy: {expected}" if expected else "", target)
            denied += bool(expected)
        self.assertGreater(denied, 500)
        self.assertLess(denied, 5500)

    def test_raw_bytes_and_control_characters_never_pass_as_something_else(self):
        self.assertTrue(policy("/caf\u00e9").wire_denial(ORIGIN, "/caf\u00e9".encode()))
        for target in (b"/logout\t", b"/log\tout", b"/caf\xe9", b"/a\x7f"):
            with self.subTest(target=target):
                self.assertTrue(policy("/logout").wire_denial(ORIGIN, target))

    def test_without_an_excluded_path_the_origin_alone_is_judged(self):
        for target in ("/..\\..\\etc", "/%zz", "/a%0d%0ab", "/f%01"):
            self.assertEqual(policy(end="2999-01-01").wire_denial(ORIGIN, target), "")
            self.assertEqual(plane_limits.refusal(policy(end="2999-01-01"), ORIGIN + target), "")
            for limits in (policy(**CLOSED), policy(excluded_hosts=["shop.test"]), policy("/logout"),
                           TargetRequestPolicy(captured_only=True)):
                self.assertTrue(limits.wire_denial(ORIGIN, target))
                self.assertTrue(plane_limits.refusal(limits, ORIGIN + target))
        for url in (ORIGIN, ORIGIN + "?a", ORIGIN + "/%4cOGOUT"):
            self.assertEqual(bool(plane_limits.refusal(policy("/logout"), url)), "OGOUT" in url, url)

    def test_an_empty_policy_does_not_judge_a_target_at_all(self):
        for target in (b"/%zz", b"/a\\b", b"/a\x00b", b"*", b"/logout"):
            self.assertEqual(TargetRequestPolicy().wire_denial(ORIGIN, target), "")

    def test_the_policy_survives_the_way_into_the_container(self):
        full = config_model.build_config({
            "transport": {"excluded_path_prefixes": ["/logout", "/caf\u00e9/", "/a%20b"]},
            "engagement_terms": {"start": "2027-01-11", "end": "2027-01-22", "timezone": "-03:30",
                                 "daily_hours": "22:00-24:00", "max_phase": "scanning",
                                 "excluded_hosts": ["*.b\u00fccher.test", "pay.test", "10.0.0.0/8"],
                                 "forbidden_tool_categories": ["sql_injection"],
                                 "operator": "Synthetic Operator"}})
        sent = TargetRequestPolicy.from_config(full)
        text = json.dumps(sent.to_plain())
        self.assertTrue(text.isascii())
        self.assertNotIn("Operator", text)
        got = TargetRequestPolicy.from_plain(json.loads(text))
        self.assertEqual(got.excluded_path_prefixes, sent.excluded_path_prefixes)
        for name in ("start", "end", "daily_hours", "max_phase", "forbidden_tool_categories"):
            self.assertEqual(getattr(got.terms, name), getattr(sent.terms, name), name)
        self.assertEqual(got.terms.timezone.utcoffset(None), sent.terms.timezone.utcoffset(None))
        for host, denied in (("a.xn--bcher-kva.test", True), ("pay.test", True), ("10.9.9.9", True),
                             ("shop.test", False)):
            self.assertEqual(bool(got.terms.host_denial(f"http://{host}/")), denied, host)

    def test_a_policy_that_cannot_be_read_is_an_error(self):
        good = policy("/logout").to_plain()
        TargetRequestPolicy.from_plain(good)
        for bad in (None, {}, [], "x", {**good, "captured_only": "false"}, {**good, "more": 1},
                    {**good, "excluded_path_prefixes": "/logout"},
                    {**good, "excluded_path_prefixes": ["logout"]},
                    {**good, "excluded_path_prefixes": ["/a/../logout"]},
                    {**good, "excluded_path_prefixes": [7]}, {**good, "terms": None},
                    {**good, "terms": {"end": "soon"}}, {**good, "terms": {"until": "2027-01-01"}},
                    {k: v for k, v in good.items() if k != "terms"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                TargetRequestPolicy.from_plain(bad)


class SecondsLeftTests(unittest.TestCase):
    def test_the_nearest_close_counts(self):
        for terms, seconds in (({}, None), ({"start": "2027-01-01"}, None),
                               ({"end": "2027-01-15T12:01:00Z"}, 60), ({"end": "2027-01-15"}, 43200),
                               ({"daily_hours": "08:00-18:00"}, 21600),
                               ({"daily_hours": "08:00-18:00", "timezone": "+01:00"}, 18000),
                               ({"daily_hours": "11:00-02:00"}, 50400),
                               ({"daily_hours": "08:00-24:00"}, 43200),
                               ({"daily_hours": "08:00-18:00", "end": "2027-01-15T13:00:00Z"}, 3600),
                               ({"daily_hours": "13:00-18:00"}, 0), ({"end": "2027-01-14"}, 0)):
            with self.subTest(terms=terms):
                self.assertEqual(EngagementTerms.from_mapping(terms).seconds_left(NOON), seconds)


REWRITES = ("/logout", "//logout", "logout", "/%6cogout", "/logout;x=1", "http://shop.test/logout",
            "HTTPS://shop.test/a/../logout?b", "/logout#a")


class RewriteHeaderTests(unittest.TestCase):
    """X-Original-URL and its kin name a path; every sender judges it."""

    def test_the_policy(self):
        limits = policy("/logout")
        for value in REWRITES:
            for headers in ({"X-Original-URL": value}, [("a", "b"), ("x_rewrite_url", value)],
                            {"X-Override-URL": value}):
                self.assertIn("path policy", limits.denial_reason(ORIGIN + "/", headers), headers)
        for headers in ({}, None, {"X-Original-URL": "/logout-help"}, {"X-Original-URL": ""},
                        {"X-Original": "/logout"}, {"Referer": "/logout"}):
            self.assertEqual(limits.denial_reason(ORIGIN + "/", headers), "", headers)
        self.assertEqual(TargetRequestPolicy().denial_reason(ORIGIN + "/", {"X-Original-URL": "/%zz"}), "")
        self.assertEqual(policy(max_phase="scanning").denial_reason(ORIGIN + "/", {"X-Original-URL": "/%zz"}), "")

    def test_the_transport_the_session_and_the_wire(self):
        config = {"transport": {"excluded_path_prefixes": ["/logout"]}}
        origin = _Origin("127.0.0.1", {"/": _html("ok")}.get)
        self.addCleanup(origin.close)

        async def outcomes(value, config):
            async with RunContext.create(allowed_hosts=["127.0.0.1"], config=config,
                                         gate_config={"active_enabled": True}) as run:
                url, named = origin.origin + "/", {"X-Original-URL": value}
                run.sessions.register("s", "alice", {"Cookie": "a=1", **named}, allowed_origins=[origin.origin])
                transport = run.target_transport()
                sent = [await transport.send("GET", url, headers=named, capability="t"),
                        await transport.send("GET", url, capability="t", session_ref="s")]
                wire = []
                for headers, session in ((tuple(named.items()), None), ((), "s")):
                    try:
                        wire_raw._admit(wire_raw._sends(run, [wire_raw.WireRequest("GET", url, headers)],
                                                        capability="t", session_ref=session, case_ref="")[0])
                        wire.append("ok")
                    except wire_raw._Refused as e:
                        wire.append(e.outcome)
                browser = evaluate_browser_request(
                    url=url, method="GET", resource_type="fetch", is_navigation=False, run_origin=origin.origin,
                    scope=run.scope, target_policy=run.target_policy, headers=named)
                return [o.outcome for o in sent] + wire + ["ok" if browser.allow else "blocked"]
        self.assertEqual(asyncio.run(outcomes("/%6cogout", config)), ["blocked"] * 5)
        self.assertEqual(origin.paths(), [])
        self.assertEqual(asyncio.run(outcomes("/admin", config)), ["ok"] * 5)
        self.assertEqual(asyncio.run(outcomes("/logout", {})), ["ok"] * 5)
        self.assertEqual(len(origin.paths()), 4)

    @unittest.skipUnless(playwright_available(), "Playwright's Chromium is not installed")
    def test_a_script_in_the_browser(self):
        page = _html("<script>fetch('/a', {headers: {'X-Original-URL': '/logout'}});"
                     "fetch('/b', {headers: {'X-Original-URL': '/c'}})</script>")
        origin = _Origin("127.0.0.1", {"/": page}.get)
        self.addCleanup(origin.close)

        async def go(config):
            async with RunContext.create(allowed_hosts=["127.0.0.1"], config=config,
                                         gate_config={"active_enabled": True}) as run:
                await PlaywrightDriver().visit(origin.origin + "/", wait_ms=800, scope=run.scope, gate=run.gate,
                                               budget=run.budget, run_context=run)
        asyncio.run(go({"transport": {"excluded_path_prefixes": ["/logout"]}}))
        self.assertIn("/b", origin.paths())
        self.assertNotIn("/a", origin.paths())
        origin.got.clear()
        asyncio.run(go({}))
        self.assertIn("/a", origin.paths())

    def test_a_header_a_check_sends_to_name_a_path_is_on_the_list(self):
        from harness.validators import access_bypass_validator
        sent = {name.lower() for name in access_bypass_validator._REWRITE_HEADERS}
        shaped = re.compile(r"x-[a-z-]*(?:ur[li]|path|destination)", re.I)
        for path in (ROOT / "harness").rglob("*.py"):
            if path.name != "request_meaning.py" and not path.name.startswith("test_") and "testing_fixtures" not in path.parts:
                sent |= {node.value.lower() for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
                         if isinstance(node, ast.Constant) and isinstance(node.value, str)
                         and shaped.fullmatch(node.value)}
        self.assertIn("x-original-url", sent)
        self.assertLessEqual(sent, request_meaning.REWRITE_HEADERS)

    def test_the_operators_rules_read_the_same_list(self):
        for name in request_meaning.REWRITE_HEADERS:
            self.assertEqual(request_meaning.asked_paths(ORIGIN + "/", {name: "/logout"}), ("/", "/logout"))

    def test_the_extension_knows_the_same_headers(self):
        java = (ROOT / "burp-extension/src/main/java/com/harness/llm/logic/EngagementLimits.java").read_text("utf-8")
        named = re.search(r"REWRITE_HEADERS = Set\.of\((.*?)\)", java, re.S)[1]
        self.assertEqual(set(re.findall(r'"([^"]+)"', named)), set(request_meaning.REWRITE_HEADERS))


class ToolWithoutARunTests(unittest.IsolatedAsyncioTestCase):
    """sqlmap and ffuf aimed straight at the target: nobody can judge their requests."""
    REFUSING = ((TargetRequestPolicy(captured_only=True), "transport.captured_only"),
                (policy("/logout"), "transport.excluded_path_prefixes"))

    async def launches(self, limits) -> tuple[str, str, int]:
        """(ffuf's error, sqlmap's summary, programs started) under `limits`."""
        started = []

        def program(*args, **kw):
            started.append(args)
            raise FileNotFoundError("no program in this test")
        with bound(limits), patch.object(tool_runner, "run", program), \
                patch.object(tool_runner, "run_process", program):
            ffuf = ffuf_runner.run_sync(ORIGIN + "/", state_changing=True)
            sqlmap = SqlmapValidator(allowed_hosts=["shop.test"])._request_step_limits(
                Finding(vulnerability_class="sqli", confidence=0.5, severity="low", summary="", evidence="",
                        suggested_test="", basis="derived"),
                HttpExchange(url=ORIGIN + "/?id=1", method="GET", response_status=200))
        return ffuf.error or "", getattr(sqlmap, "summary", ""), len(started)

    async def test_refused_and_the_setting_is_named(self):
        for limits, setting in self.REFUSING:
            ffuf, sqlmap, started = await self.launches(limits)
            self.assertIn(setting, ffuf)
            self.assertIn(setting, sqlmap)
            self.assertEqual(started, 0)
        for limits in (TargetRequestPolicy(), policy(end="2999-01-01")):
            ffuf, sqlmap, started = await self.launches(limits)
            self.assertNotIn("not launched", ffuf + sqlmap)
            self.assertEqual(started, 1)

    def test_whose_policy(self):
        def refused():
            return unjudged_tool_denial()
        with patch.object(target_request_policy, "_DEFAULT", [None]):
            with patch.object(config_model, "load_config", lambda: config_model.build_config(
                    {"transport": {"captured_only": True}})):
                self.assertIn("captured_only", refused())
            with patch.object(config_model, "load_config", side_effect=config_model.ConfigError(["bad"])):
                self.assertIn("cannot be read", refused())
            target_request_policy.set_default(TargetRequestPolicy())
            self.assertEqual(refused(), "")
            with bound(policy("/logout")):
                self.assertIn("excluded_path_prefixes", refused())
            self.assertEqual(refused(), "")

    def test_the_orchestrator_sets_it(self):
        from harness.orchestrator import Orchestrator
        with patch.object(target_request_policy, "_DEFAULT", [None]):
            before = engagement_terms.current()
            self.addCleanup(engagement_terms.set_default, before)
            Orchestrator(config_model.build_config({"transport": {"excluded_path_prefixes": ["/logout"]}}).data)
            self.assertIn("excluded_path_prefixes", unjudged_tool_denial())

    def test_a_tool_does_not_outlive_the_window(self):
        sleeper = [sys.executable, "-c", "import time; time.sleep(120)"]
        end = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=4)
        token = engagement_terms.bind(EngagementTerms.from_mapping({"end": end.isoformat()}))
        try:
            with self.assertRaises(subprocess.TimeoutExpired):
                tool_runner.run_process(sleeper, timeout=60)
        finally:
            engagement_terms.unbind(token)
        self.assertLess((dt.datetime.now(dt.timezone.utc) - end).total_seconds(), 40)


# -- the unsafe agent's egress proxy -----------------------------------------------

class _Clocked(EngagementTerms):
    """Terms read at the time in `at[0]`."""
    at = [NOON]

    def window_denial(self, now=None):
        return super().window_denial(now or self.at[0])


class EgressProxyTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.upstream = await _Upstream().start()
        self.addAsyncCleanup(self.upstream.close)
        self.log = io.StringIO()
        self.proxy = await ep.EgressProxy(
            ep.Allowlist.from_destinations([("shop.test", self.upstream.port)],
                                           resolver=_Resolver({"shop.test": ["127.0.0.1"]})),
            ep.DecisionLog(self.log), bind_host="127.0.0.1", port=0).start()
        self.addAsyncCleanup(self.proxy.close)
        _Clocked.at = [NOON]

    def limit(self, limits: TargetRequestPolicy, **agent) -> None:
        self.proxy.agent = ep.AgentPolicy(**{
            "max_requests": 1000, "policy": limits, "origin": ORIGIN, **agent})

    async def ask(self, target="/", method="GET", headers="", body=b"", scheme="http") -> int:
        head = (f"{method} {scheme}://shop.test:{self.upstream.port}{target} HTTP/1.1\r\n"
                f"Host: shop.test\r\nContent-Length: {len(body)}\r\n{headers}\r\n")
        answer = await _send(self.proxy.port, head.encode("latin-1") + body)
        return int(answer.split(b" ")[1])

    def reasons(self) -> list[str]:
        return [json.loads(line)["reason"] for line in self.log.getvalue().splitlines()]

    async def test_every_spelling_of_the_table(self):
        for denied, prefix, target in cases():
            with self.subTest(prefix=prefix, target=target):
                self.limit(policy(prefix))
                self.assertEqual(await self.ask(target), 403 if denied else 200)
        self.assertEqual(len(self.upstream.requests), sum(not denied for denied, _, _ in cases()))
        self.assertNotIn("logout", self.log.getvalue())      # the log never names a path

    async def test_no_rule_and_no_approval_lifts_an_excluded_path(self):
        allow = ({"method": "*", "path_prefix": "/", "decision": "allow"},
                 {"method": "*", "path_prefix": "/logout", "decision": "allow"})
        self.limit(policy("/logout"), rules=allow, approved=True, allow_writes=True)
        for method in ("GET", "POST", "DELETE"):
            self.assertEqual(await self.ask("/logout", method), 403)
        self.assertEqual(await self.ask("/logout", scheme="HTTP"), 403)
        self.assertEqual(self.upstream.requests, [])
        self.assertEqual({r.split(":")[0] for r in self.reasons()}, {"target_policy"})
        self.assertEqual(await self.ask("/other", "POST"), 200)

    async def test_a_path_named_by_a_rewrite_header(self):
        self.limit(policy("/logout"))
        for name in ("X-Original-URL", "x_rewrite_url"):
            for value in REWRITES:
                with self.subTest(name=name, value=value):
                    self.assertEqual(await self.ask("/", headers=f"{name}: {value}\r\n"), 403)
        self.assertEqual(self.upstream.requests, [])
        self.assertEqual(await self.ask("/", headers="X-Original-URL: /a\r\n"), 200)

    async def test_an_excluded_host_in_the_host_header(self):
        self.limit(policy(excluded_hosts=["pay.test"]))
        self.assertEqual(await self.ask("/", headers="Host: pay.test\r\n"), 403)
        self.assertEqual(await self.ask("/", headers="Host: other.test\r\n"), 200)
        self.limit(policy(excluded_hosts=["shop.test"]))
        self.assertEqual(await self.ask("/"), 403)

    async def test_the_window_is_read_at_each_request(self):
        for terms in ({"end": "2027-01-15T18:00:00Z"}, {"daily_hours": "08:00-18:00"}):
            with self.subTest(terms=terms):
                self.limit(TargetRequestPolicy(terms=_Clocked.from_mapping(terms)))
                _Clocked.at[0] = NOON
                self.assertEqual(await self.ask(), 200)
                _Clocked.at[0] = NOON + dt.timedelta(hours=6)
                self.assertEqual(await self.ask(), 403)

    async def test_an_unusual_path_matters_only_to_an_excluded_one(self):
        odd = ("/..\\..\\etc", "/%zz", "/a%0d%0ab", "/f%01")
        for limits, status in ((policy(end="2999-01-01"), 200), (policy(excluded_hosts=["pay.test"]), 200),
                               (policy("/logout", end="2999-01-01"), 403)):
            self.limit(limits)
            for target in odd:
                self.assertEqual(await self.ask(target), status, target)
        self.limit(policy(**CLOSED))
        self.assertEqual(await self.ask(odd[0]), 403)

    async def test_the_window_closing_while_a_request_waits_its_turn(self):
        self.limit(TargetRequestPolicy(terms=_Clocked.from_mapping({"end": "2027-01-15T18:00:00Z"})))

        async def slow():
            _Clocked.at[0] = NOON + dt.timedelta(hours=7)
        with patch.object(self.proxy, "_pace", slow):
            self.assertEqual(await self.ask(), 403)
        self.assertEqual((self.upstream.requests, self.proxy.agent.used), ([], 0))

    async def test_the_phase(self):
        self.limit(policy(max_phase="recon"), allow_writes=True)
        self.assertEqual(await self.ask(), 403)
        self.limit(policy(max_phase="scanning"), allow_writes=True)
        self.assertEqual(await self.ask(), 200)
        self.assertEqual(await self.ask("/", "POST"), 403)
        self.assertEqual(await self.ask("/?_method=DELETE"), 403)
        self.limit(policy(max_phase="exploitation"), allow_writes=True)
        self.assertEqual(await self.ask("/", "POST"), 200)

    async def test_a_tunnel_shows_no_path_and_is_refused(self):
        self.limit(policy("/logout"), approved=True, allow_writes=True)
        answer = await _send(self.proxy.port, f"CONNECT shop.test:{self.upstream.port} HTTP/1.1\r\n\r\n".encode())
        self.assertTrue(answer.startswith(b"HTTP/1.1 403"), answer)

    async def test_with_nothing_set_the_same_bytes_go_out(self):
        targets = sorted({target for _, _, target in cases()})
        for agent in ({}, {"policy": TargetRequestPolicy.from_config(config_model.build_config({}))}):
            self.proxy.agent = ep.AgentPolicy(max_requests=1000, origin=ORIGIN, **agent)
            for target in targets:
                self.assertEqual(await self.ask(target, headers="Host: x y\r\nX-Original-URL: /%zz\r\n"), 200, target)
        self.assertEqual(len(self.upstream.requests), 2 * len(targets))
        self.assertEqual(self.upstream.requests[:len(targets)], self.upstream.requests[len(targets):])


class ContainerTests(unittest.TestCase):
    """The files docker/egress-proxy.Dockerfile copies are enough, without any package."""

    def container(self, code: str, config: dict | None = None) -> subprocess.CompletedProcess:
        dockerfile = (ROOT / "docker/egress-proxy.Dockerfile").read_text(encoding="utf-8")
        copied = re.search(r"^COPY (.*?) harness/$", dockerfile, re.S | re.M)[1].replace("\\", " ").split()
        ignore = (ROOT / "docker/egress-proxy.Dockerfile.dockerignore").read_text(encoding="utf-8").split()
        self.assertEqual({"!" + name for name in copied} | {"*"}, set(ignore))
        with tempfile.TemporaryDirectory() as d:
            package = Path(d) / "harness"
            package.mkdir()
            (package / "__init__.py").touch()
            for name in copied:
                (package / name).write_bytes((ROOT / "harness" / name).read_bytes())
            start = (f"import sys, os, json; sys.path.insert(0, {d!r}); "
                     f"os.environ['HARNESS_EGRESS_CONFIG'] = {json.dumps(config or {})!r}; "
                     "from harness import egress_proxy as ep; ")
            return subprocess.run([sys.executable, "-I", "-S", "-B", "-c", start + code],
                                  capture_output=True, text=True, timeout=120)

    def config(self, plain) -> dict:
        return {"destinations": [["shop.test", 80]], "agent": {
            "max_requests": 1, "allow_writes": False, "origin": ORIGIN, "policy": plain}}

    def test_the_copied_files_judge_a_request(self):
        limits = policy("/logout", excluded_hosts=["*.b\u00fccher.test"], end="2999-01-01")
        done = self.container(
            "a = ep.AgentPolicy.from_config(json.loads(os.environ['HARNESS_EGRESS_CONFIG'])['agent']); "
            "print([bool(a.refusal('GET', 'http://shop.test' + p, [('Host', h)])) for p, h in "
            "(('/', 'shop.test'), ('/%6cogout', 'shop.test'), ('/', 'a.xn--bcher-kva.test'))])",
            self.config(limits.to_plain()))
        self.assertEqual(done.stdout.strip(), "[False, True, True]", done.stderr)

    def test_a_proxy_without_a_readable_policy_does_not_start(self):
        good = self.config(policy("/logout").to_plain())
        no_origin = {**good, "agent": {k: v for k, v in good["agent"].items() if k != "origin"}}
        for config in (self.config(None), self.config({"captured_only": False}),
                       self.config({**good["agent"]["policy"], "terms": {"end": "soon"}}), no_origin):
            done = self.container(     # "ready" stands for serving
                "ep.asyncio.run = lambda job: (job.close(), print('ready')); sys.exit(ep.main())", config)
            self.assertEqual(done.returncode, 2, done.stderr)
            self.assertNotIn("ready", done.stdout)
        done = self.container("ep.asyncio.run = lambda job: (job.close(), print('ready')); sys.exit(ep.main())", good)
        self.assertEqual((done.returncode, done.stdout.strip()), (0, "ready"), done.stderr)


# -- the unsafe agent's shell and start ---------------------------------------------

def unsafe(**sections):
    today = dt.datetime.now(dt.timezone.utc).date()
    terms = {"target": "http://shop.test:8080", "operator": "Synthetic Operator",
             "start": (today - dt.timedelta(days=1)).isoformat(),
             "end": (today + dt.timedelta(days=30)).isoformat(), **sections.pop("terms", {})}
    return config_model.build_config({
        "unsafe_mode": {"enabled": True}, "engagement_terms": terms,
        "validators": {"active_enabled": True, "allow_mutating_replay": True}, **sections})


class ShellTests(unittest.IsolatedAsyncioTestCase):
    def shell(self, limits, decisions=(), target="http://shop.test:8080/"):
        self.calls, self.audit = [], []

        def launcher(argv, **kw):
            self.calls.append(kw)
            return shell.Launch(0, "out", "", [dict(d) for d in decisions])
        return shell.AgentShell(target=precondition.PinnedTarget.from_url(target), run_id="r",
                                audit=self.audit.append, launcher=launcher, check=lambda: "", policy=limits)

    async def run_tool(self, tools, tool="bash", args=None):
        return await tools.run(tool, args or {"command": "id"}, Budgets(limits=Limits()), writes_approved=True)

    async def test_the_command_does_not_start_when_the_limits_refuse_it(self):
        for limits, tool, args, why in (
                (None, "bash", None, "target policy is not known"),
                (TargetRequestPolicy(captured_only=True), "bash", None, "captured-only"),
                (policy(**CLOSED), "bash", None, "window has ended"),
                (policy(daily_hours=around_now(open_now=False)), "bash", None, "daily hours"),
                (policy(max_phase="scanning"), "bash", None, "max_phase"),
                (policy(excluded_hosts=["shop.test"]), "bash", None, "excluded by the engagement terms"),
                (policy("/logout"), "browser", {"path": "/a/..//%6cogout"}, "path policy")):
            with self.subTest(why=why):
                result = await self.run_tool(self.shell(limits), tool, args)
                self.assertIn(why, result.get("refused", ""))
                self.assertEqual(self.calls, [])
                self.assertIn(why, self.audit[-1]["refused"])
        for limits, tool, args in ((TargetRequestPolicy(), "bash", None), (policy("/logout"), "bash", None),
                                   (policy("/logout"), "browser", {"path": "/a"}),
                                   (policy(end="2999-01-01"), "browser", {"path": "/%zz"}),
                                   (policy(daily_hours=around_now(open_now=True)), "bash", None)):
            result = await self.run_tool(self.shell(limits), tool, args)
            self.assertNotIn("refused", result)
            self.assertEqual((self.calls[0]["policy"], self.calls[0]["origin"]), (limits, "http://shop.test:8080"))

    async def test_a_loopback_target_is_judged_under_its_own_name(self):
        tools = self.shell(policy(excluded_hosts=["127.0.0.1"]), target="http://127.0.0.1:8080/")
        self.assertIn("excluded", (await self.run_tool(tools))["refused"])

    async def test_refusals_are_named_and_counted(self):
        path, late = ("target_policy: target endpoint excluded by path policy; no request sent",
                      "target_policy: Refused by engagement terms: engagement window has ended")
        tools = self.shell(policy("/logout"), [
            {"method": "GET", "decision": "allowed", "reason": "in_scope"},
            *({"method": "GET", "decision": "refused", "reason": r} for r in (path, path, late, "rule_denied"))])
        result = await self.run_tool(tools)
        self.assertEqual(result["refused_requests"], {"target_policy": 3, "rule_denied": 1})
        self.assertEqual(sorted(result["limits_refused"].values()), [1, 2])
        self.assertIn("path policy", " ".join(result["limits_refused"]))
        self.assertIn("no rule or approval lifts them", result["note"])
        self.assertEqual(self.audit[-1]["limits_refused"], result["limits_refused"])
        self.assertEqual(result["sends"], 1)

    def test_the_launch_hands_the_policy_to_the_proxy(self):
        from harness import tool_runner_sandbox as sb
        seen = []

        def no_docker(net):
            seen.append(json.loads(net.proxy_config())["agent"])
            raise sb.EgressProxyUnavailable("stop here")
        limits = policy("/logout", daily_hours="08:00-18:00")
        with patch.object(sb.ProxyNetwork, "up", no_docker), self.assertRaises(sb.EgressProxyUnavailable):
            shell.launch_in_sandbox(["id"], image=shell.AGENT_IMAGE, host="host.docker.internal", port=80,
                                    run_id="r", tool_tag="t", marker=None, max_requests=1, allow_writes=False,
                                    policy=limits, origin="http://127.0.0.1")
        got = ep.AgentPolicy.from_config(seen[0])
        self.assertEqual((got.policy, got.origin), (limits, "http://127.0.0.1"))

    def test_an_older_proxy_image_is_refused(self):
        from harness import tool_runner_sandbox as sb
        net = sb.ProxyNetwork(docker="docker", destinations=[], run_id="r", tool_tag="t")
        for version, refused in ((2, True), (None, True), (ep.AGENT_POLICY, False)):
            net.ready = {"agent_policy": version}
            self.assertEqual(bool(net.policy_problem()), refused, version)

    def test_a_run_gives_its_shell_the_configured_policy(self):
        loaded = unsafe(unsafe_agent={"shell_tools": True}, transport={"excluded_path_prefixes": ["/logout"]})
        with patch.object(shell, "environment_problem", lambda target: ""):
            tools = _shell_for(loaded, precondition.PinnedTarget.from_url("http://shop.test:8080/"),
                               SimpleNamespace(run_id="r", traffic_marker=None), [])
        self.assertEqual(tools.policy.excluded_path_prefixes, ("/logout",))
        self.assertIsNotNone(tools.policy.terms.end)


class _Model:
    """Answers from a list and keeps the terms each turn ran under."""
    name = "local-fake"

    def __init__(self, *replies):
        self.replies, self.terms, self.direct = list(replies), [], []

    async def complete(self, system, user):
        self.terms.append(engagement_terms.current())
        self.direct.append(unjudged_tool_denial())
        return ModelReply(data=self.replies.pop(0) if self.replies else {"tool": "finish", "args": {}}, tokens=1)


class StartTests(unittest.TestCase):
    URL = "http://shop.test:8080/"
    REFUSED = (({"transport": {"captured_only": True}}, "transport.captured_only"),
               ({"operating_profile": "passive-only", "validators": {"active_enabled": False}},
                "operating_profile is passive-only"),
               ({"terms": {"excluded_hosts": ["*.test"]}}, "excluded by the engagement terms"),
               ({"terms": {"max_phase": "recon"}}, "max_phase 'recon'"))

    def test_the_start_is_refused_and_names_the_setting(self):
        for sections, why in self.REFUSED:
            with self.subTest(why=why):
                self.assertIn(why, precondition.start_refusal(unsafe(**dict(sections)), self.URL))
        for sections in ({}, {"terms": {"max_phase": "scanning"}}, {"terms": {"excluded_hosts": ["pay.test"]}},
                         {"transport": {"excluded_path_prefixes": ["/logout"]}}):
            self.assertEqual(precondition.start_refusal(unsafe(**dict(sections)), self.URL), "")

    def test_looking_at_a_run_at_night_does_not_end_it_but_no_run_starts(self):
        closed = unsafe(terms={"daily_hours": around_now(open_now=False)})
        self.assertEqual(precondition.start_refusal(closed, self.URL), "")
        with self.assertRaisesRegex(precondition.UnsafeAgentRefused, "daily hours"):
            precondition.admit(closed, self.URL, "local-fake")
        precondition.admit(unsafe(terms={"daily_hours": around_now(open_now=True)}), self.URL, "local-fake")

    def test_a_policy_that_cannot_be_read_refuses(self):
        with patch.object(TargetRequestPolicy, "from_config", side_effect=ValueError("bad")):
            self.assertIn("cannot be read", precondition.start_refusal(unsafe(), self.URL))

    def test_a_resumed_run_obeys_the_settings_of_now(self):
        state = operations.PauseState(cause="operator_paused", detail="", run_id="old", target_url=self.URL,
                                      mode="single", model="local-fake", limits={}, spent={}, phase="recon",
                                      plan=None, recon_used=0, exchanges=[], leads=[], notes=[], steer=[])
        model = _Model()
        for sections, why in self.REFUSED:
            with self.subTest(why=why), self.assertRaisesRegex(precondition.UnsafeAgentRefused, re.escape(why)):
                asyncio.run(run_unsafe_agent(unsafe(**dict(sections)), target_url="", captured=[],
                                             model=model, resume=state))
        self.assertEqual(model.terms, [])

    def test_every_agent_of_a_run_works_under_the_runs_terms(self):
        # `python -m harness.unsafe_agent` has no orchestrator that sets the process's terms.
        model = _Model({"tool": "start_agent", "args": {"task": "look at the cart"}},
                       {"tool": "wait_agents", "args": {}})
        before = engagement_terms.current()
        asyncio.run(run_unsafe_agent(unsafe(
            terms={"forbidden_tool_categories": ["sql_injection"]},
            transport={"excluded_path_prefixes": ["/logout"]}), target_url=self.URL, captured=[], model=model, mode="auto"))
        self.assertGreaterEqual(len(model.terms), 3)
        for terms in model.terms:
            self.assertIn("forbidden", terms.tool_denial(category="sql_injection"))
        self.assertTrue(all("excluded_path_prefixes" in why for why in model.direct), model.direct)
        self.assertIs(engagement_terms.current(), before)


# -- test plans that Burp runs --------------------------------------------------------

class PlaneTests(_PlaneRouteFixture, unittest.TestCase):
    """The stored plan's request is https://plane-dispatch.invalid/account."""

    def configured(self, **sections):
        loaded = config_model.build_config(sections)
        return patch.object(self.server.orchestrator, "config", loaded.data)

    def test_a_denied_plan_is_refused_with_the_reason(self):
        for sections, why in (
                ({"transport": {"captured_only": True}}, "captured-only"),
                ({"operating_profile": "passive-only"}, "captured-only"),
                ({"transport": {"excluded_path_prefixes": ["/account"]}}, "path policy"),
                ({"engagement_terms": CLOSED}, "window has ended"),
                ({"engagement_terms": {"daily_hours": around_now(open_now=False)}}, "daily hours"),
                ({"engagement_terms": {"excluded_hosts": ["*.invalid"]}}, "excluded by the engagement terms"),
                ({"engagement_terms": {"max_phase": "recon"}}, "max_phase")):
            with self.subTest(why=why), self.configured(**sections):
                reply = self._dispatch()
                self._check_refused(reply, 409, "target_policy")
                self.assertIn(why, reply.json()["detail"]["message"])
        self.assertEqual(_query("SELECT * FROM plane_dispatches"), [])
        kind, data = self._ledger()[-1]
        self.assertEqual((data["decision"], data["reason"]), ("refused", "target_policy"))
        self.assertIn("max_phase", data["why"])
        self.assertEqual(self._dispatch().status_code, 200)      # control: nothing set

    def test_limits_that_cannot_be_read_refuse(self):
        with patch.object(TargetRequestPolicy, "from_config", side_effect=ValueError("bad")):
            self._check_refused(self._dispatch(), 409, "target_policy")

    def test_the_answer_carries_what_the_extension_checks(self):
        self.assertIsNone(self._dispatch().json()["engagement_limits"])
        with self.configured(transport={"excluded_path_prefixes": ["/logout"]}, engagement_terms={
                "daily_hours": around_now(open_now=True), "excluded_hosts": ["pay.test"]}):
            limits = self._dispatch().json()["engagement_limits"]
        self.assertEqual((limits["only_host"], limits["excluded_path_prefixes"]),
                         ("plane-dispatch.invalid", ["/logout"]))
        self.assertTrue(3600 < limits["window_seconds"] <= 4 * 3600, limits)
        with self.configured(engagement_terms={"max_phase": "exploitation"}):
            self.assertIsNone(self._dispatch().json()["engagement_limits"])

    def test_reads_only_under_the_scanning_phase(self):
        from harness.testing_fixtures.server_app import set_section
        self.registry.active_enabled = True
        set_section(self.server, "validators", {"active_enabled": True, "allow_mutating_replay": True})
        for phase, writes in (("scanning", False), ("exploitation", True)):
            with self.configured(engagement_terms={"max_phase": phase}):
                self.assertEqual(self._dispatch().json()["policy"],
                                 {"active_enabled": True, "allow_mutating_replay": writes})

    def test_a_plan_without_a_url_is_refused_only_under_limits(self):
        self.assertEqual(plane_limits.refusal(TargetRequestPolicy(), ""), "")
        self.assertTrue(plane_limits.refusal(policy("/logout"), ""))
        self.assertEqual(store.get_test_plan("plane-plan-1")["url"],
                         "https://plane-dispatch.invalid/account")


# -- the mitmproxy addon --------------------------------------------------------------

class SafetyProxyTests(unittest.TestCase):
    def addon(self, overlay: str):
        from harness.safety_proxy_addon import SafetyProxyAddon
        with tempfile.TemporaryDirectory() as d:
            local = Path(d) / "config.local.yaml"
            local.write_text(overlay, encoding="utf-8")
            logging.disable(logging.CRITICAL)
            self.addCleanup(logging.disable, logging.NOTSET)
            return SafetyProxyAddon(local_path=local)

    @staticmethod
    def flow(target="/", host="shop.test", host_header="shop.test", method="GET"):
        from mitmproxy.test import tflow
        request = tflow.treq(method=method.encode(), host=host, port=443, scheme=b"https", content=b"")
        request.data.path = target.encode("utf-8")
        request.headers["Host"] = host_header
        return tflow.tflow(req=request)

    def blocked(self, addon, hook="request", **kw) -> bool:
        flow = self.flow(**kw)
        getattr(addon, hook)(flow)
        if flow.response is None:
            self.assertIsNone(flow.error)
            return False
        self.assertEqual((flow.response.status_code, flow.response.headers["X-Safety-Proxy-Blocked"]), (403, "true"))
        return True

    def test_the_table(self):
        addons = {p: self.addon(f"transport: {{excluded_path_prefixes: [{json.dumps(p)}]}}")
                  for p in {prefix for _, prefix, _ in cases()}}
        for denied, prefix, target in cases():
            with self.subTest(prefix=prefix, target=target):
                self.assertEqual(self.blocked(addons[prefix], target=target), denied)

    def test_every_other_limit(self):
        for overlay in ("transport: {captured_only: true}", "operating_profile: passive-only",
                        "engagement_terms: {end: 2020-01-01}", "engagement_terms: {max_phase: recon}",
                        f"engagement_terms: {{daily_hours: '{around_now(open_now=False)}'}}",
                        "engagement_terms: {excluded_hosts: [shop.test]}"):
            with self.subTest(overlay=overlay):
                self.assertTrue(self.blocked(self.addon(overlay)))
                self.assertTrue(self.blocked(self.addon(overlay), hook="http_connect"))

    def test_an_excluded_host_under_either_name(self):
        addon = self.addon("engagement_terms: {excluded_hosts: [pay.test]}")
        self.assertTrue(self.blocked(addon, host="pay.test", host_header="shop.test"))
        self.assertTrue(self.blocked(addon, host="shop.test", host_header="pay.test"))
        self.assertFalse(self.blocked(addon))
        self.assertFalse(self.blocked(addon, hook="http_connect", host="::1", host_header="::1"))

    def test_a_path_named_by_a_rewrite_header(self):
        addon = self.addon("transport: {excluded_path_prefixes: [/logout]}")
        for value, denied in ((REWRITES[0], True), (REWRITES[3], True), ("/a", False)):
            flow = self.flow()
            flow.request.headers["X-Original-URL"] = value
            addon.request(flow)
            self.assertEqual(flow.response is not None, denied, value)

    def test_the_scanning_phase_allows_reads_only(self):
        overlay = ("server: {allowed_hosts: [shop.test]}\nvalidators: {active_enabled: true, "
                   "allow_mutating_replay: true}\nengagement_terms: {max_phase: %s}")
        self.assertTrue(self.blocked(self.addon(overlay % "scanning"), method="POST"))
        self.assertFalse(self.blocked(self.addon(overlay % "scanning")))
        self.assertFalse(self.blocked(self.addon(overlay % "exploitation"), method="POST"))

    def test_an_excluded_path_does_not_stop_the_tunnel_it_is_read_in(self):
        self.assertFalse(self.blocked(self.addon("transport: {excluded_path_prefixes: [/]}"), hook="http_connect"))

    def test_a_connect_that_cannot_be_judged_is_not_opened(self):
        addon = self.addon("transport: {captured_only: true}")
        flow = self.flow()
        with patch.object(TargetRequestPolicy, "denial_reason", side_effect=RuntimeError("x")):
            addon.http_connect(flow)
        self.assertIsNotNone(flow.error)

    def test_limits_that_cannot_be_read_stop_the_start(self):
        for overlay in ("engagement_terms: {end: soon}", "transport: {excluded_path_prefixes: ['a?b']}",
                        "transport: {captured_only: 'yes'}"):
            with self.subTest(overlay=overlay), self.assertRaises(ValueError):
                self.addon(overlay)

    def test_content_that_is_not_http_is_not_passed_unread_under_limits(self):
        from mitmproxy import options
        for overlay, rawtcp in (("transport: {excluded_path_prefixes: [/logout]}", False), ("{}", True)):
            addon, ctx = self.addon(overlay), SimpleNamespace(options=options.Options())
            with patch.dict(sys.modules, {"mitmproxy.ctx": ctx}), patch("mitmproxy.ctx", ctx, create=True):
                addon.running()
            self.assertIs(ctx.options.rawtcp, rawtcp)

    def test_with_nothing_set_nothing_is_refused(self):
        addon = self.addon("{}")
        self.assertFalse(addon._gate.config.target_policy.restricts)
        for _, _, target in cases():
            # The gate always asked an empty policy, which refuses only a URL it cannot read.
            unreadable = bool(TargetRequestPolicy().denial_reason("https://shop.test" + target))
            self.assertEqual(self.blocked(addon, target=target), unreadable, target)
        self.assertFalse(self.blocked(addon, target="/logout"))
        self.assertFalse(self.blocked(addon, hook="http_connect"))


if __name__ == "__main__":
    unittest.main()
