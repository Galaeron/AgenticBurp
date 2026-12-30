"""The run's target policy holds on every channel that reaches the target.

`transport.excluded_path_prefixes`, `transport.captured_only` and the engagement terms
(excluded hosts, window) bind the browser and a check's own socket exactly as they bind
TargetTransport, and scope is checked on the host name that is contacted. Owned loopback
servers count what arrives; `.test` names resolve through a patched resolver. Every
refusal has a control in which the same send, allowed, arrives.

The browser tests are skipped when Playwright's Chromium is not installed.
"""
from __future__ import annotations

import ast
import asyncio
import json
import socket
import sys
import unittest
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import patch

import httpx

from harness.test_socket_messages import ON, OWNER, imported
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.socket_server import SocketServer
from harness import admitted_socket, driver_capture, egress_proxy, scope_lock, wire_raw
from harness import message_settings, run_context_destination, tool_runner_sandbox
from harness.browser_driver import PlaywrightDriver, playwright_available
from harness.models import AgentReport, Finding, HttpExchange
from harness.run_context import RunContext, ScopePolicy, TypedRequest
from harness.target_request_policy import TargetRequestPolicy
from harness.test_browser_driver import _fake_playwright
from harness.test_browser_credential_isolation_callers import _html, _Origin, _redirect
from harness.test_unsent_not_negative_rvp import _RvpBase
from harness.validators.browser_xss_validator import BrowserXssValidator
from harness.validators.crypto_validator import CryptoValidator
from harness.validators.csrf_validator import CsrfValidator
from harness.validators.websocket_validator import WebsocketValidator

setUpModule, tearDownModule = module_temp_store()

HOST = "127.0.0.1"
ACTIVE = {"active_enabled": True, "allow_mutating_replay": True}
EXCLUDED_PATH = {"transport": {"excluded_path_prefixes": ["/private"]}}
EXCLUDED_HOST = {"engagement_terms": {"excluded_hosts": [HOST]}}
CLOSED_WINDOW = {"engagement_terms": {"end": "2020-01-01"}}
CAPTURED_ONLY = {"transport": {"captured_only": True}}
REFUSING = {"excluded host": EXCLUDED_HOST, "closed window": CLOSED_WINDOW,
            "captured only": CAPTURED_ONLY}

_PREFETCH = json.dumps({"prefetch": [{"source": "list", "urls": ["/private/prefetch"],
                                      "eagerness": "immediate"}]})
_PAGES = {
    "/": _html("<img src=/private/image><iframe src=/private/frame></iframe>"
               "<script src=/to-private></script>"
               "<script>fetch('/private/fetch'); fetch('/open/fetch');"
               "new WebSocket('ws://' + location.host + '/private/socket')</script>"
               f"<script type=speculationrules>{_PREFETCH}</script>"),
    "/to-private": _redirect("/private/hop"),
    "/navigate": _redirect("/private/navigation"),
}


def _run(config=None, hosts=(HOST,)) -> RunContext:
    return RunContext.create(allowed_hosts=list(hosts), gate_config=ACTIVE, config=config or {})


def _finding(cls: str) -> Finding:
    return Finding(vulnerability_class=cls, confidence=0.5, severity="low", summary="",
                   evidence="", suggested_test="", basis="derived")


def _broken_policy():
    return patch.object(TargetRequestPolicy, "denial_reason", side_effect=RuntimeError("broken"))


@unittest.skipUnless(playwright_available(), "Playwright's Chromium is not installed")
class BrowserTargetPolicyTests(unittest.TestCase):
    def setUp(self):
        self.origin = _Origin(HOST, _PAGES.get)
        self.addCleanup(self.origin.close)

    def _load(self, method, path, config=None):
        async def go():
            async with _run(config) as run:
                kw = dict(wait_ms=800, scope=run.scope, gate=run.gate, budget=run.budget,
                          run_context=run)
                url = self.origin.origin + path
                if method == "crawl_spa":
                    return await driver_capture.crawl_spa(url, **kw)
                return await getattr(PlaywrightDriver(), method)(url, **kw)
        self.origin.got.clear()
        asyncio.run(go())
        return self.origin.paths()

    def _private(self, paths):
        return [p for p in paths if p.startswith("/private")]

    def test_no_request_of_a_page_reaches_an_excluded_path(self):
        for method in ("visit", "capture_requests", "crawl_spa"):
            with self.subTest(method):
                paths = self._load(method, "/", EXCLUDED_PATH)
                self.assertEqual(self._private(paths), [])
                self.assertIn("/open/fetch", paths, "an allowed request must still arrive")

    def test_a_navigation_never_follows_a_redirect_to_an_excluded_path(self):
        for method in ("visit", "capture_requests"):
            with self.subTest(method):
                self.assertEqual(self._load(method, "/navigate", EXCLUDED_PATH), ["/navigate"])

    def test_control_without_the_exclusion_every_one_of_them_arrives(self):
        paths = self._load("visit", "/")
        self.assertLessEqual({"/private/image", "/private/frame", "/private/hop", "/private/fetch"}, set(paths))
        self.assertIn("/private/navigation", self._load("visit", "/navigate"))

    def test_control_only_a_browser_with_a_network_sends_the_prefetch(self):
        """No route sees a prefetch: the browser sends it itself, or, without a network of its own, nobody does."""
        self.assertNotIn("/private/prefetch", self._load("visit", "/"))
        with patch("harness.browser_driver.routed_context_options", return_value={"service_workers": "block"}):
            self.assertIn("/private/prefetch", self._load("visit", "/"))

    def test_an_excluded_host_a_closed_window_and_captured_only_send_nothing(self):
        for name, config in REFUSING.items():
            with self.subTest(name):
                self.assertEqual(self._load("visit", "/", config), [])

    def test_a_policy_that_cannot_be_evaluated_sends_nothing(self):
        with _broken_policy():
            self.assertEqual(self._load("visit", "/navigate"), [])

    def test_the_xss_leg_loads_no_excluded_page_and_still_loads_an_allowed_one(self):
        async def validate(path):
            async with _run(EXCLUDED_PATH) as run:
                leg = BrowserXssValidator(allowed_hosts=[HOST])
                leg.run_context = run
                return await leg.validate(_finding("xss"), HttpExchange(
                    url=f"{self.origin.origin}{path}?q=1", method="GET", response_status=200))
        asyncio.run(validate("/private/search"))
        self.assertEqual(self.origin.paths(), [])
        asyncio.run(validate("/search"))
        self.assertIn("/search", self.origin.paths())


class ConnectedBrowserPolicyTests(unittest.TestCase):
    """A browser connected over CDP cannot be held to a restricting policy, so it is not used."""

    ENDPOINT = "ws://127.0.0.1:3000"

    def _drive(self, method, config):
        """(times the endpoint was connected to, the reported error) for one driver call."""
        fake, chromium = _fake_playwright()
        chromium.connect_over_cdp.side_effect = RuntimeError("connected")

        async def go():
            async with _run(config) as run:
                kw = dict(wait_ms=0, scope=run.scope, gate=run.gate, budget=run.budget,
                          run_context=run)
                url = f"http://{HOST}/"
                if method == "crawl_spa":
                    return "; ".join((await driver_capture.crawl_spa(
                        url, cdp_endpoint=self.ENDPOINT, **kw)).errors)
                driver = PlaywrightDriver(cdp_endpoint=self.ENDPOINT)
                return (await getattr(driver, method)(url, **kw)).load_error
        modules = {"playwright": ModuleType("playwright"),
                   "playwright.async_api": SimpleNamespace(async_playwright=fake)}
        with patch.dict(sys.modules, modules), \
                patch("harness.browser_driver.playwright_available", return_value=True):
            error = asyncio.run(go())
        chromium.launch.assert_not_called()
        return chromium.connect_over_cdp.await_count, error

    def test_not_connected_under_a_restricting_policy_and_the_reason_is_reported(self):
        for method in ("visit", "capture_requests", "crawl_spa"):
            for name, config in {"excluded path": EXCLUDED_PATH, **REFUSING}.items():
                with self.subTest(method, policy=name):
                    connections, error = self._drive(method, config)
                    self.assertEqual(connections, 0)
                    self.assertIn("browser check skipped", error)
            with self.subTest(method, policy="none (control)"):
                connections, error = self._drive(method, {})
                self.assertEqual(connections, 1)
                self.assertIn("RuntimeError: connected", error)

    def test_the_xss_leg_reports_the_skip_and_never_a_clean_result(self):
        fake, chromium = _fake_playwright()

        async def go():
            async with _run(EXCLUDED_PATH) as run:
                leg = BrowserXssValidator(allowed_hosts=[HOST], cdp_endpoint=self.ENDPOINT)
                leg.run_context = run
                return await leg.validate(_finding("xss"), HttpExchange(
                    url=f"http://{HOST}/search?q=1", method="GET", response_status=200))
        modules = {"playwright": ModuleType("playwright"),
                   "playwright.async_api": SimpleNamespace(async_playwright=fake)}
        with patch.dict(sys.modules, modules), \
                patch("harness.browser_driver.playwright_available", return_value=True):
            result = asyncio.run(go())
        chromium.connect_over_cdp.assert_not_called()
        self.assertEqual((result.status, result.tested_parameters), ("error", ()))
        self.assertIn("browser check skipped", result.evidence)


class CrossSitePocPolicyTests(unittest.TestCase):
    """The PoC browser follows redirects itself, so it runs only unrestricted."""

    def _attempts(self, config):
        calls = []

        async def submit(**kw):
            calls.append(kw["victim_url"])
            return SimpleNamespace(load_error="stop")

        async def go():
            async with _run(config) as run:
                leg = CsrfValidator(allowed_hosts=[HOST], cross_site_poc_enabled=True,
                                    cross_site_readback_url=lambda url: url)
                leg.run_context = run
                headers = {"cookie": "sid=1", "content-type": "application/x-www-form-urlencoded"}
                exchange = HttpExchange(url=f"http://{HOST}/transfer", method="POST",
                                        request_headers=headers, request_body="to=bob")
                await leg._attempt_cross_site_poc(exchange, "POST", headers)
        with patch("harness.validators.csrf_validator.browser_driver.default_driver",
                   return_value=SimpleNamespace(cross_site_submit=submit)):
            asyncio.run(go())
        return len(calls)

    def test_not_attempted_under_a_restricting_policy(self):
        self.assertEqual(self._attempts(EXCLUDED_PATH), 0)
        self.assertEqual(self._attempts({}), 1, "control: unrestricted, the PoC runs")


class OwnSocketTargetPolicyTests(_RvpBase, unittest.TestCase):
    """The TLS and WebSocket legs, dispatched as the orchestrator dispatches them."""

    def setUp(self):
        super().setUp()
        self.connects: list = []
        real = socket.create_connection

        def connect(address, *args, **kwargs):
            self.connects.append(address)
            return real(address, *args, **kwargs)
        self.listener = socket.create_server((HOST, 0))
        self.addCleanup(self.listener.close)
        self.port = self.listener.getsockname()[1]
        patcher = patch("socket.create_connection", connect)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _dispatch(self, key, leg, scheme, config=None, host=HOST):
        orch = self._orch(hosts=[host])
        orch.validator_registry.validators = {key: leg}
        exchange = HttpExchange(url=f"{scheme}://{host}:{self.port}/socket", method="GET",
                                response_status=200,
                                response_headers={"Strict-Transport-Security": "max-age=1"})

        async def go():
            async with _run(config, [host]) as run:
                reports, _ = await orch._validate_findings(
                    exchange, [AgentReport(agent=key, model="fake", findings=[
                        _finding("tls" if key == "crypto" else "websocket")])], run_context=run)
                return reports, run.budget.used
        self.connects.clear()
        reports, used = asyncio.run(go())
        self.assertTrue(reports, "the leg was not dispatched")
        return reports[0], used

    def _legs(self):
        return (("crypto", CryptoValidator(timeout=0.3, allowed_hosts=[HOST]), "https"),
                ("websocket", WebsocketValidator(timeout=0.3, allowed_hosts=[HOST]), "http"))

    def test_a_refusing_policy_opens_no_socket(self):
        policies = {**REFUSING,
                    "excluded path": {"transport": {"excluded_path_prefixes": ["/socket"]}}}
        for key, leg, scheme in self._legs():
            for name, config in policies.items():
                with self.subTest(leg=key, policy=name):
                    report, used = self._dispatch(key, leg, scheme, config)
                    self.assertEqual((self.connects, used), ([], 0))
                    self.assertNotIn(report.status, ("confirmed", "not_confirmed"))

    def test_a_policy_that_cannot_be_evaluated_opens_no_socket(self):
        for key, leg, scheme in self._legs():
            with self.subTest(key), _broken_policy():
                self._dispatch(key, leg, scheme)
                self.assertEqual(self.connects, [])

    def test_control_an_allowed_host_is_connected_to_once_and_counted(self):
        for key, leg, scheme in self._legs():
            with self.subTest(key):
                _, used = self._dispatch(key, leg, scheme)
                self.assertEqual((self.connects, used), ([(HOST, self.port)], 1))

    def test_a_name_is_connected_to_at_its_run_pinned_address(self):
        asked = []

        def resolve(host):
            asked.append(host)
            return HOST
        name = "stra\u00dfe.test"
        with patch.object(run_context_destination, "_default_resolver", resolve):
            self._dispatch("crypto", CryptoValidator(timeout=0.3, allowed_hosts=[name]), "https",
                           host=name)
        self.assertEqual((asked, self.connects),
                         (["xn--strae-oqa.test"], [(HOST, self.port)]))

    def test_a_refusing_policy_sends_no_websocket_message(self):
        messages = [{"type": "find", "name": "anna"}, {"type": "getOrder", "id": 7}, '42["find",{"name":"anna"}]']
        policies = {**REFUSING, "excluded path": {"transport": {"excluded_path_prefixes": ["/plain", "/socket.io"]}}}

        async def go(server, config, exchange):
            async with _run(config) as run:
                run.sessions.register("u", "u", dict(OWNER), allowed_origins=[server.base], role="user")
                out = await run.target_transport().execute(TypedRequest(
                    exchange.method, exchange.url, exchange.request_headers, exchange.request_body or None), capability="ssti", session_ref="u")
                return out.outcome, run.budget.used
        with SocketServer() as server, message_settings.bound(ON):
            for message in messages:
                path = "/socket.io/?EIO=4&transport=websocket" if isinstance(message, str) else "/plain"
                said = [("send", "40"), ("receive", "40{}")] if isinstance(message, str) else []
                exchange = imported(server.base, path, [*said, ("send", message), ("receive", {"type": "found"})], OWNER)[-1]
                for name, config in policies.items():
                    with self.subTest(message=message, policy=name):
                        self.assertEqual(asyncio.run(go(server, config, exchange)), ("blocked", 0))
                        self.assertEqual((server.opened, server.heard), ([], []))
                with self.subTest(message=message, policy="control: it may go"):
                    asyncio.run(go(server, None, exchange))
                    self.assertEqual(len(server.opened), 1)
                    server.opened.clear()
                    server.heard.clear()

    def test_a_websocket_message_goes_to_the_address_the_run_admitted(self):
        with SocketServer() as server, message_settings.bound(ON):
            port = server.base.rpartition(":")[2]
            [exchange] = imported(server.base, "/plain", [("send", {"type": "echo", "name": "a"}), ("receive", {"type": "echo"})], OWNER)
            asked = []

            async def go(name):
                async with _run(hosts=["shop.test"]) as run:
                    origin = f"http://{name}:{port}"
                    run.sessions.register("u", "u", dict(OWNER), allowed_origins=[origin], role="user")
                    return (await run.target_transport().execute(TypedRequest(
                        "POST", exchange.url.replace(server.base, origin), exchange.request_headers, exchange.request_body),
                        capability="ssti", session_ref="u")).outcome
            with patch.object(run_context_destination, "_default_resolver", lambda host: asked.append(host) or HOST):
                self.assertEqual(asyncio.run(go("shop.test")), "ok")
                self.assertEqual((asked, len(server.opened)), (["shop.test"], 1))
                self.assertEqual(asyncio.run(go("other.test")), "out_of_scope")
                self.assertEqual((asked, len(server.opened)), (["shop.test"], 1))

    def test_no_run_no_socket(self):
        with self.assertRaises(admitted_socket.SocketRefused):
            admitted_socket.open_socket(None, f"https://{HOST}:{self.port}/", capability="t",
                                        timeout=0.3)
        self.assertEqual(self.connects, [])

    def test_production_modules_that_open_a_raw_connection(self):
        """A new raw connect must go through admitted_socket or be listed here."""
        names = {"create_connection", "open_connection"}
        root, found = Path(admitted_socket.__file__).parent, set()
        for path in root.rglob("*.py"):
            rel = path.relative_to(root).as_posix()
            if path.name.startswith("test_") or rel.startswith("testing_fixtures/"):
                continue
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Attribute) and node.attr in names:
                    found.add(rel)
        self.assertEqual(found, {
            "admitted_socket.py",
            "tool_tunnel.py",       # wraps the socket admitted_socket.open_socket gave it
            # a cloud provider's pinned hosts, no target: setting_audits.calls.turn asks the terms, the
            # budget and the pace before each connection
            "setting_audits/ways.py",
            # the operator's alerts, no target: the exact hosts of Slack and Discord, nothing else
            "alert_channels.py",
            # hand their socket.create_connection to admitted_socket.open_socket
            "validators/crypto_validator.py", "validators/websocket_validator.py",
            # admit each request first (_admit / run_context_send.admit_hop), then connect to
            # the address admitted_socket.connect_address gives
            "wire_raw.py", "transport_burst.py",
            # the same for the handshake and every message, all of them before it connects
            "socket_client.py",
            # the tool proxy: an allowlist fixed at start, each host pinned
            "egress_proxy.py"})


class InternationalisedHostTests(unittest.TestCase):
    """The name scope checks is the name the client contacts."""

    def setUp(self):
        self.origin = _Origin(HOST)
        self.addCleanup(self.origin.close)
        self.asked: list[str] = []

        def resolve(host):
            self.asked.append(host)
            return HOST
        patcher = patch.object(run_context_destination, "_default_resolver", resolve)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _send(self, listed, host):
        url = f"http://{host}:{self.origin.port}/"

        async def go():
            async with _run(hosts=[listed]) as run:
                origin = ScopePolicy.origin_of(url)
                if origin:   # a refused name has no origin a session could be bound to
                    run.sessions.register("u", "u", {"Authorization": "Bearer T"}, name="u",
                                          allowed_origins=[origin])
                return (await run.target_transport().execute(
                    TypedRequest("GET", url), capability="t",
                    session_ref="u" if origin else None)).outcome
        self.origin.got.clear()
        self.asked.clear()
        return asyncio.run(go())

    def test_a_name_that_only_an_older_mapping_makes_in_scope_is_refused(self):
        self.assertNotEqual(self._send("strasse.test", "stra\u00dfe.test"), "ok")
        self.assertEqual((self.origin.got, self.asked), ([], []))

    def test_a_redirect_to_such_a_name_is_not_followed_with_credentials(self):
        port = self.origin.port
        self.origin.pages = lambda path: (
            _redirect(f"http://stra\u00dfe.test:{port}/look-alike") if path == "/" else
            _redirect(f"http://strasse.test:{port}/end") if path == "/own" else None)

        async def go(path):
            async with _run(hosts=["strasse.test"]) as run:
                run.sessions.register("u", "u", {"Authorization": "Bearer T"}, name="u",
                                      allowed_origins=[f"http://strasse.test:{port}"])
                return await run.target_transport().execute(
                    TypedRequest("GET", f"http://strasse.test:{port}{path}"), capability="t",
                    session_ref="u", max_redirects=3)
        asyncio.run(go("/"))
        self.assertEqual((self.origin.paths(), set(self.asked)), (["/"], {"strasse.test"}))
        asyncio.run(go("/own"))
        self.assertIn(("GET /end", "Bearer T", ""), self.origin.got, "control: its own redirect")

    def test_control_listed_names_are_reached_as_themselves(self):
        for name, contacted in (("stra\u00dfe.test", "xn--strae-oqa.test"),
                                ("b\u00fccher.test", "xn--bcher-kva.test"),
                                ("strasse.test", "strasse.test")):
            with self.subTest(name):
                self.assertEqual(self._send(name, name), "ok")
                self.assertEqual(self.asked, [contacted])
                self.assertEqual(self.origin.got, [("GET /", "Bearer T", "")])

    def test_a_name_that_cannot_be_encoded_is_refused(self):
        for name in ("\u2603.test", "\uff45xample.test", "a\u200db.test"):
            with self.subTest(ascii(name)):
                self.assertIsNone(scope_lock.canonical_host(name))
                self.assertIsNone(scope_lock.parse_scope_entry(name))
                self.assertNotEqual(self._send("example.test", name), "ok")
                self.assertEqual((self.origin.got, self.asked), ([], []))

    def test_the_checked_name_is_the_one_httpx_contacts(self):
        for name in ("Stra\u00dfe.test", "\u03c3\u03bf\u03c6\u03cc\u03c2.test", "B\u00dcCHER.test",
                     "EXAMPLE.test", "xn--bcher-kva.test", "\u00fc\u3002test", "example.test."):
            with self.subTest(ascii(name)):
                self.assertEqual(scope_lock.canonical_host(name),
                                 httpx.URL(f"http://{name}/").raw_host.decode("ascii"))

    def test_the_socket_adapters_use_the_same_name(self):
        url = "http://stra\u00dfe.test:8080/x"

        async def go():
            async with _run(hosts=["stra\u00dfe.test"]) as run:
                return await admitted_socket.connect_address(run, url)
        self.assertEqual(asyncio.run(go()), ("xn--strae-oqa.test", HOST, 8080))
        self.assertEqual(self.asked, ["xn--strae-oqa.test"])
        self.assertIn(b"Host: xn--strae-oqa.test:8080\r\n", wire_raw.build_h1("GET", url, [], b""))
        self.assertIn(b"Host: Shop.test\r\n",
                      wire_raw.build_h1("GET", "http://Shop.test/", [], b""), "control: as written")

    def test_the_tool_proxy_lists_only_the_contacted_name(self):
        args = ["-u", "http://stra\u00dfe.test/"]
        self.assertEqual(tool_runner_sandbox.destinations_from_args(args, ("stra\u00dfe.test",)),
                         [("xn--strae-oqa.test", 80)])
        self.assertEqual(tool_runner_sandbox.destinations_from_args(args, ("strasse.test",)), [])
        with self.assertRaises(ValueError):
            egress_proxy.Allowlist.from_destinations([("stra\u00dfe.test", 80)])

    def test_an_email_variant_stays_on_the_identitys_own_domain(self):
        from harness.validators.identity_drift_validator import derive_variants
        domains = {v.address.rpartition("@")[2].lower().rstrip(".")
                   for v in derive_variants("ann@stra\u00dfe.test", 8)}
        self.assertIn("xn--strae-oqa.test", domains)
        self.assertNotIn("strasse.test", domains)


if __name__ == "__main__":
    unittest.main()
