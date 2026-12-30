"""validators.browser_isolation on real pages: Chromium, a target on 127.0.0.1 and our own page at
another site. Each flaw is found, each look-alike is not, and no write reaches the target."""
import asyncio
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import urlsplit

from harness.browser_driver import PlaywrightDriver
from harness.browser_driver_router import _IdentityRouter
from harness.models import Finding, HttpExchange
from harness.principals import OwnershipLedger
from harness.run_context import RunContext, ScopePolicy
from harness.run_context_requests import TypedRequest
from harness.testing_fixtures import isolation_pages as ip
from harness.testing_fixtures.chromium import NOT_INSTALLED, chromium_available
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_port import bind_browser_safe
from harness.validators import browser_isolation_validator as bi
from harness.validators import page_loads

setUpModule, tearDownModule = module_temp_store()
_CHROMIUM = chromium_available()
SID = "c0ffee11"
LOGIN = {"Cookie": f"session={SID}"}
FREE = "session=x; Path=/; Secure; HttpOnly; SameSite=None"
LAX = "session=x; Path=/; HttpOnly; SameSite=Lax"
FRAMING, INCLUSION, LEAK = bi.FRAMING, bi.INCLUSION, bi.LEAK


class Target:
    """The target: one page function for every path. `sent` holds every request that reached it."""

    def __init__(self, page: ip.Page):
        self.sent: list[tuple[str, str]] = []
        self.asked: list[ip.Asked] = []
        target = self

        class Handler(BaseHTTPRequestHandler):
            def _serve(self) -> None:
                headers = {k.lower(): v for k, v in self.headers.items()}
                asked = ip.Asked(urlsplit(self.path).path, SID in headers.get("cookie", ""), headers)
                target.sent.append((self.command, self.path))
                target.asked.append(asked)
                answer = page(asked)
                data = answer.body.encode()
                self.send_response(answer.status)
                for name, value in (("Content-Type", answer.kind), ("Content-Length", str(len(data))), *answer.headers):
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PUT = do_DELETE = _serve

            def log_message(self, *args) -> None:
                pass
        self.server = bind_browser_safe(lambda: ThreadingHTTPServer(("127.0.0.1", 0), Handler))
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]

    def __enter__(self) -> "Target":
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()
        return self

    def __exit__(self, *exc) -> None:
        self.server.shutdown()
        self.server.server_close()


def finding(cls: str) -> Finding:
    return Finding(vulnerability_class=cls, confidence=0.9, severity="high", summary="s", evidence="e",
                   suggested_test="t", basis="inferred")


def capture(page: ip.Page, url: str, *, set_cookie: str | None = FREE, headers=None) -> HttpExchange:
    """What the target answered the signed-in user on its own site."""
    answer = page(ip.Asked(urlsplit(url).path, True, {}))
    return HttpExchange(url=url, method="GET", request_headers=dict(LOGIN if headers is None else headers),
                        response_status=answer.status, response_body=answer.body, response_headers={
                            "content-type": answer.kind, **dict(answer.headers),
                            **({"set-cookie": set_cookie} if set_cookie else {})})


class IsolationCase(unittest.TestCase):
    wait_ms = 150

    def setUp(self):
        self.went: list[str] = []
        real, went = _IdentityRouter._send, self.went

        async def noted(router, url, *args, **kw):
            went.append(url)
            return await real(router, url, *args, **kw)
        patcher = patch.object(_IdentityRouter, "_send", noted)
        patcher.start()
        self.addCleanup(patcher.stop)

    def judge(self, page: ip.Page, cls: str, address: str = "/account", *, set_cookie: str | None = FREE,
              headers=None, owner: str = "", max_pages: int = 40, before=None, first: str = "", stated=None):
        self.went.clear()
        with Target(page) as target:
            url = f"http://127.0.0.1:{target.port}{address}"
            taken = capture(before or page, url, set_cookie=set_cookie, headers=headers)

            async def go():
                async with RunContext.create(allowed_hosts=["127.0.0.1"], gate_config={"active_enabled": True}) as run:
                    ledger = None
                    if first:
                        await run.target_transport().execute(TypedRequest("GET", f"http://127.0.0.1:{target.port}{first}"),
                                                             capability="test")
                    if owner:
                        run.sessions.register(owner, owner, dict(LOGIN), allowed_origins=[url])
                        ledger = OwnershipLedger()
                        ledger.declare(url, owner=owner)
                    leg = bi.BrowserIsolationValidator(
                        page_seconds=60.0, wait_ms=self.wait_ms, max_pages=max_pages, ownership=ledger,
                        stated_cookies={f"http://127.0.0.1:{target.port}": stated} if stated else None,
                        driver=PlaywrightDriver(launch_timeout_ms=60_000))
                    leg.run_context = run
                    result = await leg.validate(finding(cls), taken)
                    loads = getattr(run, "_browser_isolation_pages", None)
                    self.loads = max_pages - loads.left if loads else 0
                    return result
            result = asyncio.run(go())
            self.assertEqual({ScopePolicy.origin_of(u) for u in self.went} - {f"http://127.0.0.1:{target.port}"}, set(),
                             "a request left the target's address")
            self.assertEqual([m for m, _ in target.sent if m != "GET"], [], "a write reached the target")
            self.sent, self.asked = list(target.sent), list(target.asked)
        told = json.dumps([result.summary, result.evidence])
        for value in (SID, ip.NAME, ip.MAIL):
            self.assertNotIn(value, told)
        return result

    def is_confirmed(self, result, cls):
        self.assertEqual((result.status, result.finding_class, result.mechanism_classes), ("confirmed", cls, (cls,)),
                         (result.summary, result.evidence))


@unittest.skipUnless(_CHROMIUM, NOT_INSTALLED)
class FramingTests(IsolationCase):
    def test_pages_that_act_in_a_frame_of_another_site(self):
        for name, act in (("form", "POST /account/close"), ("script_button", "POST /pay"),
                          ("buster_that_fails", "POST /account/close")):
            with self.subTest(page=name):
                result = self.judge(ip.FRAME_FLAWS[name], FRAMING)
                self.is_confirmed(result, FRAMING)
                self.assertIn(act, result.summary)
                self.assertEqual(self.loads, 3 + 2 * bi.READ_REPEATS + bi.QUIET_LOADS)

    def test_look_alikes_stay_unconfirmed(self):
        for name, page in ip.FRAME_SAFE.items():
            with self.subTest(page=name):
                result = self.judge(page, FRAMING)
                self.assertEqual(result.status, "not_confirmed", (result.summary, result.evidence))
                self.assertLessEqual(self.loads, page_loads.LOADS_PER_PART)

    def test_a_button_everybody_has_is_a_lead(self):
        self.assertEqual(self.judge(ip.FRAME_LEADS["newsletter"], FRAMING).status, "supported")
        self.assertEqual(self.loads, 3, "a proof was started for a button that is there without the login")

    def test_a_lax_login_shows_nobody_a_signed_in_frame(self):
        for line in (LAX, "session=x; Path=/", LAX.replace("Lax", "Strict"), FREE + "; Partitioned"):
            with self.subTest(cookie=line):
                result = self.judge(ip.FRAME_FLAWS["form"], FRAMING, set_cookie=line)
                self.assertEqual(result.status, "not_confirmed", result.summary)
                self.assertIn("does not show the signed-in state", result.summary)


if __name__ == "__main__":
    unittest.main()
