"""validators.browser_storage on real pages: Chromium, a shop on 127.0.0.1. Each flaw is found, each
look-alike is not, nothing but the check's own login and logout is written, and a value never shows."""
import asyncio
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from harness.browser_driver import PlaywrightDriver
from harness.models import Finding, HttpExchange
from harness.run_context import RunContext
from harness.testing_fixtures import storage_pages as sp
from harness.testing_fixtures.chromium import NOT_INSTALLED, chromium_available
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_port import bind_browser_safe
from harness.validators import browser_storage_validator as bs

setUpModule, tearDownModule = module_temp_store()
_CHROMIUM = chromium_available()
CLASSES = {"stored": bs.STORED, "logout": bs.LOGOUT, "cached": bs.CACHED, "policy": bs.POLICY, "worker": bs.WORKER}
LOGIN = {"path": "/login", "method": "POST", "body": {"username": sp.USER, "password": sp.PASSWORD}, "cookie": "sid"}


class Target:
    """The shop on a loopback port. `sent` holds every request that reached it."""

    def __init__(self, shop: sp.Shop):
        self.shop, self.sent = shop, []
        target = self

        class Handler(BaseHTTPRequestHandler):
            def _serve(self) -> None:
                size = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(size).decode()
                headers = {k.lower(): v for k, v in self.headers.items()}
                target.sent.append((self.command, self.path, headers))
                answer = shop.answer(self.command, self.path, headers, body)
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
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def __enter__(self) -> "Target":
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()
        return self

    def __exit__(self, *exc) -> None:
        self.server.shutdown()
        self.server.server_close()

    def writes(self) -> set[tuple[str, str]]:
        return {(m, p) for m, p, _ in self.sent if m != "GET"}


def finding(cls: str) -> Finding:
    return Finding(vulnerability_class=cls, confidence=0.9, severity="high", summary="s", evidence="e",
                   suggested_test="t", basis="inferred")


def capture(target: Target, path: str, token: str = "") -> HttpExchange:
    answer = target.shop.answer("GET", path, {"cookie": f"sid={token}"})
    return HttpExchange(url=target.base + path, method="GET", request_headers={"Cookie": f"sid={token}"} if token else {},
                        response_status=answer.status, response_headers={"Content-Type": answer.kind}, response_body=answer.body)


async def check(target: Target, part: str, kind: str, *, driver=None, more=(), config=None, login=True, headers=None, **options):
    options = {"parts": frozenset(CLASSES.values()), "wait_ms": 120, "max_pages": 100, "page_seconds": 15.0} | options
    validator = bs.BrowserStorageValidator(allowed_hosts=["127.0.0.1"], driver=driver or PlaywrightDriver(launch_timeout_ms=60_000),
                                           **options)
    exchange = capture(target, sp.address(part, kind), target.shop.new_session() if part in ("stored", "logout") else "")
    if headers is not None:
        exchange.request_headers = headers
    gate = {"active_enabled": True, "allow_mutating_replay": True, "allowed_hosts": ["127.0.0.1"],
            "mutating_ceiling_by_check": {"browser_storage": 20}} | (config or {})
    async with RunContext.create(allowed_hosts=["127.0.0.1"], gate_config=gate) as run:
        run.experiment_context = {"captured": [exchange, *(capture(target, p) for p in more)]}
        if login:
            run.sessions.register("alice", "alice", {"Cookie": f"sid={target.shop.new_session()}"},
                                  allowed_origins=[target.base], name="alice")
            run.sessions.set_login("alice", LOGIN, target.base)
        target.sent.clear()
        validator.run_context = run
        return await validator.validate(finding(CLASSES[part]), exchange)


def run_check(*args, **kw):
    return asyncio.run(check(*args, **kw))


@unittest.skipUnless(_CHROMIUM, NOT_INSTALLED)
class PageTests(unittest.TestCase):
    MORE = ("/api/items?callback=show",)

    def judge(self, part: str, kind: str, flawed: bool, **kw):
        with Target(sp.Shop(flawed)) as target:
            result = run_check(target, part, kind, more=self.MORE if kind == "jsonp" else (), **kw)
            return result, target

    def test_each_flaw_is_confirmed(self):
        for part, kinds in sp.FLAWS.items():
            for kind in kinds:
                with self.subTest(part=part, kind=kind):
                    result, target = self.judge(part, kind, True)
                    self.assertEqual(result.status, "confirmed", (result.summary, result.evidence))
                    self.assertEqual(result.finding_class, CLASSES[part])
                    self.assertLessEqual(target.writes(), {("POST", "/login"), ("POST", "/logout")})
                    told = json.dumps([result.summary, result.evidence, result.raw_output or ""])
                    for token in target.shop.sessions:
                        self.assertNotIn(token, told)

    def test_no_look_alike_is_confirmed(self):
        for part, kinds in sp.SAFE.items():
            for kind in kinds:
                with self.subTest(part=part, kind=kind):
                    result, _ = self.judge(part, kind, False)
                    self.assertIn(result.status, ("not_confirmed", "supported"), (result.summary, result.evidence))


if __name__ == "__main__":
    unittest.main()
