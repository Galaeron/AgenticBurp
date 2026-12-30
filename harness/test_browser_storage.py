"""validators.browser_storage on real pages: Chromium, a shop on 127.0.0.1. Each flaw is found, each
look-alike is not, nothing but the check's own login and logout is written, and a value never shows."""
import asyncio
import json
import logging
import sqlite3
import threading
import unittest
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from harness import security, store, store_writer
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
                   suggested_test="t", basis="inferred", finding_id="f-storage")


def capture(target: Target, path: str, token: str = "") -> HttpExchange:
    answer = target.shop.answer("GET", path, {"cookie": f"sid={token}"})
    return HttpExchange(url=target.base + path, method="GET", request_headers={"Cookie": f"sid={token}"} if token else {},
                        response_status=answer.status, response_headers={"Content-Type": answer.kind}, response_body=answer.body)


async def check(target: Target, part: str, kind: str, *, driver=None, more=(), config=None, login=True, headers=None, query=None,
                path="", then=(), **options):
    options = {"parts": frozenset(CLASSES.values()), "wait_ms": 120, "max_pages": 100, "page_seconds": 15.0} | options
    validator = bs.BrowserStorageValidator(allowed_hosts=["127.0.0.1"], driver=driver or PlaywrightDriver(launch_timeout_ms=60_000),
                                           **options)
    address = path or (sp.address(part, kind) if query is None else sp.PATHS[part] + kind + query)
    exchange = capture(target, address, target.shop.new_session() if part in ("stored", "logout") else "")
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
        results = [await validator.validate(finding(CLASSES[one]), exchange) for one in (part, *then)]
        return results if then else results[0]


def run_check(*args, **kw):
    return asyncio.run(check(*args, **kw))


def run_parts(target: Target, parts: tuple[str, ...], path: str, **kw) -> list:
    """Several parts on one page, in one run."""
    return asyncio.run(check(target, parts[0], "", path=path, then=parts[1:], **kw))


class PartCases:
    """The flaws and the look-alikes of some parts; test_browser_storage_scripts has the others."""
    MORE = ("/api/items?callback=show",)

    def judge(self, part: str, kind: str, flawed: bool, **kw):
        with Target(sp.Shop(flawed)) as target:
            return run_check(target, part, kind, more=self.MORE if kind == "jsonp" else (), **kw), target

    def flaws(self, part: str, **kw) -> None:
        for kind in sp.FLAWS[part]:
            with self.subTest(part=part, kind=kind):
                result, target = self.judge(part, kind, True, **kw)
                self.assertEqual(result.status, "confirmed", (result.summary, result.evidence))
                self.assertEqual(result.finding_class, CLASSES[part])
                own = {("POST", "/login"), ("POST", "/logout")} if part in ("logout", "cached") else set()
                self.assertLessEqual(target.writes(), own)
                self.assertFalse([p for _, p, _ in target.sent if "agb" in urlsplit(p).path], "our own address was sent")
                told = json.dumps([result.summary, result.evidence, result.raw_output or ""])
                for token in target.shop.given:
                    self.assertNotIn(token, told)

    def look_alikes(self, part: str) -> None:
        for kind in sp.SAFE[part]:
            with self.subTest(part=part, kind=kind):
                result, _ = self.judge(part, kind, False)
                self.assertIn(result.status, ("not_confirmed", "supported"), (result.summary, result.evidence))


@unittest.skipUnless(_CHROMIUM, NOT_INSTALLED)
class PageTests(PartCases, unittest.TestCase):
    def test_a_working_credential_that_stays(self):
        self.flaws("stored", wait_ms=1500)      # a database is written after the page has loaded

    def test_stored_texts_that_are_no_credential(self):
        self.look_alikes("stored")

    def test_session_storage_is_an_observation(self):
        with Target(sp.Shop()) as target:
            result = run_check(target, "stored", "session")
        self.assertEqual(result.status, "supported", result.summary)
        self.assertIn("until the tab is closed", result.summary)

    def test_a_value_is_kept_nowhere(self):
        """The page prints the token into its own script; no file of the harness holds it afterwards."""
        records = []

        class Collect(logging.Handler):
            def emit(self, record):
                records.append(self.format(record))
        handler, root, level = Collect(level=logging.DEBUG), logging.getLogger(), logging.getLogger().level
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)
        security.install_privacy_log_filters()      # as the server does for its handlers
        self.addCleanup(root.removeHandler, handler)
        self.addCleanup(root.setLevel, level)
        with Target(sp.Shop()) as target:
            for part, kind in (("stored", "local"), ("logout", "left")):
                self.assertEqual(run_check(target, part, kind).status, "confirmed")
        store_writer.drain_deferred_writes()
        with closing(sqlite3.connect(store._DB_PATH)) as conn:
            tables = [r[0] for r in conn.execute("select name from sqlite_master where type='table'")]
            rows = [str([bytes(c).decode("utf-8", "replace") if isinstance(c, bytes) else c for c in row])
                    for t in tables for row in conn.execute(f'select * from "{t}"')]
        self.assertTrue(records)
        self.assertTrue(any("compared by the words" in row for row in rows), "the reads are not in the evidence at all")
        for place, texts in (("log", records), ("store", rows)):
            self.assertEqual([t for t in target.shop.given if t in "\n".join(texts)], [], place)

    def test_what_a_logout_leaves(self):
        self.flaws("logout")

    def test_a_logout_that_works(self):
        self.look_alikes("logout")

    def test_a_logout_of_all_devices_is_never_used(self):
        """Beside a plain logout the plain one is pressed; alone it is left, and the result says why."""
        with Target(sp.Shop()) as target:
            result = run_check(target, "logout", "both")
            self.assertEqual((result.status, target.shop.wide), ("confirmed", 0), result.summary)
        for part in ("logout", "cached"):
            with self.subTest(part=part), Target(sp.Shop()) as target:
                result = run_check(target, part, "only_wide", path="/signed/only_wide")
                self.assertEqual((result.status, target.shop.wide, target.shop.logouts), ("skipped", 0, 0), result.summary)
                self.assertIn("ends every session of the account", result.summary)

    def test_an_application_whose_plain_logout_ends_every_session(self):
        with Target(sp.Shop()) as target:
            results = run_parts(target, ("logout", "cached"), "/signed/ends_all")
        self.assertEqual([r.status for r in results], ["inconclusive", "skipped"], [r.summary for r in results])
        for result in results:
            self.assertIn("also ended the operator's captured session", result.summary)
        self.assertEqual(target.shop.logouts, 1)

    def test_the_operators_session_is_never_signed_out(self):
        with Target(sp.Shop()) as target:
            kept = target.shop.new_session()
            result = run_check(target, "logout", "ended", headers={"Cookie": f"sid={kept}"})
            self.assertIn(kept, target.shop.sessions)
            self.assertEqual((target.shop.logins, target.shop.logouts), (1, 1), result.summary)
            self.assertNotIn(kept, {h.get("cookie", "").removeprefix("sid=") for m, _, h in target.sent if m == "POST"})


if __name__ == "__main__":
    unittest.main()
