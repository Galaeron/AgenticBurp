"""Refactor item 4 (validator part): an active leg sends only through a run.

Caller-level: every active validator the factory builds WITHOUT a run is asked to
validate against an owned loopback target; each must answer "skipped: no run" and
the target must receive nothing. Negative control: the same factory with a run
(bound, or entered around an unbound validator) reaches the target through that
run's transport, and the run counts the send.
"""
from __future__ import annotations

import asyncio
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from harness.models import Finding, HttpExchange
from harness.run_context import RunContext
from harness.validators.base import NO_RUN_SKIP
from harness.validators.factory import SPECS, ValidatorFactory, validator_class


class _Target:
    """Loopback HTTP target that records every request and answers 200."""

    def __init__(self):
        self.requests: list[tuple[str, str]] = []
        lock, seen = threading.Lock(), self.requests

        class Handler(BaseHTTPRequestHandler):
            def _answer(self):
                with lock:
                    seen.append((self.command, self.path))
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                body = b"<html>ok</html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_HEAD = _answer

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def _config(base: str) -> dict:
    return {"server": {"allowed_hosts": ["127.0.0.1"]},
            "validators": {"active_enabled": True, "allow_mutating_replay": True,
                           "oob_callbacks_enabled": False,
                           "sqlmap": {"binary": "a2-no-such-sqlmap-binary"}}}


def _finding(cls: str) -> Finding:
    return Finding(vulnerability_class=cls, confidence=0.6, severity="medium",
                   summary=cls, evidence="", suggested_test="", basis="derived")


def _exchange(base: str) -> HttpExchange:
    return HttpExchange(
        method="POST", url=f"{base}/api/items/1?q=x&next=http://a.example/&url=http://a.example/",
        request_headers={"Content-Type": "application/json", "Cookie": "sid=1",
                         "Origin": base},
        request_body='{"email": "a@b.c", "password": "x", "price": 3, "comment": "x"}',
        response_status=200, response_headers={"Content-Type": "text/html"},
        response_body="<html>ok</html>")


def _active_names() -> list[str]:
    return [name for name in SPECS if validator_class(name).active]


class NoRunSendsNothingTest(unittest.TestCase):
    def setUp(self):
        self.target = _Target()
        self.addCleanup(self.target.close)
        self.factory = ValidatorFactory(_config(self.target.base), collaborator=None)

    def test_every_active_leg_without_a_run_skips_and_sends_nothing(self):
        names = _active_names()
        self.assertGreater(len(names), 30)
        statuses = {}
        for name in names:
            validator = self.factory.build(name)
            self.assertIsNone(validator.run_context, name)
            cls = sorted(getattr(validator, "finding_classes", ()) or ("x",))[0]
            result = asyncio.run(validator.validate(_finding(cls), _exchange(self.target.base)))
            statuses[name] = (result.status, result.summary.startswith(NO_RUN_SKIP))
        self.assertEqual({n: s for n, s in statuses.items() if s != ("skipped", True)}, {})
        self.assertEqual(self.target.requests, [], "a leg with no run reached the target")

    def test_negative_control_a_bound_run_sends_through_its_transport(self):
        run = RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=50,
                                config=_config(self.target.base),
                                gate_config={"active_enabled": True,
                                             "allow_mutating_replay": False})
        validator = self.factory.build("cors", run_context=run)

        async def go():
            try:
                return await validator.validate(_finding("cors"), _exchange(self.target.base))
            finally:
                await run.aclose()
        result = asyncio.run(go())
        self.assertNotIn(NO_RUN_SKIP, result.summary)
        self.assertTrue(self.target.requests, "the bound run's leg sent nothing")
        self.assertGreater(run.budget.used, 0, "the send bypassed the run's budget")

    def test_an_entered_run_does_not_carry_an_unbound_leg(self):
        """A leg sends under the run bound to it, never one entered around it:
        entering a run leaves an unbound leg with no run (the bound-run test above
        is the control that the same leg sends once bound)."""
        run = RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=50,
                                config=_config(self.target.base),
                                gate_config={"active_enabled": True,
                                             "allow_mutating_replay": False})
        validator = self.factory.build("cors")

        async def go():
            try:
                async with run:
                    return await validator.validate(_finding("cors"), _exchange(self.target.base))
            finally:
                await run.aclose()
        result = asyncio.run(go())
        self.assertTrue(result.summary.startswith(NO_RUN_SKIP), result.summary)
        self.assertEqual(self.target.requests, [])
        self.assertEqual(run.budget.used, 0)

    def test_negative_control_removing_the_guard_changes_the_verdict(self):
        """Fault injection: with the no-run guard bypassed (the unwrapped validate),
        the unbound leg no longer answers NO_RUN_SKIP -- so that verdict in the test
        above is the guard's -- and it still reaches nothing, because no plain-client
        send path is left behind the guard to fall back to."""
        from harness.validators.cors_validator import CorsValidator
        validator = self.factory.build("cors")
        raw = CorsValidator.validate.__wrapped__
        try:
            result = asyncio.run(raw(validator, _finding("cors"), _exchange(self.target.base)))
            summary = getattr(result, "summary", "") or ""
        except Exception as exc:   # no run to send through: the leg cannot send at all
            summary = f"raised {type(exc).__name__}"
        self.assertNotIn(NO_RUN_SKIP, summary, "control is vacuous: the guard was not bypassed")
        self.assertEqual(self.target.requests, [], "an unguarded leg found a send path outside a run")

if __name__ == "__main__":
    unittest.main()
