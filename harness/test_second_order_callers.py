"""The second-order oracles through Orchestrator.investigate_engagement: a list that
grows, a refused write and a rate limiter confirm nothing; a stored value that reaches
a query still does, with two writes."""
from __future__ import annotations

import itertools
import json
import unittest
from unittest.mock import AsyncMock, patch

from harness import principals
from harness.role_crawl import RoleSession
from harness.test_engagement_transport_callers import (
    _confirmed_second_order, _EngagementCallerBase, _is_plant, _read, _write)
from harness.testing_fixtures.loopback_app import LoopbackApp

_ROWS = [{"author": n, "text": f"{n} wrote about the {t}"} for n, t in (
    ("carol", "harbour"), ("dave", "museum"), ("erin", "station"), ("frank", "library"))]


class _Notes(LoopbackApp):
    """POST /api/notes stores; GET /api/notes/view shows. `view(stored, n)` is the
    n-th read's (status, document)."""

    def __init__(self, view, *, store_status=lambda n: 201):
        self.stored: list[str] = []
        reads, writes = itertools.count(1), itertools.count(1)

        def handle(method, path, headers, body):
            kind = {"Content-Type": "application/json"}
            if method == "POST" and path == "/api/notes":
                if not _is_plant(method, path, body):
                    return 201, kind, '{"ok": true}'
                status = store_status(next(writes))
                if status == 201:
                    self.stored.append(json.loads(body)["note"])
                return status, kind, json.dumps({"ok": status == 201})
            if path == "/api/notes/view" and self.stored:
                status, doc = view(self.stored, next(reads), headers)
                return status, kind, json.dumps(doc)
            return 200, kind, "{}"
        super().__init__(handle)

    def plants(self):
        return [s for s in self.sent if _is_plant(*s)]


def _injected(value: str) -> list:
    """SELECT ... WHERE author = '<value>'"""
    return _ROWS if value.endswith("'1'='1") else []


class SecondOrderCallerTests(_EngagementCallerBase, unittest.TestCase):
    def _investigate(self, app, **kw):
        app.__enter__()
        self.addCleanup(app.__exit__)
        # Another write leg waits 10 s for a callback that this application never makes.
        with patch("harness.validators.command_injection_validator._wait_for_any", AsyncMock(return_value=None)):
            result, _rc, _model = self._run(app, max_requests=500, captured=(_write, _read), mutating=True, **kw)
        self.assertTrue(app.plants(), "the second-order plant never reached the target")
        self.assertLessEqual(len(app.plants()), 2)
        return bool(_confirmed_second_order(result))

    def test_a_value_that_reaches_a_query_confirms(self):
        cases = {
            "the last value is used": lambda stored, n, h: (200, {"rows": _injected(stored[-1])}),
            "with noise": lambda stored, n, h: (200, {"rows": _injected(stored[-1]), "at": 1766600000 + n}),
        }
        for label, view in cases.items():
            with self.subTest(label):
                self.assertTrue(self._investigate(_Notes(view)))

    def test_a_list_that_shows_what_was_stored_does_not(self):
        cases = {
            "growing": lambda stored, n, h: (200, {"rows": [{"author": "me", "text": s} for s in stored]}),
            "newest three": lambda stored, n, h: (200, {"rows": (
                _ROWS + [{"author": "me", "text": s} for s in stored])[-3:]}),
            "rotating": lambda stored, n, h: (200, {"rows": _ROWS[n % 4:][:1 + n % 3]}),
            "shorter on every second read": lambda stored, n, h: (200, {"rows": _ROWS if n % 2 else _ROWS[:1]}),
        }
        for label, view in cases.items():
            with self.subTest(label):
                self.assertFalse(self._investigate(_Notes(view)))

    def test_an_answer_that_is_not_a_reading_does_not(self):
        rows = {"rows": _ROWS}
        for status in (429, 503, 500, 403, 302):
            with self.subTest(status=status):
                self.assertFalse(self._investigate(_Notes(
                    lambda stored, n, h, s=status: (200, rows) if n == 1 else (s, {"error": "slow down"}))))

    def test_a_refused_write_does_not(self):
        view = {1: _ROWS, 2: []}
        app = _Notes(lambda stored, n, h: (200, {"rows": view.get(n, [])}),
                     store_status=lambda n: 201 if n == 1 else 409)
        self.assertFalse(self._investigate(app))


class SecondOrderIdorTests(_EngagementCallerBase, unittest.TestCase):
    ROLES = [RoleSession(role="user", name="alice", headers={"Authorization": "Bearer alice"}),
             RoleSession(role="user", name="bob", headers={"Authorization": "Bearer bob"})]

    def _confirm(self, view, ledger=None):
        import asyncio
        from types import SimpleNamespace
        from harness.orchestrator import Orchestrator
        from harness.orchestrator_chain_worklist import _SecondOrderOracles
        from harness.run_context import RunContext
        from harness.test_engagement_transport_callers import _config
        app = _Notes(view)
        app.__enter__()
        self.addCleanup(app.__exit__)
        cfg = _config(mutating=True)
        orch = Orchestrator(cfg)
        orch.allowed_hosts = ["127.0.0.1"]
        read = app.base + "/api/notes/view"
        if ledger:
            led = principals.OwnershipLedger()
            led.declare(read, **ledger)
            orch.validator_registry.set_ownership(led)

        async def go():
            async with RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=50, config=cfg, gate_config={
                    "active_enabled": True, "allow_mutating_replay": True}) as run:
                oracles = _SecondOrderOracles(orch, SimpleNamespace(roles=self.ROLES, run_context=run))
                return await oracles.confirm_idor(app.base + "/api/notes", read)
        return asyncio.run(go())

    @staticmethod
    def _everyone(stored, n, headers):
        return (200, {"rows": stored}) if headers.get("authorization") else (401, {})

    def test_only_a_declared_owner_makes_it_a_crossing(self):
        self.assertFalse(self._confirm(self._everyone).confirmed)
        self.assertFalse(self._confirm(self._everyone, {"owner": "alice", "shared_with": {"bob"}}).confirmed)
        self.assertTrue(self._confirm(self._everyone, {"owner": "alice"}).confirmed)

    def test_a_public_page_is_no_crossing(self):
        res = self._confirm(lambda stored, n, h: (200, {"rows": stored}), {"owner": "alice"})
        self.assertFalse(res.confirmed, res.reason)


if __name__ == "__main__":
    unittest.main()
