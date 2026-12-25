"""One finding through the real dispatcher (Orchestrator._validate_findings), on the shipped
settings with the active checks on, against a loopback application."""
from __future__ import annotations

import asyncio
import unittest
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

import httpx
import yaml

from harness import cache, global_throttle, identity_headers
from harness.models import AgentReport, Finding, HttpExchange, ValidationReport
from harness.orchestrator import Orchestrator
from harness.orchestrator_helpers import per_run_gate_config
from harness.run_context import RunContext
from harness.testing_fixtures.fake_store import temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp

HOST = "127.0.0.1"
_CONFIG = Path(__file__).resolve().parent.parent / "config.yaml"


class DispatchCase(unittest.TestCase):
    """`start(handler)` runs the application; `dispatch(...)` captures a request from it, then
    hands one finding on that capture to the checks named in `keep`."""

    app: LoopbackApp

    def setUp(self) -> None:
        folder = temp_store(self).parent
        saved, cache._cache = cache._cache, cache.ExchangeCache(db_path=folder / "cache.db")
        self.addCleanup(setattr, cache, "_cache", saved)
        stats = global_throttle.throttle.stats()
        self.addCleanup(global_throttle.configure, stats["rate_per_second"] if stats["enabled"] else 0.0,
                        stats["burst"] if stats["enabled"] else None)
        global_throttle.configure(0)
        self.addCleanup(identity_headers.clear, HOST)

    def start(self, handler: Callable[..., tuple[int, dict[str, str], str]]) -> LoopbackApp:
        self.app = LoopbackApp(handler)
        self.app.__enter__()
        self.addCleanup(self.app.__exit__)
        return self.app

    def capture(self, path: str, method: str = "GET", body: str = "",
                headers: Mapping[str, str] | None = None) -> HttpExchange:
        """The request as really answered now; the application's records are cleared after it."""
        sent = dict(headers or {})
        if body and not any(k.lower() == "content-type" for k in sent):
            sent["Content-Type"] = ("application/json" if body.lstrip()[:1] in ("{", "[")
                                    else "application/x-www-form-urlencoded")
        answer = httpx.request(method, self.app.base + path, headers=sent, content=body or None)
        self.app.sent.clear()
        self.app.headers_sent.clear()
        return HttpExchange(url=self.app.base + path, method=method, request_headers=sent, request_body=body,
                            response_status=answer.status_code, response_headers=dict(answer.headers),
                            response_body=answer.text)

    def dispatch(self, exchange: HttpExchange, label: str, keep: Iterable[str], *,
                 settings: Mapping[str, Any] | None = None, agent: str = "canned",
                 sessions: Callable[[RunContext], None] | None = None, max_requests: int | None = None,
                 transport: Mapping[str, Any] | None = None, **finding: Any) -> list[ValidationReport]:
        """The reports of the checks in `keep` on a finding of class `label`. `settings` go over
        `validators:`, `transport` over `transport:`; `sessions(run)` registers accounts; the run stays in `self.run_context`."""
        config = yaml.safe_load(_CONFIG.read_text(encoding="utf-8"))
        for name in ("autonomous_discovery", "github_advisories", "kev_check", "package_registry_checks"):
            config.setdefault(name, {})["enabled"] = False
        config["server"]["allowed_hosts"] = [HOST]
        checks = config["validators"]
        for key, value in {"active_enabled": True, "allow_mutating_replay": True, **(settings or {})}.items():
            # A check's own section is merged over the shipped one.
            checks[key] = {**checks[key], **value} if isinstance(checks.get(key), dict) else value
        config["transport"].update(transport or {})
        orch = Orchestrator(config)
        registry = orch.validator_registry
        registry.validators = {k: v for k, v in registry.validators.items() if k in set(keep)}
        self.assertEqual(set(registry.validators), set(keep))
        claim = Finding(**{"vulnerability_class": label, "confidence": 0.6, "summary": "claimed", "evidence": "seen",
                           "suggested_test": "repeat it", "basis": "derived", **finding})
        report = AgentReport(agent=agent, model="canned", findings=[claim])

        async def go() -> list[ValidationReport]:
            async with RunContext.create(allowed_hosts=[HOST], config=orch.config, max_requests=max_requests,
                                         gate_config=per_run_gate_config(orch.config, registry)) as run:
                self.run_context = run
                if sessions is not None:
                    sessions(run)
                reports: list[ValidationReport]
                reports, _proofs = await orch._validate_findings(exchange, [report], run_context=run)
                return reports
        return asyncio.run(go())
