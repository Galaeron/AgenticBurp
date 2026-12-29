"""Runs the finished-flow check of P19 on oauth_server.World: in a real run against 127.0.0.1, or
in process for the tests that ask several hundred times."""
from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Iterable
from typing import Any
from urllib.parse import urlsplit

from harness.models import Finding, HttpExchange
from harness.run_context import ExecutionOutcome, RunContext
from harness.validators.base import ValidationResult
from harness.validators.oauth_finish import Settings
from harness.validators.oauth_flow_validator import LEG, OAuthFlowValidator

from .loopback_app import LoopbackApp
from .oauth_server import API_TOKENS, World, captures, login

GATE = {"active_enabled": True, "allow_mutating_replay": True, "mutating_ceiling_by_check": {LEG: 20}}


def finding(case: str, ref: str = "f-1") -> Finding:
    return Finding(vulnerability_class=case, confidence=0.5, severity="medium", summary=case, evidence="",
                   suggested_test="", basis="derived", finding_id=ref)


class InProcess:
    """Stands in for a run's transport; the run's own gate still admits and counts each request."""

    def __init__(self, world: Callable[..., tuple[int, dict[str, str], str]], run: RunContext) -> None:
        self.world, self.run, self.sent = world, run, 0

    async def execute(self, request: Any, *, capability: str = "", case_ref: str = "",
                      session_ref: str | None = None, **_: Any) -> ExecutionOutcome:
        admitted = self.run.gate.authorize(validator_name=capability, method=request.method, url=request.url,
                                           body=request.body, finding_id=case_ref, undo=bool(request.restore_ref))
        if not admitted.allowed:
            return ExecutionOutcome("blocked", error=admitted.reason)
        self.sent += 1
        session = self.run.sessions.get(session_ref)
        headers = {k.lower(): v for k, v in {**request.headers, **(session.headers if session else {})}.items()}
        parts = urlsplit(request.url)
        status, sent, text = self.world(request.method, parts.path + (f"?{parts.query}" if parts.query else ""),
                                        headers, request.body or "")
        return ExecutionOutcome("ok", status=status, body=text, headers=sent, final_url=request.url)


def context(world: World, held: Iterable[HttpExchange], *, gate: dict[str, Any] | None = None, logins: str = "alice",
            sessions: bool = True, by_json: bool = False) -> RunContext:
    """A run on the world's origin. Both accounts have a session at the client; those in `logins`
    have a declared login at the authorization server too."""
    run = RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=2000, gate_config={**GATE, **(gate or {})})
    for user in API_TOKENS if sessions else ():
        run.sessions.register(f"identity:{user}", user, {"Authorization": f"Bearer {API_TOKENS[user]}"},
                              allowed_origins=[world.base], name=user)
        if user in logins.split():
            run.sessions.set_login(f"identity:{user}", login(user, by_json=by_json), world.base)
    run.experiment_context = {"captured": list(held)}
    return run


async def ask(run: RunContext, exchange: HttpExchange, cases: Iterable[str], settings: Settings | None = None
              ) -> dict[str, ValidationResult]:
    """One dispatch a class, each with a finding of its own, as the coverage drive does."""
    out = {}
    for case in cases:
        check = OAuthFlowValidator(allowed_hosts=["127.0.0.1"], run_context=run, settings=settings)
        out[case] = await check.validate(finding(case, f"f-{case}"), exchange)
    return out


def run_flow(world: World, cases: Iterable[str], *, held: Callable[[World], list[HttpExchange]] = captures,
             settings: Settings | None = None, prepare: Callable[[RunContext], None] | None = None,
             **options: Any) -> dict[str, ValidationResult]:
    """The results of a real run against `world` on 127.0.0.1."""
    async def go() -> dict[str, ValidationResult]:
        exchanges = held(world)
        run = context(world, exchanges, **options)
        async with run:
            if prepare:
                prepare(run)
            return await ask(run, exchanges[0], cases, settings)
    with LoopbackApp(world) as app:
        world.base = app.base
        return asyncio.run(go())


def raw(result: ValidationResult) -> dict[str, Any]:
    out: dict[str, Any] = json.loads(result.raw_output)
    return out


__all__ = ["GATE", "InProcess", "ask", "context", "finding", "raw", "run_flow"]
