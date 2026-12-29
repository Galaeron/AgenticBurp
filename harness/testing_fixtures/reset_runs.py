"""Runs the reset-flow check of P20 on reset_server.World: in a real run against 127.0.0.1 with the run's own
SMTP receiver, or in process for the tests that ask several hundred times."""
from __future__ import annotations

import asyncio
import json
from collections.abc import Iterable
from typing import Any

from harness.mail_sink import mailroom
from harness.models import Finding
from harness.run_context import RunContext
from harness.validators.base import ValidationResult
from harness.validators.reset_flow import CASES, LEG, Settings
from harness.validators.reset_flow_validator import ResetFlowValidator

from .loopback_app import LoopbackApp
from .oauth_runs import InProcess
from .reset_server import TOKENS, USERS, World, smtp_to

GATE = {"active_enabled": True, "allow_mutating_replay": True, "mutating_ceiling_by_check": {LEG: 20}}
SINK = {"enabled": True, "listen": "127.0.0.1:0", "addresses": dict(USERS), "max_mails": 60, "seconds_between_mails": 0.0,
        "wait_seconds": 1.0}


def finding(case: str) -> Finding:
    return Finding(vulnerability_class=case, confidence=0.5, severity="medium", summary=case, evidence="",
                   suggested_test="", basis="derived", finding_id=f"f-{case}")


def context(world: World, *, sink: dict[str, Any] | None = None, gate: dict[str, Any] | None = None, logins: str = "alice bob",
            without: str = "") -> RunContext:
    run = RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=5000, gate_config={**GATE, **(gate or {})},
                            config={"mail_sink": {**SINK, **(sink or {})}})
    for user in logins.split():
        run.sessions.register(f"identity:{user}", user, {"Authorization": f"Bearer {TOKENS[user]}"}, allowed_origins=[world.base], name=user)
        run.sessions.set_login(f"identity:{user}", world.login(user), world.base)
    held = [c for c in world.captures() if not without or not c.url.endswith(without)]
    run.experiment_context = {"captured": held}
    return run


async def ask(run: RunContext, cases: Iterable[str], settings: Settings | None = None) -> dict[str, ValidationResult]:
    exchange = run.experiment_context["captured"][0]  # type: ignore[index]
    return {case: await ResetFlowValidator(allowed_hosts=["127.0.0.1"], run_context=run, settings=settings).validate(
        finding(case), exchange) for case in cases}


def run_flow(words: str, cases: Iterable[str] = CASES, settings: Settings | None = None, world: World | None = None,
             **options: Any) -> tuple[dict[str, ValidationResult], World, RunContext]:
    """The results of a real run: the application on 127.0.0.1, its mails over SMTP to the run's receiver."""
    world = world or World(words)
    kept: list[RunContext] = []

    async def go() -> dict[str, ValidationResult]:
        run = context(world, **options)
        kept.append(run)
        async with run:
            room = mailroom(run)
            if room.settings.enabled and room.settings.listen:
                assert await room.ready() == ""
                world.deliver = smtp_to(room.reader.port)  # type: ignore[union-attr]
            return await ask(run, cases, settings)
    with LoopbackApp(world) as app:
        world.base = app.base
        return asyncio.run(go()), world, kept[0]


async def in_process(words: str, case: str, seed: int, *, jwt: bool = False) -> ValidationResult:
    """One dispatch without sockets or waiting: mails go straight into the run's mailbox."""
    world = World(words + (" jwt" if jwt else ""), seed=seed)
    run = context(world, sink={"folder": ".", "listen": "", "wait_seconds": 0.1})
    room = mailroom(run)
    assert room.reader is not None

    async def nothing() -> None:
        return None

    async def fine() -> str:
        return ""
    room.reader.refresh, room.reader.open = nothing, fine  # type: ignore[method-assign]
    room._sleep = lambda _s: asyncio.sleep(0)
    reader = room.reader

    def deliver(address: str, mail: bytes) -> None:
        reader.take(mail, (address,))
    world.deliver = deliver
    transport = InProcess(world, run)
    run.target_transport = lambda: transport  # type: ignore[method-assign, assignment, return-value]
    async with run:
        return (await ask(run, [case]))[case]


def raw(result: ValidationResult) -> dict[str, Any]:
    out: dict[str, Any] = json.loads(result.raw_output)
    return out


__all__ = ["GATE", "SINK", "context", "finding", "in_process", "raw", "run_flow"]
