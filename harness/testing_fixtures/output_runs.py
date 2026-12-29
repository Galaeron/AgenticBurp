"""Runs the four checks of P14 on output_server.World: in a real run against 127.0.0.1, mails over SMTP to the run's own
receiver; or in process, for the tests that ask several hundred times."""
from __future__ import annotations

import asyncio
import json
from typing import Any

from harness.mail_sink import mailroom
from harness.models import Finding, HttpExchange
from harness.run_context import ExecutionOutcome, RunContext
from harness.validators.base import ValidationResult
from harness.validators.export_formula_validator import ExportFormulaValidator
from harness.validators.format_string_validator import FormatStringValidator
from harness.validators.mail_command_validator import MailCommandValidator
from harness.validators.mail_header_validator import MailHeaderValidator

from .loopback_app import LoopbackApp
from .oauth_runs import InProcess
from .output_server import ADDRESSES, TOKENS, World
from .reset_server import smtp_to

LEGS: dict[str, Any] = {"mail_header": MailHeaderValidator, "mail_command": MailCommandValidator,
                        "export_formula": ExportFormulaValidator, "format_string": FormatStringValidator}
CLASSES = {"mail_header": "mail_header_injection", "mail_command": "mail_command_injection",
           "export_formula": "formula_injection", "format_string": "format_string"}
GATE = {"active_enabled": True, "allow_mutating_replay": True, "mutating_ceiling_by_check": dict.fromkeys(LEGS, 20)}
SINK = {"enabled": True, "listen": "127.0.0.1:0", "addresses": dict(ADDRESSES), "max_mails": 40, "seconds_between_mails": 0.0,
        "wait_seconds": 0.4}


def finding(leg: str, **more: Any) -> Finding:
    return Finding(vulnerability_class=CLASSES[leg], confidence=0.5, severity="medium", summary=leg, evidence="", suggested_test="",
                   basis="derived", finding_id=f"f-{leg}", **more)


def held(leg: str, world: World) -> list[HttpExchange]:
    """The captures of a leg; the first is the one it is asked about."""
    return {"mail_header": lambda: [world.invitation()],
            "mail_command": lambda: [world.capture("GET", "/webmail/list?mailbox=INBOX")],
            "export_formula": lambda: world.exports(users="alice bob"),
            "format_string": lambda: [world.capture("GET", "/hello?name=" + ("Hi%20%7Buser%7D" if "named" in world.words else "ann"))],
            }[leg]()


def context(world: World, captures: list[HttpExchange], *, sink: dict[str, Any] | None = None,
            gate: dict[str, Any] | None = None) -> RunContext:
    run = RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=5000, gate_config={**GATE, **(gate or {})},
                            config={"mail_sink": {**SINK, **(sink or {})}})
    for user, token in TOKENS.items():
        run.sessions.register(f"identity:{user}", user, {"Authorization": f"Bearer {token}"}, allowed_origins=[world.base], name=user)
    run.experiment_context = {"captured": captures}
    return run


def ask(leg: str, words: str = "", *, make: Any = held, sink: dict[str, Any] | None = None, gate: dict[str, Any] | None = None,
        more: dict[str, Any] | None = None, times: int = 1, **options: Any) -> tuple[ValidationResult, World, RunContext]:
    """The last result of `times` dispatches of one real run."""
    world = World(words)
    kept: list[RunContext] = []

    async def go() -> ValidationResult:
        captures = make(leg, world)
        run = context(world, captures, sink=sink, gate=gate)
        kept.append(run)
        async with run:
            room = mailroom(run)
            if leg == "mail_header" and room.settings.enabled and room.settings.listen and not await room.ready():
                world.deliver = smtp_to(room.reader.port)  # type: ignore[union-attr]
            check = LEGS[leg](allowed_hosts=["127.0.0.1"], run_context=run, **options)
            for _ in range(times):
                result: ValidationResult = await check.validate(finding(leg, **(more or {})), captures[0])
            return result
    with LoopbackApp(world) as app:
        world.base = app.base
        return asyncio.run(go()), world, kept[0]


class _Bytes(InProcess):
    """An answer may be bytes: an XLSX."""

    async def execute(self, request: Any, **more: Any) -> ExecutionOutcome:
        out = await super().execute(request, **more)
        if isinstance(out.body, bytes):
            out.body, out.body_bytes = out.body.decode("latin-1"), out.body
        return out


async def in_process(leg: str, words: str, seed: int, world: World | None = None) -> ValidationResult:
    """One dispatch without sockets or waiting: mails go straight into the run's mailbox."""
    world = world or World(words, seed=seed, base="http://127.0.0.1:9")
    captures = held(leg, world)
    run = context(world, captures, sink={"folder": ".", "listen": "", "wait_seconds": 0.1})
    room = mailroom(run)
    reader = room.reader
    assert reader is not None

    async def nothing() -> None:
        return None

    async def fine() -> str:
        return ""

    async def at_once(address: str, since: float, fits: Any = lambda _m: True) -> Any:
        return next((m for m in await room.mails_for(address, since) if fits(m)), None)
    reader.refresh, reader.open, room.wait_for = nothing, fine, at_once  # type: ignore[method-assign]
    room._sleep = lambda _s: asyncio.sleep(0)
    taken = reader

    def deliver(address: str, mail: bytes) -> None:
        if address in taken.known:
            taken.take(mail, (address,))
    world.deliver = deliver
    transport = _Bytes(world, run)
    run.target_transport = lambda: transport  # type: ignore[method-assign, assignment, return-value]
    async with run:
        result: ValidationResult = await LEGS[leg](allowed_hosts=["127.0.0.1"], run_context=run).validate(finding(leg), captures[0])
        return result


def raw(result: ValidationResult) -> dict[str, Any]:
    out: dict[str, Any] = json.loads(result.raw_output)
    return out


__all__ = ["CLASSES", "GATE", "LEGS", "SINK", "ask", "context", "finding", "held", "in_process", "raw"]
