"""Runs the checks of validators.upload_depth on upload_server.World: over a socket on 127.0.0.1, or in process for the tests
that ask several hundred times."""
from __future__ import annotations

import asyncio
from typing import Any

from harness.models import Finding
from harness.run_context import ExecutionOutcome, RunContext
from harness.validators.base import ValidationResult
from harness.validators.remote_include_validator import RemoteIncludeValidator
from harness.validators.upload_active_validator import UploadActiveValidator
from harness.validators.upload_photo_validator import UploadPhotoValidator
from harness.validators.upload_tools_validator import UploadToolsValidator
from harness.validators.upload_two_kinds_validator import UploadTwoKindsValidator

from .loopback_app import LoopbackApp
from .oauth_runs import InProcess
from .upload_server import TOKEN, World

LEGS: dict[str, Any] = {"upload_photo": UploadPhotoValidator, "upload_two_kinds": UploadTwoKindsValidator,
                        "upload_active": UploadActiveValidator, "upload_tools": UploadToolsValidator,
                        "remote_include": RemoteIncludeValidator}
GATE = {"active_enabled": True, "allow_mutating_replay": True, "mutating_ceiling_by_check": dict.fromkeys(LEGS, 20)}
RESETTABLE = [{"host": "127.0.0.1", "resettable": True}]


def asked(leg: str, world: World) -> Any:
    return world.page() if leg == "remote_include" else world.upload()


def finding(leg: str) -> Finding:
    return Finding(vulnerability_class=LEGS[leg].finding_class, confidence=0.5, severity="medium", summary=leg, evidence="",
                   suggested_test="", basis="derived", finding_id=f"f-{leg}")


def context(world: World, *, practice: Any = ("127.0.0.1",), gate: dict[str, Any] | None = None, captures: Any = None) -> RunContext:
    run = RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=5000, gate_config={**GATE, **(gate or {})},
                            config={"engagement": {"practice_targets": list(practice)}})
    run.sessions.register("identity:alice", "alice", {"Authorization": TOKEN}, allowed_origins=[world.base], name="alice")
    run.experiment_context = {"captured": world.captures() if captures is None else captures}
    return run


def ask(leg: str, words: str = "", *, times: int = 1, options: dict[str, Any] | None = None, **more: Any
        ) -> tuple[ValidationResult, World, RunContext]:
    """The last result of `times` dispatches of one run over a socket."""
    world = World(words)

    async def go() -> tuple[ValidationResult, RunContext]:
        run = context(world, **more)
        async with run:
            check = LEGS[leg](allowed_hosts=["127.0.0.1"], run_context=run, **(options or {}))
            for _ in range(times):
                result: ValidationResult = await check.validate(finding(leg), asked(leg, world))
            return result, run
    with LoopbackApp(world) as app:
        world.base = app.base
        result, run = asyncio.run(go())
        return result, world, run


class _Bytes(InProcess):
    """The bytes of a body and of an answer."""

    async def execute(self, request: Any, **more: Any) -> ExecutionOutcome:
        raw = request.raw_body if request.raw_body is not None else (request.body or "").encode()
        world, self.world = self.world, lambda method, path, headers, _body: world(method, path, headers, raw)
        try:
            out = await super().execute(request, **more)
        finally:
            self.world = world
        if isinstance(out.body, bytes):
            out.body, out.body_bytes = out.body.decode("utf-8", "replace"), out.body
        return out


class Listener:
    """A callback listener without a socket. The application's own fetch asks it."""
    advertise_host = "127.0.0.1"

    def __init__(self) -> None:
        self.count, self.hits = 0, set[str]()

    def token(self) -> str:
        self.count += 1
        return f"t{self.count}"

    def url(self, token: str) -> str:
        return f"http://127.0.0.1:9/{token}"

    def fetch(self, url: str) -> str:
        self.hits.add(url.rpartition("/")[2])
        return "ok"

    async def wait_for_any(self, tokens: list[str], timeout: float) -> str | None:
        return next((t for t in tokens if t in self.hits), None)


async def in_process(leg: str, words: str, seed: int, options: dict[str, Any] | None = None, **more: Any) -> ValidationResult:
    """One dispatch without sockets."""
    world = World(words, seed=seed)
    if options and isinstance(options.get("collaborator"), Listener):
        world.fetch = options["collaborator"].fetch
    run = context(world, **more)
    transport = _Bytes(world, run)
    run.target_transport = lambda: transport  # type: ignore[method-assign, assignment, return-value]
    async with run:
        result: ValidationResult = await LEGS[leg](allowed_hosts=["127.0.0.1"], run_context=run, **(options or {})).validate(finding(leg), asked(leg, world))
        return result


def writes(world: World) -> list[str]:
    return [method for method, _ in world.log if method not in ("GET", "HEAD")]


__all__ = ["GATE", "LEGS", "Listener", "RESETTABLE", "ask", "context", "finding", "in_process", "writes"]
