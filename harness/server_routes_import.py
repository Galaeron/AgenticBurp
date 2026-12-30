"""The recorded-session import of the web page: POST /ui/api/session-import (session_import.py).

One request holds the files and the operator's choices and answers with the preview; with
`include_run` it also answers with the run's roles and captures, credentials included, for the
page to start the run with. Nothing is kept between two calls and the recording is not stored.
It sends nothing, except with `check_sessions`: that needs active mode, like every other
route that sends target traffic, and sends one request per identity.

build_router(srv, router) adds the route to `router` (harness.server_app.build_app passes
app.router) and reads per-process state through the HarnessServer `srv` at request time."""
from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Header, HTTPException, Request
from pydantic import BaseModel, Field, StrictBool, ValidationError

from harness import message_settings, session_import
from harness.api_models import SessionImportReply, documented
from harness.server_admission import _admit_active_traffic
from harness.session_import_readers import MAX_FILE_BYTES, ImportRefused

if TYPE_CHECKING:
    from harness.server_app import HarnessServer

PATH = "/ui/api/session-import"
# A file travels as a JSON string, whose quotes and line breaks are escaped again.
MAX_REQUEST_BYTES = 3 * MAX_FILE_BYTES


class IdentityChoice(BaseModel):
    """What the operator says about one identity of the recording."""
    name: str = Field(default="", max_length=64)
    role: str = Field(default="user", max_length=64)
    drop: StrictBool = False


class SessionImportRequest(BaseModel):
    """Recordings (the text of each file: HAR, Postman collection v2, Burp XML) for a run on `target`."""
    target: str = Field(max_length=4096)
    files: list[str] = Field(min_length=1, max_length=session_import.MAX_FILES)
    environment: str | None = None              # a Postman environment file's text
    identities: dict[str, IdentityChoice] = Field(default_factory=dict, max_length=session_import.MAX_ENTRIES)
    check_sessions: StrictBool = False          # one request per identity to transport.session_probe
    include_run: StrictBool = False             # answer with the run's roles and captures too


def _schema() -> dict[str, Any]:
    """The request body for the API document: the handler reads it itself (see _body)."""
    schema = SessionImportRequest.model_json_schema()
    choice = schema.pop("$defs")["IdentityChoice"]
    schema["properties"]["identities"]["additionalProperties"] = choice
    return {"requestBody": {"required": True, "content": {"application/json": {"schema": schema}}}}


async def _body(request: Request) -> SessionImportRequest:
    """The request, read within a limit. A body that does not fit the model is named by its
    fields only: FastAPI's own answer would quote it, credentials included."""
    data = bytearray()
    async for chunk in request.stream():
        data += chunk
        if len(data) > MAX_REQUEST_BYTES:
            raise HTTPException(status_code=413, detail="the recording is too large")
    try:
        return await asyncio.to_thread(SessionImportRequest.model_validate_json, bytes(data))
    except ValidationError as exc:
        known = set(SessionImportRequest.model_fields)
        fields = sorted({str(e["loc"][0]) if e["loc"] and e["loc"][0] in known else "body"
                         for e in exc.errors(include_input=False, include_context=False, include_url=False)})
        raise HTTPException(status_code=422, detail="not a valid import request: " + ", ".join(fields)) from None


def _imported(srv: HarnessServer, req: SessionImportRequest) -> session_import.Imported:
    return session_import.import_recordings(
        [text.encode("utf-8", "replace") for text in req.files], target=req.target,
        allowed_hosts=srv.orchestrator.allowed_hosts,
        environment=None if req.environment is None else req.environment.encode("utf-8", "replace"),
        sockets=message_settings.current().websocket)


def _answer(imported: session_import.Imported, choices: dict[str, session_import.Choice],
            include_run: bool) -> dict[str, Any]:
    selection = session_import.select(imported, choices)
    return {"preview": session_import.preview(imported, selection),
            "run": session_import.run_inputs(imported, selection) if include_run else None}


def build_router(srv: HarnessServer, router: APIRouter | None = None) -> APIRouter:
    router = APIRouter() if router is None else router
    one_at_a_time = asyncio.Semaphore(1)        # a large recording takes much memory while it is read

    @router.post(PATH, responses=documented(SessionImportReply), openapi_extra=_schema())
    async def session_import_preview(request: Request, authorization: str | None = Header(default=None)):
        """Read a recorded session and say what a run would take from it."""
        srv._require_auth(authorization)
        async with one_at_a_time:
            req = await _body(request)
            choices = {key: session_import.Choice(c.name, c.role, c.drop) for key, c in req.identities.items()}
            if req.check_sessions:
                _admit_active_traffic(srv.orchestrator)
                srv._require_target_fetch(req.target)
            try:
                imported = await asyncio.to_thread(_imported, srv, req)
                if req.check_sessions:
                    session_import.select(imported, choices)    # refuse a wrong choice before anything is sent
                    from harness.server_routes_active import _crawl_route_run
                    async with _crawl_route_run(srv) as run_context:
                        await session_import.check_sessions(imported, run_context)
                return await asyncio.to_thread(_answer, imported, choices, req.include_run)
            except ImportRefused as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from None
    return router
