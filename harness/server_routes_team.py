"""Shared work and the audit log (team.enabled; 403 while it is off).

    GET  /team/issues/{host}               the host's issues with each one's judgement and assignee
    GET  /team/issues/{host}/{issue_id}    one issue, its history and who can be assigned
    POST /team/issues/{host}/{issue_id}    judge, comment or assign, on the version you saw
    GET  /team/audit, /team/audit/export   the audit log, for the owner

409 with what is there now when somebody else changed the issue since. No route changes the log.
"""
from __future__ import annotations

import asyncio
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any, Literal

from fastapi import APIRouter, Header, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field, StrictInt

from harness import team_access, team_accounts, team_audit, team_work
from harness.server_routes_automation import issues_of


class IssueChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_version: StrictInt = Field(ge=0)      # the version you saw; 0 for an issue nobody changed yet
    action: Literal["judge", "comment", "assign"]
    verdict: str = ""       # judge: one of team_work.VERDICTS
    text: str = Field(default="", max_length=team_work.MOST_TEXT)   # the comment; for a judgement, why
    assignee: str = ""      # assign: an account's id from `people`, "" for nobody


def conflict(e: team_work.Conflict) -> HTTPException:
    return HTTPException(status_code=409, detail={"message": str(e), "now": e.now})


@contextmanager
def versioned(srv: Any, kind: str, host: str, thing: str, action: str, value: str, expected: int | None) -> Iterator[None]:
    """A change of a finding or a merge by an older route: who made it is kept, and a second
    change needs the version it was made on (409). Nothing while team.enabled is off."""
    if not srv.settings.team.enabled:
        yield
        return
    team_access.note(host=host, object=thing)
    try:
        with team_work.changing(kind, host, thing, action, team_work.clean_text(value) if value else "", expected=expected):
            yield
    except team_work.Conflict as e:
        raise conflict(e) from None


def _people(host: str) -> list[dict]:
    """The people who can be given an issue of this host: active, no reader, no program."""
    out = []
    for account in team_accounts.accounts():
        access = team_access.Access(account.account_id, account.name, account.role, account.clients, dict(team_accounts.hosts()))
        if account.state() == "active" and not account.tool and access.at_least(team_access.TESTER) and access.sees(host):
            out.append({"account": account.account_id, "name": account.name})
    return out


def _change(srv: Any, host: str, issue_id: str, req: IssueChange) -> int:
    """Make one change; its new version. Blocking."""
    if not any(row.get("issue_id") == issue_id for row in issues_of(srv, host)):
        raise HTTPException(status_code=404, detail="no such issue")
    state: dict = {}
    try:
        text = team_work.clean_text(req.text) if req.text or req.action == "comment" else ""
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from None
    value = text
    if req.action == "judge":
        if req.verdict not in team_work.VERDICTS:
            raise HTTPException(status_code=422, detail=f"a verdict is one of {', '.join(team_work.VERDICTS)}")
        state, value = {"verdict": req.verdict}, req.verdict + (f": {text}" if text else "")
    elif req.action == "assign":
        chosen = next((p for p in _people(host) if p["account"] == req.assignee), None)
        if req.assignee and chosen is None:
            raise HTTPException(status_code=422, detail="nobody who can be given this issue has that id")
        state, value = {"assignee": chosen}, chosen["name"] if chosen else "nobody"
    try:
        with team_work.changing("issue", host, issue_id, req.action, value, expected=req.expected_version, state=state) as version:
            return version
    except team_work.Conflict as e:
        raise conflict(e) from None


def build_router(srv: Any, router: APIRouter | None = None) -> APIRouter:
    router = APIRouter() if router is None else router

    def admit(authorization: str | None) -> None:
        srv._require_read_auth(authorization)
        if not srv.settings.team.enabled:
            raise HTTPException(status_code=403, detail="team.enabled is off")

    @router.get("/team/issues/{host}")
    async def team_issues(host: str, authorization: str | None = Header(default=None)):
        """The host's issues, each with its judgement, assignee and version."""
        admit(authorization)
        rows, work = await asyncio.to_thread(lambda: (issues_of(srv, host), team_work.of_host(host)))
        return {"host": host, "issues": [{**row, "work": work.get(row["issue_id"], {"version": 0})} for row in rows]}

    @router.get("/team/issues/{host}/{issue_id}")
    async def team_issue(host: str, issue_id: str, authorization: str | None = Header(default=None)):
        """One issue, its history of changes, newest first, and who can be given it."""
        admit(authorization)
        rows = await asyncio.to_thread(issues_of, srv, host)
        found = next((row for row in rows if row.get("issue_id") == issue_id), None)
        if found is None:
            raise HTTPException(status_code=404, detail="no such issue")
        work, people = await asyncio.to_thread(lambda: (team_work.of_object(host, issue_id), _people(host)))
        return {**found, "work": work, "people": people, "verdicts": list(team_work.VERDICTS)}

    @router.post("/team/issues/{host}/{issue_id}")
    async def team_issue_change(host: str, issue_id: str, req: IssueChange, authorization: str | None = Header(default=None)):
        """Judge, comment or assign. 409 with the present state when `expected_version` is not the current one."""
        admit(authorization)
        return {"issue_id": issue_id, "version": await asyncio.to_thread(_change, srv, host, issue_id, req)}

    @router.get("/team/audit")
    async def team_audit_page(limit: int = Query(default=200, ge=1, le=2000), authorization: str | None = Header(default=None)):
        """The newest entries of the audit log and whether its hash chain holds."""
        admit(authorization)
        return await asyncio.to_thread(team_audit.newest, limit)

    @router.get("/team/audit/export")
    async def team_audit_export(authorization: str | None = Header(default=None)):
        """The whole audit log as stored; `python -m harness.events_audit_chain FILE` checks it."""
        admit(authorization)
        return Response(await asyncio.to_thread(team_audit.export), media_type="text/plain; charset=utf-8",
                        headers={"Content-Disposition": 'attachment; filename="team-audit.log"'})

    return router
