"""The team guard: who may use which route, asked before any handler (team.enabled).

    the operator's token    everything, as without the switch
    an account's token      the routes its role has in server_team_table.ROUTES, for hosts
                            of its clients
    a route in no entry     refused, whoever asks

A token is read from the Authorization header alone. The account stays bound to the request
(harness.team_access) while the handler runs, and what the handler reads asks it again.
A host of another client, one without a client and one nobody ever saw get the same 404.

The guard adds a check and takes none away: the active-traffic admission, the terms, the
scope, the safety gate and every budget decide for an account as they do for the operator.
"""
from __future__ import annotations

import asyncio
import logging
import secrets
import sqlite3
import threading
import time
from collections import deque
from typing import Any

from fastapi import HTTPException
from fastapi.responses import JSONResponse
from starlette.routing import Match

from harness import team_access, team_accounts
from harness.server_team_table import HOST, PUBLIC, ROUTES, TOOL_ROUTES, TOOL_STARTS, URL, Rule

log = logging.getLogger("harness.server")

NOT_FOUND = "not found"
_OPERATOR = "operator"


def route_of(app: Any, scope: Any) -> tuple[str | None, dict]:
    """The path template of the route that will answer and the path's values; None when none does."""
    for route in app.router.routes:
        match, child = route.matches(scope)
        if match is Match.FULL:
            return getattr(route, "path", ""), child.get("path_params", {})
    return None, {}


class ToolPace:
    """How often each program's account calls and starts runs, in this process."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._times: dict[tuple[str, str], deque[float]] = {}

    def _take(self, key: tuple[str, str], most: int, seconds: float, now: float) -> bool:
        with self._lock:
            times = self._times.setdefault(key, deque())
            while times and now - times[0] >= seconds:
                times.popleft()
            if len(times) >= most:
                return False
            times.append(now)
            return True

    def refusal(self, settings: Any, account_id: str, starts: bool, now: float | None = None) -> JSONResponse | None:
        """The 429 for one call too many, None when it may go on."""
        now = time.monotonic() if now is None else now
        if not self._take((account_id, "calls"), settings.tool_calls_per_minute, 60, now):
            return _refuse(429, "this account's calls of the minute are used up")
        if starts and not self._take((account_id, "starts"), settings.tool_starts_per_hour, 3600, now):
            return _refuse(429, "this account's run starts of the hour are used up")
        return None


PACE = ToolPace()


def _refuse(status: int, detail: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"detail": detail})


def _bearer(request: Any) -> str:
    kind, _, token = (request.headers.get("authorization") or "").partition(" ")
    return token if kind == "Bearer" else ""


async def _access(srv: Any, token: str) -> team_access.Access | None:
    """The operator's access, an account's, or None. An account file that cannot be read or
    trusted lets no account in."""
    expected = srv._mutation_token()
    if token and expected and secrets.compare_digest(token.encode(), expected.encode()):
        return team_access.Access("", _OPERATOR, team_access.OWNER)
    try:
        return await asyncio.to_thread(team_accounts.access_for, token)
    except (OSError, sqlite3.Error) as e:
        log.error("team accounts cannot be used, every account is refused: %s", e)
        return None


def _client_refused(access: team_access.Access, rule: Rule, values: dict, request: Any) -> bool:
    if rule.client == HOST:
        return not access.sees(values.get("host"))
    if rule.client == URL:
        named = request.query_params.getlist("url")
        return len(named) != 1 or not access.sees(named[0])
    return False


def _decide(access: team_access.Access, rule: Rule, values: dict, request: Any) -> JSONResponse | None:
    if access.tool and (request.method, request.scope["harness_route"]) not in TOOL_ROUTES:
        return _refuse(403, "an account for a program may not do this")
    if not access.at_least(rule.role):
        return _refuse(403, f"the role {access.role} may not do this; it takes {rule.role}")
    if _client_refused(access, rule, values, request):
        return _refuse(404, NOT_FOUND)
    if access.tool:
        return PACE.refusal(request.app.state.harness_server.settings.team, access.account_id,
                            (request.method, request.scope["harness_route"]) == TOOL_STARTS)
    return None


async def guard(srv: Any, request: Any, call_next: Any) -> Any:
    """The whole token check of a request while team.enabled is on."""
    path, values = route_of(request.app, request.scope)
    request.scope["harness_route"] = path
    rule = ROUTES.get((request.method, path)) if path is not None else None
    if path is not None and rule is None:
        return _refuse(403, "this route has no entry in the access table (harness/server_team_table.py)")
    if rule is not None and rule.role == PUBLIC:
        return await call_next(request)
    token = _bearer(request)
    access = await _access(srv, token)
    if access is None:
        return _refuse(401, "missing or invalid bearer token")
    if rule is not None:
        refused = _decide(access, rule, values, request)
        if refused is not None:
            return refused
    elif access.role != team_access.OWNER:
        return _refuse(404, NOT_FOUND)
    bound = team_access.bind(access)
    try:
        response = await call_next(request)
    finally:
        team_access.unbind(bound)
    if access.account_id:
        if await _access(srv, token) is None:   # revoked or expired while the handler worked
            return _refuse(401, "missing or invalid bearer token")
        response.body_iterator = _while_valid(srv, token, response.body_iterator)
    return response


async def _while_valid(srv: Any, token: str, body: Any) -> Any:
    """An answer that is still being sent stops when its account does."""
    first = True
    async for chunk in body:
        if not first and await _access(srv, token) is None:
            return
        first = False
        yield chunk


# --- what the routes ask ----------------------------------------------------------------

def require_target(url: object) -> None:
    """404 when the account in progress may not see the host a request body names."""
    if team_access.hidden(url):
        raise HTTPException(status_code=404, detail=NOT_FOUND)


def require_plain_run(req: Any) -> None:
    """403 when an account asks a run for more than the owner's settings give: unsafe mode,
    its own statements of who owns what, or a limit above the default."""
    if team_access.limited() is None:
        return
    fields = type(req).model_fields
    over = [name for name in ("unsafe_mode", "protected_paths", "owners") if getattr(req, name, None)]
    for name in ("max_nodes", "step_budget", "max_chain_rounds", "discovery_max_probes"):
        if name in fields and getattr(req, name) > fields[name].default:
            over.append(name)
    if getattr(req, "discovery_max_endpoints", None) is not None:
        over.append("discovery_max_endpoints")
    if over:
        raise HTTPException(status_code=403, detail="only the owner may set, or raise: " + ", ".join(sorted(over)))


def claim_target(srv: Any, url: str) -> None:
    """At the start of work on a target: its host goes to engagement.client when nothing is
    stored for it yet, and work for one client never adds to a host of another (409)."""
    client = srv.settings.engagement.client
    if not srv.settings.team.enabled or not client:
        return
    held = team_accounts.client_of(url)
    if not held and team_access.host_key(url) and not _has_data(srv, url):
        held = team_accounts.assign(url, client, only_new=True)
    if held and held != client:
        raise HTTPException(status_code=409, detail="the target belongs to another client than engagement.client")


def _has_data(srv: Any, url: str) -> bool:
    from harness import store
    key = team_access.host_key(url)
    with team_access.as_harness():
        return store.host_is_known(key) or any(
            team_access.host_key(job.get("host")) == key for job in srv._job_store().summaries())
