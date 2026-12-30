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
import re
import sqlite3
import threading
import time
import types
from collections import deque
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin

from fastapi import HTTPException
from fastapi.responses import JSONResponse
from starlette.routing import Match

from harness import scope_lock, team_access, team_accounts, team_audit
from harness.server_team_table import HOST, PUBLIC, ROUTES, TOOL_ROUTES, TOOL_STARTS, URL, Rule

log = logging.getLogger("harness.server")

NOT_FOUND = "not found"
_OPERATOR = "operator"
_CHANGES = frozenset({"POST", "PUT", "PATCH", "DELETE"})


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


def _about(path: str | None, values: dict) -> dict:
    """The parts of the path that name an object."""
    return {k: v for k, v in values.items() if path is not None}


async def _refused(request: Any, path: str | None, values: dict, access: team_access.Access | None, status: int) -> None:
    """Write a refused try. The refusal stands when it cannot be written; the server's log says so."""
    try:
        await asyncio.to_thread(
            team_audit.REFUSED.add, name=access.name if access else "unknown", account=access.account_id if access else "",
            role=access.role if access else "", action=f"{request.method} {path or '(no route)'}",
            about={**_about(path, values), **(access.about if access else {})}, status=status)
    except OSError as e:
        log.error("%s", e)


async def _recorded(request: Any, call_next: Any, path: str, values: dict, access: team_access.Access) -> Any:
    """Run a change between its two entries; 503 without running it when the first cannot be written."""
    entry: dict = {"name": access.name, "account": access.account_id, "role": access.role,
                   "action": f"{request.method} {path}", "request": secrets.token_hex(6)}
    try:
        await asyncio.to_thread(team_audit.change, **entry, about=_about(path, values), outcome="begun")
    except OSError as e:
        log.error("%s", e)
        return _refuse(503, "the audit log cannot be written, so nothing was changed")
    status = 500
    try:
        response = await call_next(request)
        status = response.status_code
    finally:
        outcome = "done" if status < 400 else "refused" if status < 500 else "failed"
        try:
            await asyncio.to_thread(team_audit.change, **entry, about={**_about(path, values), **access.about}, outcome=outcome, status=status)
        except OSError as e:
            log.error("the end of request %s is not in the audit log: %s", entry["request"], e)
    return response


async def guard(srv: Any, request: Any, call_next: Any) -> Any:
    """The whole token check of a request while team.enabled is on."""
    path, values = route_of(request.app, request.scope)
    request.scope["harness_route"] = path
    rule = ROUTES.get((request.method, path)) if path is not None else None
    if rule is not None and rule.role == PUBLIC:
        return await call_next(request)
    token = _bearer(request)
    access = await _access(srv, token)
    refused = _admission(access, path, rule, values, request)
    if refused is not None:
        await _refused(request, path, values, access, refused.status_code)
        return refused
    assert access is not None
    bound = team_access.bind(access)
    try:
        if request.method in _CHANGES and path is not None:
            response = await _recorded(request, call_next, path, values, access)
        else:
            response = await call_next(request)
    finally:
        team_access.unbind(bound)
    if access.account_id:
        if response.status_code in (403, 404) and request.method not in _CHANGES:
            await _refused(request, path, values, access, response.status_code)     # another client's, or nothing
        if await _access(srv, token) is None:   # revoked or expired while the handler worked
            return _refuse(401, "missing or invalid bearer token")
        if hasattr(response, "body_iterator"):      # the handler's; an answer of the guard itself is whole
            response.body_iterator = _while_valid(srv, token, response.body_iterator)
    return response


def _admission(access: team_access.Access | None, path: str | None, rule: Rule | None, values: dict,
               request: Any) -> JSONResponse | None:
    """The guard's refusal, None when the request may go to its handler."""
    if path is not None and rule is None:
        return _refuse(403, "this route has no entry in the access table (harness/server_team_table.py)")
    if access is None:
        return _refuse(401, "missing or invalid bearer token")
    if rule is not None:
        return _decide(access, rule, values, request)
    return None if access.role == team_access.OWNER else _refuse(404, NOT_FOUND)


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
    team_access.note(host=team_access.host_key(url))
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


_ADDRESS = re.compile(r"(?i)(?:https?|wss?):[\\/]{2}[^\s/?#\\\"'<>]*")
_NAMES_HOST = frozenset({"host", "x-forwarded-host", "x-host", "forwarded", ":authority"})


def require_captures(captures: Any) -> None:
    """404 when a capture a request brings is of a host the account may not see, by its address
    or by the header that names the host. Links in its text lead nowhere: the run's scope holds."""
    if team_access.limited() is None:
        return
    for capture in captures or ():
        named = [value for name, value in (capture.request_headers or {}).items() if name.strip().lower() in _NAMES_HOST]
        if any(team_access.hidden(value) for value in [capture.url, *named]):
            raise HTTPException(status_code=404, detail=NOT_FOUND)


def _texts(value: Any) -> Iterator[tuple[str, str]]:
    """Every (key, text) in a JSON value."""
    waiting = [("", value)]
    while waiting:
        key, one = waiting.pop()
        if isinstance(one, dict):
            waiting += [(str(k), v) for k, v in one.items()]
        elif isinstance(one, (list, tuple)):
            waiting += [(key, v) for v in one]
        elif isinstance(one, str):
            yield key, one


def require_logins(roles: Any, base_url: str) -> None:
    """404 when any address in a run's logins is of a host the account may not see."""
    if team_access.limited() is None:
        return
    for key, text in _texts(roles):
        named = _ADDRESS.findall(text)
        if key.strip().lower() in _NAMES_HOST:
            named.append(text)
        if key.strip().lower() in ("path", "url", "page", "start", "start_url", "base_url"):
            try:
                named.append(urljoin(base_url, text.replace("\\", "/")))
            except ValueError:
                named.append("")
        if any(team_access.hidden(address) for address in named):
            raise HTTPException(status_code=404, detail=NOT_FOUND)


def require_endpoint(endpoint: str) -> None:
    """404 for a steering word about an address of a host the account may not see."""
    address = " ".join(endpoint.split()).partition(" ")[2].replace("\\", "/")
    if team_access.limited() is not None and "//" in address.partition("?")[0]:
        require_target(address if "://" in address else "http:" + address[address.index("//"):])


@dataclass(frozen=True)
class Work:
    """A run or an analysis about to begin: its orchestrator, with the scope of its target's
    client, and that client (None while team.enabled is off)."""
    orchestrator: Any
    client: str | None

    def own(self, method: Any) -> Any:
        """A method of the server's orchestrator, on this work's one. The caller names the
        method on `srv.orchestrator`, where the admission scan of the routes finds it."""
        made = getattr(method, "__func__", None)
        return types.MethodType(made, self.orchestrator) if made is not None else method

    def begin(self) -> None:
        """The first line of the task that does the work."""
        team_access.leave()
        team_access.work_for(self.client)

    @contextmanager
    def begun(self) -> Iterator[None]:
        """The same for work inside the request that asked for it."""
        with team_access.as_harness(), team_access.working_for(self.client):
            yield


def sees_scope() -> bool:
    """Whether whoever asks may read the whole server.allowed_hosts in a refusal."""
    return team_access.limited() is None


def out_of_scope(url: str) -> HTTPException:
    """The refusal of a target outside server.allowed_hosts, naming no other host."""
    return HTTPException(status_code=403, detail=f"target host {scope_lock.host_of(url)!r} is outside configured server.allowed_hosts scope")


def work_on(srv: Any, url: str) -> Work:
    """The work on a target. With team.enabled its scope holds the entries of the same client as the
    target, and for a target without a client those without one, whoever starts it: the owner too. So no
    link, capture, login or steering word leads it to a host of another client. Blocking."""
    if not srv.settings.team.enabled:
        return Work(srv.orchestrator, None)
    # Asked of the whole list, so that a list which names hosts is never narrowed to an empty one:
    # empty means "no scope configured" to a passive admission. A list empty from the start stays so.
    if not scope_lock.host_in_scope(url, srv.orchestrator.allowed_hosts):
        raise out_of_scope(url)
    claim_target(srv, url)
    clients = dict(team_accounts.hosts())
    client = clients.get(team_access.host_key(url), "")
    whole = list(srv.orchestrator.allowed_hosts or [])
    kept = [entry for entry in whole if clients.get(team_access.host_key(entry), "") == client]
    return Work(srv.orchestrator if kept == whole else _with_scope(srv.orchestrator, kept), client)


def _with_scope(orchestrator: Any, allowed_hosts: list[str]) -> Any:
    """The same live orchestrator, state and switches included, that knows only `allowed_hosts`."""
    own = type(orchestrator)
    view: Any = object.__new__(type(own.__name__, (own,), {"allowed_hosts": property(lambda _self: list(allowed_hosts))}))
    object.__setattr__(view, "__dict__", vars(orchestrator))
    return view


def claim_target(srv: Any, url: str) -> None:
    """At the start of work on a target: its host goes to engagement.client when nothing is
    stored for it yet, and work for one client never adds to a host of another (409)."""
    client = srv.settings.engagement.client
    if not client:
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
