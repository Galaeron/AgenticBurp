"""What the process-wide views show an account that sees some clients only.

The overview, the activity feed and the route catalogue cover the whole server. An owner
gets them as they are; for a reader or a tester this module leaves out what belongs to
another client and what is the owner's configuration.
"""
from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING

from harness import team_access
from harness.server_team_table import ROUTES

if TYPE_CHECKING:
    from harness.server_app import HarnessServer

_URL = re.compile(r"(?i)(?:https?|wss?)://[^\s/?#\"'<>]+")


def activity(feed: dict) -> dict:
    """The feed with the events that name hosts of this account, and no other host. An event
    that names none (a phase, a model's state) may be any client's and is left out."""
    if team_access.limited() is None:
        return feed

    def shown(event: dict) -> bool:
        named = _URL.findall(json.dumps(event, default=str))
        return bool(named) and not any(team_access.hidden(url) for url in named)
    return {**feed, "events": [event for event in feed.get("events", []) if shown(event)]}


def may_use(method: str, path: str) -> bool:
    """Whether the catalogue lists a route for whoever asks."""
    access = team_access.limited()
    rule = ROUTES.get((method, path))
    return access is None or (rule is not None and (rule.role not in team_access.ROLES or access.at_least(rule.role)))


def owner_of_team(srv: HarnessServer) -> dict:
    """The overview's `team` for an owner; nothing while the switch is off."""
    access = team_access.current()
    if access is None or not srv.settings.team.enabled:
        return {}
    return {"team": {"name": access.name, "role": access.role, "clients": [], "tool": False}}


def overview(srv: HarnessServer) -> dict:
    """The overview's keys for an account: its own hosts in scope and whether runs can start."""
    access = team_access.limited()
    if access is None:
        return {}
    return {
        "team": {"name": access.name, "role": access.role, "clients": sorted(access.clients),
                 "tool": access.tool},
        "allowed_hosts": [h for h in srv.orchestrator.allowed_hosts or [] if access.sees(h)],
        "scope_problems": [],
        "active_enabled": bool(srv.orchestrator.validator_registry.active_enabled),
        "operating_profiles": {"server_profile": "", "profiles": {}, "passive_force_off": []},
        "max_running_jobs": srv._MAX_RUNNING_JOBS,
        "job_retention_seconds": srv._JOB_RETENTION_SECONDS,
        "max_retained_jobs": srv._MAX_RETAINED_TERMINAL_JOBS,
        "max_requests": srv.settings.runs.max_requests,
        "unsafe_mode": {"enabled": False, "available": False, "reason": "the owner's"},
        "unsafe_agent": {"modes": [], "runs": [], "shell_tools": None},
    }
