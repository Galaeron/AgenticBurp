"""The least role of every route: the one table the team guard (harness.server_team) reads.

Every route of the application has an entry here, (method, path template) -> Rule. A route
without one is refused for everybody while team.enabled is on, and test_team_route_table
fails for it with the line to add. To add a route:

  1. choose the least role: `reader` reads the findings and reports of its clients, `tester`
     also judges and starts and stops runs inside the terms that exist, `owner` has
     everything: configuration, terms, scope, switches, free requests, data of no client;
  2. for a route below `owner`, say where the client is checked:
       HOST    the path's {host} names the target
       URL     the `url` query parameter names it
       READS   the handler reads by an id or lists: what it reads asks team_access.hidden,
               and test_team_isolation has a case for it
       NOTHING no client's data is in the answer or touched.
"""
from __future__ import annotations

from typing import NamedTuple

from harness.team_access import OWNER, READER, TESTER

PUBLIC = "public"      # answered without a token, as without the team switch
HOST, URL, READS, NOTHING = "host", "url", "reads", "nothing"


class Rule(NamedTuple):
    role: str
    client: str = NOTHING


def _rules(role: str, client: str, *routes: str) -> dict[tuple[str, str], Rule]:
    """`"GET /report"` lines as table entries."""
    return {(method, path): Rule(role, client) for method, path in (line.split(" ", 1) for line in routes)}


ROUTES: dict[tuple[str, str], Rule] = {
    **_rules(PUBLIC, NOTHING,
             "GET /health", "GET /docs", "GET /docs/oauth2-redirect", "GET /redoc", "GET /openapi.json",
             "HEAD /docs", "HEAD /docs/oauth2-redirect", "HEAD /redoc", "HEAD /openapi.json",
             "GET /ui", "GET /ui/app.css", "GET /ui/app.js", "GET /ui/refresh.js", "GET /ui/runs.js",
             "GET /ui/run_reports.js", "GET /ui/start_import.js", "GET /ui/start.js", "GET /ui/agents.js",
             "GET /ui/settings.js", "GET /ui/tools.js", "GET /ui/unsafe_limits.js", "GET /ui/unsafe_agent.js",
             "GET /ui/team.js", "GET /ui/boot.js"),
    **_rules(READER, NOTHING,
             "GET /pairing/check", "GET /ui/api/catalog", "GET /tools"),
    **_rules(READER, URL,
             "GET /report", "GET /report/sarif", "GET /report/export"),
    **_rules(READER, HOST,
             "GET /engagement/{host}", "GET /engagement/{host}/declarations",
             "GET /engagement/{host}/access-matrix", "GET /engagement/{host}/leads",
             "GET /engagement/{host}/handoff", "GET /engagement/{host}/map", "GET /engagement/{host}/writeups",
             "GET /engagement/{host}/investigate", "GET /engagement/{host}/investigate/{job_id}",
             "GET /engagement/{host}/investigate/{job_id}/result",
             "GET /engagement/{host}/investigate/{job_id}/steer",
             "GET /hosts/{host}/sessions", "GET /issues/{host}/merges"),
    **_rules(READER, HOST,
             "GET /automation/hosts/{host}/issues", "GET /automation/hosts/{host}/issues/{issue_id}",
             "GET /automation/hosts/{host}/coverage", "GET /team/issues/{host}", "GET /team/issues/{host}/{issue_id}"),
    **_rules(READER, READS,
             "GET /automation/profiles", "GET /automation/runs", "GET /automation/runs/{job_id}",
             "GET /ui/api/overview", "GET /ui/api/agents", "GET /activity",
             "GET /ui/api/runs", "GET /ui/api/runs/{job_id}", "GET /ui/api/runs/{job_id}/findings",
             "GET /ui/api/runs/{job_id}/reports", "GET /ui/api/runs/{job_id}/artifacts/{kind}",
             "GET /ui/api/runs/{job_id}/events",
             "GET /findings/{finding_ref}/evidence", "GET /evidence/pictures/{digest}", "GET /findings/suppressions",
             "GET /observations/{observation_id}", "GET /test-plans/{plan_id}", "GET /analyze/jobs/{job_id}"),
    **_rules(TESTER, NOTHING,
             "POST /tools/recommend", "POST /scan/confidential"),
    **_rules(TESTER, HOST,
             "POST /engagement/{host}/investigate", "POST /engagement/{host}/investigate/{job_id}/cancel",
             "POST /engagement/{host}/investigate/{job_id}/steer",
             "POST /issues/{host}/merge", "DELETE /issues/{host}/merge/{source_id}",
             "POST /team/issues/{host}/{issue_id}"),
    **_rules(TESTER, READS,
             "POST /automation/profiles/{name}/start", "POST /automation/runs/{job_id}/stop",
             "POST /analyze", "POST /analyze/jobs", "POST /analyze/jobs/{job_id}/cancel", "POST /prioritize",
             "POST /findings/suppress", "DELETE /findings/suppress/{fingerprint}",
             "POST /observations/{observation_id}/attribution",
             "POST /test-plans/{plan_id}/dispatch", "POST /test-plans/{plan_id}/observations",
             "POST /validation-results"),
    # Configuration, terms, scope, switches, budgets, free requests, deletion and what has no client.
    **_rules(OWNER, NOTHING,
             "GET /team/audit", "GET /team/audit/export", "GET /run-provenance", "GET /health/details", "GET /telemetry", "GET /settings", "POST /settings",
             "GET /models", "POST /models/select", "GET /effort", "POST /effort/confirm-overspend",
             "GET /cache/stats", "POST /cache/clear", "POST /cache/enable", "POST /cache/disable",
             "POST /estimate", "POST /retry-agents", "POST /plan-allocation", "POST /knowledge", "GET /knowledge",
             "POST /crawl", "POST /identities/session-headers", "POST /crawl-roles", "POST /probe-missing-auth",
             "POST /active-probe", "POST /engagement/{host}/run", "POST /engagement/{host}/advance",
             "PUT /engagement/{host}/declarations", "PUT /engagement/{host}/access-matrix",
             "DELETE /engagement/{host}/evidence", "POST /engagements/close",
             "POST /identities", "GET /identities", "POST /sessions", "DELETE /observations/{observation_id}",
             "POST /ui/api/engagement/{host}/investigate", "POST /ui/api/session-import",
             "POST /unsafe-agent/runs", "GET /unsafe-agent/runs/{run_id}", "GET /unsafe-agent/runs/{run_id}/approvals",
             "GET /unsafe-agent/runs/{run_id}/approvals/{request_id}",
             "POST /unsafe-agent/runs/{run_id}/approvals/{request_id}", "POST /unsafe-agent/runs/{run_id}/steer",
             "POST /unsafe-agent/runs/{run_id}/pause", "POST /unsafe-agent/runs/{run_id}/cancel",
             "POST /unsafe-agent/runs/{run_id}/resume"),
}

# A program's account (team_accounts add --tool) gets these of its role's routes and no other.
TOOL_ROUTES = frozenset({("GET", "/pairing/check"), ("GET", "/ui/api/overview"), ("GET", "/report")}
                        | {key for key in ROUTES if key[1].startswith("/automation/")})
TOOL_STARTS = ("POST", "/automation/profiles/{name}/start")


def problems(routes) -> list[str]:
    """What is wrong between the table and an application's `routes`, one line each: a route
    without an entry, an entry without a route, a kind of route the guard cannot check, a
    client check the route's path cannot carry."""
    found, out = set(), []
    for route in routes:
        methods, path = getattr(route, "methods", None), getattr(route, "path", "")
        if not methods:
            out.append(f"{type(route).__name__} {path}: the team guard checks plain HTTP routes only")
            continue
        for method in sorted(methods):
            found.add((method, path))
            rule = ROUTES.get((method, path))
            if rule is None:
                out.append(f'{method} {path}: no least role; add "{method} {path}" to ROUTES in '
                           "harness/server_team_table.py (its docstring says how)")
            elif rule.client == HOST and "{host}" not in path:
                out.append(f"{method} {path}: HOST, but the path has no {{host}}")
    out += [f"{method} {path}: in ROUTES, but the application has no such route"
            for method, path in sorted(set(ROUTES) - found)]
    return out
