"""The tools beyond replaying: what each does, when it may run, how it is described.

Each entry is a ToolSpec. `kind` says how the gate treats it:

  free    reads or writes the harness's own state; never limited
  read    reads the run's exchanges; a recon step while in recon
  recon   sends reads only; a recon step while in recon
  active  sends what the agent chose; needs the active phase

`active` (a function of the arguments) makes a `recon` tool active for a call
that carries the agent's own values. The executor's gate (executor.Executor) is
the one place these are applied.
"""
from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from harness.unsafe_agent import http_send, tools_attack, tools_recon, tools_script, tools_traffic

FREE, READ, RECON_SENDS, ACTIVE_SENDS = "free", "read", "recon", "active"


@dataclass(frozen=True)
class ToolSpec:
    name: str
    kind: str
    run: Callable[[Any, dict, Any], Awaitable[dict]]
    help: str
    active: Callable[[dict], bool] = lambda args: False
    pool: bool = False      # only in a run with sub-agents
    script: bool = False    # only in a run that may write scripts (unsafe_agent.scripts)


def _not_a_plain_read(args: dict) -> bool:
    """A page load that carries the agent's own values or looks state-changing: what
    makes an http_send without a base active (http_send.is_active)."""
    return http_send.is_active({"path": args.get("path") or "/", "query": args.get("query")})


async def _note(ex: Any, args: dict, ctx: Any) -> dict:
    return ex.notebook.note(args, ctx.agent)


async def _todo(ex: Any, args: dict, ctx: Any) -> dict:
    return ex.notebook.todo(args, ctx.agent)


async def _coverage(ex: Any, args: dict, ctx: Any) -> dict:
    return ex.notebook.record_coverage(args, ctx.agent)


async def _adopt(ex: Any, args: dict, ctx: Any) -> dict:
    return ex.identities.adopt(args, ex.traffic.resolve)


async def _start_agent(ex: Any, args: dict, ctx: Any) -> dict:
    return ex.pool.start(args, parent=ctx.agent, depth=ctx.depth)


async def _message_agent(ex: Any, args: dict, ctx: Any) -> dict:
    return ex.pool.message(args, sender=ctx.agent)


async def _wait_agents(ex: Any, args: dict, ctx: Any) -> dict:
    return await ex.pool.wait(args, waiter=ctx.agent)


async def _view_agents(ex: Any, args: dict, ctx: Any) -> dict:
    return ex.pool.view()


_SPECS = (
    ToolSpec("read_exchange", READ, tools_traffic.read_exchange,
             '{"ref", "part"?: request|response_headers|response_body, "offset"?}: read one '
             "exchange in full, a page at a time."),
    ToolSpec("site_map", READ, tools_traffic.site_map,
             '{"contains"?}: every endpoint seen, its parameters, statuses, a ref to replay, and '
             "what was tested on it."),
    ToolSpec("crawl", RECON_SENDS, tools_recon.crawl,
             '{"path"?, "max_pages"?, "identity"?}: crawl pages, scripts, robots and sitemaps; '
             "forms and script calls are listed with their fields.",
             active=_not_a_plain_read),
    ToolSpec("browse", RECON_SENDS, tools_recon.browse,
             '{"path", "query"?, "explore"?: true, "identity"?}: load a page in a browser and see '
             "its dialogs, console, errors and requests; explore follows the app's views. Writes "
             "the page makes are listed, never sent.",
             active=_not_a_plain_read),
    ToolSpec("fuzz", ACTIVE_SENDS, tools_attack.fuzz,
             '{"base_ref" or "path", "location": query|body|header|path, "name", "values": [...] '
             'or "library": class or "range": [from, to]}: send up to 100 values in one place and '
             "compare the answers (for path, put FUZZ in it)."),
    ToolSpec("run_check", ACTIVE_SENDS, tools_attack.run_check,
             '{"base_ref", "class", "location"?, "name"?}: run the harness\'s own coded check for '
             "a class on an exchange; what it proves is recorded as a proven lead."),
    ToolSpec("callback_url", FREE, tools_attack.callback_url,
             '{"for"?}: a URL that records a hit, for blind server-side requests.'),
    ToolSpec("callback_check", FREE, tools_attack.callback_check,
             "{}: which callback URLs were hit."),
    ToolSpec("adopt_session", FREE, _adopt,
             '{"name", "ref", "token_field"?: "data.token"}: keep the session that an answer set '
             '(its cookies, or a token in its JSON) as an identity to send as.'),
    ToolSpec("load_skill", FREE, tools_traffic.load_skill,
             '{"name"}: add the guide for a vulnerability class to your instructions.'),
    ToolSpec("note", FREE, _note,
             '{"text"} writes a note every agent sees; {"search"} finds notes.'),
    ToolSpec("todo", FREE, _todo,
             '{"add"?: [text], "done"?: [id], "dropped"?: [id]}: your own list.'),
    ToolSpec("coverage", FREE, _coverage,
             '{"endpoint": "GET /x", "class", "outcome": planned|testing|clean|lead|blocked, '
             '"detail"?} records what was tested; {} lists it.'),
    ToolSpec("start_agent", FREE, _start_agent,
             '{"task", "name"?, "skills"?: [class]}: start an agent on a task of its own, at the '
             "same time as you.", pool=True),
    ToolSpec("message_agent", FREE, _message_agent,
             '{"agent", "message"}: write to another agent.', pool=True),
    ToolSpec("wait_agents", FREE, _wait_agents,
             '{"seconds"?}: wait until one of your agents reports.', pool=True),
    ToolSpec("view_agents", FREE, _view_agents,
             "{}: every agent, its task, status and report.", pool=True),
    ToolSpec("script", ACTIVE_SENDS, tools_script.run, tools_script.HELP, script=True),
)
SPECS: dict[str, ToolSpec] = {spec.name: spec for spec in _SPECS}


def help_text(*, pool: bool, script: bool = False) -> str:
    """The prompt lines of the tools this run has."""
    return "\n".join(f"- {s.name} {s.help}" for s in _SPECS
                     if (pool or not s.pool) and (script or not s.script))
