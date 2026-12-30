"""A small worklist against a loopback target, worked by real iterative agents whose
model is a script. Shared by the tests of several agents at once (test_iterative_workers)."""
from __future__ import annotations

import http.server
import re
import threading
from typing import Any

import harness.worklist_investigator as wi
from harness import engagement
from harness.iterative_agent import IterativeAgent
from harness.role_crawl import RoleSession
from harness.run_context import standalone_context
from harness.testing_fixtures.loopback_port import bind_browser_safe

PATHS = ("/api/tickets/{id}", "/api/orders/{id}", "/api/notes/{id}", "/api/files/{id}")


class Target:
    """Answers every GET and writes down what it was asked, and how many asked at once."""

    def __init__(self, on_request: Any = None):
        self.seen: list[str] = []
        self.lock = threading.Lock()
        world = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                with world.lock:
                    world.seen.append(self.path)
                if on_request is not None:
                    on_request(self.path)
                body = b'{"ok": true}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_: Any) -> None:
                pass

        self.server = bind_browser_safe(lambda: http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler))
        self.base_url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class ScriptedModel:
    """Two edits of the path id and a stop for every probe; notes each prompt."""

    def __init__(self, before: Any = None):
        self.prompts: list[tuple[str, str]] = []
        self.before = before
        self.turn: dict[str, int] = {}

    async def chat_json(self, model: str, system_prompt: str, user_prompt: str, temperature: float = 0.2) -> dict[str, Any]:
        self.prompts.append((system_prompt, user_prompt))
        found = re.search(r"ENDPOINT: GET \S+?(/api/\w+)", user_prompt)
        name = found.group(1) if found else ""
        turn = self.turn[name] = self.turn.get(name, 0) + 1
        if self.before is not None:
            await self.before(name, turn)
        if turn > 2:
            return {"action": "stop", "verdict": "not_found", "thought": "done"}
        return {"action": "mutate", "location": "path", "param": "1", "value": str(40 + turn)}


def state(paths: tuple[str, ...] = PATHS) -> engagement.EngagementState:
    st = engagement.EngagementState(host="t")
    st.ingest_role_crawl({"endpoints": [
        {"method": "GET", "path": p, "by_role": {"user": 200, "admin": 200, "anonymous": 401},
         "reachable_roles": ["user", "admin"], "object_scoped": True} for p in paths], "idor_findings": []})
    return st


ROLES = [RoleSession("anonymous", {}), RoleSession("user", {"Authorization": "Bearer u"}),
         RoleSession("admin", {"Authorization": "Bearer a"})]


async def run(target: Target, model: Any, *, max_requests: int | None = None, budget: Any = None,
              paths: tuple[str, ...] = PATHS, **sweep: Any) -> tuple[list[dict[str, Any]], dict[str, Any], Any]:
    """One sweep: (outcomes, summary, the run)."""
    ctx = standalone_context(["127.0.0.1"], active_mode=True, max_requests=max_requests)
    summary: dict[str, Any] = {}

    async def probe(exchange: Any, hypothesis: str, specialty: str, steps: int) -> dict[str, Any]:
        agent = IterativeAgent(model, "m", ["127.0.0.1"], run_context=ctx)
        result = await agent.run(exchange, hypothesis, specialty, step_budget=steps, effort_budget=budget)
        return {"iterative_result": result.to_dict(), "integration": {}}

    sweep.setdefault("probe_fn", probe)
    try:
        outcomes = await wi.investigate_worklist(sweep.pop("probe_fn"), state(paths), target.base_url, ROLES,
                                                 summary_out=summary, **sweep)
    finally:
        await ctx.aclose()
    return outcomes, summary, ctx


def readable(prompts: list[tuple[str, str]], base_url: str) -> list[str]:
    """The prompts without what differs from run to run: the port (in an attempt's id
    too) and the fence's mark."""
    out = []
    for system, user in prompts:
        text = (system + "\n" + user).replace(base_url, "http://target")
        for mark in set(re.findall(r"[0-9a-f]{12,}", system)):
            text = text.replace(mark, "MARK")
        out.append(re.sub(r"req:[0-9a-f]+", "req:ID", text))
    return out
