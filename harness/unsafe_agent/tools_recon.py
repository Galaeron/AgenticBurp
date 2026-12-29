"""Tools that find the target's surface: `crawl` (HTTP) and `browse` (a browser).

`crawl` is the harness crawler (harness/crawler.py: pages, scripts, robots,
sitemaps, build manifests, source maps) on the run's transport. Each fetch takes
one send from the run's budget, a URL off the pinned target is not fetched, and
every page becomes an exchange an agent can cite. Links that look
state-changing (logout, delete) are listed, not followed.

`browse` loads a page of the target in the harness's Playwright driver, through
the run's own request router. A page's script chooses what it requests, so the
router gets a scope, a gate and a budget of this tool's own: a read stays on the
pinned target and takes one send of the run's budget, and a write (any other method)
is refused whatever the run's gate allows, and listed. It works for http and https
targets and needs no container.

The operator's approval rules and the target's excluded paths hold for every page
either tool reads (`_page_check`).
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit

from harness import listed_accounts
from harness.run_context_scope import ScopePolicy
from harness.unsafe_agent.traffic import excerpt, stored_doc

# executor.Executor and executor.StepContext: the executor imports this module through
# toolbox, so naming them here would close an import cycle.
Executor = Any
StepContext = Any

MAX_PAGES = 80
DEFAULT_PAGES = 30
MAX_VIEWS = 20
MAX_HOPS = 5
_LISTED = 80


def _page_check(ex: "Executor", tool: str, args: dict, ctx: "StepContext") -> Callable[[str], str]:
    """Why this tool may not read a URL ("" when it may): off the pinned target, an
    excluded path of the target, or an operator rule."""
    rules = ex.tool_gate.sends_under(tool, args, agent=ctx.agent)
    policy = ex.run_context.gate.config.target_policy

    def refusal(url: str) -> str:
        if not ex.target.owns(url):
            return "off the pinned target"
        return (policy.denial_reason(url) or listed_accounts.refusal(ex.run_context, "unsafe_agent.browse", url, None)
                or rules("GET", url))
    return refusal


@dataclass(frozen=True)
class _PageScope(ScopePolicy):
    """The run's scope, narrowed to what `_page_check` lets a page read."""
    refusal: Callable[[str], str] = lambda url: "no check"

    def in_scope(self, url: str) -> bool:
        return super().in_scope(url) and not self.refusal(url)


class _ReadOnlyGate:
    """The run's gate for a browser that only reads: every write a page issues is
    refused and kept in `held`."""

    def __init__(self, gate: Any):
        self.config = gate.config
        self.held: list[str] = []

    def authorize(self, *, validator_name: str, method: str, url: str, **_: Any) -> Any:
        from harness.safety_gate import ActionRiskTier, AuthorizationDecision
        self.held.append(f"{method.upper()} {urlsplit(url).path or '/'}")
        return AuthorizationDecision(allowed=False, tier=ActionRiskTier.MUTATING,
                                     reason="browse only reads: a page's write is not sent")


class _AgentBudget:
    """The run's request budget for a browser. The browser router asks the run's admission
    step about each request, which takes a send of the agents' budget."""

    def __init__(self, ex: "Executor"):
        self.sends, self.run = ex.budgets, ex.run_context.budget

    @property
    def remaining(self) -> int:
        left = self.sends.limits.max_sends - self.sends.sends
        run_left = getattr(self.run, "remaining", None)
        return max(0, left if run_left is None else min(left, run_left))

    def reserve(self, n: int = 1, label: str = "") -> bool:
        return self.run.reserve(n, label="unsafe_agent.browse")


class _RecordingRun:
    """The run as the crawler sees it: each GET stays on the pinned target, takes
    a send from the agent's budget and is kept as an exchange."""

    def __init__(self, ex: "Executor", identity: str, refusal: Callable[[str], str]):
        self.ex, self.identity, self.refusal = ex, identity, refusal
        self.not_read: dict[str, str] = {}      # path -> why
        self.sessions, self.config = ex.run_context.sessions, ex.run_context.config
        self.sent: list[tuple] = []

    def executor(self) -> "_RecordingRun":
        return self

    async def execute(self, request: Any, *, capability: str, session_ref: str | None = None) -> Any:
        """The GET with its redirects followed here, so each hop is checked and counted."""
        for _ in range(MAX_HOPS):
            outcome = await self._one(request, session_ref)
            place = {k.lower(): v for k, v in (outcome.headers or {}).items()}.get("location")
            if outcome.status not in (301, 302, 303, 307, 308) or not place:
                break
            url = urljoin(request.url, place).split("#", 1)[0]
            why = ("looks state-changing" if _state_changing(urlsplit(url).path)
                   else self.refusal(url))
            if why:
                self.not_read[urlsplit(url).path or "/"] = why
                break
            request = replace(request, url=url)
        return outcome

    async def _one(self, request: Any, session_ref: str | None) -> Any:
        from harness.run_context import ExecutionOutcome
        why = "not a read" if request.method != "GET" else self.refusal(request.url)
        if why:
            self.not_read[urlsplit(request.url).path or "/"] = why
            return ExecutionOutcome(outcome="out_of_scope", final_url=request.url)
        if self.ex.budgets.sends_spent():
            return ExecutionOutcome(outcome="budget_exhausted", final_url=request.url)
        outcome = await self.ex.run_context.executor().execute(
            request, capability="unsafe_agent.crawl", session_ref=session_ref, max_redirects=0)
        if outcome.status is not None:
            self.ex.traffic.add(stored_doc(
                method=request.method, url=request.url, request_headers=request.headers,
                response_status=outcome.status, response_headers=outcome.headers,
                response_body=outcome.body, source="crawl", identity=self.identity))
            self.sent.append((request.method, request.url, outcome.status, outcome.body))
        return outcome


def _state_changing(path: str) -> bool:
    from harness import crawler
    return bool(crawler._DESTRUCTIVE_NAVIGATION.search(path or ""))


def _start_url(ex: "Executor", args: dict) -> str:
    query = args.get("query")
    if query is not None and not isinstance(query, dict):
        raise ValueError("query is a mapping of parameter -> value")
    return ex.target.url(str(args.get("path") or "/"),
                         urlencode({str(k): str(v) for k, v in (query or {}).items()}))


def _bounded(value: Any, default: int, most: int) -> int:
    good = isinstance(value, int) and not isinstance(value, bool) and value > 0
    return min(value, most) if good else default


async def crawl(ex: "Executor", args: dict, ctx: "StepContext") -> dict:
    from harness import crawler
    if ex.run_context is None:
        return {"refused": "refused: this run has no crawler"}
    if _state_changing(str(args.get("path") or "")):
        return {"refused": "refused: that path looks state-changing; a crawl only reads"}
    try:
        url, identity = _start_url(ex, {"path": args.get("path")}), ex.identities.named(args)
    except ValueError as e:
        return {"refused": f"refused: {e}"}
    recorder = _RecordingRun(ex, identity, _page_check(ex, "crawl", args, ctx))
    found = await crawler.crawl(
        url, allowed_hosts=[ex.target.host], run_context=recorder, max_depth=3,
        max_pages=_bounded(args.get("max_pages"), DEFAULT_PAGES, MAX_PAGES),
        session_ref=ex.identities.session_ref(identity))
    ex.growth_from(recorder.sent, ctx)
    shapes: dict[str, Any] = {}
    for form in found.forms:
        shapes[f"{form.method.upper()} {urlsplit(form.action).path or '/'}"] = \
            excerpt(form.body(), 300)
    for shape in found.call_shapes:
        shapes.setdefault(f"{shape.method.upper()} {shape.path}", list(shape.fields))
    ex.surface |= {f"GET {urlsplit(e).path or '/'}" for e in found.endpoints} | set(shapes)
    return {"pages": len(recorder.sent), "endpoints_found": len(found.endpoints),
            "endpoints": sorted(found.endpoints)[:_LISTED],
            "requests_in_forms_and_scripts": dict(list(shapes.items())[:_LISTED]),
            "not_followed": sorted(set(found.suppressed_navigation) | {
                f"{path} ({why})" for path, why in recorder.not_read.items()})[:20],
            "route_templates": sorted(found.route_templates)[:_LISTED],
            "errors": [excerpt(e, 200) for e in found.errors[:5]]}


async def browse(ex: "Executor", args: dict, ctx: "StepContext") -> dict:
    from harness import browser_driver, driver_capture
    driver = browser_driver.default_driver()
    if ex.run_context is None or driver is None:
        return {"refused": "refused: no browser here (Playwright is not installed)"}
    try:
        url, identity = _start_url(ex, args), ex.identities.named(args)
    except ValueError as e:
        return {"refused": f"refused: {e}"}
    run, headers = ex.run_context, ex.identities.headers(identity)
    reason = ex.budgets.sends_spent()
    if reason:
        return {"refused": reason}
    gate = _ReadOnlyGate(run.gate)
    scope = _PageScope(allowed_hosts=run.scope.allowed_hosts,
                       allowed_schemes=run.scope.allowed_schemes,
                       refusal=_page_check(ex, "browse", args, ctx))
    common = {"scope": scope, "gate": gate, "budget": _AgentBudget(ex), "cancel": run.cancel,
              "run_context": run, "headers": headers}
    if args.get("explore") is True:
        seen = await driver_capture.crawl_spa(
            url, max_views=_bounded(args.get("max_views"), 8, MAX_VIEWS), max_captured=100,
            clicks_per_view=6, max_clicks=30, **common)
        result: dict = {"views": seen.views[:_LISTED], "errors": seen.errors[:5]}
        exchanges = seen.exchanges
    else:
        page = await driver.visit(url, **common)
        seen_requests = await driver_capture.capture_requests(url, max_captured=60, **common)
        exchanges = seen_requests.exchanges
        result = {"status": page.navigation_status, "final_url": page.final_url,
                  "dialogs": page.dialogs[:10], "console": [excerpt(c, 300) for c in page.console[:20]],
                  "page_errors": [excerpt(e, 300) for e in page.page_errors[:10]],
                  "blocked": page.blocked_requests[:10], "load_error": page.load_error}
    held = list(dict.fromkeys(gate.held))[:_LISTED]
    ex.surface |= set(held)
    result["held_writes"] = held
    result["requests"] = [_kept(ex, raw, identity) for raw in exchanges
                          if ex.target.owns(str(raw.get("url") or ""))][:_LISTED]
    return result


def _kept(ex: "Executor", raw: dict, identity: str) -> dict:
    """A read the page made, stored as an exchange."""
    doc = stored_doc(method=str(raw.get("method") or "GET"), url=str(raw["url"]),
                     request_headers=raw.get("request_headers"),
                     request_body=raw.get("request_body"),
                     response_status=raw.get("response_status"),
                     response_headers=raw.get("response_headers"),
                     response_body=raw.get("response_body"), source="browser", identity=identity)
    ref = ex.traffic.add(doc)
    ex.surface.add(f"{doc['method']} {urlsplit(doc['url']).path or '/'}")
    return {"ref": ref[:12], "method": doc["method"], "url": doc["url"],
            "status": doc["response_status"], "body": excerpt(doc["request_body"], 200)}
