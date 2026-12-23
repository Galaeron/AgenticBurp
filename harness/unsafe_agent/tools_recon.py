"""Tools that find the target's surface: `crawl` (HTTP) and `browse` (a browser).

`crawl` is the harness crawler (harness/crawler.py: pages, scripts, robots,
sitemaps, build manifests, source maps) on the run's transport. Each fetch takes
one send from the run's budget, a URL off the pinned target is not fetched, and
every page becomes an exchange an agent can cite. Links that look
state-changing (logout, delete) are listed, not followed.

`browse` loads a page of the target in the harness's Playwright driver, through
the run's own request router: reads go out inside the scope and the budget, every
write the page makes is held and recorded, never sent. It works for http and
https targets and needs no container.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit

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


class _RecordingRun:
    """The run as the crawler sees it: each GET stays on the pinned target, takes
    a send from the agent's budget and is kept as an exchange."""

    def __init__(self, ex: "Executor", identity: str):
        self.ex, self.identity = ex, identity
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
            if not self.ex.target.owns(url):
                break
            request = replace(request, url=url)
        return outcome

    async def _one(self, request: Any, session_ref: str | None) -> Any:
        from harness.run_context import ExecutionOutcome
        if not self.ex.target.owns(request.url):
            return ExecutionOutcome(outcome="out_of_scope", final_url=request.url)
        if self.ex.budgets.take_send():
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
    if crawler._DESTRUCTIVE_NAVIGATION.search(str(args.get("path") or "")):
        return {"refused": "refused: that path looks state-changing; a crawl only reads"}
    try:
        url, identity = _start_url(ex, {"path": args.get("path")}), ex.identities.named(args)
    except ValueError as e:
        return {"refused": f"refused: {e}"}
    recorder = _RecordingRun(ex, identity)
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
            "not_followed": sorted(found.suppressed_navigation)[:20],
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
    common = {"scope": run.scope, "gate": run.gate, "budget": run.budget, "cancel": run.cancel,
              "run_context": run, "headers": headers}
    before = run.budget.used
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
    ex.budgets.sends += max(0, run.budget.used - before)
    result["requests"] = [_kept(ex, raw, identity) for raw in exchanges
                          if ex.target.owns(str(raw.get("url") or ""))][:_LISTED]
    return result


def _kept(ex: "Executor", raw: dict, identity: str) -> dict:
    """A request the page made, stored as an exchange (a held write has no answer)."""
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
