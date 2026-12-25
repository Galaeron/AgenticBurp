"""
SPA navigation for the browser crawl -- visit a single-page app's client-side views.

The 8-hour Juice Shop run (2026-11-03) loaded the home page once in the browser and
never followed a single in-app link: the SPA's own XHRs fired for `/` only, so every
API call a later view makes (basket, address, order history, administration, ...)
stayed invisible to discovery. "It can't process what it doesn't see."

This module is the engine-free half of the fix. `crawl_views` walks an app breadth-
first through a small adapter (open a view, list the link targets the RENDERED DOM
exposes, drain the XHR/fetch requests the view fired), so it is testable with a fake
SPA. `crawl_spa` walks the real one, `harness.browser_driver.PlaywrightDriver.spa_views`;
browser/context creation stays in browser_driver.py (one place creates browser contexts).

What counts as a view: `<a href>`, Angular `routerLink` (and its dev-mode
`ng-reflect-router-link` mirror), `data-href`/`data-route`, React-router style
`to` attributes and hash routes (`#/basket`, `#!/basket`). Every target is resolved
against the current view, kept only when it is on the start origin AND in the run's
scope, and dropped when it looks destructive (logout, delete, reset, ...) or is a
download. With `declared_views` it also visits, under a cap of its own, the
parameter-less routes the app's router config declares and nothing links to;
one the app does not stay on (a guard, a redirect to login) is `guarded`, not a
view. The walk stops at `max_views`, at `max_depth`, on cancellation, at the
deadline and when the request budget is spent; the browser's own route handler still
decides every request (scope, gate, credentials, budget), exactly as for one page.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import urlsplit

from harness.click_candidates import (CLICK_CANDIDATES_JS, click_hints, click_label,  # noqa: F401 -- re-exported
                                      click_refusal)
from harness.intermediary_block import intermediary_block
from harness.browser_driver import (UPLOAD_CAPABILITY, ScopePolicy, ViewRefused, is_cancelled,
                                    playwright_available, view_key)
from harness.view_links import _DESTRUCTIVE, _DOWNLOAD, _STATE_CHANGING, _hash_routed, resolve_view

__all__ = ["SpaCrawlResult", "ViewAdapter", "crawl_spa", "crawl_views", "describe_error"]


# A URL's query/fragment inside an error message (it may carry a token): dropped.
_URL_TAIL = re.compile(r"([a-z][a-z0-9+.-]*://[^\s?#]*)[?#][^\s]*", re.IGNORECASE)


def describe_error(exc: BaseException) -> str:
    """`Type: first line of the message` -- a browser error's message runs to a
    multi-line call log, and some (Playwright's own `Error`) are useless by type
    alone. URL queries are cut; an empty message falls back to its cause."""
    name = type(exc).__name__
    text = next((line.strip() for line in str(exc).splitlines() if line.strip()), "")
    text = _URL_TAIL.sub(r"\1?...", text)[:200]
    if text:
        return f"{name}: {text}"
    cause = exc.__cause__ or exc.__context__
    return f"{name} ({describe_error(cause)})" if cause is not None else name


class ViewAdapter(Protocol):
    async def open(self, url: str) -> None: ...
    async def links(self) -> list[str]: ...
    async def drain(self) -> list[dict]: ...
    def current_url(self) -> str: ...


@dataclass
class SpaCrawlResult:
    start_url: str
    views: list[str] = field(default_factory=list)          # visited, in order
    exchanges: list[dict] = field(default_factory=list)     # XHR/fetch request templates
    skipped: dict = field(default_factory=dict)             # reason -> count
    errors: list[str] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)        # views the run refused to enter
    stopped_by: str = ""                                    # "" | max_views | budget | ...
    # Every in-scope link target the rendered views exposed, resolved, query and
    # route fragment kept (a link to a known view shape is still a route input),
    # and every request each view fired as (view URL as loaded, method, url, body):
    # client_routes.py maps an API call back to the route that issued it.
    links: list[str] = field(default_factory=list)
    view_calls: list[tuple] = field(default_factory=list)
    # Router-declared views nothing linked to (declared_views > 0): the ones the
    # app stayed on, and the ones it did not ("requested -> landed" or the status).
    declared: list[str] = field(default_factory=list)
    guarded: list[str] = field(default_factory=list)
    # Route probes (route_probes > 0): each view loaded once more with a marker
    # value in every parameter name the bundles read, as {"url": the probe URL,
    # "view": its view key, "names": the names whose marker the view showed or
    # sent, "calls": [(method, url, body), ...] it fired}.
    probes: list[dict] = field(default_factory=list)
    # File inputs (uploads > 0): one entry per input tried or passed over --
    # {"view", "input", "accept", "outcome": "captured" | "skipped", "reason"}.
    uploads: list[dict] = field(default_factory=list)
    # Click exploration (clicks_per_view > 0 and max_clicks > 0): one entry per
    # control clicked -- {"view": view key, "selector", "label", "outcome",
    # "reason", "calls": ["METHOD /path", ...], "revealed": visible characters the
    # click added, "dialog": a dialog or overlay opened, "navigated": the view key
    # it moved to or "", "held": writes held (never sent), "blocked": requests the
    # router refused}; the controls passed over, with the reason; every call a
    # click fired as (view URL as loaded, selector, method, url, body), in memory
    # for the route map (client_routes.add_click); why clicking stopped early.
    clicks: list[dict] = field(default_factory=list)
    click_skips: list[dict] = field(default_factory=list)
    click_calls: list[tuple] = field(default_factory=list)
    click_stopped_by: str = ""
    # driver_capture.api_harvest: the same-origin scripts the crawl loaded, as
    # [(URL, body)] (crawl_spa(api_scripts=True); dropped once harvested), and
    # js_api_harvest's stats (HarvestResult.stats()).
    scripts: list = field(default_factory=list, repr=False)
    api_harvest: dict = field(default_factory=dict)

    def skip(self, reason: str) -> None:
        self.skipped[reason] = self.skipped.get(reason, 0) + 1


def _budget_spent(budget: Any) -> bool:
    remaining = getattr(budget, "remaining", None)
    try:
        value = remaining() if callable(remaining) else remaining
    except Exception:  # boundary: budget unknown: other crawl bounds still apply
        return False
    return value is not None and value <= 0


def _same_view(a: str, b: str) -> bool:
    """Whether two URLs are the same view, a trailing slash aside."""
    def norm(url: str) -> str:
        path, _, frag = view_key(url).partition("#")
        return (path.rstrip("/") or "/") + "#" + ((frag.rstrip("/") or "/") if frag else "")
    return norm(a) == norm(b)


# A declared view that stays on its URL but renders a denial in place. It counts
# only when the phrase is new to the view: the first view the crawl opened did
# not show it (so a shell banner never makes every view a denial).
_DENIED_IN_PLACE = re.compile(
    r"\b(?:access (?:is )?denied|permission denied|forbidden|not authori[sz]ed|unauthori[sz]ed"
    r"|not (?:allowed|permitted) to (?:view|access|see|open)"
    r"|you (?:must|need to|have to) (?:be )?(?:logged in|signed in|log ?in|sign ?in)"
    r"|please (?:log ?in|sign ?in) (?:to|first)"
    r"|(?:log ?in|sign ?in|authentication) (?:is )?required)\b", re.I)


def _denial_in_place(text: str, baseline: str) -> str:
    """The first denial phrase in a view's text that the baseline view's text
    does not have, lowercased with its whitespace collapsed, or ""."""
    base = " ".join((baseline or "").lower().split())
    for m in _DENIED_IN_PLACE.finditer(" ".join((text or "").split())):
        phrase = m.group(0).lower()
        if phrase not in base:
            return phrase
    return ""


# At most this many parameter names go into one probe.
MAX_PROBE_NAMES = 16


def _markers(names: list[str]) -> dict[str, str]:
    """A marker value per name: nine random lowercase letters, a shared stem and
    a two-letter index, so no marker contains another and none looks like an id
    or a cache-buster."""
    import secrets
    import string
    stem = "".join(secrets.choice(string.ascii_lowercase) for _ in range(7))
    letters = string.ascii_lowercase
    return {name: stem + letters[i // 26] + letters[i % 26] for i, name in enumerate(names)}


def _route_query_names(url: str) -> set[str]:
    """The parameter names a view URL already carries in its route query."""
    from harness.client_routes import fragment_route
    from urllib.parse import parse_qsl
    parts = urlsplit(url)
    fr = fragment_route(parts.fragment)
    query = fr[2] if fr is not None else parts.query
    return {k for k, _v in parse_qsl(query, keep_blank_values=True)}


def _declared_url(current: str, path: str, hash_hint: bool) -> str | None:
    """A router-declared path as a view of the app at `current`: a hash route in a
    hash-routed app (the current view's fragment is a route, or the bundle says
    so), a history route otherwise."""
    if not _hash_routed(current) and hash_hint:
        return resolve_view(current, "#" + path)
    return resolve_view(current, path)


async def _open_probe(adapter, target: str) -> None:
    """A route probe's load: a new document when the adapter can (`open_fresh`)."""
    open_fresh = getattr(adapter, "open_fresh", None)
    await (open_fresh(target) if callable(open_fresh) else adapter.open(target))


def upload_case_ref(scope_key: str, input_key: str) -> str:
    """The per-input mutating-ceiling case of one file input's upload capture."""
    import hashlib
    digest = hashlib.sha256(f"{scope_key}\x00{input_key}".encode("utf-8", "replace")).hexdigest()
    return f"{UPLOAD_CAPABILITY}:{digest[:12]}"


async def _try_uploads(adapter, current: str, result: SpaCrawlResult, keys: set,
                       room: int) -> int:
    """crawl_views' file-input pass over the view at `current` (see its doc).
    Returns the inputs still allowed."""
    view = view_key(current)
    try:
        inputs = await adapter.file_inputs()
    except Exception as exc:  # boundary: error recorded in the result's errors
        result.errors.append(f"file inputs {view}: {describe_error(exc)}")
        return room
    for desc in inputs or ():
        form = desc.get("form") or {}
        action = str(form.get("action") or "")
        # One input is one form field: the same form on two views is tried once.
        scope_key = urlsplit(action).path or view if action else view
        input_key = str(desc.get("name") or f"#{desc.get('index', 0)}")
        if (scope_key, input_key) in keys:
            continue
        keys.add((scope_key, input_key))
        entry = {"view": view, "input": input_key, "accept": str(desc.get("accept") or "")}
        result.uploads.append(entry)
        if desc.get("disabled"):
            entry.update(outcome="skipped", reason="the input is disabled")
            continue
        if action and _DESTRUCTIVE.search(urlsplit(action).path or ""):
            entry.update(outcome="skipped", reason="destructive-looking form action")
            continue
        if room <= 0:
            entry.update(outcome="skipped", reason="upload cap reached")
            continue
        room -= 1
        try:
            exchange, reason = await adapter.upload(
                dict(desc, case_ref=upload_case_ref(scope_key, input_key)))
        except Exception as exc:  # boundary: failure reason is recorded on the upload entry
            exchange, reason = None, f"upload attempt failed: {describe_error(exc)}"
        if exchange is None:
            entry.update(outcome="skipped", reason=reason or "no upload request observed")
            continue
        entry.update(outcome="captured", reason=reason or "",
                     request=f"{exchange.get('method') or 'POST'} "
                             f"{urlsplit(exchange.get('url') or '').path or '/'}")
        result.exchanges.append(dict(exchange))
        if len(result.view_calls) < 2000:
            result.view_calls.append((current, exchange.get("method") or "POST",
                                      exchange.get("url") or "", ""))
    return room


class _ViewWalk:
    """crawl_views' walk state: the queue, what was seen, and each pass's room left.
    One walk per crawl_views call; its methods are the walk's steps."""

    def __init__(self, adapter: ViewAdapter, start_url: str, *, in_scope, max_captured: int,
                 declared_views: int, route_probes: int, uploads: int,
                 clicks: "ClickBudget | None" = None) -> None:
        self.adapter = adapter
        self.in_scope = in_scope
        self.max_captured = max_captured
        self.result = SpaCrawlResult(start_url=start_url)
        self.origin = urlsplit(start_url)[:2]
        self.queue: list[tuple[str, int, bool]] = [(start_url, 0, False)]
        self.seen = {view_key(start_url)}
        self.captured_keys: set = set()
        self.seen_links: set = set()
        self.declared_room = max(0, int(declared_views or 0))
        self.declared_paths: list[str] = []
        self.hash_hint = False
        self.linked_views = 0
        self.landed: set = set()      # where each opened view ended up (a redirect's target)
        self.probe_room = max(0, int(route_probes or 0))
        self.read_names: list[str] = []
        self.probed: set = set()
        self.baseline_text: str | None = None   # the first view's text (in-place denials)
        self.text_of = getattr(adapter, "text", None)
        self.upload_room = max(0, int(uploads or 0))
        self.upload_keys: set = set()
        self.clicks = (clicks if callable(getattr(adapter, "click_candidates", None))
                       and callable(getattr(adapter, "click", None)) else None)

    def admit(self, url: str | None, depth: int, declared: bool = False) -> None:
        result = self.result
        if url is None:
            result.skip("not_a_view")
            return
        if urlsplit(url)[:2] != self.origin or not self.in_scope(url):
            result.skip("out_of_scope")
            return
        parts = urlsplit(url)
        if (_STATE_CHANGING.search(parts.path + (f"?{parts.query}" if parts.query else ""))
                or _DESTRUCTIVE.search(parts.fragment)):
            result.skip("destructive")
            return
        if _DOWNLOAD.search(parts.path) or _DOWNLOAD.search(parts.fragment.split("?", 1)[0]):
            result.skip("download")
            return
        if not declared and url not in self.seen_links and len(result.links) < 500:
            self.seen_links.add(url)
            result.links.append(url)
        key = view_key(url)
        if key in self.seen:
            return
        self.seen.add(key)
        self.queue.append((url, depth, declared))

    def capture(self, exchange: dict, note_view: str, how: str = "spa navigation") -> None:
        key = (exchange.get("method"), exchange.get("url"), exchange.get("request_body"))
        if key in self.captured_keys or len(self.result.exchanges) >= self.max_captured:
            return
        self.captured_keys.add(key)
        exchange = dict(exchange)
        exchange["analyst_note"] = ("driver_capture: JS-issued request observed on view "
                                    f"{note_view} ({how})")
        self.result.exchanges.append(exchange)

    def stop_reason(self, cancel: Any, budget: Any, deadline: float | None) -> str:
        """Why the walk stops before the next view ("" to go on)."""
        if is_cancelled(cancel):
            return "cancelled"
        if deadline is not None and time.monotonic() >= deadline:
            return "deadline"
        if _budget_spent(budget):
            return "budget"
        return ""

    async def absorb_scripts(self, current: str) -> None:
        """The same-origin script bodies the views loaded since the last call:
        the router-declared paths and the parameter names they read."""
        from harness.client_routes import declared_views as declared_of, read_names_of
        try:
            bodies = await self.adapter.scripts()
        except Exception as exc:  # boundary: error recorded in the result's errors
            self.result.errors.append(f"scripts {view_key(current)}: {describe_error(exc)}")
            return
        for body in bodies or ():
            paths, hinted = declared_of(body)
            self.hash_hint = self.hash_hint or hinted
            self.declared_paths.extend(p for p in paths if p not in self.declared_paths)
            for name in read_names_of(body):
                if name not in self.read_names and len(self.read_names) < 64:
                    self.read_names.append(name)

    async def probe(self, current: str) -> None:
        """Load `current` with a marker in each read name it lacks; record the
        names the view showed or sent."""
        from harness.client_routes import probe_url
        result, adapter = self.result, self.adapter
        key = view_key(current)
        if key in self.probed:
            return
        have = _route_query_names(current)
        names = [n for n in self.read_names if n not in have][:MAX_PROBE_NAMES]
        if not names:
            return
        self.probed.add(key)
        markers = _markers(names)
        target = probe_url(current, markers)
        if target is None or urlsplit(target)[:2] != self.origin or not self.in_scope(target):
            result.skip("probe_out_of_scope")
            return
        self.probe_room -= 1
        try:
            await _open_probe(adapter, target)
        except ViewRefused as exc:
            result.skip("refused_redirect")
            result.refused.append(f"probe {key}: {exc}")
            return
        except Exception as exc:  # boundary: error recorded in the result's errors
            result.errors.append(f"probe {key}: {describe_error(exc)}")
            return
        stayed = _same_view(adapter.current_url() or target, target)
        text = ""
        text_of = getattr(adapter, "text", None)
        if stayed and callable(text_of):
            try:
                text = (await text_of() or "").lower()
            except Exception as exc:  # boundary: error recorded in the result's errors
                result.errors.append(f"probe text {key}: {describe_error(exc)}")
        calls = await self._probe_calls(key)
        if not stayed:
            result.skip("probe_redirected")
            return
        sent = " ".join(f"{u} {b}" for _m, u, b in calls).lower()
        found = [n for n, m in markers.items() if m in text or m in sent]
        result.probes.append({"url": target, "view": key, "names": found, "calls": calls})

    async def _probe_calls(self, key: str) -> list:
        """The calls a route probe fired, each captured; (method, url, body) each."""
        try:
            fired = await self.adapter.drain()
        except Exception as exc:  # boundary: error recorded in the result's errors
            fired = []
            self.result.errors.append(f"probe capture {key}: {describe_error(exc)}")
        calls = []
        for exchange in fired:
            calls.append((exchange.get("method") or "GET", exchange.get("url") or "",
                          exchange.get("request_body") or ""))
            self.capture(exchange, key, "route probe")
        return calls

    def mine_declared(self, current: str) -> None:
        while self.declared_paths and self.declared_room > 0:
            url = _declared_url(current, self.declared_paths.pop(0), self.hash_hint)
            if url is None or view_key(url) in self.seen or view_key(url) in self.landed:
                continue
            before = len(self.queue)
            self.admit(url, 1, declared=True)
            if len(self.queue) > before:
                self.declared_room -= 1

    async def open_view(self, url: str) -> str | None:
        """Open `url`; the URL the app landed on, or None when it could not be opened."""
        try:
            await self.adapter.open(url)
        except ViewRefused as exc:
            self.result.skip("refused_redirect")
            self.result.refused.append(f"view {view_key(url)}: {exc}")
            return None
        except Exception as exc:  # boundary: error recorded in the result's errors
            self.result.errors.append(f"view {view_key(url)}: {describe_error(exc)}")
            return None
        current = self.adapter.current_url() or url
        self.landed.add(view_key(current))
        return current

    async def guard_of(self, url: str, current: str, declared: bool) -> str:
        """Why the opened view is guarded ("" when the app stayed on it)."""
        result, text_of = self.result, self.text_of
        guarded = ""
        if self.baseline_text is None and not declared and self.declared_room > 0 and callable(text_of):
            try:
                self.baseline_text = (await text_of() or "").lower()
            except Exception as exc:  # boundary: error recorded in the result's errors
                self.baseline_text = ""
                result.errors.append(f"text {view_key(url)}: {describe_error(exc)}")
        if declared:
            status_of = getattr(self.adapter, "status", None)
            status = status_of() if callable(status_of) else None
            if isinstance(status, int) and status >= 400:
                guarded = f"{view_key(url)} -> status {status}"
                if callable(text_of):
                    try:
                        vendor = intermediary_block(await text_of() or "")
                    except Exception as exc:  # boundary: error recorded in the result's errors
                        vendor = ""
                        result.errors.append(f"text {view_key(url)}: {describe_error(exc)}")
                    if vendor:
                        # A WAF/CDN page, not the app's guard. Still not followed.
                        guarded = f"{view_key(url)} -> blocked by {vendor} (status {status})"
            elif not _same_view(current, url):
                guarded = f"{view_key(url)} -> {view_key(current)}"
            elif callable(text_of):
                try:
                    denial = _denial_in_place(await text_of() or "", self.baseline_text or "")
                except Exception as exc:  # boundary: error recorded in the result's errors
                    denial = ""
                    result.errors.append(f"text {view_key(url)}: {describe_error(exc)}")
                if denial:
                    guarded = f"{view_key(url)} -> denied in place ({denial})"
        return guarded

    def record_view(self, url: str, declared: bool, guarded: str) -> None:
        if guarded:
            self.result.guarded.append(guarded)
        else:
            self.result.views.append(url)
            if declared:
                self.result.declared.append(view_key(url))
            else:
                self.linked_views += 1

    async def capture_fired(self, url: str, current: str, guarded: str) -> None:
        """The calls the opened view fired, tagged with the view (or where it landed)."""
        result = self.result
        try:
            fired = await self.adapter.drain()
        except Exception as exc:  # boundary: error recorded in the result's errors
            fired = []
            result.errors.append(f"capture {view_key(url)}: {describe_error(exc)}")
        for exchange in fired:
            if len(result.view_calls) < 2000:
                result.view_calls.append((current, exchange.get("method") or "GET",
                                          exchange.get("url") or "", exchange.get("request_body") or ""))
            self.capture(exchange, view_key(current if guarded else url))

    async def follow_links(self, url: str, current: str, depth: int) -> None:
        try:
            targets = await self.adapter.links()
        except Exception as exc:  # boundary: error recorded in the result's errors
            targets = []
            self.result.errors.append(f"links {view_key(url)}: {describe_error(exc)}")
        for raw in targets:
            self.admit(resolve_view(current, raw), depth + 1)

    async def extra_passes(self, current: str, guarded: str, *, cancel=None, budget=None,
                           deadline: float | None = None) -> None:
        """The script, route-probe, upload, click and declared-route passes over the view."""
        adapter = self.adapter
        if (self.declared_room > 0 or self.probe_room > 0) and callable(getattr(adapter, "scripts", None)):
            await self.absorb_scripts(current)
        if self.probe_room > 0 and not guarded:
            await self.probe(current)
        if (self.upload_room > 0 and not guarded and callable(getattr(adapter, "file_inputs", None))
                and callable(getattr(adapter, "upload", None))):
            self.upload_room = await _try_uploads(adapter, current, self.result, self.upload_keys,
                                                  self.upload_room)
        if self.clicks is not None and not guarded and not self.clicks.stopped_by:
            await _explore_clicks(adapter, current, self.result, self.clicks, self.capture,
                                  cancel=cancel, run_budget=budget, deadline=deadline)
            self.result.click_stopped_by = self.clicks.stopped_by
        if self.declared_room > 0 and callable(getattr(adapter, "scripts", None)):
            self.mine_declared(current)


# --- click exploration (driver_capture.click_explore) ----------------------

@dataclass
class ClickBudget:
    """Click exploration bounds: clicks per view, clicks per crawl, and seconds
    from the first click (the deadline is set when clicking starts)."""
    per_view: int
    room: int
    seconds: float
    deadline: float | None = None
    seen: set = field(default_factory=set)
    stopped_by: str = ""


def _path_of(url: str) -> str:
    return urlsplit(url or "").path or "/"


async def _note_held(adapter, entry: dict) -> None:
    """What the driver held or blocked during this click, on its record."""
    try:
        held = await adapter.end_click() or {}
    except Exception:  # boundary: the click's own record is kept without it
        held = {}
    entry["held"] = [str(h)[:200] for h in held.get("held") or []][:20]
    entry["blocked"] = [str(b)[:200] for b in held.get("blocked") or []][:20]


def _click_stop(budget: ClickBudget, deadline: float | None, cancel, run_budget) -> str:
    """Why no further click may be made in this crawl ("" when one may)."""
    now = time.monotonic()
    return ("max_clicks" if budget.room <= 0
            else "click_seconds" if budget.deadline is not None and now >= budget.deadline
            else "deadline" if deadline is not None and now >= deadline
            else "cancelled" if is_cancelled(cancel)
            else "budget" if _budget_spent(run_budget) else "")


def _calls_of(fired) -> list[tuple[str, str, str]]:
    """(method, url, body) of each captured exchange."""
    return [(ex.get("method") or "GET", ex.get("url") or "", ex.get("request_body") or "")
            for ex in fired]


async def _click_once(adapter, desc: dict, view: str, result: "SpaCrawlResult") -> tuple[dict, list]:
    """(the click's outcome, the exchanges it fired); an adapter error is recorded."""
    try:
        outcome = await adapter.click(desc) or {}
    except Exception as exc:  # boundary: error recorded in the result's errors
        outcome = {"clicked": False, "reason": describe_error(exc)}
    try:
        return outcome, await adapter.drain()
    except Exception as exc:  # boundary: error recorded in the result's errors
        result.errors.append(f"click capture {view}: {describe_error(exc)}")
        return outcome, []


async def _explore_clicks(adapter, current: str, result: "SpaCrawlResult", budget: ClickBudget,
                          capture, *, cancel=None, run_budget=None,
                          deadline: float | None = None) -> None:
    """Click the view's candidates (adapter.click_candidates) in document order
    within `budget`; record each click's calls and what it revealed, and put the
    view back (adapter.restore) after any click that changed something. A
    control seen on an earlier view (same selector and label) is not clicked
    again. When the view cannot be put back, its remaining candidates wait."""
    view = view_key(current)
    if budget.deadline is None:
        budget.deadline = time.monotonic() + max(0.0, float(budget.seconds))
    try:
        candidates = await adapter.click_candidates()
    except Exception as exc:  # boundary: error recorded in the result's errors
        result.errors.append(f"click candidates {view}: {describe_error(exc)}")
        return
    done = 0
    for desc in candidates or ():
        if not isinstance(desc, dict):
            continue
        selector = str(desc.get("selector") or "")
        label = click_label(desc)
        key = (selector, label)
        if key in budget.seen:
            continue
        reason = click_refusal(desc)
        if reason:
            budget.seen.add(key)
            result.skip("click_refused")
            if len(result.click_skips) < 200:
                result.click_skips.append({"view": view, "selector": selector[:200],
                                           "label": label, "reason": reason})
            continue
        stop = _click_stop(budget, deadline, cancel, run_budget)
        if stop:
            budget.stopped_by = budget.stopped_by or stop
            return
        if done >= budget.per_view:
            result.skip("click_view_cap")
            return
        budget.seen.add(key)
        budget.room -= 1
        done += 1
        entry: dict = {"view": view, "selector": selector[:200], "label": label}
        outcome, fired = await _click_once(adapter, desc, view, result)
        calls = _calls_of(fired)
        for exchange in fired:
            capture(exchange, view, f"click on {selector[:120]}")
        for method, url, body in calls:
            if len(result.click_calls) < 2000:
                result.click_calls.append((current, selector, method, url, body))
        moved = adapter.current_url() or current
        navigated = "" if _same_view(moved, current) else view_key(moved)
        entry.update(outcome="clicked" if outcome.get("clicked") else "not_clicked",
                     reason=str(outcome.get("reason") or "")[:200],
                     calls=[f"{m} {_path_of(u)}" for m, u, _b in calls][:20],
                     revealed=int(outcome.get("revealed") or 0),
                     dialog=bool(outcome.get("dialog")), navigated=navigated)
        restored = True
        changed = bool(calls or navigated or entry["revealed"] or entry["dialog"]
                       or outcome.get("changed") or not outcome.get("clicked"))
        if changed and callable(getattr(adapter, "restore", None)):
            try:
                await adapter.restore(current)
                restored = _same_view(adapter.current_url() or "", current)
            except Exception as exc:  # boundary: error recorded in the result's errors
                restored = False
                result.errors.append(f"click restore {view}: {describe_error(exc)}")
            try:
                for exchange in await adapter.drain():
                    capture(exchange, view)
            except Exception as exc:  # boundary: error recorded in the result's errors
                result.errors.append(f"click restore capture {view}: {describe_error(exc)}")
        if callable(getattr(adapter, "end_click", None)):
            await _note_held(adapter, entry)
        result.clicks.append(entry)
        if not restored:
            result.skip("click_view_lost")
            return


async def crawl_views(adapter: ViewAdapter, start_url: str, *, in_scope, max_views: int = 30,
                      max_depth: int = 4, max_captured: int = 200, extra_views=(),
                      declared_views: int = 0, route_probes: int = 0,
                      uploads: int = 0,
                      clicks_per_view: int = 0, max_clicks: int = 0,
                      click_seconds: float = 120.0,
                      cancel: Any = None, budget: Any = None,
                      deadline: float | None = None) -> SpaCrawlResult:
    """Breadth-first walk of the app's client-side views from `start_url`.

    `in_scope(url) -> bool` is the run's scope check. `extra_views` seeds the
    queue with routes learned elsewhere (route feedback), resolved like links.
    Each exchange the adapter drains is tagged with the view that fired it.

    `declared_views` > 0 also visits up to that many routes the app's router
    config declares without a parameter and nothing links to (an adapter with
    `scripts()` hands over the same-origin script bodies the views loaded). They
    count against this cap, not `max_views`; the links they expose are followed
    like any view's, under `max_views`, so a route that is both declared and
    linked loses nothing. One the app does not stay on (a guard cancels it, it
    redirects, to login or elsewhere, or the document answers an error status)
    is recorded in `guarded`, never as a view, and its links are not followed; the
    calls fired meanwhile are captured, tagged with the view the app landed on.

    A declared view the app stays on is guarded too when its rendered text
    (`text()`) shows a denial the first view did not ("access denied", ...).

    `route_probes` > 0 loads up to that many views once more, by GET navigation,
    with a marker value in each parameter name the same-origin scripts read
    (client_routes.read_names_of) and the view does not carry yet. An adapter with
    `open_fresh()` loads the probe as a new document: a hash change to the view
    just shown keeps it mounted, and a view that reads its query once, when it
    mounts, would never see the markers. A name whose
    marker the rendered view shows (`text()`: the visible text and the form
    values) or sends in a call is a route input of that view (`probes`). Its own
    cap, apart from max_views; a probe the app does not stay on records nothing,
    and the calls it fired are captured all the same.

    `uploads` > 0 (an adapter with `file_inputs()` and `upload()`) also tries each file
    input a view renders, once and up to that many: a benign file is attached and the
    upload request held, never sent. None in a destructive-looking form is tried.
    Every input is recorded in `uploads`; a captured request joins `exchanges`.

    `clicks_per_view` > 0 and `max_clicks` > 0 (an adapter with `click_candidates()`
    and `click()`) also click controls that are not links on each view the walk
    entered: _explore_clicks, within `click_seconds` of the first click."""
    walk = _ViewWalk(adapter, start_url, in_scope=in_scope, max_captured=max_captured,
                     declared_views=declared_views, route_probes=route_probes, uploads=uploads,
                     clicks=(ClickBudget(per_view=int(clicks_per_view), room=int(max_clicks),
                                         seconds=float(click_seconds or 0))
                             if int(clicks_per_view or 0) > 0 and int(max_clicks or 0) > 0
                             else None))
    result = walk.result
    for extra in extra_views or ():
        walk.admit(resolve_view(start_url, extra), 1)

    while walk.queue:
        stop = walk.stop_reason(cancel, budget, deadline)
        if stop:
            result.stopped_by = stop
            break
        if walk.linked_views >= max_views:
            # A declared view has a cap of its own: only those still queued go on.
            result.stopped_by = "max_views"
            walk.queue = [entry for entry in walk.queue if entry[2]]
            if not walk.queue:
                break
        url, depth, declared = walk.queue.pop(0)
        current = await walk.open_view(url)
        if current is None:
            continue
        guarded = await walk.guard_of(url, current, declared)
        walk.record_view(url, declared, guarded)
        await walk.capture_fired(url, current, guarded)
        if depth < max_depth and not guarded:
            await walk.follow_links(url, current, depth)
        await walk.extra_passes(current, guarded, cancel=cancel, budget=budget, deadline=deadline)
    else:
        result.stopped_by = result.stopped_by or "exhausted"
    return result


async def crawl_spa(driver, url: str, *, wait_ms: int = 1500,
                    headers: dict | None = None,
                    scope: ScopePolicy | None = None,
                    cancel=None, gate=None, budget=None,
                    max_views: int = 30, max_depth: int = 4,
                    max_captured: int = 200, extra_views=(),
                    declared_views: int = 0, route_probes: int = 0,
                    file_uploads: bool = False, max_uploads: int = 4,
                    clicks_per_view: int = 0, max_clicks: int = 0,
                    click_seconds: float = 120.0, api_scripts: bool = False,
                    deadline: float | None = None, run_context=None) -> SpaCrawlResult:
    """`capture_requests` across the app's client-side views: load `url`, then
    follow the in-app links and router targets the rendered DOM exposes
    (`crawl_views` decides which), recording the XHR/fetch requests each view
    fires, through `driver.spa_views` (browser_driver.PlaywrightDriver: one browser
    context and the run's identity router). `declared_views` > 0 keeps the run
    origin's script bodies so the crawl also visits, up to that many, the
    parameter-less routes their router config declares (by GET navigation,
    through the same router). `route_probes` > 0 also keeps them, to load up to
    that many views once more with a marker in each parameter name the scripts
    read (the rendered text and form values are read back). `file_uploads` also
    tries, up to `max_uploads`, each view's file inputs (a benign file attached,
    the upload request held and captured, never sent). `clicks_per_view` and
    `max_clicks` (both > 0) also click, on each view, the controls that are not
    links and do not look destructive or state-changing (crawl_views), within
    `click_seconds` of the first click; reads they fire take this same router, and
    every write they fire is held, never sent. `api_scripts` keeps the same-origin
    scripts as `result.scripts` [(URL, body)] for js_api_harvest. Errors are
    recorded in the result's `errors`."""
    effective_scope = scope if scope is not None else ScopePolicy(
        allowed_hosts=frozenset({ScopePolicy.host_of(url)}))
    result = SpaCrawlResult(start_url=url)
    if is_cancelled(cancel):
        result.stopped_by = "cancelled"
        return result
    if not playwright_available():
        result.errors.append("playwright import failed: playwright is not installed")
        return result
    try:
        async with driver.spa_views(
                url, scope=effective_scope, wait_ms=wait_ms, headers=headers, cancel=cancel,
                gate=gate, budget=budget, keep_scripts=declared_views > 0 or route_probes > 0,
                file_uploads=file_uploads, api_scripts=api_scripts, run_context=run_context) as adapter:
            result = await crawl_views(
                adapter, url, in_scope=effective_scope.in_scope,
                max_views=max_views, max_depth=max_depth, max_captured=max_captured,
                extra_views=extra_views, declared_views=max(0, int(declared_views)),
                route_probes=max(0, int(route_probes)),
                uploads=max(0, int(max_uploads)) if file_uploads else 0,
                clicks_per_view=max(0, int(clicks_per_view)), max_clicks=max(0, int(max_clicks)),
                click_seconds=max(0.0, float(click_seconds)),
                cancel=cancel, budget=budget, deadline=deadline)
            result.scripts = list(getattr(adapter, "script_sources", None) or [])
            return result
    except Exception as e:  # boundary: error recorded in the result's errors
        result.errors.append(describe_error(e))
        return result
