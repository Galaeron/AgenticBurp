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
from urllib.parse import urljoin, urlsplit, urlunsplit

from harness.browser_driver import (UPLOAD_CAPABILITY, ScopePolicy, ViewRefused, is_cancelled,
                                    playwright_available, view_key)

__all__ = ["SpaCrawlResult", "ViewAdapter", "crawl_spa", "crawl_views", "describe_error",
           "resolve_view"]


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

_SKIP_SCHEMES = ("javascript:", "mailto:", "tel:", "data:", "blob:", "about:", "file:")
_DESTRUCTIVE = re.compile(
    r"(?:^|[-_/#!])(delete|remove|destroy|disable|revoke|logout|log-out|signout|sign-out|"
    r"reset|terminate|deactivate|unsubscribe)(?:[-_/?]|$)", re.IGNORECASE)
_DOWNLOAD = re.compile(
    r"\.(?:png|jpe?g|gif|svg|ico|webp|css|js|map|woff2?|ttf|eot|pdf|zip|gz|tar|7z|rar|exe|"
    r"msi|dmg|mp[34]|avi|mov|webm|docx?|xlsx?|pptx?|md|txt|kdbx|bak|yml|yaml)$", re.IGNORECASE)


def _hash_routed(url: str) -> bool:
    frag = urlsplit(url).fragment
    return frag.startswith("/") or frag.startswith("!/")


def resolve_view(current: str, raw: str) -> str | None:
    """`raw` link target -> absolute view URL, or None when it is not a view.

    A fragment survives only when it is a route (`#/x`, `#!/x`); an in-page anchor
    is dropped. In a hash-routed app (the current view's fragment is a route), a
    bare router path (`/basket`, `basket`) is a hash route, not a server path."""
    raw = (raw or "").strip()
    if not raw or raw.lower().startswith(_SKIP_SCHEMES) or raw in ("#", "#!"):
        return None
    if raw.startswith("#"):
        frag = raw[1:]
        if not (frag.startswith("/") or frag.startswith("!/")):
            return None
        base = urlsplit(current)
        return urlunsplit((base.scheme, base.netloc, base.path or "/", base.query, frag))
    if _hash_routed(current) and "://" not in raw and not raw.startswith("//"):
        base = urlsplit(current)
        frag = urlsplit(current).fragment
        prefix = "!" if frag.startswith("!") else ""
        route_path, _, route_query = raw.partition("?")
        if not route_path.startswith("/"):
            route_path = "/" + route_path
        route = prefix + route_path + (f"?{route_query}" if route_query else "")
        return urlunsplit((base.scheme, base.netloc, base.path or "/", base.query, route))
    absolute = urljoin(current, raw)
    parts = urlsplit(absolute)
    if parts.scheme not in ("http", "https"):
        return None
    frag = parts.fragment if (parts.fragment.startswith("/") or parts.fragment.startswith("!/")) else ""
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, frag))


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
                 declared_views: int, route_probes: int, uploads: int) -> None:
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

    def admit(self, url: str | None, depth: int, declared: bool = False) -> None:
        result = self.result
        if url is None:
            result.skip("not_a_view")
            return
        if urlsplit(url)[:2] != self.origin or not self.in_scope(url):
            result.skip("out_of_scope")
            return
        parts = urlsplit(url)
        if _DESTRUCTIVE.search(parts.path) or _DESTRUCTIVE.search(parts.fragment):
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

    async def extra_passes(self, current: str, guarded: str) -> None:
        """The script, route-probe, upload and declared-route passes over the view."""
        adapter = self.adapter
        if (self.declared_room > 0 or self.probe_room > 0) and callable(getattr(adapter, "scripts", None)):
            await self.absorb_scripts(current)
        if self.probe_room > 0 and not guarded:
            await self.probe(current)
        if (self.upload_room > 0 and not guarded and callable(getattr(adapter, "file_inputs", None))
                and callable(getattr(adapter, "upload", None))):
            self.upload_room = await _try_uploads(adapter, current, self.result, self.upload_keys,
                                                  self.upload_room)
        if self.declared_room > 0 and callable(getattr(adapter, "scripts", None)):
            self.mine_declared(current)


async def crawl_views(adapter: ViewAdapter, start_url: str, *, in_scope, max_views: int = 30,
                      max_depth: int = 4, max_captured: int = 200, extra_views=(),
                      declared_views: int = 0, route_probes: int = 0,
                      uploads: int = 0,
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
    is recorded in `guarded`, never as a view, and its links are not followed;
    the calls fired meanwhile are still captured, tagged with the view the app
    landed on.

    A declared view the app stays on is guarded too when its rendered text (an
    adapter with `text()`) shows a denial the first view did not ("access denied",
    "not authorized", "please log in to ...").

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

    `uploads` > 0 (an adapter with `file_inputs()` and `upload()`) also tries, once
    per input and up to that many inputs, each file input a view renders: the
    adapter attaches a benign file the input accepts and returns the upload
    request the page issued (held, never sent), or why there was none. A file
    input in a destructive-looking form is never tried. Every input tried or
    passed over is recorded in `uploads`; a captured request joins `exchanges`."""
    walk = _ViewWalk(adapter, start_url, in_scope=in_scope, max_captured=max_captured,
                     declared_views=declared_views, route_probes=route_probes, uploads=uploads)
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
        await walk.extra_passes(current, guarded)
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
    the upload request held and captured, never sent). Errors are recorded in
    the result's `errors`."""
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
                file_uploads=file_uploads, run_context=run_context) as adapter:
            return await crawl_views(
                adapter, url, in_scope=effective_scope.in_scope,
                max_views=max_views, max_depth=max_depth, max_captured=max_captured,
                extra_views=extra_views, declared_views=max(0, int(declared_views)),
                route_probes=max(0, int(route_probes)),
                uploads=max(0, int(max_uploads)) if file_uploads else 0,
                cancel=cancel, budget=budget, deadline=deadline)
    except Exception as e:  # boundary: error recorded in the result's errors
        result.errors.append(describe_error(e))
        return result
