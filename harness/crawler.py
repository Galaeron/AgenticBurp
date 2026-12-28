"""
Site-map crawler: discover an application's real endpoint surface.

Drives the "Crawl" feature (Burp button -> POST /crawl). Unlike a link-only
spider, this deliberately fetches and mines the JavaScript bundles a page
loads -- that is where a single-page app hides its whole API surface (see
js_endpoint_extractor.py). The output is the set of endpoints the application
actually references, ready to seed the site map / attack surface.

Bounded and safe by construction:
  - Scope-gated, fail-closed: only fetches URLs whose host is in `allowed_hosts`
    (reuses the engagement scope; never wanders off the target). An empty/unset
    scope fetches NOTHING -- active crawling requires an explicit scope.
  - Throttled: every fetch goes through the global request throttle, so a
    crawl obeys the same aggregate rate ceiling as everything else.
  - Bounded: hard caps on pages fetched and crawl depth; no unbounded spider.
  - Seeded from the standard discovery documents (discovery_seeds.py): robots.txt
    paths; sitemap.xml and robots' `Sitemap:` URLs (sitemapindex to two levels,
    up to crawler.sitemap_max_urls page URLs); a Next.js page's build manifest,
    fetched once when its `__NEXT_DATA__` names a build id. Every seed is
    same-origin and in scope, every fetch is a GET in the same page budget, and
    a framework's dynamic routes are kept as templates, never filled in.
  - Session-aware: optional headers (Authorization / Cookie the tester's Burp
    session already holds) are sent, so authenticated surface is reachable.

Deterministic aside from network I/O; the extraction it relies on is pure.
"""
from __future__ import annotations

from harness import scope_lock
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx

from harness import destructive_urls, discovery_seeds, global_throttle, public_backend_settings
from harness import source_maps as _source_maps
from harness.client_routes import ClientRouteMap
from harness.document_base import document_base, resolve
from harness.feature_workflow import FormAction, extract_forms
from harness.js_endpoint_extractor import extract_endpoints, extract_call_shapes, CallShape

# <script src="..."> and bare .js references in HTML, to know which bundles to
# fetch and mine.
_SCRIPT_SRC = re.compile(r"""<script[^>]+src\s*=\s*['"]([^'"]+)['"]""", re.IGNORECASE)
# Literal module dependencies only; never execute target JavaScript or guess
# dynamic import expressions. Each dependency uses the existing page/run budget.
_MODULE_SRC = re.compile(
    r"""(?:\b(?:import|export)\b\s*(?:[^;'"\n()]*?\bfrom\s*)?|\bimport\s*\(\s*)['"]([^'"\s]+\.m?js(?:\?[^'"\s]*)?)['"]""")
# A page's preloaded modules: `<link rel="modulepreload" href="chunk-A1B2.js">`.
_MODULE_PRELOAD = re.compile(r"""<link\b(?=[^>]*\brel\s*=\s*['"]?modulepreload\b)[^>]*?\bhref\s*=\s*['"]([^'"]+)['"]""",
                             re.IGNORECASE)
# same-origin anchor targets, to follow a little HTML too (not just JS).
_HREF = re.compile(r"""<a[^>]+href\s*=\s*['"]([^'"#]+)""", re.IGNORECASE)
# Query-bearing resource URLs are also executable application surface. Product
# image handlers are the canonical example: /image?filename=25.jpg is a dynamic
# file-read endpoint, while the filename's extension previously made the generic
# endpoint extractor mistake the whole URL for a static image asset.
_RESOURCE_SRC = re.compile(
    r"""<(?:img|source|video|audio)[^>]+src\s*=\s*['"]([^'"#]+)""",
    re.IGNORECASE,
)
# Standard robots directives often disclose intentionally hidden application
# routes. Treat same-origin absolute paths as discovery seeds; comments,
# wildcards and external URLs are not executable crawl targets.
_ROBOTS_PATH = re.compile(r"^\s*(?:allow|disallow)\s*:\s*([^\s#]+)", re.IGNORECASE)
# HTTP GET is not proof that navigation is read-only. Server-rendered apps still
# expose state changes as links (delete/logout/reset are common). Passive crawl
# records these links separately but never fetches or promotes them into the
# role-crawl probe list; an explicitly declared objective stage must execute one.
# The rule is destructive_urls.state_change, read on the path and the query; the name and
# its .search() stay for the validators that read it here.
_DESTRUCTIVE_NAVIGATION = destructive_urls.NAVIGATION


def state_changing_allowed(run_context) -> bool:
    """engagement.discovery_state_changing of the run's config (off without a run)."""
    from harness import config_model
    config = getattr(run_context, "config", None)
    return bool(config_model.section_of(config, "engagement").discovery_state_changing)


def _held(result: CrawlResult, url: str, listed: str = "") -> bool:
    """Whether the crawl must not GET `url`; when so, `listed` (default `url`) is
    recorded as seen, not requested."""
    found = _DESTRUCTIVE_NAVIGATION.search(url)
    if not found or (result.state_changing_allowed
                     and getattr(found, "kind", "") == destructive_urls.ACTION):
        return False
    result.suppress(listed or url, found)
    return True


@dataclass
class CrawlResult:
    base_url: str
    pages_fetched: int = 0
    scripts_mined: int = 0
    discovery_files_fetched: int = 0
    endpoints: set[str] = field(default_factory=set)          # normalized same-origin paths
    external_urls: set[str] = field(default_factory=set)
    from_request_calls: set[str] = field(default_factory=set)  # endpoints seen in fetch/axios/xhr
    forms: list[FormAction] = field(default_factory=list)       # observed request shapes; never submitted here
    call_shapes: list[CallShape] = field(default_factory=list)
    suppressed_navigation: set[str] = field(default_factory=set)  # observed state-changing-looking links
    # The same addresses -> the word that made each look state-changing.
    suppressed_reasons: dict[str, str] = field(default_factory=dict)
    # engagement.discovery_state_changing, as this crawl reads it.
    state_changing_allowed: bool = False
    errors: list[str] = field(default_factory=list)
    # Endpoint -> the discovery document that seeded it (robots, sitemap,
    # next_build_manifest, next_data).
    seed_sources: dict[str, str] = field(default_factory=dict)
    # Parameterised routes a framework's build data declares, as templates
    # (`/posts/:id`); never filled with a guessed value or fetched.
    route_templates: set[str] = field(default_factory=set)
    # Why a discovery document yielded nothing or was cut short.
    discovery_skipped: list[str] = field(default_factory=list)
    # Client-side routes and the parameters they read (client_routes.py), mined from
    # every HTML page and script fetched. Names only; kept out of to_dict().
    client_routes: ClientRouteMap = field(default_factory=ClientRouteMap)
    # source_maps.exposure_record for every map found, referenced, inline or guessed.
    source_maps: list[dict] = field(default_factory=list)
    # public_backend_settings.Found: the hosted databases and file stores the fetched texts
    # name; None unless validators.public_backends is on. Kept out of to_dict().
    public_backends: public_backend_settings.Found | None = None

    def suppress(self, listed: str, found) -> None:
        """Record an address the crawl saw and did not request, with why."""
        self.suppressed_navigation.add(listed)
        self.suppressed_reasons.setdefault(listed, getattr(found, "word", ""))

    def to_dict(self) -> dict:
        return {
            "base_url": self.base_url,
            "pages_fetched": self.pages_fetched,
            "scripts_mined": self.scripts_mined,
            "discovery_files_fetched": self.discovery_files_fetched,
            "endpoint_count": len(self.endpoints),
            "endpoints": sorted(self.endpoints),
            "from_request_calls": sorted(self.from_request_calls),
            "call_shapes": [shape.to_dict() for shape in self.call_shapes],
            "forms": [
                {"method": f.method, "action": f.action, "body": f.body(),
                 "enctype": f.enctype}
                for f in self.forms
            ],
            "suppressed_navigation": sorted(self.suppressed_navigation),
            "suppressed_reasons": dict(sorted(self.suppressed_reasons.items())),
            "external_urls": sorted(self.external_urls),
            "seed_sources": dict(sorted(self.seed_sources.items())),
            "route_templates": sorted(self.route_templates),
            "discovery_skipped": list(self.discovery_skipped),
            "source_maps": list(self.source_maps),
            "errors": self.errors,
        }


def _rendered(url: str) -> str:
    """A URL as the crawl lists it: its path and query."""
    parts = urlsplit(url)
    return (parts.path or "/") + (f"?{parts.query}" if parts.query else "")


def _host_allowed(url: str, allowed_hosts: list[str] | None) -> bool:
    # Every crawl fetch is ACTIVE outbound traffic, so this fails CLOSED when no
    # scope is configured -- the same active_mode contract scope_lock and
    # scope_discovery already enforce. An empty/unset `allowed_hosts` used to
    # return True here, which let a default-config crawl reach ANY host (e.g.
    # localhost:3000) with nothing in scope -- a real safety bug, not a
    # convenience. Callers that genuinely want to crawl must set
    # server.allowed_hosts first.
    if not allowed_hosts:
        return False
    host = (urlsplit(url).hostname or "").lower()
    return scope_lock.host_in_scope(url, allowed_hosts)


@dataclass(frozen=True)
class _CrawlScope:
    """What every crawl step checks a URL against."""
    scheme: str
    netloc: str
    origin_prefix: str
    allowed_hosts: list[str] | None
    max_depth: int


@dataclass
class _Seeds:
    """One crawl's discovery-document state: the sitemap documents queued (URL ->
    index level), how many page URLs the sitemaps may still add, and the Next.js
    build manifests queued (URL -> build id)."""
    sitemap_cap: int
    robots_url: str
    sitemaps: dict[str, int] = field(default_factory=dict)
    sitemap_urls_taken: int = 0
    manifests: dict[str, str] = field(default_factory=dict)
    sitemaps_queued: bool = False
    # (script URL, its sourceMappingURL or None), for the source-map pass at the end.
    scripts: list[tuple[str, str | None]] = field(default_factory=list)
    lazy_chunks: bool = False        # crawler.lazy_chunks
    well_known_links: bool = False   # crawler.well_known_links
    listed: set[str] = field(default_factory=set)   # the URLs a .well-known document listed


def _sitemap_cap(run_context) -> int:
    """crawler.sitemap_max_urls of the run's config (the default without a run)."""
    from harness import config_model
    return int(config_model.section_of(getattr(run_context, "config", None),
                                       "crawler").sitemap_max_urls)


def _seeds_of(run_context, robots_url: str) -> _Seeds:
    """The crawl's discovery state, from the run's `crawler` settings (the defaults
    without a run)."""
    from harness import config_model
    cfg = config_model.section_of(getattr(run_context, "config", None), "crawler")
    return _Seeds(sitemap_cap=_sitemap_cap(run_context), robots_url=robots_url,
                  lazy_chunks=bool(cfg.lazy_chunks), well_known_links=bool(cfg.well_known_links))


async def crawl(
    base_url: str,
    headers: dict[str, str] | None = None,
    allowed_hosts: list[str] | None = None,
    max_pages: int = 40,
    max_depth: int = 2,
    timeout: float = 15.0,
    run_context=None,
    session_ref: str | None = None,
) -> CrawlResult:
    """BFS from `base_url`, fetching same-origin HTML pages (to depth) and every
    JavaScript bundle they load, mining each for endpoint references. Returns a
    CrawlResult; never raises for per-URL fetch failures (recorded in errors)."""
    result = CrawlResult(base_url=base_url,
                         state_changing_allowed=state_changing_allowed(run_context),
                         public_backends=public_backend_settings.collector(run_context))
    refusal = _crawl_refusal(base_url, allowed_hosts)
    if refusal:
        result.errors.append(refusal)
        return result

    headers = dict(headers or {})
    headers.setdefault("User-Agent", "harness-crawler/1.0")
    base_origin = urlsplit(base_url)
    origin_prefix = f"{base_origin.scheme}://{base_origin.netloc}"
    scope = _CrawlScope(scheme=base_origin.scheme, netloc=base_origin.netloc,
                        origin_prefix=origin_prefix, allowed_hosts=allowed_hosts,
                        max_depth=max_depth)

    seen: set[str] = set()
    # queue of (url, depth, is_script)
    queue: list[tuple[str, int, bool]] = [(base_url, 0, False)]
    robots_url = origin_prefix + "/robots.txt"
    seeds = _seeds_of(run_context, robots_url)
    if robots_url != base_url.split("#", 1)[0]:
        queue.append((robots_url, 0, False))
    else:
        _queue_sitemaps(scope, seeds, [], queue, seen)
    if seeds.well_known_links:
        queue.extend((origin_prefix + path, 0, False) for path in discovery_seeds.WELL_KNOWN_DOCUMENTS)

    # No raw client. Without a run the crawl sends through a standalone one
    # (transport_for): scope, budget and the connect-time pin apply, every redirect hop
    # is scope-checked, and an empty scope admits no host.
    _tt, _owned = (None, None)
    if run_context is None:
        from harness.run_context import transport_for
        _tt, _owned = transport_for(None, allowed_hosts=allowed_hosts or [],
                                    active_mode=True, timeout=timeout)
    try:
        while (queue and result.pages_fetched + result.scripts_mined
               + result.discovery_files_fetched < max_pages):
            url, depth, is_script = queue.pop(0)
            norm_url = url.split("#", 1)[0]
            if norm_url in seen:
                continue
            seen.add(norm_url)
            if not _host_allowed(norm_url, allowed_hosts):
                continue
            if norm_url != base_url and _held(result, norm_url, _rendered(norm_url)):
                continue
            fetched = await _fetch(result, norm_url, headers, run_context, session_ref, _tt)
            _take(result, scope, seeds, (norm_url, depth, is_script), fetched, queue, seen)
        await _read_source_maps(
            result, scope, seeds.scripts, seen, max_pages,
            lambda url: _fetch(result, url, headers, run_context, session_ref, _tt))
    finally:
        if _owned is not None:
            await _owned.aclose()
    return result


async def _read_source_maps(result: CrawlResult, scope: _CrawlScope, scripts: list, seen: set,
                            max_pages: int, fetch) -> None:
    """Recover original sources from the scripts' maps. Runs after the crawl on what
    is left of max_pages, so maps never displace a page nor exceed the caller's cap."""
    sent = guesses = 0
    cap = min(_source_maps.MAX_MAPS, max_pages - result.pages_fetched - result.scripts_mined
              - result.discovery_files_fetched)
    # Named maps first: an unreferenced one is only a conventional name.
    for script_url, ref in sorted(scripts, key=lambda s: s[1] is None):
        script_path = urlsplit(script_url).path
        inline = ref is not None and _source_maps.is_inline(ref)
        if inline:
            path, text = script_path, _source_maps.decode_inline(ref)
        else:
            url = _source_maps.map_url(script_url, ref)
            if (url is None or url in seen or sent >= cap
                    or not _host_allowed(url, scope.allowed_hosts)):
                continue
            if ref is None:
                if guesses >= _source_maps.MAX_GUESSES:
                    continue
                guesses += 1
            seen.add(url)
            sent += 1
            errors = len(result.errors)
            fetched = await fetch(url)
            if fetched is None:
                if ref is None:
                    del result.errors[errors:]   # a guessed name is no failed page
                continue
            path, text = urlsplit(url).path, fetched[0]
        smap = _source_maps.parse(text)
        if smap is None:
            continue
        result.source_maps.append(_source_maps.exposure_record(path, script_path, smap,
                                                               inline=inline))
        for _name, content in smap.contents:
            _mine_body(result, content, script_url, script_url, True)


def _take(result: CrawlResult, scope: _CrawlScope, seeds: _Seeds,
          item: tuple[str, int, bool], fetched: tuple[str, str, bytes | None] | None, queue: list,
          seen: set) -> None:
    """One fetched URL (`fetched` None: the fetch failed): its body mined and what
    it seeds queued, by kind -- sitemap document, script, robots.txt or page."""
    norm_url, depth, is_script = item
    if fetched is None:
        if norm_url == seeds.robots_url:
            _queue_sitemaps(scope, seeds, [], queue, seen)
        return
    body, final_url, raw = fetched
    if norm_url in seeds.sitemaps:
        result.discovery_files_fetched += 1
        _seed_sitemap(result, scope, seeds, norm_url, body, queue, seen, raw)
        return
    if seeds.well_known_links and urlsplit(norm_url).path in discovery_seeds.WELL_KNOWN_DOCUMENTS:
        # One level: a listed page is fetched and mined, its own links are not followed.
        result.discovery_files_fetched += 1
        for link in discovery_seeds.well_known_links(body, norm_url):
            seeds.listed.add(link.split("#", 1)[0])
            _seed_page_url(result, scope, link, "well_known", queue, seen, depth=scope.max_depth)
        return
    _mine_body(result, body, norm_url, final_url, is_script)
    if is_script:
        result.scripts_mined += 1
        seeds.scripts.append((final_url, _source_maps.reference(body)))
        _seed_build_manifest(result, scope, norm_url, body, queue, seen)
        if depth < scope.max_depth:
            _queue_module_dependencies(scope, body, final_url, depth, queue, seen)
            if seeds.lazy_chunks:
                _queue_declared_chunks(scope, body, final_url, depth, queue, seen)
        return
    # robots.txt is a standard, bounded discovery source rather than an
    # HTML page. Seed its same-origin path directives into the normal
    # crawl so their forms and links are observed under the same scope,
    # depth and request-budget controls as every other page; its sitemaps
    # (and /sitemap.xml) are queued after them.
    if urlsplit(norm_url).path == "/robots.txt":
        result.discovery_files_fetched += 1
        _seed_robots(result, scope, body, queue, seen)
        if norm_url == seeds.robots_url:
            _queue_sitemaps(scope, seeds, discovery_seeds.robots_sitemaps(body), queue, seen)
        return
    result.pages_fetched += 1
    _record_forms(result, scope, body, final_url)
    _record_redirect_query(result, scope, final_url)
    base = document_base(body, final_url)
    _record_resources(result, scope, body, base)
    _queue_page_links(result, scope, body, base, depth, queue, seen)
    if norm_url in seeds.listed:
        # What a listed page (an advisory folder) links to: recorded with its real path for
        # the role probe, never fetched here.
        for m in _HREF.finditer(body):
            _seed_page_url(result, scope, resolve(base, m.group(1)), "well_known", [], seen)
    _seed_next_data(result, scope, seeds, body, queue, seen)


def _crawl_refusal(base_url: str, allowed_hosts: list[str] | None) -> str:
    """Why the crawl may not start at `base_url` ("" when it may)."""
    if not base_url.startswith(("http://", "https://")):
        return f"unsupported scheme: {base_url}"
    if not _host_allowed(base_url, allowed_hosts):
        if not allowed_hosts:
            return ("crawl refused: no server.allowed_hosts configured. Crawling sends "
                    "active traffic, so it fails closed without an explicit scope -- set "
                    "server.allowed_hosts (e.g. in config.local.yaml) to the target host.")
        return f"base_url host out of scope: {base_url}"
    return ""


async def _fetch(result: CrawlResult, norm_url: str, headers: dict, run_context,
                 session_ref: str | None, tt) -> tuple[str, str, bytes | None] | None:
    """GET `norm_url`: (body, final URL, body bytes or None), or None with the
    failure in result.errors."""
    try:
        if run_context is not None:
            from harness.run_context import TypedRequest
            # The session's headers are attached per hop, and only to its
            # own origin; sending them here too would carry them across
            # an in-scope cross-origin redirect hop's first request.
            session = run_context.sessions.get(session_ref)
            session_names = {k.lower() for k in (session.headers if session else {})}
            request_headers = {k: v for k, v in headers.items()
                               if k.lower() not in ("authorization", "cookie", "proxy-authorization")
                               and k.lower() not in session_names}
            await global_throttle.acquire()
            outcome = await run_context.executor().execute(
                TypedRequest("GET", norm_url, headers=request_headers),
                capability="crawler", session_ref=session_ref)
            if not outcome.ok:
                result.errors.append(f"{norm_url}: {outcome.outcome}")
                return None
            body = outcome.body or ""
            final_url = outcome.final_url or norm_url
        else:
            await global_throttle.acquire()
            outcome = await tt.send_creds("GET", norm_url, capability="crawler",
                                          headers=headers, max_redirects=5)
            if not outcome.ok:
                result.errors.append(f"{norm_url}: {outcome.outcome}")
                return None
            body = outcome.body or ""
            final_url = outcome.final_url or norm_url
    except httpx.HTTPError as e:
        result.errors.append(f"{norm_url}: {e.__class__.__name__}")
        return None
    return body, final_url, getattr(outcome, "body_bytes", None)


def _mine_body(result: CrawlResult, body: str, norm_url: str, final_url: str,
               is_script: bool) -> None:
    """Endpoints, external URLs, client routes and call shapes of one fetched body."""
    found = extract_endpoints(body, norm_url)
    # The generic extractor sees href values before the anchor-specific
    # suppression below. Filter them here too, otherwise `/logout` is
    # still promoted into role_crawl's probe list and destroys the very
    # authenticated session the later form probes depend on.
    result.endpoints |= {p for p in found.same_origin_paths if not _held(result, p)}
    # A query-bearing literal or link keeps its parameter names, so the role
    # crawl records the input shape (/redirect?to=, ...?current=) with the path.
    result.endpoints |= {p for p in found.paths_with_query if not _held(result, p)}
    result.external_urls |= found.external_urls
    result.from_request_calls |= {p for p in found.from_request_calls if not _held(result, p)}
    try:
        if is_script:
            result.client_routes.mine_script(body)
        elif "<" in body[:4096]:
            result.client_routes.mine_html(body, final_url)
            result.client_routes.mine_script(body)   # inline scripts
    except Exception as exc:  # boundary: route mining never sinks the crawl
        result.errors.append(f"{norm_url}: client route mining failed: {type(exc).__name__}")
    try:
        if result.public_backends is not None:
            result.public_backends.mine(body, final_url)
    except Exception as exc:  # boundary: like the routes, never sinks the crawl
        result.errors.append(f"{norm_url}: backend settings not read: {type(exc).__name__}")
    known_shapes = set(result.call_shapes)
    for shape in extract_call_shapes(body):
        if shape in known_shapes:
            continue
        held = destructive_urls.withheld(shape.path, shape.method,
                                         allow_actions=result.state_changing_allowed)
        if held:
            result.suppress(f"{shape.method.upper()} {shape.path}", held)
            continue
        result.call_shapes.append(shape)
        known_shapes.add(shape)


def _queue_module_dependencies(scope: _CrawlScope, body: str, final_url: str, depth: int,
                               queue: list, seen: set) -> None:
    """A script's literal same-origin module dependencies, queued as scripts."""
    for match in _MODULE_SRC.finditer(body):
        dependency = resolve(final_url, match.group(1))
        parts = urlsplit(dependency)
        if ((parts.scheme, parts.netloc) == (scope.scheme, scope.netloc)
                and dependency.split("#", 1)[0] not in seen):
            queue.append((dependency, depth + 1, True))


def _queue_declared_chunks(scope: _CrawlScope, body: str, final_url: str, depth: int,
                           queue: list, seen: set) -> None:
    """The same-origin chunk files a bundler runtime declares (js_api_harvest.chunk_urls:
    webpack's file map, Vite's dependency list), queued as scripts: a view nobody opened
    never loads its chunk, so the API paths in it stay unknown."""
    from harness.js_api_harvest import chunk_urls
    for url in chunk_urls(body, final_url):
        parts = urlsplit(url)
        if (parts.scheme, parts.netloc) == (scope.scheme, scope.netloc) and url not in seen:
            queue.append((url, depth + 1, True))


def _seed_robots(result: CrawlResult, scope: _CrawlScope, body: str, queue: list,
                 seen: set) -> None:
    """robots.txt's same-origin path directives, as endpoints and pages to fetch."""
    origin_prefix = scope.origin_prefix
    for line in body.splitlines():
        match = _ROBOTS_PATH.match(line)
        if not match:
            continue
        path = match.group(1)
        if not path.startswith("/") or path == "/" or "*" in path:
            continue
        target = resolve(origin_prefix + "/", path)
        if not target.startswith(origin_prefix):
            continue
        parts = urlsplit(target)
        rendered = parts.path or "/"
        if parts.query:
            rendered += "?" + parts.query
        # A robots directive is a URL source like a link;
        # a destructive-looking path (Disallow: /logout) is recorded
        # as suppressed, never fetched or promoted to the probe list.
        if _held(result, rendered):
            continue
        result.endpoints.add(rendered)
        result.seed_sources.setdefault(rendered, "robots")
        if target.split("#", 1)[0] not in seen and scope.max_depth >= 1:
            queue.append((target, 0, False))


def _seed_page_url(result: CrawlResult, scope: _CrawlScope, url: str, source: str,
                   queue: list, seen: set, depth: int = 0) -> bool:
    """A page URL a discovery document lists: recorded as an endpoint and queued as
    a page when it is same-origin and in scope (a destructive-looking path is
    recorded as suppressed, never fetched). False when it is out of scope."""
    target = url.split("#", 1)[0]
    parts = urlsplit(target)
    if ((parts.scheme, parts.netloc) != (scope.scheme, scope.netloc)
            or not _host_allowed(target, scope.allowed_hosts)):
        return False
    rendered = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    if _held(result, rendered):
        return True
    result.endpoints.add(rendered)
    result.seed_sources.setdefault(rendered, source)
    if target not in seen and scope.max_depth >= 1:
        queue.append((target, depth, False))
    return True


def _queue_sitemaps(scope: _CrawlScope, seeds: _Seeds, listed: list[str], queue: list,
                    seen: set) -> None:
    """robots.txt's `Sitemap:` URLs, then /sitemap.xml, queued as top-level
    sitemap documents when same-origin and in scope. Once per crawl."""
    if seeds.sitemaps_queued:
        return
    seeds.sitemaps_queued = True
    for url in [*listed, scope.origin_prefix + "/sitemap.xml"]:
        _queue_sitemap(scope, seeds, url, 0, queue, seen)


def _queue_sitemap(scope: _CrawlScope, seeds: _Seeds, url: str, level: int, queue: list,
                   seen: set) -> bool:
    target = url.split("#", 1)[0]
    parts = urlsplit(target)
    if ((parts.scheme, parts.netloc) != (scope.scheme, scope.netloc)
            or not _host_allowed(target, scope.allowed_hosts)
            or target in seen or target in seeds.sitemaps):
        return False
    seeds.sitemaps[target] = level
    queue.append((target, 0, False))
    return True


def _seed_sitemap(result: CrawlResult, scope: _CrawlScope, seeds: _Seeds, url: str,
                  body: str, queue: list, seen: set, raw: bytes | None = None) -> None:
    """One fetched sitemap document: its page URLs seeded (up to the crawl's
    sitemap cap), its child sitemaps queued while the index depth allows. A
    document that does not parse is skipped with the reason."""
    level = seeds.sitemaps[url]
    parsed = discovery_seeds.parse_sitemap(body, raw)
    if parsed.skipped:
        if parsed.skipped != "empty":
            result.discovery_skipped.append(f"{url}: {parsed.skipped}")
        return
    out_of_scope = 0
    for child in parsed.child_sitemaps:
        if level >= discovery_seeds.MAX_SITEMAP_DEPTH:
            result.discovery_skipped.append(
                f"{url}: child sitemaps below index depth {discovery_seeds.MAX_SITEMAP_DEPTH} not followed")
            break
        parts = urlsplit(child)
        if ((parts.scheme, parts.netloc) != (scope.scheme, scope.netloc)
                or not _host_allowed(child, scope.allowed_hosts)):
            out_of_scope += 1
            continue
        _queue_sitemap(scope, seeds, child, level + 1, queue, seen)
    for i, page in enumerate(parsed.page_urls):
        if seeds.sitemap_urls_taken >= seeds.sitemap_cap:
            result.discovery_skipped.append(
                f"{url}: sitemap URL cap {seeds.sitemap_cap} reached; "
                f"{len(parsed.page_urls) - i} URLs not taken")
            break
        if _seed_page_url(result, scope, page, "sitemap", queue, seen):
            seeds.sitemap_urls_taken += 1
        else:
            out_of_scope += 1
    if out_of_scope:
        result.discovery_skipped.append(f"{url}: {out_of_scope} out-of-scope URLs skipped")


def _seed_next_data(result: CrawlResult, scope: _CrawlScope, seeds: _Seeds, body: str,
                    queue: list, seen: set) -> None:
    """A Next.js page's `__NEXT_DATA__`: its page route recorded, and its build
    manifest queued (once per build id) unless the page already loads it."""
    data = discovery_seeds.next_data(body)
    if data is None:
        return
    if data.page:
        _record_next_route(result, data.page, "next_data")
    manifest = scope.origin_prefix + discovery_seeds.manifest_path(data)
    if (manifest in seen or manifest in seeds.manifests
            or any(entry[0] == manifest for entry in queue)):
        return
    seeds.manifests[manifest] = data.build_id
    queue.append((manifest, 0, True))


def _seed_build_manifest(result: CrawlResult, scope: _CrawlScope, url: str, body: str,
                         queue: list, seen: set) -> None:
    """A fetched `_buildManifest.js`: its static routes seeded as pages, its
    dynamic routes recorded as templates. The script is read as text, never run."""
    if not discovery_seeds.MANIFEST_PATH.search(urlsplit(url).path):
        return
    for route in discovery_seeds.manifest_routes(body):
        template = discovery_seeds.route_template(route)
        if template is None:
            continue
        path, dynamic = template
        if dynamic:
            _record_next_route(result, route, "next_build_manifest")
        else:
            _seed_page_url(result, scope, scope.origin_prefix + path,
                           "next_build_manifest", queue, seen)


def _record_next_route(result: CrawlResult, route: str, source: str) -> None:
    """A Next.js page route: a dynamic one becomes a client-route template."""
    template = discovery_seeds.route_template(route)
    if template is None or not template[1]:
        return
    path = template[0]
    if result.client_routes.add_route_template(path, source):
        result.route_templates.add(path)
        result.seed_sources.setdefault(path, source)


def _record_forms(result: CrawlResult, scope: _CrawlScope, body: str, final_url: str) -> None:
    # Forms are executable request surface. Record their exact method,
    # action and benign field values, but never submit them in this
    # passive crawler. role_crawl owns the gated, budgeted replay.
    # A form whose ACTION is destructive (delete/remove/reset/...) is
    # recorded as suppressed navigation but never captured for replay:
    # the same guard applied to GET links above, so an authorized run
    # cannot attempt a state-destroying submit (e.g. POST /admin/delete)
    # while probing. An explicitly declared objective stage would be the
    # only path allowed to execute one.
    known_forms = {f.signature() for f in result.forms}
    for form in extract_forms(body, final_url):
        if not (_host_allowed(form.action, scope.allowed_hosts)
                and form.signature() not in known_forms):
            continue
        held = form.state_change(allow_actions=result.state_changing_allowed)
        if held:
            result.suppress(form.action, held)
            continue
        result.forms.append(form)
        known_forms.add(form.signature())


def _record_redirect_query(result: CrawlResult, scope: _CrawlScope, final_url: str) -> None:
    # A redirect target can introduce the only input shape in a flow
    # (for example /product?id=1 -> /?message=...). Preserve the final
    # same-origin query as surface even though the HTTP client followed
    # it while fetching the page.
    final_parts = urlsplit(final_url)
    if final_url.startswith(scope.origin_prefix) and final_parts.query:
        final_endpoint = f"{final_parts.path or '/'}?{final_parts.query}"
        if not _held(result, final_endpoint):
            result.endpoints.add(final_endpoint)


def _record_resources(result: CrawlResult, scope: _CrawlScope, body: str, base: str) -> None:
    # Record dynamic resource handlers with their observed query. Do not
    # enqueue/fetch them as crawl pages; role_crawl owns the one bounded
    # access-matrix request. A static path such as /logo.png?rev=1 is
    # rejected by extract_endpoints, while /image?filename=25.jpg keeps
    # /image because the asset extension belongs to the parameter value.
    for m in _RESOURCE_SRC.finditer(body):
        resource = resolve(base, m.group(1))
        parts = urlsplit(resource)
        if (resource.startswith(scope.origin_prefix) and parts.query):
            if _held(result, f"{parts.path or '/'}?{parts.query}"):
                continue
            mined = extract_endpoints(f'"{parts.path or "/"}"', base)
            result.endpoints |= {
                f"{path}?{parts.query}"
                for path in mined.same_origin_paths
            }


def _queue_page_links(result: CrawlResult, scope: _CrawlScope, body: str, base: str,
                      depth: int, queue: list, seen: set) -> None:
    """From an HTML page: enqueue its script bundles (always mined) and,
    up to depth, its same-origin anchor links. `base` resolves the relative ones
    (document_base)."""
    origin_prefix = scope.origin_prefix
    for m in (*_SCRIPT_SRC.finditer(body), *_MODULE_PRELOAD.finditer(body)):
        src = resolve(base, m.group(1))
        if src.startswith(origin_prefix) and src.split("#", 1)[0] not in seen:
            queue.append((src, depth, True))
    if depth < scope.max_depth:
        for m in _HREF.finditer(body):
            link = resolve(base, m.group(1))
            if link.startswith(origin_prefix):
                # Navigation links are application surface too. Previously
                # they were followed but never recorded, so a conventional
                # server-rendered app with no fetch()/API strings produced
                # an empty worklist. Preserve the query while crawling, and
                # record the normalized path for role/access probing.
                linked_parts = urlsplit(link)
                linked_path = linked_parts.path or "/"
                rendered_link = linked_path
                if linked_parts.query:
                    rendered_link += "?" + linked_parts.query
                if _held(result, rendered_link):
                    continue
                mined = extract_endpoints(f'"{linked_path}"', base)
                if linked_parts.query:
                    # Keep the observed input shape with the sitemap
                    # endpoint. The role crawl separates the query back
                    # out before building its access-matrix key, while
                    # retaining it as the concrete replay template.
                    result.endpoints |= {
                        f"{path}?{linked_parts.query}"
                        for path in mined.same_origin_paths
                    }
                else:
                    result.endpoints |= mined.same_origin_paths
                if link.split("#", 1)[0] not in seen:
                    queue.append((link, depth + 1, False))
