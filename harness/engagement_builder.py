"""
Engagement builder -- the harness-owned assembly of the app model.

This is the spine of the graph-driven engagement (Milestone A). It runs the
capabilities in the right order and fuses their output into ONE EngagementState
the harness then prioritises from, instead of firing every agent at every
captured request:

  1. DISCOVER the real surface (api_surface_discovery, via role_crawl's
     active_discovery) -- the full route set, not the fraction JS-mining finds.
  2. Build the per-role ACCESS MATRIX (role_crawl) -- who can reach what, plus
     the deterministic auth-bypass / IDOR candidates that fall out of it.
  3. INGEST both into EngagementState -- surface (endpoint x role x findings) and
     identities -- so a single fused, auditable "test-next" ranking exists.

The result is a prioritised worklist: privileged-looking endpoints reachable by a
low-trust role rank above a bare high-tier path, already-validated endpoints sink.
That worklist is the object the next milestones (iterative per-node investigation,
the task-graph driver) consume -- coverage and prioritisation first, in one place.

Pure orchestration: no new network or LLM logic of its own, only the ordering and
the fusion. Deterministic given the same live responses.
"""
from __future__ import annotations

import hashlib
import logging
import re
from harness.run_context_cookies import anonymous_cookie_flow
from urllib.parse import urlsplit

from harness import engagement
from harness import role_crawl

# A cookie name that may carry a session or credential. An undeclared cookie so
# named keeps a capture from binding to a role that declares no cookies (it could
# be another principal's session); any other undeclared cookie is a preference
# (consent, language, theme) and carries no identity.
_SESSION_LIKE_COOKIE = re.compile(r"sess|sid|token|auth|jwt|login|remember|credential|identity",
                                  re.IGNORECASE)
from harness.role_crawl import RoleSession

log = logging.getLogger("harness.engagement_builder")

# How many supplied captures one run reads (session_import chooses within it).
MAX_SEED_CAPTURES = 200
# Captures of another in-scope origin held for validators.public_backends, until it has run.
MAX_KEPT_ASIDE, MAX_KEPT_ASIDE_CHARS = 50, 262_144


def _host_of(base_url: str) -> str:
    return urlsplit(base_url).netloc or base_url


def register_role_sessions(run_context, base_url: str, roles) -> list[str] | None:
    """Register each role's credentials with the run, for `base_url`'s origin only, and
    return their session refs (None without a run). build_engagement does this first,
    and a run that restores its discovery from a journal does it instead."""
    if run_context is None:
        return None
    from harness.run_context import ScopePolicy
    permitted_origin = ScopePolicy.origin_of(base_url)
    session_refs = []
    for index, role in enumerate(roles):
        principal_id = role.principal_id()
        session_id = ("anonymous" if not role.headers and principal_id == "anonymous"
                      else f"principal:{index}:{principal_id}")
        run_context.sessions.register(
            session_id, principal_id, dict(role.headers or {}),
            allowed_origins=[permitted_origin], role=role.role,
            name=role.name or principal_id, principal=role.to_principal())
        if getattr(role, "login", None):
            from harness.session_freshness import login_refresher
            run_context.sessions.set_refresh(
                session_id, login_refresher(run_context, role.login, base_url))
            run_context.sessions.set_login(session_id, role.login, base_url)
        session_refs.append(session_id)
    return session_refs


def _collect_spa_routes(routes, crawl) -> None:
    """Fold one browser crawl into the client route map: every view it loaded
    (fragment included), every link target it saw, the calls each view and each
    click fired, and the route inputs its probes found."""
    try:
        for url in getattr(crawl, "views", None) or []:
            routes.add_url(url, "crawl")
        for url in getattr(crawl, "links", None) or []:
            routes.add_url(url, "link")
        by_view: dict = {}
        for view, method, url, body in getattr(crawl, "view_calls", None) or []:
            by_view.setdefault(view, []).append((method, url, body))
        for view, calls in by_view.items():
            routes.add_view_calls(view, calls)
        for probe in getattr(crawl, "probes", None) or []:
            routes.add_probe(probe.get("url") or "", probe.get("names") or [],
                             probe.get("calls") or [])
        by_click: dict = {}
        for view, selector, method, url, body in getattr(crawl, "click_calls", None) or []:
            by_click.setdefault((view, selector), []).append((method, url, body))
        for (view, selector), calls in by_click.items():
            routes.add_click(view, selector, calls)
    except Exception as exc:  # boundary: discovery bookkeeping never sinks the build
        log.warning("build_engagement: client route collection failed: %s", exc)


def _probe_kwargs(capture_config) -> dict:
    """crawl_spa's `route_probes`, passed only when on (0, the default, keeps the
    call as it was)."""
    probes = max(0, capture_config.route_probes)
    return {"route_probes": probes} if probes else {}


def _click_kwargs(capture_config) -> dict:
    """crawl_spa's click exploration (driver_capture.click_explore), passed only
    when on (off, the default, keeps the call as it was)."""
    if not capture_config.click_explore:
        return {}
    per_view, total = max(0, capture_config.max_clicks_per_view), max(0, capture_config.max_clicks)
    if not (per_view and total):
        return {}
    return {"clicks_per_view": per_view, "max_clicks": total,
            "click_seconds": max(0.0, float(capture_config.click_seconds))}


def _harvest_kwargs(capture_config) -> dict:
    """crawl_spa keeps its scripts for js_api_harvest (driver_capture.api_harvest),
    passed only when on (off, the default, keeps the call as it was)."""
    return {"api_scripts": True} if capture_config.api_harvest else {}


async def _harvest_crawl(crawl, base_url, run_context, role, capture_config):
    """driver_capture.api_harvest: API paths and input names in the crawl's scripts
    and in the lazy chunks their bundler runtime declares, each GET candidate probed
    once through the run's transport (js_api_harvest). A candidate whose answer says
    the route exists joins the crawl's captures, so it is bound to the crawling
    identity and reaches the engagement like any browser capture. Returns the
    HarvestResult (None when it failed): its rejected and unprobed GET candidates
    become discovery seeds (_harvest_seeds)."""
    from harness import js_api_harvest
    try:
        harvest = await js_api_harvest.harvest_crawl(
            crawl, start_url=base_url, run_context=run_context,
            headers=role.norm_headers(), capture_config=capture_config)
    except Exception as exc:  # boundary: discovery bookkeeping never sinks the build
        crawl.errors.append(f"api harvest failed: {type(exc).__name__}")
        return None
    crawl.exchanges.extend(harvest.exchanges)
    return harvest


def _harvest_seeds(harvests, base_url, run_context, scope, capture_config) -> dict:
    """crawl_roles kwargs that hand the harvest's rejected and unprobed GET
    candidates to SurfaceDiscovery as seed paths, so its own probing, status rules
    and recursion decide them. Same origin, in the run's and the engagement's
    scope, at most api_harvest_max_seeds. Empty when the harvest did not run or
    left nothing to seed."""
    from harness import js_api_harvest
    if not harvests or run_context is None:
        return {}
    config = js_api_harvest.HarvestConfig.from_capture_config(capture_config)
    paths, prior = js_api_harvest.discovery_seeds(
        harvests, base_url=base_url, max_seeds=config.max_seeds,
        in_scope=lambda url: run_context.scope.in_scope(url) and scope.in_scope(url))
    if not paths:
        return {}
    return {"harvest_seed_paths": paths, "harvest_responses": prior}


def _with_source_paths(options: dict, source_paths, base_url: str) -> dict:
    """The routes of the application's own source (engagement.source) as further seed paths of discovery."""
    if not source_paths:
        return options
    own = (urlsplit(base_url).path or "").rstrip("/")
    below = [p[len(own):] or "/" if own and (p == own or p.startswith(own + "/")) else p for p in source_paths]
    return {**options, "harvest_seed_paths": list(dict.fromkeys([*(options.get("harvest_seed_paths") or []), *below]))}


def _typed_capture_config(value):
    """The typed driver_capture section: a dict (a test, a tool) is merged over
    config.yaml's values and parsed strictly, so a misspelt or wrong-typed key
    raises ConfigError; a typed section is used as is; None is off."""
    from harness import config_model
    if value is None:
        return None
    if isinstance(value, dict):
        return config_model.typed_section("driver_capture", value)
    return value


def _typed_form_config(value):
    """The typed engagement.form_templates section, as _typed_capture_config."""
    from harness import config_model
    if value is None:
        return None
    if isinstance(value, dict):
        return config_model.build_config(
            {"engagement": {"form_templates": value}}).typed.engagement.form_templates
    return value


def _mine_capture_routes(routes, exchange) -> None:
    """Route links in a supplied capture's HTML document or script body."""
    body = exchange.response_body or ""
    if not body:
        return
    ctype = next((str(v).lower() for k, v in (exchange.response_headers or {}).items()
                  if k.lower() == "content-type"), "")
    try:
        if "html" in ctype:
            routes.mine_html(body, exchange.url)
            routes.mine_script(body)
        elif "javascript" in ctype or "ecmascript" in ctype:
            routes.mine_script(body)
    except Exception as exc:  # boundary: logged
        log.warning("build_engagement: client route mining failed: %s", exc)


async def _add_form_templates(state, result, base_url, form_config, run_context, scope) -> None:
    """Template every form on the fetched HTML documents into the captures (and,
    with `baseline`, submit each POST form once unchanged under the write gate).
    Logs counts, paths and field names only -- never a field value."""
    from harness import form_capture
    try:
        capture = form_capture.mine_templates(
            result.captured, base_url=base_url, in_scope=scope.in_scope,
            max_forms=max(0, form_config.max_forms))
        if form_config.baseline:
            if run_context is None:
                capture.baselines.append({"form": "*", "outcome": "skipped",
                                          "reason": "owning RunContext required"})
            else:
                await form_capture.submit_baselines(capture, run_context)
    except Exception as exc:  # boundary: template mining never sinks the build
        log.warning("build_engagement: form templates failed: %s", type(exc).__name__)
        return
    for ex in capture.templates:
        result.captured.append(ex.model_dump())
        state.record_template(ex.url, ex.method, ex)
    result.form_templates = capture.summary()
    log.info("build_engagement: form templates -- %d documents, %d forms, %d templated "
             "(%s), %d skipped, %d baseline outcomes", capture.documents, capture.forms,
             len(capture.mined), ", ".join(m.label for m in capture.mined[:10]) or "none",
             len(capture.skipped), len(capture.baselines))


def _spa_view_entry(role, crawl, capture_config) -> dict:
    """One principal's spa_navigation crawl, as `result.spa_views` lists it."""
    return {"principal": role.principal_id(),
            "views": len(crawl.views),
            "exchanges": len(crawl.exchanges),
            "refused": list(getattr(crawl, "refused", []) or []),
            "declared": list(getattr(crawl, "declared", []) or []),
            "guarded": list(getattr(crawl, "guarded", []) or []),
            "probes": [{"view": p.get("view"), "names": p.get("names")}
                       for p in getattr(crawl, "probes", None) or []],
            **({"uploads": list(getattr(crawl, "uploads", []) or [])}
               if capture_config.file_uploads else {}),
            **({"clicks": list(getattr(crawl, "clicks", []) or []),
                "click_skips": list(getattr(crawl, "click_skips", []) or [])[:50],
                "click_stopped_by": getattr(crawl, "click_stopped_by", "")}
               if _click_kwargs(capture_config) else {}),
            **({"api_harvest": dict(getattr(crawl, "api_harvest", {}) or {})}
               if _harvest_kwargs(capture_config) else {}),
            "stopped_by": crawl.stopped_by}


async def _browser_captures(base_url: str, roles, run_context, capture_config, supplied: list,
                            client_routes, *, per_principal: bool,
                            extra_views, harvests: list) -> tuple[list[str], list[dict]]:
    """Browser captures (driver_capture) as each crawl role, appended to `supplied` up
    to 200 in all; each crawl's script harvest is appended to `harvests`. Returns the
    errors and the spa_navigation view entries."""
    seed_errors: list[str] = []
    spa_views: list[dict] = []
    if capture_config is None or not capture_config.enabled:
        return seed_errors, spa_views
    if run_context is None:
        seed_errors.append("browser capture skipped: owning RunContext required")
        return seed_errors, spa_views
    from harness import driver_capture
    spa = capture_config.spa_navigation
    for role in role_crawl.crawl_roles_for(roles, per_principal):
        if run_context.cancel.cancelled or len(supplied) >= 200:
            break
        try:
            wait_ms = min(10000, max(0, capture_config.wait_ms))
            room = min(200 - len(supplied),
                       max(0, capture_config.max_captured))
            if spa:
                # Follow the app's client-side routes, recording each view's
                # XHR/fetch calls (spa_navigation; off by default).
                crawl = await driver_capture.crawl_spa(
                    base_url, headers=role.norm_headers(), scope=run_context.scope,
                    gate=run_context.gate, budget=run_context.budget,
                    cancel=run_context.cancel, run_context=run_context, wait_ms=wait_ms, max_captured=room,
                    max_views=max(1, capture_config.max_views),
                    max_depth=max(0, capture_config.max_depth),
                    declared_views=max(0, capture_config.declared_views),
                    extra_views=extra_views,
                    **_probe_kwargs(capture_config),
                    **_click_kwargs(capture_config),
                    **_harvest_kwargs(capture_config),
                    # File inputs: a benign file attached, the upload held
                    # and captured (driver_capture.file_uploads; off).
                    **({"file_uploads": True, "max_uploads": max(
                        0, capture_config.max_uploads)}
                       if capture_config.file_uploads else {}))
                if _harvest_kwargs(capture_config):
                    harvest = await _harvest_crawl(crawl, base_url, run_context, role,
                                                   capture_config)
                    if harvest is not None:
                        harvests.append(harvest)
                supplied.extend(crawl.exchanges[:200 - len(supplied)])
                _collect_spa_routes(client_routes, crawl)
                spa_views.append(_spa_view_entry(role, crawl, capture_config))
                seed_errors.extend("browser spa crawl: " + e for e in crawl.errors)
                continue
            observation = await driver_capture.capture_requests(
                base_url, headers=role.norm_headers(), scope=run_context.scope,
                gate=run_context.gate, budget=run_context.budget,
                cancel=run_context.cancel, run_context=run_context, wait_ms=wait_ms, max_captured=room)
            supplied.extend(observation.exchanges[:200 - len(supplied)])
            if observation.load_error:
                seed_errors.append("browser capture incomplete: " + observation.load_error)
        except Exception as exc:  # boundary: error recorded in the result's errors
            seed_errors.append("browser capture failed: " + type(exc).__name__)
    return seed_errors, spa_views


def _cookie_pairs(value) -> set[tuple[str, str]]:
    pairs = set()
    for part in str(value or "").split(";"):
        name, sep, val = part.strip().partition("=")
        if sep and name.strip():
            pairs.add((name.strip(), val.strip()))
    return pairs


class _CaptureOwnership:
    """Which supplied role owns a capture, judged by its identity headers and cookies."""

    def __init__(self, roles) -> None:
        self.identity_header_names = {"authorization", "cookie", "proxy-authorization",
                                      "x-api-key", "x-auth-token"}
        self.identity_header_names.update(k.lower() for role in roles for k in (role.headers or {}))
        self.any_declared_cookie = {name for role in roles
                                    for name, _ in _cookie_pairs(self.credentials(role.headers).get("cookie"))}

    def credentials(self, headers) -> dict:
        return {k.lower(): v for k, v in (headers or {}).items()
                if k.lower() in self.identity_header_names}

    def cookie_count(self, headers) -> int:
        return len(_cookie_pairs(self.credentials(headers).get("cookie")))

    def identity_cookies(self, pairs):
        # Cookies that may identify someone: a name some supplied role declares, or
        # a session-like name. Preference cookies (consent, language) are neither.
        return {(n, v) for n, v in pairs
                if n in self.any_declared_cookie or _SESSION_LIKE_COOKIE.search(n)}

    def owns(self, role_headers, capture_headers) -> bool:
        # AR-ID: a browser sends the declared session cookie next to cookies it or
        # the server set, in any order. A role that declares cookies owns a capture
        # carrying all of them; a role that declares none (anonymous, bearer-only)
        # owns a capture whose cookies are all preferences, so an undeclared
        # session is never relabelled. Every other identity header must match exactly.
        declared, seen = self.credentials(role_headers), self.credentials(capture_headers)
        declared_cookies = _cookie_pairs(declared.pop("cookie", ""))
        seen_cookies = _cookie_pairs(seen.pop("cookie", ""))
        if declared != seen:
            return False
        if declared_cookies:
            return declared_cookies <= seen_cookies
        return not self.identity_cookies(seen_cookies)


def _bind_seeds(supplied: list, roles, base_url: str, scope, seed_errors: list[str],
                elsewhere: list | None = None) -> list[tuple]:
    """Each in-scope, same-origin supplied capture with the roles that own it (the most
    specific declarations); the rest are recorded in `seed_errors`. One of another origin
    whose host is in scope is also put in `elsewhere`, when given: it never joins this engagement's surface."""
    from harness import socket_messages
    from harness.models import HttpExchange
    from harness.run_context import ScopePolicy
    socket_messages.learn(supplied)
    origin = ScopePolicy.origin_of(base_url)
    ownership = _CaptureOwnership(roles)
    seeds = []
    for item in supplied:
        try:
            ex = item if isinstance(item, HttpExchange) else HttpExchange(**item)
            if ScopePolicy.origin_of(ex.url) != origin or not scope.in_scope(ex.url):
                seed_errors.append("capture ignored: outside engagement origin/scope")
                if (elsewhere is not None and scope.in_scope(ex.url) and len(elsewhere) < MAX_KEPT_ASIDE
                        and len(ex.response_body or "") <= MAX_KEPT_ASIDE_CHARS):
                    elsewhere.append(ex)
                continue
            owners = [(index, r) for index, r in enumerate(roles)
                      if ownership.owns(r.headers, ex.request_headers)]
            if owners:
                # The most specific declaration wins when one role's cookies are a
                # subset of another's (e.g. session-only vs session+csrf).
                most = max(ownership.cookie_count(r.headers) for _, r in owners)
                owners = [(i, r) for i, r in owners if ownership.cookie_count(r.headers) == most]
            if not owners:
                # Header NAMES only: never a cookie or token value.
                names = sorted(ownership.credentials(ex.request_headers)) or ["none"]
                seed_errors.append("capture unbound: identity headers (" + ", ".join(names)
                                   + ") match no supplied identity")
                continue
            seeds.append((ex, owners))
        except (TypeError, ValueError):
            seed_errors.append("capture ignored: invalid exchange")
    return seeds


def _crawl_options(seeds: list[tuple], *, per_principal: bool, discovery_ffuf: bool,
                   discovery_ffuf_wordlist: str, discovery_ffuf_image: str,
                   discovery_recursion_depth: int, discovery_recursion_max_requests: int) -> dict:
    """crawl_roles' optional keywords, each passed only when it differs from its default."""
    return {
        **({"per_principal": True} if per_principal else {}),
        **({"seed_paths": [urlsplit(ex.url).path for ex, _ in seeds]} if seeds else {}),
        **({"discovery_ffuf": True} if discovery_ffuf else {}),
        **({"discovery_ffuf_wordlist": discovery_ffuf_wordlist}
           if discovery_ffuf_wordlist != "harness" else {}),
        **({"discovery_ffuf_image": discovery_ffuf_image} if discovery_ffuf_image else {}),
        **({"discovery_recursion_depth": discovery_recursion_depth,
            "discovery_recursion_max_requests": discovery_recursion_max_requests}
           if discovery_recursion_depth > 0 and discovery_recursion_max_requests > 0 else {}),
    }


def _fold_client_routes(state, result, client_routes, seeds: list[tuple]) -> None:
    """Merge the crawl's client routes and the seeds' mined links into the state."""
    client_routes.merge(getattr(result, "client_routes", None))
    for ex, _owners in seeds:
        _mine_capture_routes(client_routes, ex)
    client_routes.finalize()
    if client_routes.routes() or client_routes.api_links or client_routes.api_clicks:
        state.client_routes = client_routes
        log.info("build_engagement: client routes %s", client_routes.summary())


def _fuse_seeds(state, result, seeds: list[tuple], session_refs) -> None:
    """Fold each bound supplied capture into the access matrix and the state."""
    for ex, owners in seeds:
        result.captured.append(ex.model_dump())
        ep = state._ep(ex.method, engagement.normalize_path(ex.url))
        access = next((entry for entry in result.endpoints
                       if entry.method == ex.method and entry.path == ep.path), None)
        if access is None:
            access = role_crawl.EndpointAccess(method=ex.method, path=ep.path)
            result.endpoints.append(access)
        # The matrix row's template decides object-scoping, as ingest_role_crawl does.
        ep.object_scoped = ep.object_scoped or access.object_scoped
        # A supplied capture is ONE principal's observation of this
        # operation. Record it per principal and MERGE it with the crawl's cells
        # (another principal's cell is never overwritten); the role view is
        # re-derived. Its time is the capture's own `captured_at` (unknown stays
        # None, never fabricated).
        reached = ex.response_status is not None and 200 <= ex.response_status < 300
        for index, owner in owners:
            observation = dict(
                role=owner.role, status=ex.response_status, reachable=reached,
                session_ref=session_refs[index] if session_refs is not None else None,
                observed_at=ex.captured_at, source="seed_capture")
            principal_id = role_crawl._matrix_principal_id(owner)
            if ex.response_status is None and ep.access_by_principal.get(principal_id, {}).get("status") is not None:
                continue    # no recorded answer: what the principal was answered elsewhere stands
            ep.record_principal_observation(principal_id, **observation)
            access.record(principal_id, **observation)
        state.record_template(ex.url, ex.method, ex)


def _record_identities(state, result, roles, spa_views: list[dict]) -> None:
    """The crawl's identity probes, the roles as identities, and the spa view entries."""
    # Every probe the crawl sent is a replayable request AS the identity that
    # sent it, so a check on an identity whose body (or 401) was not kept as a
    # capture still has its own request to replay. (An identity the crawl never
    # ran has none; the coverage drive's identity substitution covers it.)
    for probe in getattr(result, "identity_probes", None) or []:
        state.record_identity_probe(probe["url"], probe["method"], probe)
    for r in roles:
        state.ingest_identity(f"rolecrawl:{r.name or r.role}", r.role, source="seed")
    if spa_views:
        log.info("build_engagement: spa navigation %s", spa_views)
        result.spa_views = spa_views


async def build_engagement(
    base_url: str,
    roles: list[RoleSession],
    *,
    allowed_hosts: list[str] | None = None,
    host: str | None = None,
    crawl_max_pages: int = 40,
    max_endpoints: int = 150,
    active_discovery: bool = True,
    discovery_max_probes: int = 6000,
    id_fill: str = "1",
    run_context=None,
    seed_exchanges=None,
    driver_capture_config=None,
    discovery_ffuf: bool = False,
    discovery_ffuf_wordlist: str = "harness",
    discovery_ffuf_image: str = "",
    discovery_recursion_depth: int = 0,
    discovery_recursion_max_requests: int = 0,
    per_principal: bool = False,
    extra_views=(),
    form_templates_config=None,
    source_paths=(),
) -> tuple[engagement.EngagementState, role_crawl.RoleCrawlResult]:
    """Discover + build the access matrix + fuse into an EngagementState.

    Returns (state, raw_role_crawl_result). `state.worklist()` is the prioritised
    ranking; the raw result carries the endpoints, candidates and IDOR findings."""
    session_refs = register_role_sessions(run_context, base_url, roles)
    # Browser/Burp captures are observations, not guessed endpoints. Keep their
    # original method/body/query and identity; never relabel authenticated traffic
    # as anonymous or import another origin's traffic into this engagement.
    from harness.run_context import ScopePolicy
    from harness.client_routes import ClientRouteMap
    # The app's client-side routes and their parameters (client_routes.py): from the
    # browser crawl's views, links and per-view calls, the HTML and scripts the
    # crawler fetched, and HTML or script captures supplied as seeds.
    client_routes = ClientRouteMap()
    supplied = list(seed_exchanges or [])[:MAX_SEED_CAPTURES]
    harvests: list = []
    capture_config = _typed_capture_config(driver_capture_config)
    seed_errors, spa_views = await _browser_captures(
        base_url, roles, run_context, capture_config, supplied, client_routes,
        per_principal=per_principal, extra_views=extra_views, harvests=harvests)
    scope = ScopePolicy(allowed_hosts=allowed_hosts or [])
    from harness import public_backend_settings
    elsewhere: list | None = [] if public_backend_settings.collector(run_context) is not None else None
    seeds = _bind_seeds(supplied, roles, base_url, scope, seed_errors, elsewhere)
    if len(seed_exchanges or []) > MAX_SEED_CAPTURES:
        seed_errors.append(f"supplied captures truncated to {MAX_SEED_CAPTURES}")
    result = await role_crawl.crawl_roles(
        base_url, roles, allowed_hosts=allowed_hosts, max_pages=crawl_max_pages,
        max_endpoints=max_endpoints, id_fill=id_fill, active_discovery=active_discovery,
        discovery_max_probes=discovery_max_probes, run_context=run_context,
        session_refs=session_refs,
        **_with_source_paths(_harvest_seeds(harvests, base_url, run_context, scope, capture_config), source_paths, base_url),
        **_crawl_options(seeds, per_principal=per_principal, discovery_ffuf=discovery_ffuf,
                         discovery_ffuf_wordlist=discovery_ffuf_wordlist,
                         discovery_ffuf_image=discovery_ffuf_image,
                         discovery_recursion_depth=discovery_recursion_depth,
                         discovery_recursion_max_requests=discovery_recursion_max_requests))

    state = engagement.EngagementState(host=host or _host_of(base_url))
    state.ingest_role_crawl(result.to_dict())
    result.errors.extend(seed_errors)
    if elsewhere:
        result.other_origin = elsewhere
    _fold_client_routes(state, result, client_routes, seeds)
    _fuse_seeds(state, result, seeds, session_refs)
    # Forms on the HTML documents the run fetched, as request templates
    # (engagement.form_templates; off by default). Mining is passive; the
    # baseline submit is a gated, restore-checked write (form_capture.py).
    form_config = _typed_form_config(form_templates_config)
    if form_config is not None and form_config.enabled:
        await _add_form_templates(state, result, base_url, form_config, run_context, scope)
    _record_identities(state, result, roles, spa_views)

    log.info("build_engagement: %s -- %d endpoints, %d idor candidates, %d idor findings",
             base_url, len(result.endpoints), len(result.idor_candidates), len(result.idor_findings))
    return state, result


async def recrawl_state(base_url: str, roles: list[RoleSession], observations, *,
                        run_context=None, host: str | None = None,
                        deadline: float | None = None) -> tuple:
    """engagement.recrawl: turn routes seen after discovery (route_feed) into a
    separate EngagementState to investigate and merge, like a chain round's.

    Each route gets its observed request as its template and, when the request
    carried a session, that principal's observation. A GET route is then re-crawled
    once AS every registered principal (one GET each, through the run's transport,
    so scope, gate, budget and cancellation apply) and each answer is recorded per
    principal -- an authenticated-only route enters the worklist with the
    principal(s) that reached it. Returns (state, captured exchange dicts)."""
    import time
    from harness.models import HttpExchange
    from harness.run_context import TypedRequest
    state = engagement.EngagementState(host=host or _host_of(base_url))
    captured: list[dict] = []
    principals = role_crawl.crawl_roles_for(roles, per_principal=True)
    for obs in observations:
        ep = state._ep(obs.method, obs.path)
        try:
            ex = HttpExchange(**obs.exchange)
            state.record_template(ex.url, ex.method, ex)
            captured.append(ex.model_dump())
        except (TypeError, ValueError):
            pass
        if obs.principal_id and obs.status is not None:
            ep.record_principal_observation(
                obs.principal_id, role=obs.role or "user", status=obs.status,
                reachable=200 <= obs.status < 300, session_ref=obs.session_ref,
                observed_at=time.time(), source="route_feed")
        if obs.method != "GET" or run_context is None:
            continue
        for role in principals:
            if run_context.cancel.cancelled or (deadline is not None and time.monotonic() >= deadline):
                break
            session_ref, extra = run_context.sessions.bind_headers(role.norm_headers())
            if role.norm_headers() and session_ref is None:
                continue          # credentials with no registered session: never sent
            out = await run_context.target_transport().execute(
                TypedRequest("GET", obs.url, headers=extra), capability="recrawl",
                session_ref=session_ref)
            if out.status is None:
                continue
            ep.record_principal_observation(
                role_crawl._matrix_principal_id(role), role=role.role, status=out.status,
                reachable=200 <= out.status < 300, session_ref=session_ref,
                observed_at=time.time(), source="recrawl")
    log.info("recrawl_state: %s -- %d new route(s) re-crawled as %d principal(s)",
             base_url, len(observations), len(principals))
    return state, captured


def _short_hash(*parts: str) -> str:
    return hashlib.sha1("\x00".join(parts).encode("utf-8", "ignore")).hexdigest()[:12]


def _feature_capture_key(ex) -> tuple:
    """A feature-crawl capture's dedupe key: method, path, query, and hashes of the
    request body, the credential-bearing headers and the response body's start."""
    sp = urlsplit(ex.url)
    hdrs = ex.request_headers or {}
    cred = " ".join(v for k, v in hdrs.items() if k.lower() in ("cookie", "authorization"))
    return (ex.method, sp.path, sp.query, _short_hash(ex.request_body or ""), _short_hash(cred),
            _short_hash((ex.response_body or "")[:4000]))


def _feature_fetch_fn(role, fetch_fn, run_context):
    """The fetch a role's feature crawl uses: the injected one, else the run's, bound
    to the role's session."""
    from harness import feature_workflow
    if fetch_fn is not None:
        return fetch_fn
    if run_context is not None:
        session_ref, _ = run_context.sessions.bind_headers(role.norm_headers())
        return feature_workflow.run_context_fetch_fn(run_context, session_ref)
    raise AssertionError("no fetch path")  # unreachable: refused before the loop


async def feature_crawl_captures(
    base_url: str,
    roles: list[RoleSession],
    *,
    fetch_fn=None,
    allowed_hosts: list[str] | None = None,
    submit_forms: bool = True,
    max_steps: int = 40,
    max_depth: int = 3,
    max_captured: int = 200,
    seed_paths: list[str] | None = None,
    run_context=None,
    errors=None,
    per_principal: bool = False,
) -> list:
    """Run the stateful feature-workflow crawl (feature_workflow.crawl_features) as
    each DISTINCT-feature role and union the captured exchanges.

    This reaches the surface route-guessing can't: a workflow's own requests,
    carrying the authenticated session, which the confirmation legs then consume.
    Deduped across roles by (method, url, request body, credential-bearing headers,
    response body): a public page returning identical content to several roles
    with the same session context collapses to one review candidate, but a
    response that DIFFERS per identity, or a request carrying a DISTINCT session
    (e.g. a pickle cookie only one role holds -- V26), is always kept. The fetch goes
    through `run_context` (scope, budget, pins, the safety gate); a test may inject
    `fetch_fn`. With neither, this raises: there is no raw-client fallback.

    `seed_paths` cross-seeds the crawl with routes discovered by API surface
    discovery, so the feature crawl starts from EVERY known page (not just /)
    and reaches workflow surfaces that live behind discovered routes.

    Returns a list of `HttpExchange` (model objects, ready for
    review_captured_exchanges)."""
    from harness import feature_workflow

    if fetch_fn is None and run_context is None:
        # There is no raw-client fallback. A caller with no run of its own builds
        # one (run_context.standalone_context) so the crawl keeps scope, budget and pins.
        raise ValueError("feature_crawl_captures needs a run_context (or a fetch_fn): "
                         "build one with run_context.standalone_context()")
    sweep_roles = role_crawl.crawl_roles_for(roles, per_principal) if roles else []
    seen: set[tuple] = set()
    out: list = []
    for r in sweep_roles:
        try:
            # A role's walk is one user's visit: an anonymous one keeps the cookies its
            # own pages set (a form token bound to them) for this walk only.
            with anonymous_cookie_flow(f"feature_crawl:{r.role}"):
                res = await feature_workflow.crawl_features(
                    base_url, r.role, r.norm_headers(),
                    fetch_fn=_feature_fetch_fn(r, fetch_fn, run_context),
                    allowed_hosts=allowed_hosts, submit_forms=submit_forms,
                    seed_paths=seed_paths,
                    max_steps=max_steps, max_depth=max_depth, max_captured=max_captured)
        except Exception as e:  # boundary: a role's feature crawl must not sink the build
            if errors is not None:
                errors.append({"phase": "feature_crawl", "error": f"{r.role}: {type(e).__name__}"})
            log.debug("feature_crawl_captures: role %r failed: %s", r.role, e)
            continue
        if errors is not None:
            errors.extend({"phase": "feature_crawl", "error": e} for e in res.errors)
        for ex in res.captured:
            key = _feature_capture_key(ex)
            if key in seen or len(out) >= max_captured:
                continue
            seen.add(key)
            out.append(ex)
    log.info("feature_crawl_captures: %s -- %d unique exchange(s) across %d role sweep(s), "
             "%d seed path(s)",
             base_url, len(out), len(sweep_roles), len(seed_paths or []))
    return out


async def execute_declared_workflows(workflows, run_context) -> list:
    """Production adapter for declared workflows used by investigate_engagement.

    Accepts config-shaped dictionaries or already-validated Workflow records and
    executes each through the invocation's existing RunContext.
    """
    from harness import workflow_engine
    results = []
    for declaration in workflows or []:
        workflow = (declaration if isinstance(declaration, workflow_engine.Workflow)
                    else workflow_engine.workflow_from_dict(declaration))
        results.append(await workflow_engine.execute_workflow(workflow, run_context))
    return results
