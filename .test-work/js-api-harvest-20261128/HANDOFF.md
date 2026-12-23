# JS API harvest: handoff (2026-11-28)

Branch `pass2-js-api-harvest`, base `688d5af` (main + pass 1, ARC-9 layout). Nothing pushed.
Brief: [BATCH.md](BATCH.md). Idea from the ARTEX fork's api-recon skill (phases 1, 1b, 5c);
no ARTEX code, text or script was used or run.

## What the code already did (corrects the brief)
- The brief says server API paths in bundles are not harvested. They partly are: the passive
  crawler (`crawler.py` + `js_endpoint_extractor.py`) fetches the bundles an HTML page names
  (`<script src>`, literal `import ... from "x.js"`) and mines them for paths and call shapes, and
  `role_crawl` probes those paths. What was missing: (1) lazy chunks a bundler runtime only
  declares (webpack chunk map, Vite deps) were never fetched; (2) the scripts the SPA crawl
  loaded were read for client routes only; (3) the input names a call site builds
  (`params`, `data`, `body` objects) were not recovered.
- During `build_engagement` no `RouteFeed` is installed yet (it is installed after the worklist,
  `orchestrator_chain_worklist.py`). So "where unverified routes go" during discovery is the
  capture path: a verified candidate becomes a capture of the crawl, like a browser XHR, and is
  bound to the crawling identity, made an endpoint with its template, and put on the worklist.
  The probe goes through the run's transport, so an installed feed would see it as well.

## What changed (off by default; `harness/config.yaml` defaults unchanged in effect)
| Item | Config key | Code |
|---|---|---|
| Harvest | `driver_capture.api_harvest: false` (+ `api_harvest_max_chunks` 40, `api_harvest_max_chunk_bytes` 10000000, `api_harvest_max_probes` 60, `api_harvest_infer_required` false); needs `enabled` + `spa_navigation` | new `harness/js_api_harvest.py` (744 lines): `chunk_urls`, `api_candidates`, `inferred_required`, `harvest`, `harvest_crawl`, `HarvestConfig`, `HarvestResult.stats()` |
| Scripts kept with their URL | (same switch) | `browser_driver_router._IdentityRouter.script_sources` (same bounds as `script_bodies`); `PlaywrightDriver.crawl_spa(api_scripts=)` sets `result.scripts`; `browser_driver.py` 1193 -> 1198 lines |
| Crawl result | (same switch) | `SpaCrawlResult.scripts` (dropped once harvested), `SpaCrawlResult.api_harvest` (stats); `engagement_builder._harvest_kwargs`, `_harvest_crawl`; `spa_views[]` gains `api_harvest` only when on |
| One "route exists" rule | none | `route_feed.route_exists` (moved out of `observe_response`, unchanged); the harvest uses it |
| Passive-only | `driver_capture.api_harvest` in `config_schema._PASSIVE_FORCE_OFF_KNOBS` | |
| Transport inventory | none | `js_api_harvest.py` registered as an executor-routed target site |

Behaviour:
- Chunks: webpack 5 `X.u=e=>...`, `X.u=function(e){return ...}`, webpack 4 `jsonpScriptSrc`. A
  small parser reads string literals, the chunk id, `{..}[id]` and `({..}[id]||id)`; it never
  evaluates JS and gives up on anything else. Public path from `X.p="..."`, else the runtime's
  folder (webpack `auto`). Vite `__vite__mapDeps` lists (resolved against the app base) and
  literal `import("./x.js")`. A fetched chunk is read for more chunks, inside the same bounds.
  `.js`/`.mjs` only. Skipped and counted: already loaded, off origin, out of scope, max_chunks,
  max_chunk_bytes, a non-2xx or HTML answer.
- Candidates: quoted and template literals starting `/` (or an absolute URL on the run origin);
  static assets, off-origin URLs, the router's declared client routes, the crawl's view and link
  paths, and routes the crawl already captured are left out. The method and names come from the
  call site: `.get/.post/...(`, `fetch(`, `.open("POST",`, `url:`, `method:`, `params:{}`,
  `new URLSearchParams({})`, `data/body/json:{}` (a GET's `data` counts as its query). Plus
  `js_endpoint_extractor.extract_call_shapes`. Call sites and API-looking segments go first.
- Probes: each GET candidate once, `{id}` -> `1`, each known query name `=1`, as the crawling
  identity (its registered session), through `run_context.target_transport().execute` with
  capability `js_api_harvest`. Kept only by `route_exists` (2xx non-HTML, or 401/403). A
  write-method call site is listed in `write_candidates` with its body names and never sent.
- Error-driven inference (done; GET query only, `api_harvest_infer_required`): on a 400/422
  non-HTML answer that names a missing field (`'q' is required`, `missing parameter q`,
  `q must not be empty`), the same GET is sent again with that name. At most two retries per
  candidate, all inside `api_harvest_max_probes`.
- Fail closed: nothing is fetched or probed without a RunContext, with
  `validators.active_enabled` off, when the start URL is out of scope (an empty scope refuses
  every URL), or when the identity has credentials but no registered session. Candidates are
  still listed from what the browser already loaded, since that sends no traffic.
- Stats (`crawl.api_harvest`, `spa_views[].api_harvest`): scripts, chunks_declared,
  chunks_fetched, chunk_bytes, chunk_skips, candidates, probed, verified, probes (path, names,
  status, kept, reason, inferred), write_candidates, refused, stopped_by.

## Tests
New `harness/test_js_api_harvest.py`: 20 tests. They cover the parsers, with controls for a map-less
expression, a call and a bare string; candidates and names, with controls for assets, off origin
and excluded paths; config defaults and force-off; and a real Chromium crawl against a 127.0.0.1
fixture:
- the lazy chunk is fetched, and `/api/hidden/list?page=1` is probed once as the identity and kept;
  control: no kept scripts, nothing fetched;
- the off-origin URL and the static asset are never requested, the HTML-shell candidate is probed
  once and not kept, and the POST is listed and never sent;
- an off-origin chunk manifest is not fetched;
- inference learns `q`; control: off, not kept;
- the count and byte bounds hold;
- active_enabled off or an empty scope sends nothing.

`build_engagement` caller test: `GET /api/hidden/list` is on the worklist with `page`, and was probed
once; control: switch off.

Defect injection: `route_exists` always true, `_refusal` returning "", and ignoring the configured
bounds each make the matching test fail.

Commands (venv `/home/user/.venv-agb/bin/python`, `PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`,
worktree root):
- `python -m unittest harness.test_js_api_harvest`: Ran 20, OK.
- `python -m harness.suite smoke`: exit 0, Ran 241, OK (coverage_manifest --check passed).
- `python -m unittest harness.test_orchestrator_precondition`: 74 OK.
- Every `harness/test_*.py` that names browser_driver, spa_navigation, engagement_builder,
  route_feed, config_schema, transport_inventory, client_routes, driver_capture or
  js_endpoint_extractor, plus test_pipeline_gate, test_empty_scope_fail_closed and
  test_orchestrator_precondition: 115 modules, one `python -m unittest harness.<module>`
  process each. All 115 exit 0, 2,292 tests, 0 skipped. Among them: crawl_loop 61,
  click_explore 25, js_api_harvest 20, spa_declared_views 13, driver_capture 8,
  engagement_builder 4, config_schema 21, transport_inventory 25, empty_scope_fail_closed 13,
  orchestrator_split_guard 16, runtime_split_facade 34, pipeline_gate 10.

## Not verified
- No live target (no Juice Shop here). Whether Juice Shop's Angular runtime yields
  `/support/logs` or `/encryptionkeys` is untested. Those are probably server routes that no bundle
  names, which this does not reach.
- Not run: `python -m harness.suite full`, Java, `testing/` and `evaluation_integrity/` modules.
- Webpack federation, SystemJS, Parcel and Rollup-without-Vite manifests are not parsed.

## Next steps / open questions
1. Owner: should harvested candidates that failed `route_exists` (404, 405, shell) go to
   `SurfaceDiscovery` seed paths, so they can derive prefixes? Today they are dropped.
2. Owner: write-method candidates are only listed. They could become unsent request templates
   (body names known) for the gated write checks.
3. Fetched chunk bodies could also feed `client_routes.mine_script` (router config in lazy chunks).
4. A live run with `api_harvest` on in `config.local.yaml`: compare the endpoint count with and
   without it.
