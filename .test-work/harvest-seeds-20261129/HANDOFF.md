# Harvest candidates as discovery seeds: handoff (2026-11-29)

Branch `followup-harvest-seeds`, base `6eb849b`. Nothing pushed. Brief: [BATCH.md](BATCH.md).
Owner decision implemented: harvested GET candidates that fail `route_feed.route_exists`, and
those left unprobed at `api_harvest_max_probes`, go to `SurfaceDiscovery` as seed paths.

## The rules genuinely differ (checked before building)
- Harvest (`route_feed.route_exists`): keeps only 2xx non-HTML, or 401/403.
- Discovery (`api_surface_probe._check`): keeps any answer that is not a 404 or a framework
  not-found marker (`_is_not_found`), does not match the calibrated soft-404 signature, and is not
  its namespace's wildcard answer (`_prefix_wildcard`). So 400/405/500 non-HTML, redirects, and
  HTML that differs from the soft-404 shell are kept by discovery and rejected by the harvest.
- The test uses a 400 JSON error with no field name in it (inference has nothing to learn).

## What changed (all only when `driver_capture.api_harvest` is on; it stays off by default)
| Where | Change |
|---|---|
| `harness/js_api_harvest.py` | `HarvestResult.seed_candidates` (`rejected`: probed with a status and not kept; `unprobed`: never probed because max_probes was hit) and `seed_responses` (answer of a rejected probe that sent no query, with its session ref and headers). `HarvestConfig.max_seeds` (`api_harvest_max_seeds`, 60). `discovery_seeds(results, base_url, in_scope, max_seeds)`: rejected first, then unprobed; `{name}` -> `{id}`; same origin, under base_url's path (made relative), `in_scope(url)` true; capped. Stats gain `discovery_seed_candidates`. Write-method candidates are never seeds. Transport errors, out-of-scope probes and a refused harvest seed nothing. |
| `harness/engagement_builder.py` | `_harvest_crawl` returns the HarvestResult; `_harvest_seeds` filters through the run's scope AND the engagement's `allowed_hosts` scope and passes `harvest_seed_paths` / `harvest_responses` to `crawl_roles`. |
| `harness/role_crawl.py` | `crawl_roles(harvest_seed_paths=, harvest_responses=)`: seeds join each sweep's `seed_paths`; `RoleCrawlResult.harvest_seeds = {passed, kept, responses_reused}` (also in `to_dict()` when non-empty). With `active_discovery` off: `passed: 0`, note `active discovery off`. 1123 -> 1148 lines. |
| `harness/api_surface_discovery.py`, `api_surface_probe.py` | `SurfaceDiscovery(prior_responses=)`; `_probe` reads a prior answer once in place of the IDENTICAL GET (same URL, session ref, headers case-insensitively, redirects followed), else sends as before. A reused answer still counts against discovery's `max_probes`. `prior_responses_reused` counter. |
| `harness/config.yaml` | `driver_capture.api_harvest_max_seeds: 60` with a comment. Defaults unchanged in effect (api_harvest false). |

Seeds take discovery's normal path: its scope check, the run executor (scope, gate, budget),
calibration, soft-404 and wildcard rules, and its namespace derivation (`_derive_prefixes`), so a
seed can make discovery sweep its wordlist under a new prefix, within discovery's budget.

## Dedupe
The harvest's bare GET of a candidate is the request discovery's seed `_check` sends (same URL
with `{id}` -> 1, same session, same non-credential headers, both via the run transport,
redirects followed). Discovery reads that answer instead of re-sending it. A harvest probe that
sent a query (`?page=1`) or an inferred retry is a different request, so discovery sends its own.

## Tests
New `harness/test_harvest_discovery_seeds.py`, 12 tests:
- build_engagement + real Chromium, 127.0.0.1 fixture (lazy chunk names `/api/zq-internal/ledger`
  -> 400 JSON, `/api/zq-internal/ghost` -> SPA shell, an off-origin absolute URL on 127.0.0.2,
  a POST call site): on -> the harvest rejects the ledger (400) and `GET /api/zq-internal/ledger`
  is an endpoint; `harvest_seeds` passed 3 (ledger, ghost, `/assets`), kept `[ledger]`; the
  ghost stays out; 3 responses reused, the bare GET of the ledger is sent twice (harvest +
  access-matrix probe), not three times. Cap (`api_harvest_max_probes: 0`): unprobed ledger still
  kept, discovery sends its own GET. Controls: switch off -> no seeds, ledger never requested;
  the off-origin server gets no request; no POST is ever sent.
- Unit: `discovery_seeds` order, cap, `{name}`->`{id}`, out-of-scope refusal, base-path handling,
  only matching prior answers handed over, config default; `_prior_response` match/once/controls.
- Defect injection (each made the new module fail, then restored): `_harvest_seeds` always
  empty (2 failures, 2 errors); `_prior_response` always None (2 failures); the `in_scope`
  filter removed from `discovery_seeds` (1 failure).

Commands (worktree root, `/home/user/.venv-agb/bin/python`, `PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`):
- `python -m harness.suite smoke`: exit 0, Ran 241, OK (coverage_manifest --check ran).
- 128 modules, one `python -m unittest harness.<module>` process each: every `harness/test_*.py`
  that names api_surface_* / SurfaceDiscovery / role_crawl / engagement_builder / js_api_harvest /
  driver_capture, plus orchestrator_split_guard, runtime_split_facade, orchestrator_precondition,
  config_schema, pipeline_gate, crawl_loop. All exit 0, 2,442 tests. Among them:
  harvest_discovery_seeds 12, js_api_harvest 20, crawl_loop 61, api_surface_discovery 51,
  discovery_spa_wildcards 12, discovery_recursion_caller 9, discovery_ffuf_in_run 20,
  role_crawl 42, engagement_builder 4, config_schema 21, orchestrator_precondition 74,
  orchestrator_split_guard 16, runtime_split_facade 34, pipeline_gate 10.

## Found along the way (not changed)
- Discovery false positive: `_norm_body_hash` replaces the probed path in the body with `PATH`.
  When the SPA shell itself contains the probed string (`/static` probed, shell names
  `/static/runtime.js`), the shell no longer matches the soft-404 signature and discovery keeps
  `/static` as a route. The first fixture draft hit this (a webpack `r.p="/static/"` makes
  `/static` a harvest candidate); the fixture now uses `/assets/`. Real SPAs will hit it: the
  public path is a harvest candidate and the shell names it. Worth a fix in discovery (e.g.
  compare a segment-boundary replace, or also try the raw body hash).

## Not verified
- No live target. `harness.suite full`, Java, `testing/` and `evaluation_integrity/` not run.
- A seed discovery keeps with an Allow/OPTIONS answer naming a write method becomes a write
  operation in role_crawl's access matrix, like any discovered route (withheld unless the gate
  allows mutating replay). Discovery itself only sends GET and OPTIONS for seeds.

## Open questions
1. Should the public-path candidate (`/static`, `/assets`) be dropped from harvest candidates
   (see the false positive above)?
2. `api_harvest_max_seeds` reuses 60 (the probe cap); owner may want it tied to discovery's budget.
