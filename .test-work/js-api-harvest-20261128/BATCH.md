# Batch: harvest server API paths and parameters from JavaScript bundles (2026-11-28)

## Problem
The SPA crawl keeps same-origin script bodies (`harness/browser_driver.py:486-495`,
`_IdentityRouter.script_bodies`) but only reads client routes and query names from them
(`client_routes.declared_views`, `read_names_of`). Server API paths written in the bundles are
not harvested, and lazy chunks the visited views never loaded are never fetched. `route_feed`
takes routes only from live responses and browser XHRs. The 2026-11-16 crawl check did not reach
`/support/logs` or `/encryptionkeys` (CURRENT_STATE).

## Idea (from the ARTEX fork's api-recon skill, not its scripts or text)
Phase 1: read the bundler's chunk manifest (webpack/Vite) and fetch every lazy chunk, then extract
API paths. Phase 1b: recover parameter names from the call site around a path (axios/fetch
`params`/`data`/`body` objects, zod/yup schemas, form field names). Phase 5c: send incomplete
requests and read validation errors (`field 'x' is required`) to learn required fields.

## Requirements
1. Opt-in (off by default): from the crawl's same-origin scripts, find the chunk names a bundler
   runtime declares and fetch the ones not yet loaded, through the run's transport/gate and
   budget, bounded in count and bytes, same origin only.
2. Extract server API path candidates from all script bodies (string literals and template
   literals that look like same-origin API paths; method when the call site shows it), with the
   parameter names the call site builds. Exclude client routes, static assets and off-origin URLs.
3. Candidates are unverified. Feed them where discovered-but-unverified routes go today (study
   `route_feed` and the recrawl path), so they are probed under the same scope, gate, budget and
   "route exists" rule (2xx non-HTML or 401/403). Never send a write method to probe a candidate.
4. Optional, only if it fits: error-driven required-field inference for GET query parameters
   only (writes stay with the gated write checks). Otherwise list it in HANDOFF.
5. Record what was harvested (counts, chunks fetched, candidates, verified) in the crawl result.
6. Add the option to `config_schema._PASSIVE_FORCE_OFF_KNOBS` (it sends traffic).

## Tests (real Chromium against a 127.0.0.1 fixture SPA, each with a negative control)
- A lazy chunk the start view never loads names `/api/hidden/list?page=`; with the option on it
  is fetched, the path becomes an endpoint (with `page`), and the route is probed once; off: not.
- A bundle string for an off-origin API and a static asset are never fetched or probed.
- A candidate that answers with the SPA's HTML shell is not kept.
- A chunk manifest pointing at many chunks stops at the count/byte bound.
- Through `build_engagement` (caller level): the harvested endpoint reaches the worklist.

## Update: base is now main + pass 1 (`cac35a3`), 2026-11-28
- `browser_driver` is split: `browser_driver.py` (facade, crawl_spa; `script_bodies` set at
  `:817`, read at `:903`), `browser_driver_router.py` (`_IdentityRouter`), `browser_driver_clicks.py`
  (click exploration), `browser_driver_uploads.py`. ARC-9 keeps modules under 1200 lines: put new
  harvesting code in its own module.
- main's a1: every route that sends target traffic needs `validators.active_enabled`; standalone
  probes fail closed on an empty scope. Respect both for chunk fetches and candidate probes.
- Read `.test-work/integrate-main-20261128/HANDOFF.md`. Line numbers above are pre-split; grep.
