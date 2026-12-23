# Batch: harvest candidates as SurfaceDiscovery seeds (2026-11-29)

Brief as given to the implementing session (verbatim apart from formatting).

## Where to work (required)
Worktree `/home/user/AgenticBurp/.claude/worktrees/followup-harvest-seeds` (branch `followup-harvest-seeds`, at `6eb849b`). Run EVERY command inside it (cd into it or absolute paths) and commit only there. Never edit, stage or commit in `/home/user/AgenticBurp` itself (the orchestrator's checkout; a full suite runs there). Confirm `git -C <worktree> log -1 --format=%h` prints `6eb849b` first.

## Read first (inside the worktree)
`AGENTS.md`, `CURRENT_STATE.md`, `.test-work/js-api-harvest-20261128/HANDOFF.md` (the harvest: harness/js_api_harvest.py, engagement_builder `_harvest_crawl`, `route_feed.route_exists`), and how `harness/api_surface_discovery.py` (SurfaceDiscovery; ARC-9 split it into modules) takes seed paths / wordlists and probes them.

## The owner approved (2026-11-29)
Harvested GET candidates that fail the route-exists check (and candidates left unprobed because the probe cap was reached) are passed to `SurfaceDiscovery` as seed paths, so its existing probing, status interpretation and recursion rules decide them, instead of being dropped.

## Requirements
- Only when `driver_capture.api_harvest` is on (it stays off by default; passive-only forces it off). Seeds are same-origin, in-scope paths only; no write method is ever used to probe a seed; bounded (count cap, reuse the harvest's or discovery's bounds; document any new key in config.yaml).
- Route them through SurfaceDiscovery's normal path (scope, gate, budget, its own existence rules); do not duplicate its probing. A seed discovery confirms becomes an endpoint like any other discovery result; one it rejects stays out. Avoid re-probing a path the harvest already probed with the same request when discovery would send the identical request (dedupe, or say why it is not needed).
- Record in the crawl/engagement result how many seeds were passed and how many discovery kept.
- Caller-level test through `build_engagement` against a 127.0.0.1 fixture with real Chromium (the harvest tests show how): a harvested path that the harvest probe rejects but discovery's rules accept (choose a case that genuinely differs, e.g. a status or content-type discovery treats as existing; read discovery's rules first) ends up as an endpoint with the option on; with the option off, or for an off-origin/out-of-scope seed, nothing is seeded (negative controls). If, after reading discovery's rules, a rejected-by-harvest path can never be accepted by discovery (identical rules), stop, report that with evidence, and do not build a no-op.
- ARC-9 keeps modules under 1,200 lines; keep `harness/test_orchestrator_split_guard.py` and `harness/test_runtime_split_facade.py` passing.
- Tests: `python -m harness.suite smoke`, `python -m unittest harness.test_orchestrator_precondition`, every module touching the files you change (one unittest process per module; at least test_js_api_harvest, test_crawl_loop, test_api_surface_discovery and its split modules), your new tests. Python `/home/user/.venv-agb/bin/python`, `export PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`. Do NOT run `harness.suite full`. Logs under the session scratchpad; read summaries, grep failures.
- Rules: never read `*ANSWER_KEY*` files or a blind target's app.py (including under testing/); config.yaml defaults safe; never create/commit config.local.yaml; never `git add -A`/`.`; don't edit CURRENT_STATE.md or NOTES.md; don't push; don't switch branches; don't delete regression tests.
- Commits end with the Co-Authored-By and Claude-Session trailers.
- Save this brief as `.test-work/harvest-seeds-20261129/BATCH.md` and write `.test-work/harvest-seeds-20261129/HANDOFF.md`; commit both.

## Final report
Branch, commit SHAs, files changed, exact test commands with counts, deviations, unverified items, open questions. Be factual.
