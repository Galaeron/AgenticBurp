# Integrate main into the ARTEX-borrow line: handoff (2026-11-28)

Branch `worktree-agent-a009ffe4d29d461cf`, base `c1d0db3` (origin/main, PR #36). Merge commit
`3522bbe` = `git merge --no-ff a43af15` (tip of `ccr-66c758a5-7lmduz`: the four batches
parallel-drive `c96cff3`, click-explore `6971cf3`, policy-refusal `1a52024`, evidence-integrity
`d36cc69`, plus batch docs). Nothing pushed. Main's changes are kept in every file; each batch's
`git diff 0fb8cd5 <tip>` was ported into the module the code lives in on main.

## Per file
| Conflicted file | Resolution |
|---|---|
| `CURRENT_STATE.md` | main's version, unchanged (`git diff c1d0db3 HEAD -- CURRENT_STATE.md` is empty). To be reconciled by the orchestrator. |
| `harness/config.yaml` | both: main's `coverage_identity_substitution: true`, then the batch's `coverage_drive_workers: 1`. `driver_capture.click_explore: false` (+3 bounds) auto-merged. Defaults are safe. |
| `harness/engagement_policy.py`, `test_engagement_policy.py` | both fields (`coverage_identity_substitution`, `coverage_drive_workers`) in the dataclass, `from_config`, the expected-fields set and the parity mirror. |
| `harness/orchestrator.py` | both attributes. |
| `harness/orchestrator_chain.py` | main's (the old 2,600-line body is gone). The batch's 4 lines (`workers` passed only above 1) are in `orchestrator_chain_coverage.py` `_engagement_stage_coverage`, where `_coverage_kwargs` is built now. |
| `harness/coverage_tracker.py` | main's facade + the batch's facade-level parts: `workers=` on `build_coverage_driven`/`build_coverage_cases_driven` (validated, forwarded only above 1, `report["drive_pool"]` only above 1), `CoverageTracker.drive_pool`, re-export of the pool names. |
| (moved) `harness/coverage_tracker_drive.py` | the pool (`_EXCLUSIVE/_SHARED_LEG_CONFIRMATIONS`, `_READ_METHODS`, `_STOP/_WAIT/_GO`, `_drive_lane`, `_drive_workers`, `_run_drive_pool`) and the pooled `drive_coverage_legs`/`drive_coverage_cases`, `_drive_leg_cell`. Per main's facade contract, `_drive_order`, `_drive_lane`, `_run_drive_pool` and `time` are read as `_ct.<name>` (the batch tests patch them on the facade). `_drive_leg_cell` records through main's `_record_leg_result`. Closures are named `claim_leg`/`claim_case`/`dispatch_case`. |
| `harness/run_context.py` | both batch race fixes apply unchanged in `TargetTransport` (it stayed in run_context.py): `sent_generation` check before session/freshness feedback, and the `seen = (generation, _refreshes)` guard in `_freshness_feedback`. Main had not changed these paths (only added `_drop_transport_controlled` before them), so nothing was dropped. |
| `harness/browser_driver.py` | main's facade + `ExecutionObservation.clicks/held_writes`, `visit(clicks=)`, `crawl_spa(clicks_per_view=, max_clicks=, click_seconds=)` and the adapter's click methods. The batch's `_IdentityRouter` changes (`click_hold`, the hold branch, refused-request listing, `_hold_click_write`) are in `browser_driver_router.py`. The click helpers (`_CLICK_STATE_JS`, `_MAX_RECIPE_CLICKS`, `_click_control`, `_quiet_off`, `_end_click`, plus `_run_recipe_clicks` = the batch's visit loop) are in a new sibling `browser_driver_clicks.py` (reads the facade as `_bd`, bound last), so `browser_driver.py` stays at 1193 lines, under the 1200 limit. |
| `harness/iterative_agent.py` | main's TOK-3 `_StepEntry` history kept; each batch refusal site frames the entry's `text` (mechanism result on main's capped excerpt, reset/build rejections, duplicates, refused sends). A refused send's summary-table row also carries the short marker. `ProbeRefusals` (full framing once per category, then the short form, counting `policy_refusal_repeats`) and `MECHANISM_STATUS` are in `policy_refusal.py`. To fit the ARC-9 ratchet (ceiling 1201, main was at it), the pure path-id/JSON-value helpers moved verbatim to new `iterative_mutation.py` (re-exported); the file is 1164 lines, so its `OVERSIZED_CEILING` entry is removed. |
| `harness/store.py` | main's facade + re-export of `read_evidence_blob`, `BLOB_RESOLVED/MISSING/HASH_MISMATCH`. The batch code is in `store_proofs.py` (reads `_store.<name>` like its neighbours; `get_evidence_blob` and `evidence_blob_resolves` both go through `read_evidence_blob`); its schema comment in `store_schema.py`. Main's `iter_evidence_blobs` (ledger verifier, verifies itself) is unchanged. |

Auto-merged with no structural move on main: `spa_navigation.py`, `client_routes.py`,
`engagement_builder.py`, `config_schema.py`, `validators/stored_xss_validator.py`, `leads.py`,
`app_map.py`, `writeups.py` and the batches' tests. `.test-work/*` from a43af15 unchanged.

## Behaviour changed or not ported
- New: main's `business_flow` and `password_change_session` legs (absent at 0fb8cd5) are in
  the exclusive lane (multi-step writes; password change and restore). `test_every_leg_has_one_lane` caught them.
- Not extended: main's R11-4 final pass (`drive_remaining`) drives sequentially (workers=1);
  the batch predates it. Under `coverage_drive_workers > 1` only the first drive is pooled.
- Nothing from any batch was dropped.

## Tests changed to the merged structure (no assertion weakened)
- `test_coverage_split`: the clock spy expects `{claim_leg, _drive_leg_cell}` and
  `{claim_case, dispatch_case, _drive_parameter_cases}` (was `drive_coverage_legs`/`_cases`);
  `_drive_order`, `_drive_lane`, `_run_drive_pool` added to the facade's must-read-through set.
- `test_runtime_split_facade`: `browser_driver_clicks` added to browser_driver's siblings.
- `test_orchestrator_split_guard`: `iterative_agent.py` removed from `OVERSIZED_CEILING` (now under 1200).
- `test_iterative_header_policy` (main's): expects the framed `HARNESS POLICY REFUSAL [rejected_proposal]` and `Harness reason: set_header`.
- `test_policy_refusal_framing.PromptGrowthTests`: main's history window folds old steps, so the
  N duplicate lines are collected across all prompts: still N lines, first full, the rest short
  and <= 220 chars, at most one full framing per prompt; overhead and 40,000 bounds unchanged.

## Verification (venv Python 3.13, `PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`, worktree root)
- `python -m harness.suite smoke`: exit 0, 241 tests OK.
- `python -m unittest harness.test_orchestrator_precondition`: 74 OK.
- Every harness test module importing an edited module, plus the batch list (332 modules, one
  `python -m unittest <module>` process each): 331 exit 0, 5,453 tests, 6 skipped; the last
  failure (`test_iterative_header_policy`) was fixed and rerun alone: 14 OK. `test_hardening`
  is pytest-native: `python -m pytest harness/test_hardening.py` 8 passed.
- Batch tests in that sweep: coverage_drive_pool 32, click_explore 25, policy_refusal_framing 15,
  leads_api 5, app_map 5, store 42, observation_store 38, writeups 16, engagement_policy 22,
  iterative_agent 43, iterative_typed_actions 14, crawl_loop 61, run_context 24,
  coverage_tracker 42, pipeline_gate 10; guards coverage_split 44, runtime_split_facade 34,
  orchestrator_split_guard 16, store_facade 23 -- all OK.
- Not run: `python -m harness.suite full`, testing/ and evaluation_integrity/ modules, Java.
