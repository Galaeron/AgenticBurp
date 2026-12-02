# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-02: Strix logic batches and guardrail visibility on `ccr-66c758a5-7lmduz` (PR #37)
Base: main `c1d0db3` (#36); earlier batches: CHANGELOG.md. Plan: `.test-work/strix-logic-20261201/PLAN.md`,
one BATCH.md (brief) and HANDOFF.md per batch directory. Owner's go: "Start F1/F2 but afterwards do the others".

Merged `--no-ff`, each off by default unless noted (writes also need allow_mutating_replay + a ceiling):
- F `a2cdf1d` (on, a correction): fixation replays the old id after rotation and tries adoption (cookie, URL).
- B `711b731` authz_reads (AV-ATHN-HDR-01); A `3ec22ec` workflow_misuse (AV-BUSL-WORKFLOW-01);
  R1 `106c616` transport.burst_sync (gather default; last_byte, single_packet).
- D `62dea7f` encoding_parity; C `2828594` graphql_authz (WSTG-APIT-99; query_as_read false);
  R2+R3 `90ae8be` uniqueness_race, one_time_credential (AV-RACE-UNIQUE-01, AV-OTP-REUSE-01,
  AV-REFRESH-REUSE-01); R4 `5771319` optimistic_lock (AV-BUSL-LOCK-01, class lost_update).
- Pins now: catalog requirements 81 (test_wstg_catalog_ids), execution planes (27, 2, 37).
- Guardrail visibility (owner, 2026-12-02; `.test-work/guardrail-visibility-20261202/`): G1 `4e87e07`
  (`harness/guardrails.py`, preflight, ledger, handoff, report section on), G2a `5bfa3db`, G2b `986e02b`
  (41 legs set `ValidationResult.guardrail`; test_guardrail_legs fails a leg that reads a gate silently).
- CI fixes: `229a500` h2 -> mitmproxy in test_dev_extra; cancel-safe connect backend
  (run_context_destination._CancelSafeBackend): anyio's connect_tcp swallowed a task.cancel()
  landing while its happy-eyeballs group closed, so a cancelled run kept sending (test_idle_review
  flake). Stress before 16/300 lost, after 0/400. `91b223f` facade re-export.

Verification: smoke 252 OK after every merge; per-batch modules one process each (agents ran
299-390 modules per batch). CI full suite green on `91b223f`, `62dea7f`, `2828594`; later heads:
`gh api repos/Galaeron/AgenticBurp/commits/<sha>/check-runs`. Local venv `/home/user/.venv-agb`.

Next:
1. PR #37 (open, watched): keep CI green; owner review and merge. `7afb77a` fixed two CI flakes.
2. Owner decisions (details in each HANDOFF): `validators.graphql_authz.query_as_read` (shipped
   false, recommended false); R1 last_byte as the race default after a live run; R4 AC:H vs AC:L;
   R4 no-token write confirm on 428; R3 `read_path` on Juice Shop (whoami answers anonymous?);
   R2 mail_domains fallback; F URL ids as a SESS-04 finding; B separate rows / X-Role BFLA;
   A skipped payment I:H; D numbers as form text, client_trust default ceiling. Guardrails: owner kept
   query_as_read off and the no-run line; callbacks_disabled and verb_tamper's flag done; open: collapse
   the 46-check active_enabled group, cross_identity auto-arm vs `enabled: false` (owner: unintended).
3. Live Juice Shop run (owner's machine, :3002) of the new legs, one at a time, with the gates set
   in harness/config.local.yaml only; then decide provisional tiers.
4. Earlier open questions: boolean-blind SQLi Medium; calibrated label may rise; identity drift POSTs.

Not verified: any live run, real model, Java build locally (CI builds it).
