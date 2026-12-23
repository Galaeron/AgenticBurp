# HANDOFF: guardrail visibility, legs batch G2b (injection, read and client legs)

Branch `guardrail-legs-b` (worktree `.claude/worktrees/guardrail-legs-b`), base `2d3e930`.
Brief: [BATCH-legs.md](BATCH-legs.md). API: [HANDOFF-core.md](HANDOFF-core.md).

## What changed
Each leg's own refusal now sets `ValidationResult.guardrail` (a `guardrails.Guardrail.to_dict()`).
Status, `control_outcome`, `confirmed`, `confidence`, sends and existing summary text are unchanged;
a short clause is appended to the summary only on a partial run (below). Pattern: `_skip(why,
guardrail=None)` (or `_result(..., guardrail=)`) on each leg; caught `SafetyGateBlocked` ->
`guardrails.from_authorization(e.decision)`; a refused run-transport outcome ->
`guardrails.from_outcome(outcome)`; the first guardrail met is reported.

| Leg | Refusal paths now carrying a guardrail (code) |
|---|---|
| api_security | mass-assignment write / unbounded-limit probe refused (from_authorization); exposure replay refused (from_outcome); create handed to write_integrity passes its guardrail through. Net 0 lines (1204, ARC-9 pin). |
| authz_reads | out of scope (`scope`); `validators.authz_reads.enabled` off (`check_disabled`); active off (`active_disabled`); every check off (`check_disabled`, `validators.authz_reads.header_identity`); sends the run refused (from_outcome, on the undecided/partial result) |
| browser_xss, dom_xss | leg-level out of scope (`scope`). No other own refusal (GET navigation; the driver reports gate refusals as load errors, not coded). |
| challenge_echo | out of scope; `active_submit` off (`owner_flag`, `validators.challenge_echo.active_submit`); writes off (`mutating_replay_off`); control submission refused (from_outcome); later submissions refused (partial) |
| command_injection | scope; refused sends (from_outcome / from_authorization) on the incomplete result; callbacks off (`check_disabled`, `validators.oob_callbacks_enabled`) on the in-band-only result |
| cors | scope; refused probes (new `_HELD` contextvar, `_note_held`) on the incomplete result and on a confirmed partial run |
| csrf | scope; run refusal (from_outcome); `SafetyGateBlocked` (from_authorization) |
| deserialization_oob | scope; writes off (`mutating_replay_off`); gate refusal on the incomplete result |
| file_upload | scope; writes off; upload refused; fetch-back refused; policy-lead probes refused (partial) |
| idor_read | scope; refused GETs via `SendFailures` (stored as `failures.held_guardrail`, set on the `send_failures` result; send_failures.py unchanged) |
| jndi_injection | scope; refused sends; callbacks off (`check_disabled`, `validators.oob_callbacks_enabled`) |
| nosql | write ceiling headroom (`ceiling_missing` / `ceiling_too_low` / `ceiling_reached`, required 6); refused sends; login control/probe refused |
| open_redirect | scope; gate refusal on incomplete and candidate results |
| path_traversal | scope; ceiling spent (`ceiling_reached`) and ceiling-limited partial run; run/gate refusal; a gate-`blocked` payload counted unsendable (e.g. writes off) |
| query_injection | scope; `active_disabled`; `mutating_replay_off`; ceiling headroom (required `MIN_SENDS`); inputs the transport refused (kept in `rec["_guardrail"]`, not in raw_output) |
| reset_token | scope; gate refusal on every result that follows one (skip, <2 tokens, observation, incomplete) |
| sqlmap (+ sqlmap_policy.py) | scope (scope_lock and run scope); non-GET gate refusal (from_authorization); write case ceiling spent (`sqlmap_policy.ceiling_guardrail`, capability `sqlmap_tool`); tool proxy stopped by `mutating_ceiling` (`ceiling_reached`) |
| ssrf | scope; callbacks off (`check_disabled`); refused sends (`_Unsent` list keeps the first guardrail) |
| ssti | scope; run refusal; `SafetyGateBlocked`; stored-plant ceiling (`_ceiling_held`) |
| stored_xss | scope; writes off; refused plant/render sends (`_Attempts` list; `validate` now wraps `_validate`) |
| verb_tamper | scope; gate refusal (standalone) and run refusal (in-run) on the incomplete result |
| xxe | scope; both `SafetyGateBlocked` paths; callbacks off |

Partial runs (verdict from what ran, guardrail for the held part, clause in summary): cors (confirmed +
"Not tested: N probe(s) held by a guardrail"), api_security (vulnerable/candidate + clause),
challenge_echo, nosql, open_redirect candidate, ssrf candidate, reset_token, path_traversal
(ceiling-limited), query_injection (the summary's per-input lines already name the held input),
verb_tamper (safe methods ran, writes held; tested), file_upload policy lead, authz_reads.

## Shared-file edits
None. registry.py, base.py, guardrails.py, encoding_parity.py, send_failures.py untouched.

## Static guard
`harness/test_guardrail_legs.py` (AST scan of `harness/validators/*.py`): a module reading
`allow_mutating_replay`, `mutating_ceiling_by_check`, `max_burst_size`, `active_enabled` or
`query_as_read` (attribute, subscript, `.get`), or catching `SafetyGateBlocked`, must use
`guardrails.<x>`. Exempt: registry.py, base.py. TEMPORARY `_G2A_PENDING` = exactly G2a's 18 legs +
encoding_parity.py + send_failures.py (remove after both merges; today 15 of them would fail the rule).
Negative controls: synthetic sources (each read form, a caught SafetyGateBlocked, an import without use)
are reported; prose/docstrings are not. Defect injection: restoring base `xxe_validator.py` fails both
the guard and the reads test.

## Tests run (foreground, `/home/user/.venv-agb/bin/python`, worktree root)
- New `harness/test_guardrail_legs_reads.py` (7 tests, real RunContext + 127.0.0.1 fixture counting
  requests): 19 leg cases (csrf, ssti, xxe, command_injection, reset_token, open_redirect,
  path_traversal, nosql, stored_xss, file_upload, deserialization_oob, query_injection x3,
  sqlmap, authz_reads x2, api_security) -> code + setting, zero held sends; negative control with the gate
  open; ceiling/leg-switch controls; scope (cors, idor_read, ssrf); oob off (ssrf); partial run
  (verb_tamper); ledger (row `guardrail` + handoff `untested.guardrails`). OK.
- `harness.test_guardrail_legs` (6): OK.
- 147 unittest modules, one process each (every test module that imports a changed leg, plus
  test_guardrails, test_safety_gate, test_validator_split, test_orchestrator_split_guard,
  test_orchestrator_precondition, test_coverage_split, test_run_handoff): all exit 0 after one fix
  (test_cors_transport patches `_note_probe` with a one-argument fake, so the guardrail moved to `_note_held`).
- `python -m harness.suite smoke`: exit 0, 252 tests OK.
- Not run: `harness.suite full` (per the brief), live runs, Java.

Legs covered by fixture tests only through scope/oob rather than an armed gate: cors, idor_read, ssrf,
jndi_injection (code path as command_injection), challenge_echo, browser_xss, dom_xss (no browser
fixture; scope path is a pure early return).

## Deviations
- Scope refusals made by a leg's own `allowed_hosts` check carry `scope` (not in the brief's list,
  but the same vocabulary the gate uses).
- `validators.oob_callbacks_enabled` false is reported as `check_disabled` with that setting
  (ssrf, xxe, jndi_injection, command_injection's in-band-only result). `challenge_echo.active_submit`
  off is `owner_flag` on the existing `inconclusive` result.
- Not given a guardrail (not a setting, or G1 excludes it): run budget exhausted / stage holds,
  cancellation, session/credential refusals, path_traversal payloads the scope lock cannot parse,
  verb_tamper's withheld override POSTs, sqlmap's technique-probe headroom (it falls back to the
  tool-reported lead), proof-exchange sends after a confirmation, idor_read's candidate results.

## Owner questions
1. Should `validators.oob_callbacks_enabled` get its own code (it is a policy toggle, not a leg switch)?
2. Should a leg's own out-of-scope skip count as a guardrail cell in the ledger (it now does when it reaches one)?
3. `verb_tamper.try_mutating_methods` off is not reported (it would mark every default verb_tamper
   result as held). Keep that?
