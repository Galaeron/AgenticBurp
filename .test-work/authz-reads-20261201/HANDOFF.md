# Handoff: read-only authorization checks (authz-reads-20261201)

Branch `strix-authz-reads` (worktree `.claude/worktrees/strix-authz-reads`), base `a2cdf1d`.
Everything new is off by default (`validators.authz_reads.enabled: false`). Fixture-verified
only; no live target run.

## What changed, file by file

New:
- `harness/validators/authz_reads_validator.py` (leg `authz_reads`): checks 1, 2 and 4 of the
  brief (header identity trust, hidden owner filters, expansion parameters). GET only, run
  transport only, one attempt per endpoint (and check set) per run. Probe sends that add a
  header or parameter use a one-check ephemeral session (unregistered at the end), so
  self_ownership never binds a run identity to what a probe returned.
- `harness/validators/authz_id_variants.py`: check 3 (duplicated / retyped query ids): the
  settings parser for `validators.authz_reads`, the per-endpoint send budget shared by every
  check in a run, the variant URL builder, and the cross_identity hook.
- `harness/test_authz_reads.py`: 20 caller-level tests on a 127.0.0.1 fixture (below).

Changed:
- `validators/idor_read_validator.py`: `_attempts()` yields each foreign id's plain swap, then
  (variants on, query id, plain swap refused) its variants. A variant is judged by the
  existing rules (distinct from own and absent-id controls, anonymous replay denied, ledger or
  two-principal ownership of the PLAIN url). Summary gains `(id variant: <label>; ...)`.
- `validators/cross_identity_validator.py`: net 0 lines (pinned at 1381): one import replaces
  two blank lines, one line calls `authz_id_variants.cross_identity` after a non-confirming,
  non-2xx plain replay. Verdict rule unchanged: `identity_compare.evaluate` on the variant with
  the variant's own anonymous replay, then the ledger on the plain url.
- `self_ownership.py`: `account_keys()`, `is_self_read()`, `response_account_keys()` (the same
  rule `observe` binds an account with).
- `validators/registry.py`: registers `authz_reads` when enabled; sets `authz_variants` on
  idor_read and every cross_identity it builds; `set_ownership` reaches authz_reads;
  `capability_for_check` family `authz_reads` (shape check). `orchestrator_chain_legs.py` sets
  `authz_variants` on the drive's own idor_read / cross_identity; `orchestrator_chain_coverage.py`
  binds `authz_reads` for the drive.
- Catalog: `coverage_model_checks._is_authed_self_read`; new internal row `AV-ATHN-HDR-01`
  "Identity taken from a request header" (class `header_identity_trust`, kind `authz_reads`,
  external refs WSTG-ATHN-04 and CWE-290); WSTG-ATHZ-04's procedure names the id variants.
  `coverage_model.py` re-exports the predicate; `coverage_tracker_tables._LEG_CONFIRMATIONS` and `coverage_tracker_drive._SHARED_LEG_CONFIRMATIONS`
  gain `authz_reads`; `execution_planes` gains a Python-only plane.
- Class plumbing: `categories.py` (`header_identity_trust` + synonyms), `cwe_ids.py` (CWE-290,
  A07), `confirmation_gate.py` (confirmable + provisional markers), `report_generator.py`
  (remediation), `issues.py` `ROOT_CAUSE_MECHANISMS["authz_reads"]` (still 1226 lines),
  `cvss_profiles.py` (profile + five facts), `docs/SEVERITY.md`, `config.yaml` (section, off).
- Tests: `test_wstg_catalog_ids` (75 requirements, INTERNAL_ROWS), `test_execution_planes`
  (32 Python-only), `test_chaining` (no chain rule), `test_safety_gate` (GET-only guard
  exemption), `test_catalog_validator_rows` (arms authz_reads like identity_drift),
  `test_severity_calibration` (`AuthzReadsFactTests`: the fact phrases are read from the leg's
  source and matched).

## Sends per endpoint, per check (cap: `max_sends_per_endpoint`, 24, all checks together)

| Check | Negative (held) | Worst case |
|---|---|---|
| Header identity (self read) | 1 baseline + 2 per header x 6 = 13 | 16 (a hit adds own-id, made-up-id and, for the no-credential form, an anonymous read without the header) |
| Owner filters (collection) | 1 baseline + 1 per owner parameter x 6 = 7 | 11 (+1 B's own read of the collection once, +3 controls on a B-owned addition) |
| Expansion (any own JSON read) | baseline (shared) + 5 wildcards + up to 3 `expand=<relation>` = 9 | 9 |
| Id variants, idor_read | 2 per variant (read + anonymous replay; 1 without a session) for each refused foreign id: up to 2 + 2 duplicated + 3 retyped variants | the cap (24): 3 neighbours x 4 variants x 2 |
| Id variants, cross_identity | 2 per variant (as the other identity + anonymous) per refused identity | the cap |

A self read runs header then expansion, up to 16 + 8 sends; the cap can cut expansion short
(then reported `incomplete`, never a negative). No B, or no B account id: header and owner
filters are unavailable and send nothing (the shared baseline is sent only when expansion runs).

## Deviations from the brief

1. Header list: X-User-Id, X-Forwarded-User, X-Remote-User, X-Auth-User, X-Tenant-ID,
   X-Organization. `X-Role` is left out: it names a role, not an account, so "set to B's id"
   does not apply; a role header needs a privilege oracle (a BFLA check), not this one.
2. Header trust row is an internal row `AV-ATHN-HDR-01` citing WSTG-ATHN-04 (catalog ids are
   unique and ATHN-04 / ATHZ-02 already exist). ATHN-04 over ATHZ-02 because the header
   replaces the credential (CWE-290 is an authentication bypass by spoofing), and its
   no-credential form is exactly a bypassed authentication schema; ATHZ-02 is about reaching a
   privileged function, which this check never proves. The new row drives only the header
   check (the drive hands it `header_identity_trust`); owner filters and expansion run when an
   access-control finding (idor, bola, bfla ...) reaches the leg. They have no drive row.
3. Expansion credential fields confirm as `info_disclosure` with mechanism classes
   ("excessive data exposure", "info_disclosure"), the pair the existing exposure oracle
   (`api_security_validator`) proves, CWE-200, detected by its `exposure_fields` (which covers
   `SECRET_FIELD_NAMES`-style names plus password-hash / TOTP material). Expansion has no
   anonymous control (the brief lists none): the comparison is with A's own unexpanded read.
4. Owner filters need A's own account id for the own-id control (from the same sources as
   B's); without it the check is unavailable rather than run without that control.
5. Record ownership for owner filters: the ledger (`authorization_source` on
   `<collection>/<id>`: B authorised and A not), else B's own read of the collection. For
   expansion: a nested record's email (hashed) / owner fields / relation id against the other
   run identities' account keys (self-observed or declared); the ledger's path facts are not
   consulted for nested records (no collection path is known for them).
6. B's account id is never discovered by the leg itself (it does not send B's /me): it must
   already be in self_ownership (a role crawl's read) or declared in
   `validators.authz_reads.account_ids`. This keeps "no B id, no sends".
7. In cross_identity, variants also run when the plain replay was a non-2xx INCONCLUSIVE (a 403
   that differs from the anonymous 401), not only a REJECTED one; the verdict on the variant is
   the unchanged `identity_compare` rule.
8. The second identity's own read inside idor_read's two-principal path is not counted in the
   variant budget (it was not before either).
9. A check result per call: the first confirmation wins (header, then owner filters, then
   expansion); the others are in `raw_output.checks`.

## Tests run (worktree root, `/home/user/.venv-agb/bin/python`, PLAYWRIGHT_BROWSERS_PATH set)

All from the worktree root, one unittest process per module.

- `python -m harness.suite smoke`: exit 0, 252 tests OK.
- `python -m unittest harness.test_orchestrator_precondition`: 74 OK.
- New: `harness.test_authz_reads`: 20 OK (header trust x4 incl. bypass and any-id wording,
  no-B / no-B-id unavailable with zero sends, declared id, gates send nothing, shipped default
  off; owner filters confirm / ignore+reject hold / public not confirmed / no-B-id no sends;
  idor_read duplicated-id confirm with both orders sent, correct handler holds, variants off by
  default; cross_identity array-id confirm and correct handler holds; expansion nested record
  confirms idor, password hash confirms exposure, ignoring handler holds). Every fixture asserts
  only GET was received; results and captured log lines carry no token, other-account email,
  record body or hash.
- Named modules: test_idor_read_validator 9, test_cross_identity_validator 25,
  test_cross_identity_ownership_gate 8, test_self_ownership 29, test_principals 27,
  test_wstg_catalog_ids 21, test_execution_planes 26, test_safety_gate 70, test_chaining 27,
  test_orchestrator_split_guard 16, test_cvss 4, test_severity_calibration 34,
  test_catalog_validator_rows 15, test_coverage_split 44: all OK.
- Every test module importing a changed module (202, grep of the imports, 4 processes in
  parallel): all exit 0 except test_coverage_split (the facade lacked the new predicate; fixed,
  44 OK) and test_coverage_drive_pool (1 failure under the parallel load; re-run alone: 32 OK,
  treated as timing).
- Not run: `harness.suite full` (by the brief), any live target, the Java build.

## Questions for the owner

1. Should the leg send B's own self-read itself when self_ownership has no binding for B (one
   extra GET as B), instead of reporting the checks unavailable?
2. Owner filters and expansion have no catalog row of their own (they ride access-control
   findings). Add rows (e.g. AV-ATHZ-FILTER-01, AV-ATHZ-EXPAND-01) so the drive reaches them?
3. Keep `X-Role` out, or add a role-header BFLA variant to cross_identity's admin-namespace path?
4. A header-trust hit on a self read is CVSS C:L (one other account's self record) unless the
   no-credential or any-id fact is recorded (C:H/I:H). Is that the calibration you want?
