# HANDOFF-O7: restores and encoding parity, client_trust ceiling, JNDI LDAP approval, Windows ACLs

Branch `owner-o7`, base `7f9a8b7`. Commits: `97228ca` (answers 28, 31, 32), `d489dd4` (50),
`a744789` (51), plus this handoff. No catalog row added: pins unchanged (requirements 83,
planes (27, 2, 39)).

## 28. A restore for sequence's captured-body path
- `harness/validators/sequence_validator.py`: `_captured_restore` and `_captured_with_restore`.
  With `validators.encoding_parity.enabled` on, a captured PUT/PATCH takes the baseline read as the
  snapshot (`body_from_read`). It needs a body faithful in the captured encoding, a sequence ceiling
  of 2 or more, and a restore body the gate preflight allows. The attack and its verify read run as
  before. If the write was refused or flipped nothing, `encoding_parity.retry_read_write` runs. Then
  the snapshot is written back in the captured encoding and verified: the settable fields equal the
  snapshot and no injected field is left privileged. This works like the read-built path: a
  shielded restore, `run_handoff.mark_restore`, and "RESTORE FAILED" as an error.
- `encoding_parity.retry_read_write` takes `captured=` (default JSON).
- Restore unavailable (switch off, ceiling below 2, POST, no body from the read, or an unfaithful
  body): today's path, with no restore and no retry.
- Tests (`harness/test_encoding_parity.py`, `SequenceCapturedRestoreTests`):
  - restore verified, retry confirms as form;
  - a strict server holds and is restored;
  - a JSON confirmation is not retried but is restored;
  - negative controls: ceiling 1, switch off and POST all give one write and no retry.

## 31. Encoding parity for forged_authorship / cross_identity_write creates
- `harness/validators/encoding_parity.py` `retry_creates` covers both kinds, with the same rules:
  at most two encodings, only after a held refusal, and the extra writes count against
  `mutating_ceiling_by_check.write_integrity`.
- `forged_authorship` needs headroom 4. `cross_identity_write` needs 3 plus one delete per reader
  principal, because its attack may land on another principal's object.
- The retry sends the plain attack only, never the pollution variants.
- Cleanup deletes through `_deleter` (the other principal first when an object landed).
- `kinds_for` accepts one authorize per tree, so a path-swapped attack is preflighted at its own URL.
- `write_integrity_validator.py` is unchanged (1,193 lines).
- Tests (`WriteIntegrityOwnershipCreateTests`, an owner/author rule enforced on JSON only):
  - both kinds confirm via form;
  - strict servers hold in every encoding;
  - switch off sends no other encoding;
  - the ceiling limits the retry to one encoding, or to none.

## 32. client_trust default retry ceiling
- `client_trust_validator.PARITY_RETRY_DEFAULT_WRITES = 2`. With the switch on and no
  `mutating_ceiling_by_check.client_trust` entry, the retry may spend 2 writes beyond what the
  captured attempt used (`retry_state`). An explicit entry wins.
- Interpretation: a total ceiling of 2 could never pay for a retry, because the captured control,
  tamper and write-back already use 3. So "2 for its retries" is read as 2 more writes.
- `CEILING_LEGS` is not changed. A client_trust row there would make `preflight` hold the whole leg
  (with switch off too), while only the retry needs the budget. The
  `test_leg_constants_match_the_table` invariant is unaffected.
- Tests (`ClientTrustDefaultCeilingTests`):
  - the default applies (confirms via form);
  - it limits the retry to one encoding ("needs 7 ... 5 in all");
  - an explicit 4 or 7 wins;
  - switch off is unchanged.

## 50. The approval names the LDAP endpoint
- `harness/collaborator.py` `Settings.approved_ldap_endpoint` (config
  `collaborator.approved_ldap_endpoint`, env `AGENTICVIBE_OOB_APPROVED_LDAP_ENDPOINT`). It must be
  `ldap://host:port`, otherwise ValueError.
- New `ldap_endpoint_url` and `approved_endpoints()` (the approval record: HTTP origin plus LDAP
  endpoint).
- `jndi_injection_validator.py`:
  - `ldap_unapproved_reason` and `ldap_scope_guardrail`;
  - an external collaborator whose `ldap://advertise_host:ldap_port` is not the approved endpoint
    sends no LDAP lookups and binds no LDAP listener;
  - the result carries a `scope` guardrail (setting `collaborator.approved_ldap_endpoint`), both when
    ldap is the only mode and when dns ran ("a configured mode did not run");
  - loopback needs no approval (as with approved_origin);
  - readiness reports the reason (no I/O).
- `harness/config.yaml` comment in the jndi block. The rule that an explicit `ldap_port` is
  required is kept.
- Tests (`harness/test_jndi_ldap_detection.py`, `LdapApprovalTests`):
  - settings and parsing;
  - an approved port sends LDAP lookups;
  - an unapproved port: dns only, no LDAP lookup, scope guardrail;
  - unset approval with ldap only: nothing sent;
  - no ldap mode: unchanged;
  - loopback.
- Existing test changed: `test_catalog_readiness_for_ldap_only_on_an_external_collaborator` now
  sets `approved_ldap_endpoint` for its "ready" case. This is the intended behaviour change.

## 51. Owner-only ACLs on Windows (recordings)
- `harness/llm_recorder.py` `restrict_windows_acl(path, directory=)`:
  `icacls <path> /inheritance:r /grant:r "<DOMAIN\user>:(OI)(CI)F"` (a file gets `:F`), list args,
  no shell, 15 s timeout.
- Best effort: a non-zero exit or an exception is logged as a WARNING and returns False. The
  recording continues.
- `_handle` applies it on Windows (`_is_windows()`) to the recordings folder and to each new file.
- Tests (`harness/test_llm_recorder_acl.py`, new):
  - argument shape;
  - failure and missing icacls are logged;
  - at caller level, a real `OllamaClient` record on the Windows branch makes icacls calls for the
    folder and the file;
  - a failure does not block the record;
  - negative control off Windows: no call, 0700 kept;
  - a real `skipUnless(os.name == "nt")` icacls check (not run here).

## Shared-file edits and deviations
- `docs/WRITE_CHECKS.md` (encoding parity section) and `harness/config.yaml` comments only (the
  switches stay off).
- `harness/test_jndi_ldap_detection.py` (one existing test updated, see 50).
- Deviations: the sequence restore runs only with the switch on. The retry injects only the
  candidates the snapshot holds, so the restore can undo them. A form-captured body is restored as
  form only when faithful. On 32, `CEILING_LEGS` is untouched (see above).

## Tests run (worktree root, `/home/user/.venv-agb/bin/python`, one process per module, foreground)
- `python -m harness.suite smoke`: exit 0, 252 tests OK.
- 69 modules, all exit 0, 1,520 tests in total:
  - every module importing a changed file;
  - the brief's list: guardrails, guardrail_legs, safety_gate, validator_split,
    orchestrator_split_guard, coverage_split, wstg_catalog_ids;
  - test_config_schema, test_engagement_stores, test_data_handling_docs, test_no_orphan_test_files;
  - the new modules (test_encoding_parity 40, test_jndi_ldap_detection 28, test_llm_recorder_acl 6,
    1 skipped off Windows).
- Not run: `harness.suite full`, any Windows host, any live target.

## Owner questions
1. Answer 32: is "2 more writes than the captured attempt used" the intended meaning, rather than
   a total ceiling of 2, which could never pay for a retry?
2. Should the sequence captured-body restore also run with encoding parity off, as a general safety
   improvement? It costs a second mutating send and needs a ceiling of 2.
