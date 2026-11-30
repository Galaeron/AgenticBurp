# Handoff: model-call recordings follow the bound engagement (2026-11-30)

Branch `fu-recordings-location`, base `a859668`. Brief: [BATCH.md](BATCH.md). Answers open
question 1 of `.test-work/llm-recorder-20261128/HANDOFF.md`.

## Where recordings live now
- Engagement bound (`HARNESS_ENGAGEMENT_ID` at store import, or `store.select_engagement_store`):
  `harness/engagements/<key>/llm-recordings/<run_id>.jsonl`, inside the OPS-5 store directory
  (`store.engagement_store_dir(id)`, beside `engagement.json` / `harness_state.db`).
- No engagement: unchanged, `ollama.record.directory` (default `harness/llm-recordings/`).
- An explicit `ollama.record.directory` does NOT override a bound engagement. Reason: a file
  outside the engagement directory would survive close-engagement, so one engagement's
  captured target content would outlive its export/removal, the opposite of OPS-5's
  per-engagement data handling. The explicit directory is used only with no engagement.
  Documented in the llm_recorder module docstring, config.yaml comment and USER_MANUAL 5.
- Permissions: `llm-recordings/` 0700 (explicit chmod), files 0600; only that subfolder is
  ever created. The recorder never creates the engagement directory itself: if it is gone
  when the writer runs (closed meanwhile), the record is dropped and counted
  (`counts["dropped_engagement_gone"]`), not written elsewhere.

## How it is resolved (llm_recorder.py)
- Call path (`Recorder._snapshot`): `current_engagement_dir()` reads `harness.store` from
  `sys.modules` (`active_engagement()` + `engagement_store_dir()`; path arithmetic, no disk,
  never raises). If the store is not loaded but `HARNESS_ENGAGEMENT_ID` is set, the snapshot
  carries the id and the writer thread imports `harness.store` (which selects that engagement,
  as any store use would) and derives the directory. The call path never imports the store.
- Run budgets, sequence numbers and open handles are now keyed by the absolute file path, not
  the run id, so the same run id in two engagements (or engagement vs default) are separate files.
- `Recorder.release_directory()` / `release_engagement_directory()` flush, close and forget files
  under a directory; `store.close_engagement` calls it (via `sys.modules`, only if the recorder
  is loaded) before the store is moved aside.

## Close / export / wipe (data_maintenance.py, store_maintenance.py)
- `_store_entries` accepts one real `llm-recordings/` folder; `_recording_entries` allows only
  regular non-symlink `*.jsonl` files in it, anything else fails closed (nothing exported or
  moved), as the existing stray-file rule does.
- Export: each recording is streamed byte for byte (`_copy_private`, 0600 temp + fsync + link,
  folder 0700) to `<export>/engagement_store/llm-recordings/<run>.jsonl` and listed in the
  receipt and `export_manifest.json` with `sha256` and `bytes`. No re-redaction: they were
  redacted when written (boundary sanitiser + `security.sanitize_data`).
- Removal: after the export, the files and the folder are deleted with the rest of the
  set-aside store; a file that cannot be removed is reported in `removal_incomplete`.
- `list_engagement_stores().last_write` now also counts recording mtimes (retention TTL).
- The host-keyed evidence wipe (`store.wipe_engagement(host)`, `DELETE /engagement/{host}/evidence`)
  is row-based and does not touch recordings (they are per run, not per host); documented.
  `wipe-context` (rows only) likewise. Close-engagement is the path that removes them.

## Tests
`harness/test_llm_recorder_engagement.py` (13 tests, real OllamaClient with fake /api/chat,
real select/close against a temp legacy store): bound -> engagement file, not the configured
directory, 0700/0600 (neg. control: engagement lookup patched off -> default dir); no
engagement -> configured dir, no engagements/ root; switching engagements switches files;
recording off -> nothing in engagement or default (neg. control: on writes); env var before
store load (neg. control: once loaded the store is authority); close exports byte-identical
copy with digest in receipt + manifest, 0700/0600, and removes the source (neg. control: B's
and the default dir's recordings survive A's close); close releases this process's open
handle; stray file in llm-recordings fails closed (neg. control: removed -> close succeeds);
`_store_entries` accepts only that folder; closed engagement -> dropped, not re-created;
unwritable folder -> call ok, write_errors (neg. control: working folder writes).
`test_no_orphan_test_files`: `harness.test_llm_recorder` added to CASE_BASE_MODULES (the new
module subclasses its `_RecorderCase`).

## Verification (worktree, `/home/user/.venv-agb/bin/python`, PYTHONPATH=worktree, one process each)
- `python -m harness.suite smoke`: exit 0, 241 tests OK, coverage check exit 0.
- unittest: test_orchestrator_precondition 74, test_llm_recorder 21,
  test_llm_recorder_engagement 13, test_engagement_stores 20, test_wipe_endpoint 7,
  test_data_handling_docs 13, test_config_schema 21, test_orchestrator_split_guard 16,
  test_pipeline_gate 10, test_no_orphan_test_files 12, test_evidence_ledger_chain 42,
  test_observation_store 38, test_store_facade 23, test_security_and_changelog 10,
  test_first_run_docs 15. All OK.
- Not run: `harness.suite full`; no live run, no Ollama, no Windows.

## Limits / open questions
1. `_EXPORT_FORMAT` stays `sqlite-snapshot-v1` although an export can now hold JSONL files;
   bump it (and any reader) if consumers key on it?
2. The env-var-before-store-load path is unit-tested on the helper only (a real subprocess would
   select a store under the repo's real harness/ directory).
3. Records still queued in ANOTHER process when it is closed cannot exist (close refuses a store
   another process holds), but records queued in this process for an engagement that was
   switched away from are flushed by `release_directory` (2 s) before close; later stragglers
   are dropped (`dropped_engagement_gone`).
4. Windows: chmod is skipped as elsewhere; ACLs on recordings are not set (unchanged from before).
