# P27 handoff: UNFINISHED. Build 1 is done; of build 2 the shared leg and one check (upload_photo) stand, not registered

Branch `claude/r7c-upload-depth`, from `e7480239`. A fresh session goes on here. P18b is not merged.

## Decided by the orchestrating session (2026-12-29)
1. Loopback does not count by itself: every practice target stands in `engagement.practice_targets`. **Done** (rule, config comment, brief, test).
2. `upload_archive` runs on resettable targets only; `upload_settings` too, unless the address answers 404 before. Open (`UploadLeg.needs_reset`).
3. A body the run changed: `run_context_send.admit_hop` refuses the hop before the gate, so no write is counted. **Done**, with a test.

## Done
- **Practice targets**: `harness/practice_targets.py`. An entry is `host` or `{host: ..., resettable: true}`; a name needs the address pin. Another
  check (P23, round 8) adds its validator name to `PRACTICE_ONLY`; `run_context_send.admit_hop` then asks at every send and redirect.
  `refusal(run, url)` gives the skip text, `can_be_reset(run, url)` the way back.
- **Binary bodies**: `run_context_requests.binary_request`. Not for `wait_seconds` sends or bursts: those two still send the text.
- **Files**: `validators/upload_probe_files.py`.
- **`validators/upload_leg.py`** (shared): `UploadLeg.validate` holds every gate, then calls `examine(up)` and always clears up. `Uploads` has `put`
  (fresh form token each time, `max_files` a run, size limit), `find(stored, fits)`, `read(url, visitor=)`, `remove`, `clear`. It never deletes an id the
  captured uploads had or one given twice. A file that stays: `LEFT CHANGED: <address>` first in summary and evidence, no further upload.
- **`validators/upload_photo_validator.py`**: written and tested, class `photo_location`, CWE-1230. **Not registered**: no switch, no factory entry, no
  table row, so no run can start it yet.
- Test server and runner: `testing_fixtures/upload_server.py` (one word a flaw; add the words of the next checks there), `upload_runs.py` (`ask` over
  a socket, `in_process` for seeds; add the check to `LEGS`). `LoopbackApp` hands bytes to a handler with `takes_bytes`.

## Requests, writes, odds
| case (upload_photo) | requests | writes |
|---|---|---|
| place kept, confirmed | 30 (28 with a form token) | 4 |
| place removed, or a visitor is not let in | 7 | 2 |

Odds: 8 + 8 visitor reads in a secret random order, once in 12,870. A server that serves any uploaded file by chance: 0 of 300 seeds confirmed; with
the comparison taken out more than 10 of 20. A server that cleans the picture only on some reads can be confirmed (1 of 400 at one half): it
does show visitors the place, so that is a true finding and no test counts it.

## Results (Python 3.14.6, Linux)
- Each module in its own process, 4 at a time, all exit 0: test_practice_targets 15, test_upload_photo 11, test_connect_address_pin 12,
  test_file_upload_run_gate 7, test_file_upload_busl08 22, test_run_context 24, test_no_orphan_test_files 20, test_unsafe_agent_network_census 6,
  test_function_complexity_ratchet 3, test_function_size_ratchet 6, test_runtime_split_facade 38, test_config_settings_gen 7, test_output_checks 32,
  test_write_accounting 32, test_security_and_changelog 10, test_withheld_values 14. After the last typing changes the first two were run again, with
  test_orchestrator_precondition 74.
- `harness.suite smoke`: the first run exited 1, because the two upload test modules wrote to the harness's own database (they had no temporary
  store; test_practice_targets had that since build 1). Both now use `module_temp_store()` (a new test module needs it too) and pass again. Second
  run: 302 tests OK, no real file touched; its own exit code was not recorded, the coverage manifest check on that run's evidence exits 0.
- ruff, mypy (the pinned 2.4.1), import rules, error policy, history refs: clean.
- Not run: full suite, clean twin, the pinned lists and golden files, the coverage tests of the assignment, Windows, a browser, a live target.

## Exact next step
1. Register `upload_photo`, and with it the section all eight share: `validators.upload_depth` in config.yaml (eight switches, all false; `max_files: 12`,
   `max_bytes: 65536`, `callback_timeout: 5.0`), config_schema (`_PASSIVE_FORCE_OFF_KNOBS`), config_settings_gen, factory (a table like `SESSION_IDENTITY`,
   settings from `upload_leg.UploadSettings.of`), then the tables. The places: `git grep -n export_formula -- harness testing docs`. Leg numbers for
   `guardrails.CEILING_LEGS`: upload_photo 4. Compare all labels before and after. Then the off-state test (same requests as before).
2. The other seven in this order: `upload_two_kinds`, `upload_active`, `upload_settings`, `upload_tools`, `remote_include`, `upload_archive`, `upload_race`; each with
   its test, committed and pushed when finished. Not (P): `upload_two_kinds`, `upload_photo`; the others stand in `PRACTICE_ONLY`.

Design of the open ones (not built, not tested):
- `upload_active`: 3 + 3 files in `out_of_step` order, then `reads_follow` (8 a side). Only `word product word` counts. 12 writes with deletes.
- `upload_settings`: the random `probe=` parameter of the type is the proof, new each round. Apache answers 403 for any `.htaccess`, there or not, so
  unless the address answers 404 before, require `can_be_reset`: overwriting a real one cannot be undone by a delete. 14 writes.
- `upload_archive`: a delete does not reach a file one level up, so require `can_be_reset`. First a harmless archive to learn the folder. Not
  tested when that folder is the root.
- `upload_two_kinds`: `gif_page` as `.html`, the same bytes as `.gif` for the control; `default_driver().visit`, console text equal to `result`, same origin.
- `upload_tools`: 1 + 1 first, then `closing_calls` with 4 a side: 10 files, 1 in 1,024 for a server that fetches by chance; 20 writes with deletes.
  With less room a lead.
- `upload_race`: learn the folder with a kept file (it must be served 8 of 8 times), then 3 refused files, 10 reads each during the upload, then 8 reads
  that find it gone. Caught twice confirms, once is a lead. CWE-367.
- `remote_include`: `Collaborator.document(..., "text/plain")`, PHP only, GET only, also with `?` behind the address; the control is `Computed.plain()`.
- Then: tables, catalog rows, fixtures and docs as `git diff e7480239^1 e7480239 --stat` shows for P14; label comparison; clean twin (`Request.raw_body`
  has the bytes); off-state comparison; chance measurement; the final list of the assignment. `rfi` and `file inclusion` belong to `path_traversal`: leave them.
- Merge `origin/claude/tender-darwin-8xspa9` once when all checks are finished (requirement count there 131), then record the golden files.

## Deviations
1. `localhost` must be listed, since it is a name.
2. The transport asks the practice question, not each check, so a check cannot forget it.
3. The run's transport was changed to carry bytes; the brief did not foresee it.
4. Decision 3 asked for an "error, not sent" outcome. It is `blocked` with the text "not sent: ...": `error` counts as executed in
   `ExecutionOutcome.executed`, which would record a write that never left. A withheld value is refused the same way.
5. A file whose upload got no usable answer is named as left ("if the application kept it").

## Changelog lines
- Added: `engagement.practice_targets`, the machines the operator owns for practice, loopback included; checks marked "practice targets only" are refused
  elsewhere at every send.
- Added: the run's transport carries bodies that are no text; one whose text the run changed is not sent.

## Questions
None open.
