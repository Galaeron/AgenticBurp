# P27 handoff: UNFINISHED. The shared section, upload_photo and upload_two_kinds are done and registered; three checks of this part are open

Branch `claude/r7c-upload-depth`, holds `claude/tender-darwin-8xspa9` at `df942c8a`. Two parts: this one builds `upload_active`, `upload_tools`,
`remote_include`; another session builds `upload_settings`, `upload_archive`, `upload_race` on `claude/r8-upload-practice`.

## Decided by the orchestrating session (2026-12-29)
1. Loopback does not count by itself: every practice target stands in `engagement.practice_targets`. **Done** (rule, config comment, brief, test).
2. `upload_archive` runs on resettable targets only; `upload_settings` too, unless the address answers 404 before. Open (`UploadLeg.needs_reset`).
3. A body the run changed: `run_context_send.admit_hop` refuses the hop before the gate, so no write is counted. **Done**, with a test.

## Done
- **Section `validators.upload_depth`**: eight switches, all false, all forced off by passive-only (`config_schema`). Switch names: `photo_location`, `two_kinds`,
  `active_content`, `server_settings`, `file_tools`, `remote_include`, `archive_paths`, `upload_race`. Numbers: `max_files`, `max_bytes`, `callback_timeout`.
  A switch whose check is not built yet does nothing.
- **`upload_photo`**: registered. Class `photo_location`, CWE-1230, row `AV-UPLOAD-PHOTO-01`.
- **`upload_two_kinds`**: `validators/upload_two_kinds_validator.py`. Class `two_kind_upload`, CWE-434, row `AV-UPLOAD-KINDS-01`. The same GIF bytes named .html and .gif;
  the browser's console line and origin decide. A server that calls every file a page (the .gif runs too) is a lead, not a finding.
- **Shared parts from before**: `practice_targets.py`, `upload_leg.py`, `upload_probe_files.py`, binary bodies in the transport.
- **Tests**: `test_upload_photo`, `test_upload_two_kinds` (Chromium, with a stand-in for the odds), `test_upload_depth_drive` (through the coverage drive: each flaw, a
  sound application, the off state against a run with the checks taken out of the factory; the switches; the least writes).

## Requests, writes, odds
| case | requests | writes |
|---|---|---|
| upload_photo, confirmed | 30 (28 with a form token) | 4 |
| upload_photo, place removed or no visitor let in | 7 | 2 |
| upload_two_kinds, confirmed (16 closing page loads are in it) | 29 | 4 |
| upload_two_kinds, served as text or as a download type | 7 | 2 |
| upload_two_kinds, a file named .html refused | 3 | 1 |

Odds, both: 8 + 8 in a secret random order, once in 12,870. By chance: 0 of 300 seeds each; with the comparison taken out more than 10 of 20.

## A new check: the places
`factory.UPLOAD_DEPTH` and `SPECS`; `coverage_model_catalog_uploads.UPLOAD_ROWS`; `ROWS` in `test_upload_depth_drive.py`; `LEGS` in `upload_runs.py`; flaw words in
`upload_server.py`; then every place `git grep -n "upload_two_kinds\|two_kind_upload" -- harness testing docs` shows. The requirement count in `test_wstg_catalog_ids.py` goes
up by one (now 134). Golden files: `--record` for capability and confirmed. The routing file has no recorder: write `engagement_routes()` and
`registry_routes()` without the empty routes, keys sorted, no spaces, no final newline. Compare with the version before: additions only.

## Results (Python 3.14.6, Linux, the packages of requirements.lock, Chromium)
- After the merge of `df942c8a`: 60 module runs, each in its own process, 838 tests, all exit 0, none skipped. Among them the touched modules,
  `test_proof_class_binding`, `test_guardrail_legs`, both function ratchets, import rules and every smoke module.
- `harness.suite smoke` in one piece on the merged tree: 302 tests OK, exit 0, the coverage gate included.
- ruff, mypy (the pinned version), the settings stub: clean.
- Golden files against `df942c8a`: routing +48, capability +3,906, nothing changed or gone; `confirmed_golden` only its cell counts.
- Not run: full suite, clean twin, Windows, a live target.

## Exact next step
1. `upload_active`, then `upload_tools`, then `remote_include`; each with its test, registered, committed and pushed when finished. All three are in `PRACTICE_ONLY`.
2. Clean twin: a group `uploads` with a page for each check (`Request.raw_body` has the bytes). `clean_twin_run.py` already turns every switch of the section on;
   **no clean-twin page exists yet for `upload_photo` and `upload_two_kinds`**. Practice targets have to be listed there for the practice checks.
3. The label comparison and the chance measurement for the three; the final list of the assignment.

Design of the open ones (not built, not tested):
- `upload_active`: 3 + 3 files in `out_of_step` order, then `reads_follow` (8 a side). Only `word product word` counts. 12 writes with deletes.
- `upload_settings`: the random `probe=` parameter of the type is the proof, new each round. Apache answers 403 for any `.htaccess`, there or not, so
  unless the address answers 404 before, require `can_be_reset`: overwriting a real one cannot be undone by a delete. 14 writes.
- `upload_archive`: a delete does not reach a file one level up, so require `can_be_reset`. First a harmless archive to learn the folder. Not
  tested when that folder is the root.
- `upload_tools`: 1 + 1 first, then `closing_calls` with 4 a side: 10 files, 1 in 1,024 for a server that fetches by chance; 20 writes with deletes.
  With less room a lead.
- `upload_race`: learn the folder with a kept file (it must be served 8 of 8 times), then 3 refused files, 10 reads each during the upload, then 8 reads
  that find it gone. Caught twice confirms, once is a lead. CWE-367.
- `remote_include`: `Collaborator.document(..., "text/plain")`, PHP only, GET only, also with `?` behind the address; the control is `Computed.plain()`.
- `rfi` and `file inclusion` belong to `path_traversal`: leave them.

## Deviations
1. `localhost` must be listed, since it is a name.
2. The transport asks the practice question, not each check, so a check cannot forget it.
3. The run's transport was changed to carry bytes; the brief did not foresee it.
4. Decision 3 asked for an "error, not sent" outcome. It is `blocked` with the text "not sent: ...": `error` counts as executed in
   `ExecutionOutcome.executed`, which would record a write that never left. A withheld value is refused the same way.
5. A file whose upload got no usable answer is named as left ("if the application kept it").

## Changelog lines
- Added: `validators.upload_depth`, what an uploaded file really does; eight switches, all off.
- Added: `upload_photo`, a picture that still tells every visitor where it was taken (CWE-1230, low).
- Added: `upload_two_kinds`, a picture that is served as a page and whose script runs (CWE-434).
- Added: `engagement.practice_targets`, the machines the operator owns for practice, loopback included; checks marked "practice targets only" are refused
  elsewhere at every send.
- Added: the run's transport carries bodies that are no text; one whose text the run changed is not sent.

## Questions
None open.
