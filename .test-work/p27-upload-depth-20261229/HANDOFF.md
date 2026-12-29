# P27 handoff: the part of this branch is finished (five of eight checks); the other three are built on `claude/r8-upload-practice`

Branch `claude/r7c-upload-depth`. Here: `upload_photo`, `upload_two_kinds`, `upload_active`, `upload_tools`, `remote_include`. The other session builds
`upload_settings`, `upload_archive`, `upload_race`.

## Decided by the orchestrating session (2026-12-29)
1. Loopback does not count by itself: every practice target stands in `engagement.practice_targets`. **Done**.
2. `upload_archive` runs on resettable targets only; `upload_settings` too, unless the address answers 404 before. Open (`UploadLeg.needs_reset`).
3. A body the run changed: `run_context_send.admit_hop` refuses the hop before the gate, so no write is counted. **Done**, with a test.

## Done
- **Section `validators.upload_depth`**: eight switches, all false, all forced off by passive-only. A switch whose check is not built yet does nothing.
- **`upload_photo`** (CWE-1230, `AV-UPLOAD-PHOTO-01`) and **`upload_two_kinds`** (CWE-434, `AV-UPLOAD-KINDS-01`): as before.
- **`upload_active`** (class `active_upload`, CWE-434, `AV-UPLOAD-ACTIVE-01`), practice only. Three files that print a sum, the same three named .txt, `out_of_step`,
  then `reads_follow`. The language comes from the captures (`validators/page_language.py`: ending of the path, X-Powered-By, session cookie).
- **`upload_tools`** (class `file_tool_fetch`, CWE-918, `AV-UPLOAD-TOOLS-01`), practice only. One SVG a side, then `closing_calls` with four a side; both kinds of control.
- **`remote_include`** (class `remote_file_inclusion`, CWE-98, `AV-REMOTE-INCLUDE-01`), practice only, PHP and a captured GET only, no write. Built on `value_probe`.
- **`UploadLeg.find`** now keeps the address of a file that is served but not as the check hoped, so the read after its removal asks that address.
- **Clean twin**: `clean_twin_uploads.py`, groups `uploads` (two pages) and `uploads_practice` (three; together they take too long for one module), each page
  safe and with its flaw. 127.0.0.1 is listed there as a practice target, not resettable.

## Requests, writes, odds
| case | requests | writes |
|---|---|---|
| upload_photo, confirmed | 30 (28 with a form token) | 4 |
| upload_photo, place removed or no visitor let in | 7 | 2 |
| upload_two_kinds, confirmed (16 closing page loads are in it) | 29 | 4 |
| upload_two_kinds, served as text or as a download type | 7 | 2 |
| upload_two_kinds, a file named .html refused | 3 | 1 |
| upload_active, confirmed | 52 | 12 |
| upload_active, served as text (more when text files come first in the order) | 11 | 2 |
| upload_active, refused | 3 | 1 |
| upload_tools, confirmed | 60 | 20 |
| upload_tools, no call / any address called | 6 / 12 | 2 / 4 |
| remote_include, confirmed (with "?" behind the address) | 18 (19) | 0 |
| remote_include, not included or shown as text | 2 | 0 |

Odds: 8 + 8 in a secret random order, once in 12,870 (`upload_photo`, `upload_two_kinds`, `upload_active`, `remote_include`); `upload_tools` 5 + 5, once in 1,024 at best.
By chance: 0 of 300 seeds each for photo, two kinds and active; `upload_tools` at most 2 of 300 for a server that calls 7 of 10 addresses (expected once in
2,450). With the comparison taken out each of them confirms (`upload_active` about once in 64: its six files have to fit first). `remote_include` was not measured with a page that answers by chance.

## Label comparison
Against `475ec32`: `remote file inclusion`, `active upload`, `executable upload`, `svg fetch`, `file tool fetch` had no class and have one now. `rfi`, `lfi`, `file inclusion`,
`file upload`, `ssrf`, `rce` and the others compared are unchanged.

## A new check: the places
`factory.UPLOAD_DEPTH` and `SPECS`; `coverage_model_catalog_uploads.UPLOAD_ROWS`; `ROWS` in `test_upload_depth_drive.py`; `LEGS` in `upload_runs.py`; flaw words in
`upload_server.py`; then every place `git grep -n "upload_two_kinds\|two_kind_upload" -- harness testing docs` shows. The requirement count in `test_wstg_catalog_ids.py` goes
up by one (now 137). Golden files: `--record` for capability and confirmed. The routing file has no recorder: write `engagement_routes()` and
`registry_routes()` without the empty routes, keys sorted, no spaces, no final newline. Compare with the version before: additions only.

## Results (Python 3.14.6, Linux, the packages of requirements.lock, Chromium)
- Every touched module in its own process, exit 0, none skipped; `test_proof_class_binding`, `test_guardrail_legs`, both function ratchets,
  `test_no_orphan_test_files`; every smoke module in its own process under one COVERAGE_RUN_ID, then the coverage gate: exit 0.
- Clean twin: `test_clean_twin`, `test_clean_twin_writes`, `test_clean_twin_uploads`, `test_clean_twin_uploads_practice`. The other twin modules were not run.
- ruff, mypy, import rules, error policy, history refs, settings stub: clean.
- Golden files against `475ec32`: routing +87, capability +651 rows (the stored positions moved by three, the decisions behind them are the same), nothing gone or
  changed; `confirmed_golden` only its cell counts.
- Not run: full suite, Windows, a live target, a real PHP or a real picture tool (the servers of the tests stand in for both).

## Next step
1. Merge with `claude/r8-upload-practice`. Both add lines at the same places; the requirement count (137 here) and `LEGS` in `upload_runs.py` have to be added up, and the
   golden files recorded again after the merge.
2. The twin needs `resettable: true` for `upload_archive` and `upload_settings`; that also lets the checks start without a captured DELETE.
3. The full suite and Windows.

## Deviations
1. `localhost` must be listed, since it is a name.
2. The transport asks the practice question, not each check, so a check cannot forget it.
3. The run's transport was changed to carry bytes; the brief did not foresee it.
4. Decision 3 asked for an "error, not sent" outcome. It is `blocked` with the text "not sent: ...": `error` counts as executed in
   `ExecutionOutcome.executed`, which would record a write that never left. A withheld value is refused the same way.
5. A file whose upload got no usable answer is named as left ("if the application kept it").

6. `upload_active` and `upload_tools` together need 16 files and one run gives 12 (`max_files`): run them in runs of their own. The manual says so.
7. `upload_tools` counts 4 writes as the least; between 4 and 19 a call is a lead. The document case (CWE-611) of the brief is not built, only SVG.
8. `upload_active` sends text files with the type text/plain; an application that judges the first bytes refuses them, and the check then says so.

## Changelog lines
- Added: `validators.upload_depth`, what an uploaded file really does; eight switches, all off.
- Added: `upload_photo`, a picture that still tells every visitor where it was taken (CWE-1230, low).
- Added: `upload_two_kinds`, a picture that is served as a page and whose script runs (CWE-434).
- Added: `upload_active`, an uploaded file the server runs (CWE-434), on practice targets only.
- Added: `upload_tools`, a picture tool that fetches an address an SVG refers to (CWE-918), on practice targets only.
- Added: `remote_include`, a PHP page taken from another address (CWE-98), on practice targets only, reads only.
- Added: `engagement.practice_targets`, the machines the operator owns for practice, loopback included; checks marked "practice targets only" are refused
  elsewhere at every send.
- Added: the run's transport carries bodies that are no text; one whose text the run changed is not sent.

## Questions
None open.
