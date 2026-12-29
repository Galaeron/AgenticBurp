# P27 handoff: UNFINISHED. Build 1 is done; of build 2 only the files exist, no check

Branch `claude/r7c-upload-depth`, from `e7480239`. A fresh session goes on here. P18b is not merged.

## Done
- **Practice targets**: `harness/practice_targets.py`, `engagement.practice_targets` (empty). An entry is `host` or `{host: ..., resettable: true}`.
  A loopback IP counts by itself; a name (also `localhost`) only when it is listed, and only with the address pin on, so a name keeps its
  first address for the run. Wrong entries stop the start (config_schema).
- **How another check uses it (P23, round 8)**: add the validator's name to `practice_targets.PRACTICE_ONLY`. `run_context_send.admit_hop` then
  asks at every send and every redirect. Before the first send ask `practice_targets.refusal(run, url)` ("" or the reason) for the skip
  text; `can_be_reset(run, url)` says whether the operator can put the target back. No setting goes past it.
- **Binary bodies**: `run_context_requests.binary_request(method, url, headers, data, ...)`. The run carried text only, so no JPEG or archive could be
  sent. Policy and evidence see the bytes read as text; `wire_content` refuses bytes that are not the text policy read. Not for
  `wait_seconds` sends or bursts.
- **Files**: `validators/upload_probe_files.py`: a product in PHP, JSP, ASPX, ASP; a settings file; ZIP, TAR and TGZ in memory (one level up at most, a
  link only to a file of the same archive, TAR only); GIF with a page in its comment; SVG with three twins; JPEG with a made-up place.
- Test: `harness/test_practice_targets.py` (real sockets): all four cases of the brief, the rule taken out on purpose, binary bodies, files.

No check exists, so nothing new is sent, and there are no requests, writes or odds to report yet.

## Results (Python 3.14.6, Linux)
- 44 modules, each in its own process, 4 at a time (config, run_context, transport, destination, today's upload check, and the list of the
  assignment except those below): 43 exit 0. `test_runtime_split_facade` failed (a name missing on the facade), was fixed, and passes (38).
- After that fix: test_practice_targets 13, test_connect_address_pin 12, test_no_orphan_test_files 20, all exit 0; `harness.suite smoke` exit 0, 302 tests.
  The other 40 modules were not run again.
- ruff, mypy, import rules, error policy, history refs, settings stub: clean. The JPEG and GIF were opened once with Pillow, outside the repository.
- Not run: full suite, clean twin, Windows, a live target.

## Exact next step
Write `validators/upload_leg.py` (shared), then the checks one by one, each with its test. Names already in PRACTICE_ONLY: `upload_active`,
`upload_settings`, `upload_archive`, `upload_tools`, `upload_race`, `remote_include`. Not (P): `upload_two_kinds`, `upload_photo`.

Proposed design (not built, not tested):
- One section `validators.upload_depth` with eight switches, `max_files: 12`, a size limit and `callback_timeout`; factory as SESSION_IDENTITY does it.
- `UploadLeg(run_visitor.IdentityLeg)`: replays the captured multipart (`FileUploadValidator._captured_multipart`, `_upload_form_from_source` for a
  fresh token) with our file; finds it by `_serving_candidates`; removes in `finally` with `cleanup=True` and `restore_ref`.
- Removal: a captured DELETE below the upload path, or below its parent when that is a file collection and the answer names our file. Never an
  id the captured upload already had, nor the same id twice (an upload that replaces one object). Else `can_be_reset`. Else it does not start.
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
- `upload_photo`: CWE-1230 (sensitive information through metadata) fits exactly; `same_place(out.body_bytes, numbers)`, read without a session.
- `remote_include`: `Collaborator.document(..., "text/plain")`, PHP only, GET only, also with `?` behind the address; the control is `Computed.plain()`.
- Then: tables, catalog rows, fixtures and docs as `git diff e7480239^1 e7480239 --stat` shows for P14; label comparison; clean twin (`Request.raw_body`
  has the bytes); off-state comparison; chance measurement; the final list of the assignment. `rfi` and `file inclusion` belong to `path_traversal`: leave them.

## Deviations
1. `localhost` must be listed, since it is a name.
2. The transport asks the practice question, not each check, so a check cannot forget it.
3. The run's transport was changed to carry bytes; the brief did not foresee it.

## Changelog lines
- Added: `engagement.practice_targets`, the machines the operator owns for practice; checks marked "practice targets only" are refused elsewhere at every send.
- Added: the run's transport carries bodies that are no text.

## Questions
1. A tunnel or port forward on 127.0.0.1 can lead to a machine that is not the operator's, and loopback counts by itself, as the brief says. Keep that?
2. Is `can_be_reset` as a condition for `upload_settings` (unless 404 before) and `upload_archive` right? It is stricter than the brief.
