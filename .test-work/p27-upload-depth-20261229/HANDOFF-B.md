# P27 handoff B: upload_settings, upload_archive and upload_race are built, tested and registered

Branch `claude/r8-upload-practice`, from `0807181`; `claude/r7c-upload-depth` at `475ec32` is merged in. The other half (`upload_active`,
`upload_tools`, `remote_include` are open there) is in [HANDOFF.md](HANDOFF.md) on that branch. All three run on practice targets only, are off
by default and need their own entry in `mutating_ceiling_by_check`.

## Built
| check | switch | class, CWE | proof |
|---|---|---|---|
| `upload_settings` | `server_settings` | `upload_server_settings`, 434 | 3 settings files each put a new random parameter into the type of a file beside them, gone after the removal; 3 files with the same text under a harmless name did not. Each state is read 8 times, and every read agrees |
| `upload_archive` | `archive_paths` | `archive_path_traversal`, 22 | 1 + 3 entries named `../` are served one level up, where nothing was before; 3 without `../` stay in the folder. ZIP first, then TAR. A TAR's link to our own file is a lead |
| `upload_race` | `upload_race` | `upload_race`, 367 (medium at most) | 2 of 3 forbidden files are read during their upload (10 reads each), never before, nor in 8 reads after; a kept text file is served 8 of 8 times |

- `upload_settings`: needs `resettable`, whatever the address answers (decided by the orchestrating session; replaces the 404 exception of decision 2). A
  settings file that can be read is never written over.
- `upload_settings`: a parameter that shows in some reads only is a lead, and the file is removed. IIS is read 8 times after it has settled.
- `upload_archive`: each entry, and the link, is noted before its archive goes out. It is struck off when the archive was refused, when the entry was
  found (then it is cleared like an upload), or when a link is not beside its neighbour. What is left is named with the addresses that were not read, "if the application
  unpacked it"; so an application that only stores the archive gets that line too.
- `upload_race`: an accepted file that no look caught is looked for under the name the answer gives, and its removal is judged there.
- `upload_race`: the reads are spread over the time the upload before took. Its files hold two random words, no code.
- **`validators/upload_leg.py`, a commit of its own**: `Stored.mark` (a file with a fixed name is recognised by its whole name); `Stored.gone` (a check
  says itself how a removal shows); an id or name is free again after a removal that was seen; a file no DELETE reaches is read before it is
  called left. A second commit: an id or address that the captures name, or that two kept files share, is never deleted; the file is named as left. A third commit: a file whose
  search was cut short or never made is looked for before its removal is judged; one that no place served is gone only when the address
  of its DELETE answered before and no longer does. Else the result begins with `REMOVAL NOT VERIFIED` (the DELETE was accepted) or `LEFT CHANGED` (it was not), and
  nothing more is uploaded. A file whose search was cut short is named with the place the answer gives (`perhaps at`). `Uploads.room()`: the files a check may still send. `Stored.maybe`: an address the check itself expects.
- Fixtures: `testing_fixtures/upload_folder_server.py` (one shared folder; one word a flaw), clean twin group `upload_folders`.

## Requests and writes (on the fixture; without a form token)
| case | requests | writes |
|---|---|---|
| `upload_settings` confirmed / no effect | 112 / 29 | 14 / 4 |
| `upload_archive` ZIP / TAR / TAR where ZIP is unpacked safely | 82 / 100 / 102 | 16 / 18 / 20 |
| `upload_archive` unpacked safely | 38 | 6 |
| `upload_race` refused / removed after a yes / kept, no race | 83 / 104 / 52 | 5 / 8 / 6 |

Ceiling entries: 14, 16 (20 for a TAR), 8 (12 where the application keeps the first kind). Files a run (`max_files`, 12 for each check): 7, 8 to 10, 4 to 5.

## Results (Python 3.14.6, Linux)
- On the merged tree: 32 test modules, each in its own process, 4 at a time or fewer. 31 exit 0, among them every upload module, the clean twin group
  `upload_folders`, the pinned lists, the golden files, `test_safety_gate`, `test_orchestrator_precondition` and both function ratchets.
- `test_clean_twin`: exit 0, every check has its page.
- `harness.suite smoke`: 302 tests OK, exit 0. ruff, mypy (the pinned version), import rules, error policy, history refs: clean.
- Golden files against `475ec32`: routing +112, capability +651 rows (three new rows of the catalog), nothing changed or gone; `confirmed_golden` only its cell
  counts. Labels: only the twelve new phrases changed their class.
- `upload_settings` against a real Apache 2.4 on 127.0.0.1 (AllowOverride FileInfo): confirmed, nothing left. With AllowOverride None: no finding; with
  Indexes only: a lead, since the folder answers 500 until the file is removed.
- Where any text with a setting takes effect in half of the reads: 0 of 300 confirmed, and 0 of 100 on one that says IIS; no file stays.
- With 30 % and 4 % of the reads answered 503, 40 seeds each, for 17 kinds of application over the three checks: every file that stays is named with its address.
- By chance, on a server that serves any uploaded file for any other: 0 of 200 (settings), 0 of 100 (archive), 0 of 200 (race). With the control
  taken out, look-alikes are confirmed (settings, archive, race), so a test fails without it.

## Not tested
Real IIS, a real race in a real application, a real unpacking library, Windows, the full suite, a live target.

## Deviations
1. `max_files: 12` counts for each check, not for the run as the brief said (decided by the orchestrating session).
2. `upload_race` reads up to 8 times after an upload, and once before; the limit of 10 is for the reads during it.
3. The labels "archive path traversal" and "upload race condition" also reach the `path_traversal` and `race_condition` checks, by their words.
4. `test_upload_depth_drive.py` got a parameter for the practice targets; `test_upload_depth_practice.py` uses it.

## Changelog lines
- Added (off, practice targets only): `upload_settings`, a settings file for one folder among the uploads (CWE-434).
- Added (off, resettable practice targets only): `upload_archive`, an archive entry that leaves its folder (CWE-22).
- Added (off, practice targets only): `upload_race`, a forbidden upload that is served until it is removed (CWE-367).

## Next
The two upload branches are one here. Then the full suite and Windows.
