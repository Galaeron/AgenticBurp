# P27 handoff B: upload_settings, upload_archive and upload_race are built, tested and registered

Branch `claude/r8-upload-practice`, from `0807181`; `claude/r7c-upload-depth` at `67380ac` is merged in. The other half (`upload_two_kinds`,
`upload_active`, `upload_tools`, `remote_include`) is in [HANDOFF.md](HANDOFF.md) on that branch. All three run on practice targets only, are off
by default and need their own entry in `mutating_ceiling_by_check`.

## Built
| check | switch | class, CWE | proof |
|---|---|---|---|
| `upload_settings` | `server_settings` | `upload_server_settings`, 434 | 3 settings files each put a new random parameter into the type of a file beside them, gone after the removal; 3 files with the same text under a harmless name did not |
| `upload_archive` | `archive_paths` | `archive_path_traversal`, 22 | 1 + 3 entries named `../` are served one level up, where nothing was before; 3 without `../` stay in the folder. ZIP first, then TAR. A TAR's link to our own file is a lead |
| `upload_race` | `upload_race` | `upload_race`, 367 (medium at most) | 2 of 3 forbidden files are read during their upload (10 reads each), never before, nor in 8 reads after; a kept text file is served 8 of 8 times |

- `upload_settings`: a settings file that can be read is never written over. Without `resettable` the address has to answer 404 before; IIS always needs `resettable`.
- `upload_race`: the reads are spread over the time the upload before took. Its files hold two random words, no code.
- **`validators/upload_leg.py`, a commit of its own**: `Stored.mark` (a file with a fixed name is recognised by its whole name); `Stored.gone` (a check
  says itself how a removal shows); an id or name is free again after a removal that was seen; a file no DELETE reaches is read before it is
  called left.
- Fixtures: `testing_fixtures/upload_folder_server.py` (one shared folder; one word a flaw), clean twin group `upload_folders`.

## Requests and writes (on the fixture; without a form token)
| case | requests | writes |
|---|---|---|
| `upload_settings` confirmed / no effect | 49 / 15 | 14 / 4 |
| `upload_archive` ZIP / TAR / TAR where ZIP is unpacked safely | 77 / 93 / 107 | 16 / 18 / 20 |
| `upload_archive` unpacked safely | 37 | 6 |
| `upload_race` refused / removed after a yes / kept, no race | 83 / 89 / 52 | 5 / 8 / 6 |

Ceiling entries: 14, 16 (20 for a TAR), 8 (12 where the application keeps the first kind). Files a run (`max_files`, all checks together, 12): 7, 8 to 10, 4 to 5.

## Results (Python 3.14.6, Linux)
RESULTS

## Not tested
Real IIS, a real race in a real application, a real unpacking library, Windows, the full suite, a live target.

## Deviations
1. `max_files: 12` covers all checks of one run, so a run with all of them on stops early with "the run already uploaded 12 files".
2. `upload_race` reads up to 8 times after an upload, and once before; the limit of 10 is for the reads during it.
3. The labels "archive path traversal" and "upload race condition" also reach the `path_traversal` and `race_condition` checks, by their words.
4. `test_upload_depth_drive.py` got a parameter for the practice targets; `test_upload_depth_practice.py` uses it.

## Changelog lines
- Added (off, practice targets only): `upload_settings`, a settings file for one folder among the uploads (CWE-434).
- Added (off, resettable practice targets only): `upload_archive`, an archive entry that leaves its folder (CWE-22).
- Added (off, practice targets only): `upload_race`, a forbidden upload that is served until it is removed (CWE-367).

## Next
Merge with the other half (both add to the same tables; record the golden files again), then the list at the end of the assignment.
