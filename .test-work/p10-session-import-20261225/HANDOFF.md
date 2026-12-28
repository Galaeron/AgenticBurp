# P10 handoff: start a run from a recorded session

Branch `claude/p10-session-import`, from `509c4c53`. All seven parts of the brief are built.

## What is there
- `harness/session_import.py`: recognises the format, checks every request (scope, origin, headers, limits), chooses 200, preview,
  session check, the command. `session_import_readers.py` (HAR, Burp), `session_import_postman.py`, `session_import_identity.py`.
- `harness/burp_sitemap.py`: no longer experimental. Now reads the DTD Burp itself writes, keeps line breaks in bodies, keeps bytes.
- `harness/server_routes_import.py`: `POST /ui/api/session-import`; reply in `api_models.py`; `api/openapi.json`. The extension
  does not read it, so there is no Java model.
- `harness/ui/start_import.js`: the file field in "Resume and seeds". `engagement_builder.py`: the 200 has a name, and a capture
  without an answer no longer replaces what the same principal was answered elsewhere.
- Docs: USER_MANUAL section 9 (one new subsection), API.md, ARCHITECTURE.md.

## Requests and writes
| Case | Requests |
|---|---|
| Import, by command or page | 0 |
| With the session check, a page named in `transport.session_probe` | 1 for each identity not already past its date |
| With the session check, no page named | 0, "not known" |
| A run without a recording | unchanged |

No writes. No new setting. Nothing of the recording is stored; what a run keeps goes with `DELETE /engagement/{host}/evidence`.

## Choices and deviations
- **A DTD is not always refused.** As far as I know, Burp's own export starts with one that only declares elements and
  attributes. Exactly that form is taken out before parsing; every other DTD or entity is refused. I had no real export to check it on.
- **All requests of an identity get its latest cookies, and the role declares the same ones.** A run knows a login by its whole
  Cookie header: a capture with one cookie more than its role was sent again as nobody (seen in the first test run).
- A request without a login is sent with no cookie, so a language or consent choice is lost.
- One identity with a cookie and a token sends both on every request. A 401 or 403 to a request that lacked one is left out.
- Reasons beyond the brief's list: other origin (a run has one), bad header, a login in the address (no role can hold it), an
  authentication made for one request (Digest, AWS and the like), a session id used before a later sign-in with the same id.
- Dropping an identity also drops the sign-in that made it: sent again, it logged that user in.
- `.js` files count as static: a run fetches the scripts itself.
- The page keeps the credentials in script memory between "Use in this run" and "Start run", never in the document. The files are
  sent twice, once for the preview and once for the run.
- `--out` writes the credentials to a file only its owner can read. The brief names the option; the manual says to delete it.
- Limits I set: 20 logins and 65,536 characters of headers a request, 262,144 characters a body, 100 million for all answers,
  4 million objects or elements a file, 10 files, one import at a time on the server.
- The page script is `start_import.js`, so `UI_FILES` and the public file list have one entry more.

## Known limits
- Whether two session values are one login is read from what the recording shows. An application that changes the user at an
  address that says nothing of it, without a password, a user name or a sign-in word, would be read as one login.
- A re-login under the same session id leaves out what came before it, also when it was the same user.
- Brotli and zstd bodies that the recording still holds compressed are left out and marked.

## Checks
Linux, Python 3.14.6, the lock file with Playwright 1.63.0 and mitmproxy 12.3.2, a clean worktree:
- `python -m harness.suite full --strict-skips` on `0f5de31`: exit 1; 689 modules, 10,754 tests, 10 skipped, 2 modules failed.
  `test_function_complexity_ratchet` (`admit_hop`, already so on `509c4c53`; fixed by `58a4ccb7`, merged since) and
  `test_server_run_e2e` (a test of this batch started a run that wrote to `harness/run-output`; it has its own folder now).
- The same on `0a78c69`, the final code: exit 1, 989 s; 689 modules, 10,754 tests, 10 skipped, 2 modules failed: `test_hidden_params`
  (`test_remembers_a_page_per_set_of_names`) and `test_clean_twin_noisy` (page `offers`). Both passed in the first run and when run
  again alone. Their pages answer at random. Repeated on the base tip `414b66bd` without this batch they fail as often: 19 of 2,248
  against 19 of 2,282 here, and 8 of 69 against 10 of 70 here. Not changed. So there is no green full run on the final code.
  Native 38 passed; evaluation 445 and 60, all passed.
- `python -m harness.suite smoke`: exit 0. `python -m unittest harness.test_orchestrator_precondition`: 74, OK.
- `ruff check .`, `mypy`, `tools/import_rules.py`, `harness.api_contract --check`, `harness.config_settings_gen --check`: no findings.
- 103 deliberate breaks, one at a time. 16 survived the first round; tests were added, and 100 are caught now. The three left change
  no result: the handler's own token check (the middleware checks first), the outer count of Postman requests past the limit (an inner
  one follows), and the length check inside a variable (one after it follows).
- Hostile files: 14 tests in 9 s, at most 273 MB of memory for the whole process.

## Not tested
Windows; recordings made by real browsers, Postman or Burp (every one here is made up); a run with a real model from a recording;
a live target.

## Proposed changelog lines
- A run can start from a recorded session: a HAR file, a Postman collection v2 or a Burp XML export, on the New run page or with
  `python -m harness.session_import`. A preview says what is taken, what is left out and why, and which logins were found, without
  showing a credential. Importing sends nothing and never widens the scope.
- The Burp XML reader accepts the DTD Burp writes, and refuses every other.
- A recorded request without an answer no longer overwrites what the same user was answered elsewhere.

## Questions for the owner
- None blocks. Should `--out` stay a plain file with credentials (owner-only rights), or should the command start the run itself?
