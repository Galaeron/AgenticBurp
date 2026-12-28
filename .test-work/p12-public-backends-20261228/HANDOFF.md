# P12 handoff: hosted databases and file stores asked as a visitor

Branch `claude/p12-public-backends`, from `fc07a870`. Switch: `validators.public_backends.enabled`, false.

## What is there
- `harness/public_backend_settings.py`: pure reader. Projects, public keys, table and path names from texts; `Project.admits(url)` is the
  check on every send. A secret key is kept masked only.
- `harness/validators/public_backend_known.py`: whose a row or file is, and which of its values are private.
- `harness/validators/public_backend_services.py`: request addresses and answer forms. `public_backend_validator.py`: the check, its limits,
  what it reports. `public_backend_cross.py`: a refused row as the second identity, decided by `CrossIdentityValidator` itself.
- `harness/public_backend_run.py`: called once from the legs stage. Findings go straight to the result, never into the engagement's
  endpoints, so no other check sends to those hosts. Report: `crawl_loop.public_backends`.
- Transport: `TypedRequest.answer_note`, honoured for the capability `public_backends` only and ignored for every other. Evidence says
  "body withheld" and stores the note; address, status, headers and size stay on record. No observer of the run is shown the body, an
  error text does not quote it, nothing is resent.
- Passive plumbing, only with the switch on: the crawler feeds the reader; supplied captures of another origin are
  kept aside, from hosts in scope only, at most 50 of 262,144 characters, dropped once the check has read them. The journal holds the first, never the second.
- `harness/token_text.py`: four small helpers moved out of `session_import_identity.py` and `secret_disclosure.py`, unchanged.
- Class `public_backend_exposure` (CWE-862), row `AV-BACKEND-PUBLIC-01` (WSTG-CONF-11), CVSS, write-up, manual. Requirements 89 to 90.

## Requests and writes
| Case | Requests |
|---|---|
| Off, `active_enabled` off, or project not in scope | 0, no name lookup |
| Table, confirmed | 9: one, then 4 and 4 made-up names in random order |
| Table with a rule, own row known | 2; with both identities' logins there 9, or 13 when one gets the other's row |
| Table, no own row known | 1 (Realtime Database 2, names first) |
| Known file, confirmed | 9 HEAD, and 1 listing |

No writes. At most 60 requests, 3 projects, 12 names a project, 2 known rows a table.

## Deviations
- **Shared hosts need one more entry.** Firestore, Firebase Storage, `storage.googleapis.com` and path-style S3 answer for every customer. The
  brief's "first path part is the project found" would also admit a stranger's bucket that a page names. Such a project is asked only when
  `<service>/<name>` is in `validators.public_backends.shared_projects` (`google_storage/my-bucket`); a name counts for one service. The
  shared hosts are listed once, in `SHARED_HOSTS`. A host counts as the application's own only when that very host is listed. Accepted by the
  coordinating session.
- **Supabase bucket listings are not asked for**: the call is a POST, which the gate counts as a write. A known file is asked by HEAD.
- **A shown owner is required.** "Seen in the identity's logged-in answer" also holds for a catalogue. A row counts as an identity's own when it
  is its account, an owner field names the account, it carries the identity's address, self_ownership saw it created, or `authz.owners` says so.
  A declared owner still needs one value in the row that nothing shows to be public.
- 4 and 4 repeats, not `READ_REPEATS` (8 and 8): 1 in 70 for order alone, and the row's private value must be there each time. 8 would leave
  room for three confirmations in 60 requests.
- Values never counted as private: fields made to be shown (names, titles, text, places, points), keys to other rows, times, short or
  common words, and what a visitor's or another non-admin identity's answer also holds. This loses some real findings; they stay observations.
- Look-alikes are in `testing_fixtures/public_backends.py`, not in the clean-twin app: the twin is one loopback origin and runs no check
  on other hosts. `clean_twin.py` names the reason.
- One finding a project, not one a table.
- `confirmed_golden.json` recorded again: only the count of not-applicable cells changed (446 to 454, one new row for 8 cells).

## Known limits
- The recorded-session import leaves other origins out, so a provider's own logged-in answer reaches a run only through the API's
  `seed_exchanges`. Rows the application itself returned to the identity work without that.
- The second-identity read covers Supabase and Firestore. Realtime Database takes its login in the address, which a run's session cannot carry.
- Row ids are read from `id`, `uuid`, `uid`, `_id`, `guid`; Firestore subcollections are asked at their top collection.
- A Realtime Database child without a known id is read whole (one record); its size cannot be bounded.
- A resumed run has no captures of other origins; the check then rests on what the application itself returned.
- An entry in `server.allowed_hosts` admits that host for the whole run, not for this check alone.

## Where the answer forms come from
**All from memory.** I tried once to open the documentation (supabase.com, docs.postgrest.org, firebase.google.com, docs.aws.amazon.com,
cloud.google.com, learn.microsoft.com); this environment's network refused every one, and I looked for no other way.
Least sure of: Supabase accepting HEAD on `/storage/v1/object/...`, `PGRST205` for a missing table (older versions answer `42P01`; both are a 404 here),
the status Firebase Storage gives a missing file, and Google Storage taking `list-type=2`. An unknown form reads as "unreadable", never as a row.

## Checks
Linux, Python 3.14.6, `harness/requirements.lock`, clean worktree:
- `python -m harness.suite full --strict-skips` on `41ca7a47`: exit 1; 696 modules, 10,958 tests, 10 skipped (Windows or Docker only), 1,079 s.
  Four tests failed, all because the new class had no recorded entry: two in `test_validator_capability_golden`, one in
  `test_validator_routing_golden`, one in the evaluation tier's `testing/test_class_table.py`. Fixed in `805ea5fa`: the fixtures only gain entries
  (1,953 decisions, all "disabled"; 27 routes), none changed or removed; the class is under A01. Those three modules pass there.
  **The full suite was not run again after that fix**, so there is no green full run.
- On `805ea5fa`: `python -m harness.suite smoke` exit 0; `python -m unittest harness.test_orchestrator_precondition` 74, OK; this batch's
  own modules 55 and 10, OK.
- `ruff check .`, `mypy`, `tools/import_rules.py`, `harness.config_settings_gen --check`: no findings.
- 62 deliberate breaks, one at a time: every one is caught. In earlier rounds 14 survived; 13 got a test, and one was a condition that a
  second one already covered, which I removed.

## Not tested
Any real provider; Windows; a run with a real model; a resumed run end to end (the journal round trip is tested).

## Proposed changelog lines
- `validators.public_backends` (new, off): finds the Supabase, Firebase, S3, Google and Azure projects a page talks to itself and asks, as a
  visitor without a login, for what the run's own scripts and captures name. Only a test identity's own private row or file confirms; the
  rest is an observation. GET and HEAD only; a host outside `server.allowed_hosts` gets nothing.
- A server-only key (Supabase `service_role`, a private key) in a text the browser gets is reported masked by that check and never used.
- The run transport can keep an answer from storage and from every observer (`TypedRequest.answer_note`).

## Questions for the owner
- None open. Decided by the coordinating session: the entry for shared hosts stays; the recorded-session import may keep captures of
  other in-scope origins for this check in a later batch.
