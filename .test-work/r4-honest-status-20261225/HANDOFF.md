# R4: run states, the run page, the Burp plane's sends, retests — handoff (2026-12-25)

Branch `claude/r4-honest-status`, from `2ee3f959`, with `claude/tender-darwin-8xspa9` at `7f339eae` merged.

## What the code does now
1. A run is `done` only when the model reviewed every exchange, or when only a limit the operator set stopped the
   review: the block is then `limited`, drawn amber, with "reviewed N of M: the limit <setting> was reached" and
   the machine-readable `limits`. `incomplete` (new terminal status) when part was not reviewed for any other
   reason or nothing was before a limit, `error` when the review failed for every exchange. `harness/review_outcome.py` counts exchanges, agents and
   probes and keeps the reason and first error. The job, run list, manifest, handoff, `/report`, SARIF, page
   and Burp panels read that one block. A capture whose review failed is not journaled.
2. The page shows a lost connection and the time of the last answer; running runs then read "was running
   at". After a restart the list shows the stored state and whether a run can be resumed. A job belongs to
   a process only while that very process lives (a reused pid does not count).
3. The run list reads `job_summaries` only. The job database (`harness_jobs.db`) has numbered migrations of
   its own (1 baseline, 2 job-summaries); the main store's numbers are not used. Old rows are filled in by
   the first list that needs them. An older build must not be started on the migrated job database.
4. New run accepts `host:port` and IPv6 entries; the server alone decides scope and its refusal says what
   differs (`scope_lock.refusal_reason`, which words the decision of `host_in_scope`).
5. `harness/ui/refresh.js` changes only what differs in the page; views are drawn from saved state.
6. `ValidationExecutor.send()` asks Burp's scope at every send. Redirects are returned, never followed.
7. `HarnessClient.DEFAULT_ANALYSIS_TIMEOUT_SECONDS` (1800) is the one default; the panel shows it.
8. Header probes are added or replaced and checked on the request; otherwise the result is "not tested".
9. `harness/withheld_values.py`: a field withheld from a capture takes the sending session's live value or the
   request is not sent and the field is named. Applied by the transport, bursts, raw sends, sockets, the
   browser and sqlmap. `issue_retest` runs as the issue's principal, or with `--session-headers FILE`.
   Its work is linear in the text, and a body nested deeper than the parser goes is refused by name.
10. `harness/retest_session.py`: before a retest of an issue that needed a session, one request checks that the
   session still works; `session_check` and `session_check_requests` are in the output. "fixed" needs a session
   that is known to work: `transport.session_probe.path`, or the recorded read served again.
11. The end of an investigation (accounting, handoff, manifest, job row) runs in a thread of its own and cannot be
   interrupted; the job reads as ended only after it is stored. Polling a finished job redacts and checks its
   result in a worker.

## Run list, 20 finished runs, 256 MB job database, before and after
One poll: about 3.0 s, event loop blocked as long; now 0.01 s, blocked at most 0.004 s. The first poll on an
old database fills in the summaries: 0.75 s in a worker thread, loop blocked at most 0.04 s.

## End of a run with a 6 MB result, before and after
Longest event-loop block: 6.8 s while the run ended and 2.3 s per poll of the finished job; now 0.02-0.05 s and 0.02 s.

## Changelog lines
- A run whose review only a configured limit stopped ends `done`, in amber, and names the setting.
- A retest checks its session first and never calls an issue fixed on a session that ended.
- The server keeps answering while a run with a large result ends and while that result is polled.
- A run whose model review did not take place, or only partly, ends as `error` or `incomplete` with counts and the reason, not as `done`.
- The page shows a lost connection and the last answer's time, keeps what you opened across refreshes, and lists large runs without delay.
- New run accepts `host:port` and bracketed IPv6 scope entries and says why a target is refused.
- Burp: every send is checked against the target scope; the analysis timeout default is 1800 s everywhere; a header probe that is not on the request is "not tested".
- Retests and other replays of stored captures use a session's live credentials or answer "not tested", naming the field.

## Verification (Linux, Python 3.14.6, harness/requirements.lock, Playwright 1.63.0)
- `python -m harness.suite full` in a clean worktree at `8e66a8e1`: exit 0. Unit 675 modules, 10,457 tests, 10 skipped, none
  failed; native 38 passed; evaluation 453 (18 skipped) and 60. The coverage gate passes inside it.
- ruff, mypy (546 files), import rules and the settings stub: clean.
- Java: 307 tests pass, compiled with javac `--release 17` and run on JDK 21 with the JUnit console. Gradle could not
  download its dependencies here: `gradle test shadowJar` is unverified, and the jar was not loaded in Burp.
- 40 deliberate breaks, one per new condition: a test fails for each.
- The page was looked at in Chromium at 1280 and 400 px, light and dark.
- After that suite, for items 10, 11 and `limited`: the touched test modules, one process each; ruff, mypy (548 files), import
  rules; Java 308 tests; 51 more deliberate breaks, each caught. The full suite on the final commit: result in the message to the verifier.
- Not run: Windows, a live target, a real model, IPv6 on the wire (this machine has none).

## Existing tests changed
- `test_masked_values`: a sanitised capture goes out with the live value or not at all (it was sent as stored).
- `test_store_persistence`: the done path's reads are now in `_add_accounting`, awaited in a thread; the test names that.
- `test_server_create_app`: the two new page scripts in the route table.
- `ApiContractDriftTest`: the new `AnalysisReview` schema. `FakeMontoya`: `withUpdatedHeader` no longer adds a header.

## For the next reader
- A retest or replay gets a value only under the field's own name; a double-submit token whose cookie has another
  name answers "could not test".
