# R4: run states, the run page, the Burp plane's sends, retests — handoff (2026-12-25)

Branch `claude/r4-honest-status`, from `2ee3f959`, with `claude/tender-darwin-8xspa9` at `632ddd83` merged.

## What the code does now
1. A run is `done` only when the model reviewed every exchange; `incomplete` (new terminal status) when part
   was not reviewed, `error` when nothing was. `harness/review_outcome.py` counts exchanges, agents and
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

## Run list, 20 finished runs, 256 MB job database, before and after
One poll: about 3.0 s, event loop blocked as long; now 0.01 s, blocked at most 0.004 s. The first poll on an
old database fills in the summaries: 0.75 s in a worker thread, loop blocked at most 0.04 s.

## Changelog lines
- A run whose model review did not take place, or only partly, ends as `error` or `incomplete` with counts and the reason, not as `done`.
- The page shows a lost connection and the last answer's time, keeps what you opened across refreshes, and lists large runs without delay.
- New run accepts `host:port` and bracketed IPv6 scope entries and says why a target is refused.
- Burp: every send is checked against the target scope; the analysis timeout default is 1800 s everywhere; a header probe that is not on the request is "not tested".
- Retests and other replays of stored captures use a session's live credentials or answer "not tested", naming the field.
