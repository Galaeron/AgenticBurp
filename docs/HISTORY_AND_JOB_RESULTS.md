# History and investigation result contracts

An omitted or empty `engagement_id` on `/analyze` selects the site's shared
history. The response returns `engagement_id: ""`; it does not allocate a new
partition. Separate calls and server restarts retain this history. A nonempty
name selects an isolated partition. Captured-principal filtering still applies
inside each partition.

Read `/report?url=...` or `/report/sarif?url=...` for shared history. Add the
returned `engagement_id` for a named partition. These reports are cumulative
views, not immutable snapshots of one analysis. A run ID identifies execution;
it does not change the history partition. Default report/engagement metadata
uses `shared-site-history`; named metadata uses `explicit-engagement`.
Existing bearer and browser-origin protections apply to report reads.

`POST /analyze/jobs` takes the `/analyze` body and returns a `job_id` at once.
`GET /analyze/jobs/{job_id}` gives `status` (`running`, `cancelling`, `done`, `error`,
`cancelled`) and, once done, the `/analyze` reply as `result`; an `error` carries the
HTTP status `/analyze` would have answered with as `error_status`. Cancelling keeps the
findings the analysis had already stored and returns no partial result. These jobs live
in the server process only: 15 minutes after they finish, at most the 50 newest, and none
survives a restart (404; the findings do). At most 16 run at once; the next is refused
with 503. The evidence wipe removes a host's finished ones (`analysis_jobs`).

An analysis carries `review`: `status` is `complete`, `incomplete` (some agents failed) or
`failed` (no agent answered, or none was allowed to run), with the counts and the reason.
When a setting of yours alone kept it from being complete, `limit` names that setting.
An investigation's result carries `model_review` with the same three states over its
exchanges and agent probes, and a fourth, `limited`: only limits you set left something
unreviewed, and `limits` lists each `{setting, reason, exchanges}`. A finished investigation
is `done` when that review is complete or `limited`; `incomplete` when part of it did not
take place for another reason, or a limit came before anything was reviewed; and `error`
when the review failed for every exchange (its
result is kept: the deterministic checks ran). The run list, the manifest, the handoff,
`/report` (an opening note about the newest run) and the SARIF export
(`runs[0].properties.newest_run`) say the same.

Lists of investigations read a stored summary of each job, never a result, so they do not
check whether a stored result is intact; reading that one job does. A job saved by an
earlier build gets its summary the first time a list needs it. The job database has
numbered migrations like the main store: an older build must not be started on it later.

An investigation reads as finished only once its result, manifest and job row are stored. That
happens in a thread, and a cancel that arrives meanwhile changes nothing.

Investigation polling at `/engagement/{host}/investigate/{job_id}` includes small
results inline. A larger result remains available through `result_ref`, an
authenticated API location. Polling includes `result_available`,
`result_size_bytes`, `result_sha256`, and a bounded `result_summary`. A completed
execution can have a `delivery_error` without becoming an execution `error`.

Fetch `result_ref` with the same bearer credential. It accepts byte `offset`
(default zero) and `limit` (1–262144, default 262144). Each JSON page returns
base64 `data`, `next_offset` (null at the end), `size_bytes` and `sha256`.
Concatenate decoded bytes, verify their total size and SHA256, then parse UTF-8
JSON. The hash covers the complete canonical, redacted JSON bytes, not a page.
Missing or corrupt artifacts return 503; wrong hosts or unknown jobs return 404.
Unavailable results return 409, and offsets beyond the result return 416.

Result bytes and job metadata commit atomically in the managed job SQLite
journal. Retrieval survives process restart and never resumes execution.
Cancellation retains findings already persisted for that run as a partial
result. A finished job, its result and `resume_job_id` stay available for 7 days,
for at most the 50 most recently finished jobs; pruning removes the associated
managed result. `DELETE /engagement/{host}/evidence` removes the host's finished
jobs and results as well (`investigation_jobs` in its counts).
Separate run manifests and finding records retain their existing lifecycle.
No user-provided filesystem path is accepted for result retrieval.

To resume conclusive coverage, supply `resume_job_id` on a new investigation.
The prior managed result must be terminal, intact, from the same target origin
(scheme, host and effective port), and from the same source/configuration.
Raw client checkpoints are never used. The investigation independently compares
captured endpoint/identity inputs before reusing executed, conclusive rows;
changed responses require fresh work. A cancelled job without a coverage
checkpoint cannot be resumed through this mechanism.
