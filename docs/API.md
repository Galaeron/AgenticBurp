# HTTP API

Every route the harness server offers. Start it and get a token as described in the
[README](../README.md#quick-start).

FastAPI on `127.0.0.1:8787`. At startup: loads and validates config, constructs a single `Orchestrator`, generates an ephemeral bearer token (or uses configured one), installs trusted-host and CSRF middleware. Its routes live in the router modules `harness/server_routes_*.py` (the `@router.get/post/put/delete` decorators), which `harness/server.py` registers on the app. The table lists every route `create_app()` serves:

| Endpoint | Purpose |
|---|---|
| `GET /health` | Liveness only; unauthenticated, no outbound request |
| `GET /health/details` | Readiness (model reachable, config, unsafe-mode status); token required |
| `GET /pairing/check` | Check a client's token without inference or state changes |
| `POST /analyze` | Core analysis pipeline ([steps](HOW_IT_WORKS.md)) |
| `POST /analyze/jobs` | The same analysis as a job: returns a `job_id` at once |
| `GET /analyze/jobs/{job_id}` | Its status, and the `/analyze` reply once done |
| `POST /analyze/jobs/{job_id}/cancel` | Stop it: model calls, requests and tools |
| `POST /prioritize` | Structure-only LLM triage of captured requests (no bodies) |
| `POST /estimate` | Projected token cost of a full assessment |
| `POST /plan-allocation` | Split the remaining budget across competing vulnerabilities |
| `GET /effort` / `POST /effort/confirm-overspend` | Spend against the configured budget; unblock dispatch past it (soft mode) |
| `GET /activity` | Live agent-activity feed (poll with the last `seq` seen) |
| `GET /telemetry` / `GET /run-provenance` | Run telemetry; code version, config fingerprint and model of the running server |
| `POST /engagement/{host}/run` | Graph-driven engagement: plan worklist, optionally execute |
| `POST /engagement/{host}/investigate` | Background graph investigation job |
| `POST /ui/api/session-import` | Read a recorded session (HAR, Postman, Burp XML) and preview what a run would take from it ([manual](USER_MANUAL.md#starting-a-run-from-a-recorded-session)); with `include_run`, also the run's `roles` and `seed_exchanges`, credentials included. Sends nothing unless `check_sessions` is set |
| `GET /engagement/{host}/investigate` | List a host's investigation jobs (newest first) |
| `GET /engagement/{host}/investigate/{job_id}` | Poll one job; the full result once done |
| `GET /engagement/{host}/investigate/{job_id}/result` | The job's result as authenticated, redacted JSON chunks with a SHA-256 |
| `POST /engagement/{host}/investigate/{job_id}/cancel` | Cancel a running job |
| `POST /engagement/{host}/investigate/{job_id}/steer` | Give a running job one word: `hint`, `first`, `leave_out` or `stop_agent` (needs `engagement.steering`) |
| `GET /engagement/{host}/investigate/{job_id}/steer` | The words given so far and the agents at work |
| `GET /engagement/{host}` | The fused per-host worklist, every known endpoint ranked |
| `POST /engagement/{host}/advance` | Re-crawl `base_url` as the given roles and fold the result into the engagement |
| `GET /engagement/{host}/map` | Application map from the store (roles, objects with owners) |
| `GET /engagement/{host}/leads` | Ranked queue of unproven leads |
| `GET /engagement/{host}/handoff` | The newest run's handoff: what was not tested |
| `GET /engagement/{host}/writeups` | One Markdown write-up per proof-bound issue |
| `GET /engagement/{host}/access-matrix` / `PUT /engagement/{host}/access-matrix` | Draft access matrix with the operator's saved answers; save answers |
| `GET /engagement/{host}/declarations` / `PUT /engagement/{host}/declarations` | The operator's protected paths and owners for a target; replace them |
| `DELETE /engagement/{host}/evidence` | Opt-in wipe of a host's stored evidence (token required) |
| `POST /engagements/close` | Export, then remove, one engagement's data |
| `POST /crawl` | Page fetch + JS bundle mining for endpoint discovery |
| `POST /crawl-roles` | Multi-role crawl with identity sessions + access matrix + IDOR detection |
| `POST /probe-missing-auth` | Strip auth headers and probe for unauthenticated access |
| `POST /active-probe` | Iterative agent with pivot memory |
| `POST /retry-agents` | Per-vulnerability retry loop with budget governor |
| `GET /identities` / `POST /identities` | List or register named test identities |
| `POST /identities/session-headers` | Supply another identity's real session headers for cross-identity checks |
| `POST /sessions` / `GET /hosts/{host}/sessions` | Link an identity to a captured exchange; list a host's sessions |
| `GET /observations/{observation_id}` / `DELETE /observations/{observation_id}` | Read one observation; delete it (a tombstone stays) |
| `POST /observations/{observation_id}/attribution` | Append a new attribution revision (`expected_revision` required) |
| `GET /report` | Markdown report for a host's findings |
| `GET /report/sarif` | The same findings as SARIF 2.1.0 |
| `GET /report/export` | The same findings as another format (`format`): `junit`, `defectdojo`, `hackerone`, `bugcrowd`, `compliance`, `pdf` or `compliance-pdf`; a file, nothing is uploaded (USER_MANUAL, "Reports in other formats") |
| `GET /evidence/pictures/{digest}` | The picture of the page that proved a browser finding (`evidence_pictures`, off by default) |
| `POST /findings/suppress` / `DELETE /findings/suppress/{fingerprint}` / `GET /findings/suppressions` | Suppress a finding fingerprint, reverse it, list suppressions |
| `POST /issues/{host}/merge` / `DELETE /issues/{host}/merge/{source_id}` / `GET /issues/{host}/merges` | Operator override that two issues are one; reverse it; list merges |
| `GET /findings/{ref}/evidence` | Evidence ledger reconstruction + reproduction recipe |
| `GET /settings` / `POST /settings` | Runtime toggles: active validation, cross-identity, throttle, cloud reasoning, unsafe agent limits |
| `GET /models` / `POST /models/select` | Local and cloud model choices; set the coordinator and agent models |
| `GET /cache/stats` / `POST /cache/clear` / `POST /cache/enable` / `POST /cache/disable` | Analysis-result cache |
| `GET /knowledge` / `POST /knowledge` | Retrievable knowledge notes (methodology, house rules, remembered findings) |
| `GET /tools` / `POST /tools/recommend` | Web-app tool catalog; recommend an external tool for a finding |
| `POST /scan/confidential` | Deterministic regex secrets/PII scan (no model) |
| `GET /test-plans/{id}` | One Burp-plane test plan |
| `POST /test-plans/{id}/dispatch` | Issue the single-use nonce and the live policy for one Burp-plane run (below) |
| `POST /validation-results` | Accept a Burp-side validation submission, once, under that nonce (below) |
| `POST /test-plans/{id}/observations` | Judge what a Burp-plane run observed, record the verdict under that nonce and return it (below) |
| `POST /unsafe-agent/runs` | Start an unsafe agent run on the acknowledged target, from an earlier run's capture, inline exchanges, or neither (the agent crawls the target) (unsafe mode only) |
| `GET /unsafe-agent/runs/{run_id}` | A run's phase, budgets used, pause cause, sub-agents, pending approvals and leads by tier (unsafe mode only) |
| `GET /unsafe-agent/runs/{run_id}/approvals` | The confirmations a run waits on, each with every request or the command a yes lets out (unsafe mode only) |
| `GET /unsafe-agent/runs/{run_id}/approvals/{request_id}` | One confirmation with nothing cut out of it; credentials stay masked (unsafe mode only) |
| `POST /unsafe-agent/runs/{run_id}/approvals/{request_id}` | Approve or refuse one confirmation; the actor is the authenticated caller (unsafe mode only) |
| `POST /unsafe-agent/runs/{run_id}/steer` | Queue an operator note for the run's next turn (unsafe mode only) |
| `POST /unsafe-agent/runs/{run_id}/pause` | Pause at the next step and save the state for resume (unsafe mode only) |
| `POST /unsafe-agent/runs/{run_id}/resume` | Continue a paused run with its saved target, mode and limits (unsafe mode only) |
| `POST /unsafe-agent/runs/{run_id}/cancel` | Stop a run: its run context, its tool processes, then its task; `cancelling` until they are proved ended, then `cancelled` or `cancel_failed` (unsafe mode only) |

**Unsafe agent (off by default).** The `/unsafe-agent` routes drive the unsafe-mode agent. Every one of them
answers 403 unless `unsafe_mode.enabled: true` is set in `harness/config.local.yaml` (the committed
`config.yaml` refuses it) with a valid acknowledgement: `engagement_terms` naming the target, the operator and a
start and end that cover now, and a request whose target host is that target. Auth comes first (401), and starting
or resuming a run also needs active traffic enabled. A run whose acknowledgement lapses is cancelled on its next
request. One run at a time per server; runs live in memory, and a paused run's state file stays in `runs.output_dir`.
`mode` is `single` (default), `wave`, `parallel` or `auto`; in `auto` an agent may start sub-agents, which share the
run's one gate, budget, phase and approvals ([USER_MANUAL](USER_MANUAL.md#unsafe-agent-modes-and-tools)).
A run's budgets come from `unsafe_agent.limits` (`max_turns` 40, `max_tokens` 400000, `max_sends` 500,
`wall_clock_seconds` 1800, `recon_steps` 12 by default; any value above zero, no upper bound). `POST /settings`
`{"unsafe_agent": {"limits": {...}}}` changes them for the next run (logged, and listed in every live run's
`limit_changes`); `GET /settings` returns `unsafe_agent.limits` (effective), `configured` and `changes`. A start
body's `limits` override them for that run. `unsafe_agent.shell_tools` (default false) adds a `bash` and a `browser`
tool, run in the sandbox container behind the egress proxy only, after a passing live egress proof on this machine
(`python tools/egress_proxy_live_proof.py --build`); see [docs/TOOL_SANDBOX.md](TOOL_SANDBOX.md).
With `unsafe_agent.supervisor.enabled` the run view's `supervisor` is `{model, max_reviews, turns, tokens, reviews}`
(`{}` while off); each review holds `agent`, `turn`, `reason`, `decision` (`keep`, `change`, `failed`, or `asking` while
the call runs), `why`, `suggestions` (`approach`, `probe`, `tells`), `error` and `next_step`.

**Burp-plane dispatch.** The Burp extension runs a test plan with its own HTTP stack, so the harness
decides what it may send. `POST /test-plans/{id}/dispatch` (token required) returns
`{plan_id, dispatch_nonce, policy: {active_enabled, allow_mutating_replay}, request_budget}`: the live
values of the two flags and the run request ceiling (`runs.max_requests`). The plane sends mutating
requests only when both flags are on, and stops at the budget. A plan whose request the engagement's limits
deny (`engagement_terms`, `transport.excluded_path_prefixes`, captured-only) is refused with `target_policy`,
the reason in `message`. Otherwise `engagement_limits` (null when no limit is set) holds what the plane checks on
every send: `{window_seconds, only_host, excluded_path_prefixes}`; a jar from before this field ignores it. `POST /validation-results` accepts a
result only under the plan's current, unconsumed nonce, for a plan that holds no verdict.
`POST /test-plans/{id}/observations` takes the same nonce, executor and binding with one typed
observation for the plan's capability (e.g. `csp_clickjacking`); the harness judges it with its own
validator's judge and returns the recorded `{status, confidence, confirmed, summary, evidence}`. Burp makes
no verdict for any capability: every arm posts observations, and `/validation-results` takes only the
plumbing statuses `inconclusive` and `error` (else `observations_required`; a Burp jar older than the
harness, which still posts its own verdicts, gets that 422 and must be upgraded with it). Burp Collaborator
(`controlled_callback_probe`, `xxe_validation`) runs in active mode only (judged under the policy stored with
the plan's dispatch, not the live toggle when the observation arrives), and an interaction counts only for
its own payload id inside its send window; `xxe_validation` then repeats the external entity and as many controls
(3 a side, 8 for a GET) in a random order, and without that proof (an older jar, a short request budget, a called
control) an interaction is a lead (`supported`), never a confirmation; `subdomain_takeover_detection` is passive on both planes (DNS
CNAME chain plus the captured answer; the local leg sends nothing either). `POST /sessions` returns the new id as both `id` and `session_id`. A refusal consumes nothing and answers `{"detail": {"reason": <code>, "message": ...}}`:

| Status | Reason codes |
|---|---|
| 404 | `unknown_plan` |
| 409 | `target_policy`, `not_dispatched`, `dispatch_nonce_mismatch`, `duplicate_submission`, `plan_terminal` |
| 422 | `dispatch_nonce_required`, `wrong_execution_plane`, `binding_mismatch`, `executor_mismatch`, `capability_cannot_confirm`, `confirmed_status_invalid`, `observation_mismatch`, `observations_required` |

The harness and the Burp jar must be upgraded together: an older harness fails the dispatch with a version hint.
