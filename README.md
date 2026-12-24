# AgenticVibe

A Burp Suite copilot that uses locally-hosted LLMs to analyze captured HTTP traffic for security vulnerabilities, then confirms or refutes those findings with deterministic validators.

> **Status: working research prototype, effectiveness unproven.** The software
> runs and its Python and Java test suites are run in CI (`docs/TESTING.md`), but
> nothing in the repo measures how well it finds real bugs on an unfamiliar app, and its tuning
> corpora ship with answer keys. Read **[docs/LIMITATIONS.md](docs/LIMITATIONS.md)**
> before trusting any result, and **[docs/USER_MANUAL.md](docs/USER_MANUAL.md)**
> to run it safely.
> Report a vulnerability privately as described in **[SECURITY.md](SECURITY.md)**;
> changes are in **[CHANGELOG.md](CHANGELOG.md)**.
>
> **Out of the box it is passive and deliberately quiet:** active testing,
> autonomous discovery and the cloud seams are OFF and no scope is set, so it
> only reviews the exact traffic you send it with a small local model. If it
> "finds almost nothing," that is why — check `GET /health/details` first (with
> the pairing token; it reports whether Ollama is reachable and the model is
> pulled), then enable active
> testing on a scoped host per the user manual.

## How It Works

```
+-------------------+  POST /analyze  +-------------------+  /api/chat  +-------------+
|  Burp Extension   | --------------> |  Harness Server   | ----------> |   Ollama    |
|  (Java, Montoya)  |                 |  (FastAPI :8787)  |             |  (local)    |
|                   |                 |                   |             +-------------+
|  2 suite tabs:    |                 |  Orchestrator     |
|  - LLM Harness    |                 |    |              |
|  - Harness Tools  |                 |    +-> Agents     |
|  + context menu   |                 |    +-> Validators |
+-------------------+                 |    +-> Ledger     |
                                      +-------------------+
```

### The `/analyze` pipeline (`orchestrator_detect.py: analyze()`)

This is the core path. When the Burp extension sends an HTTP exchange to `POST /analyze`, the orchestrator runs this sequence:

1. **Cache check** -- skip if this exchange was already analyzed (`cache.py`).
2. **Scope check** -- reject if the host is outside `server.allowed_hosts` (when configured).
3. **Budget check** -- reject if the effort budget is exhausted.
4. **Agent selection** -- `fast_path.py` tries deterministic pattern matching first (URL regexes, header patterns, response signatures, body anomalies). If no strong signal, falls back to the **coordinator LLM** which picks agents from the available set. On coordinator failure, fails open to all agents (or a curated core subset, depending on `coordinator.fail_open_mode`).
5. **Agent dispatch** -- `AgentManager.run_multiple_agents()` runs selected agents in parallel, bounded by an asyncio semaphore (`concurrency.max_parallel_agents`). Each agent sends a vulnerability-class-specific prompt + the exchange to Ollama and returns structured findings. By default agents are grouped into families, one model call per family (`coordinator.routing_mode: "families"`; `"agents"` makes one call per agent).
6. **Access control gate** -- caps IDOR/authz findings that are refuted by 401/403/405 status codes.
7. **Header noise gate** -- caps CORS/CSP/clickjacking findings to "low" severity.
8. **Critique** -- adversarial LLM review of surviving findings. Each is verdicted "survived", "downgraded", or "rejected". Rejected findings are removed.
9. **Adaptive re-spin** -- if nothing actionable survived and cloud reasoning is enabled, asks the coordinator for follow-up agents and dispatches another round (up to `max_rounds`).
10. **Credential detection** -- flags credential endpoints in the exchange.
11. **Shape precondition** -- deterministic findings from endpoint shape (e.g. missing security headers).
12. **Validation** -- `ValidatorRegistry.for_finding()` matches findings to validators. Each validator sends targeted probes and returns machine-verifiable results. Active validators only run when `validators.active_enabled` is set. Agents name the parameter a finding is about (`parameter_location` / `parameter_name`); the SSTI, command-injection, path-traversal and open-redirect validators test that parameter first, even past their parameter cap. A negative that did not cover the named parameter, or every input, is marked `named_parameter_untested` / `partial_coverage` and is not a controlled negative (see `harness/validators/README.md`).
13. **Confirmation gate** -- classifies each unconfirmed finding:
    - **CONFIRMED** -- a validator proved it. Ships at true severity.
    - **REFUTED** -- a live-verified validator ran, produced a controlled negative. Demoted to "low", confidence <= 0.35.
    - **UNVERIFIED** -- a live-verified validator ran but produced no controlled negative (including a negative that never tested the finding's parameter). Demoted to "low", labelled inconclusive rather than a likely false positive.
    - **UNPROVEN** -- the validator is only smoke-tested (not proven against live targets). Capped at "medium", confidence <= 0.5.
14. **Known-vulnerability resolution** -- extracts software components from agent reports, verifies against exchange text, looks up GitHub Advisories + CISA KEV.
15. **Supplemental scans** -- confidential info (regex-based secrets/PII), verbose error detection, secret disclosure.
16. **Chain detection** -- links findings into attack chain hypotheses (`chaining.py`, `chain_linker.py`).
17. **Auto-escalation** -- if engagement policy allows, escalates to deeper investigation.
18. **Persist + respond** -- findings stored in SQLite (`store.py`), response returned.

### The engagement investigation (`orchestrator_chain.py: investigate_engagement()`, run as the stages in `orchestrator_chain_*.py`)

`POST /engagement/{host}/investigate` runs a whole-application investigation as a background job, with the supplied identities (roles). In outline:

1. **Build the engagement** -- crawl as every role, discover and probe operations, and build the endpoint graph and its worklist (`engagement_builder.py`).
2. **Header audit** -- run the CORS, CSP and verbose-error validators over every captured exchange.
3. **Worklist sweep** -- the iterative agent investigates the highest-ranked nodes. Each node whose shape warrants it also gets a deterministic confirmation leg, chosen by class: cross-identity replay for access control, sqlmap for SQL injection, the nosql validator for NoSQL injection, a headless browser for XSS, and so on. A NoSQL finding goes to the nosql leg, never to sqlmap.
4. **Capture review** -- the model reviews the captured exchanges. Then chain rounds link findings and re-test with any leaked credential.
5. **Coverage matrix** -- one row per endpoint and check (`coverage_tracker.py`). Optional legs fill in the cells nothing tested (`engagement.coverage_drive_legs`).
6. **Server-error follow-up** (`target_errors.py`, `engagement.server_errors`) -- the transport records the 5xx answers to the run's own requests. It scans the first bodies on each route; it keeps only parameter names, never values. A stack trace or debug page becomes a confirmed `verbose_error_disclosure`. A database error answering suspect input becomes an `sql_injection` / `nosql_injection` lead, bound to the parameter when exactly one parameter carried suspect input. `max_lead_confirmations` leads go to that class's leg, using the route's captured template. The default is 0, because dispatching sends active traffic (`passive-only` forces it to 0). The result's `server_errors` key lists every route that answered 5xx and what each lead became.
7. **Retry rounds** (`run_queue.py`, `RetryRounds`, `engagement.retry_rounds`, off by default) -- when the run is time-boxed (`investigation_seconds`), the time left is spent instead of given back. Until `reserve_seconds` before the deadline, rounds re-sweep the nodes an earlier budget skipped, the probes that ended on a model error or ran out of steps, and the captures whose review failed. Each round grows the budgets. Afterwards the server-error pass runs again, and the coverage matrix is refreshed with what the rounds found. A late unconfirmed detection never overturns a leg's verdict; a late confirmation does outrank a leg's negative.

### Evidence ledger

Every step emits events to an append-only ledger (`evidence_ledger.py`). Events carry a `Provenance` envelope (code version, config fingerprint, model tag). The ledger is wired into agents (HYPOTHESIS events), validators (EXECUTION events), the confirmation gate (FINDING_REVISION events), and the orchestrator (RUN_SUMMARY). Persisted to SQLite and exposed via `GET /findings/{finding_ref}/evidence`. Persisted rows are hash-chained per finding; `python tools/verify_evidence_ledger.py` reports an edited, deleted, inserted or reordered row (see the script header for what the chain cannot show).

## Components

### Harness Server (`harness/server.py`)

FastAPI on `127.0.0.1:8787`. At startup: loads and validates config, constructs a single `Orchestrator`, generates an ephemeral bearer token (or uses configured one), installs trusted-host and CSRF middleware. Its routes live in the router modules `harness/server_routes_*.py` (the `@router.get/post/put/delete` decorators), which `harness/server.py` registers on the app. The table lists every route `create_app()` serves:

| Endpoint | Purpose |
|---|---|
| `GET /health` | Liveness only; unauthenticated, no outbound request |
| `GET /health/details` | Readiness (model reachable, config, unsafe-mode status); token required |
| `GET /pairing/check` | Check a client's token without inference or state changes |
| `POST /analyze` | Core analysis pipeline (above) |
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
| `GET /engagement/{host}/investigate` | List a host's investigation jobs (newest first) |
| `GET /engagement/{host}/investigate/{job_id}` | Poll one job; the full result once done |
| `GET /engagement/{host}/investigate/{job_id}/result` | The job's result as authenticated, redacted JSON chunks with a SHA-256 |
| `POST /engagement/{host}/investigate/{job_id}/cancel` | Cancel a running job |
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
| `GET /unsafe-agent/runs/{run_id}/approvals` | The confirmations a run waits on (unsafe mode only) |
| `POST /unsafe-agent/runs/{run_id}/approvals/{request_id}` | Approve or refuse one confirmation; the actor is the authenticated caller (unsafe mode only) |
| `POST /unsafe-agent/runs/{run_id}/steer` | Queue an operator note for the run's next turn (unsafe mode only) |
| `POST /unsafe-agent/runs/{run_id}/pause` | Pause at the next step and save the state for resume (unsafe mode only) |
| `POST /unsafe-agent/runs/{run_id}/resume` | Continue a paused run with its saved target, mode and limits (unsafe mode only) |
| `POST /unsafe-agent/runs/{run_id}/cancel` | Stop a run: its run context, its tool processes, then its task (unsafe mode only) |

**Unsafe agent (off by default).** The `/unsafe-agent` routes drive the unsafe-mode agent. Every one of them
answers 403 unless `unsafe_mode.enabled: true` is set in `harness/config.local.yaml` (the committed
`config.yaml` refuses it) with a valid acknowledgement: `engagement_terms` naming the target, the operator and a
start and end that cover now, and a request whose target host is that target. Auth comes first (401), and starting
or resuming a run also needs active traffic enabled. A run whose acknowledgement lapses is cancelled on its next
request. One run at a time per server; runs live in memory, and a paused run's state file stays in `runs.output_dir`.
`mode` is `single` (default), `wave`, `parallel` or `auto`; in `auto` an agent may start sub-agents, which share the
run's one gate, budget, phase and approvals ([USER_MANUAL](docs/USER_MANUAL.md#unsafe-agent-modes-and-tools)).
A run's budgets come from `unsafe_agent.limits` (`max_turns` 40, `max_tokens` 400000, `max_sends` 500,
`wall_clock_seconds` 1800, `recon_steps` 12 by default; any value above zero, no upper bound). `POST /settings`
`{"unsafe_agent": {"limits": {...}}}` changes them for the next run (logged, and listed in every live run's
`limit_changes`); `GET /settings` returns `unsafe_agent.limits` (effective), `configured` and `changes`. A start
body's `limits` override them for that run. `unsafe_agent.shell_tools` (default false) adds a `bash` and a `browser`
tool, run in the sandbox container behind the egress proxy only, after a passing live egress proof on this machine
(`python tools/egress_proxy_live_proof.py --build`); see [docs/TOOL_SANDBOX.md](docs/TOOL_SANDBOX.md).

**Burp-plane dispatch.** The Burp extension runs a test plan with its own HTTP stack, so the harness
decides what it may send. `POST /test-plans/{id}/dispatch` (token required) returns
`{plan_id, dispatch_nonce, policy: {active_enabled, allow_mutating_replay}, request_budget}`: the live
values of the two flags and the run request ceiling (`runs.max_requests`). The plane sends mutating
requests only when both flags are on, and stops at the budget. `POST /validation-results` accepts a
result only under the plan's current, unconsumed nonce, for a plan that holds no verdict.
`POST /test-plans/{id}/observations` takes the same nonce, executor and binding with one typed
observation for the plan's capability (e.g. `csp_clickjacking`); the harness judges it with its own
validator's judge and returns the recorded `{status, confidence, confirmed, summary, evidence}`. Burp makes
no verdict for any capability: every arm posts observations, and `/validation-results` takes only the
plumbing statuses `inconclusive` and `error` (else `observations_required`; a Burp jar older than the
harness, which still posts its own verdicts, gets that 422 and must be upgraded with it). Burp Collaborator
(`controlled_callback_probe`, `xxe_validation`) runs in active mode only (judged under the policy stored with
the plan's dispatch, not the live toggle when the observation arrives), and an interaction counts only for
its own payload id inside its send window; `subdomain_takeover_detection` is passive on both planes (DNS
CNAME chain plus the captured answer; the local leg sends nothing either). `POST /sessions` returns the new id as both `id` and `session_id`. A refusal consumes nothing and answers `{"detail": {"reason": <code>, "message": ...}}`:

| Status | Reason codes |
|---|---|
| 404 | `unknown_plan` |
| 409 | `not_dispatched`, `dispatch_nonce_mismatch`, `duplicate_submission`, `plan_terminal` |
| 422 | `dispatch_nonce_required`, `wrong_execution_plane`, `binding_mismatch`, `executor_mismatch`, `capability_cannot_confirm`, `confirmed_status_invalid`, `observation_mismatch`, `observations_required` |

The harness and the Burp jar must be upgraded together: an older harness fails the dispatch with a version hint.

### Orchestrator (`harness/orchestrator.py`)

Assembled from the mixins below. `__init__` constructs: `OllamaClient`, the coordinator LLM provider (local Ollama or optional remote), `Coordinator`, `AgentManager`, `AnalysisPipeline`, `FastPathSelector`, `ValidatorRegistry`, `EffortBudget`, GitHub Advisory + KEV + package registry clients, engagement policy, global throttle.

| Mixin | Module | Key methods |
|---|---|---|
| `DetectMixin` | `orchestrator_detect.py` (steps in `orchestrator_detect_steps.py`) | `analyze()`, `_choose_agents()`, `_maybe_adaptive_respin()`, `_resolve_known_vulnerabilities()` |
| `ConfirmMixin` | `orchestrator_confirm.py` | `_validate_findings()`, `run_active_probe()`, `run_retry_agents()`, `_coverage_proof()` |
| `ChainMixin` | `orchestrator_chain.py` (stages in `orchestrator_chain_{discovery,legs,worklist,coverage,finish}.py`) | `plan_engagement()`, `run_engagement()`, `investigate_engagement()` |
| `ReportMixin` | `orchestrator_report.py` | `plan_allocation()`, `estimate_for_urls()`, `list_models()`, `set_coordinator_model()` |

### Agents (`harness/agents/`)

The specialist agents are `BaseAgent` subclasses, each with a `name` attribute, discovered at runtime by `AgentPluginSystem` (file scan of the `agents/` directory). `BaseAgent` handles: prompt construction with exchange body truncation (preserves high-signal content like stack traces beyond the truncation point via regex), quarantine fencing (random-nonce boundaries to contain prompt injection from target responses), and structured finding extraction.

The default routing mode (`coordinator.routing_mode: "families"`) groups the dispatched agents into the families below and issues one composed call per family; `"agents"` makes one model call per dispatched agent (kept as the ablation baseline):

| Family | Members |
|---|---|
| injection | sqli, nosql, command_injection, ssti, xss, xxe |
| access_control | idor, csrf, oauth, jwt, race_condition |
| server_side | ssrf, deserialization, http_request_smuggling, web_cache_poisoning, open_redirect, websocket |
| config_headers | cors, csp, header_injection, info_disclosure, crypto |
| api_logic | api_security, graphql, business_logic, business_logic_enhanced, ai_security |
| recon_supply | recon, subdomain_takeover, ai_llm, file_upload |

Any agent not in a family falls back to a solo call. The critique pass and the auth, misconfig, supply_chain, anomaly and rate_limit agents were removed on 2026-12-14 (item-13 ablation: no unique true positive); their vulnerability classes stay in the taxonomy, and the rate-limit, auth-sequence, verb-tamper and security-header checks still test them deterministically.

### Validators (`harness/validators/registry.py`)

The validators are registered in `ValidatorRegistry.__init__()`, each togglable. Matched to findings via `for_finding()` based on vulnerability class. Categories:

**Passive (no send to the target):** `deserialization` (format fingerprinting), `verbose_error` (stack trace/debug detection), `subdomain_takeover` (the captured host's DNS CNAME chain plus the captured answer; a CNAME into a watched provider whose target is NXDOMAIN, a dangling CNAME, is a strong lead (supported 0.6) from DNS alone, not confirmed, since DNS does not show the provider lets anyone claim the name; the local leg queries CNAME records with dnspython).

**Active (gated by `validators.active_enabled`):**
- **In-band probes:** inband_injection (SQL, LDAP, XPath), graphql, access_bypass, ssti, path_traversal, open_redirect, verb_tamper, cors, csp, crypto, header_injection, csrf, oauth, http_request_smuggling, web_cache_poisoning, api_security, websocket, recon
- **Out-of-band (collaborator callbacks):** ssrf, xxe, command_injection, deserialization_oob -- use an in-process HTTP callback server (`collaborator.py`) on an ephemeral loopback port
- **Replay/forge:** jwt_forge (incl. guessable HMAC secrets), sqlmap (Docker), race_condition (concurrent burst), rate_limit, toctou
- **Multi-request:** sequence, auth_sequence, stored_xss, file_upload, reset_token
- **Browser-driven:** browser_xss (headless execution), dom_xss (fragment-only taint)
- **Cross-identity:** cross_identity (Autorize-style, default OFF, opt-in)

Mutating validators are gated by `safety_gate.py` -- hard ceilings on burst size and allowed methods that config cannot raise.

### Safety

| Module | Enforcement |
|---|---|
| `safety_gate.py` | Checkpoint for mutating/amplifying requests. Hard ceilings baked into code; config can only restrict further. Every gated decision is logged. |
| `run_context.py` | Per-run isolation: own safety gate, scope, budget, cancellation. `TargetTransport` wraps httpx with manual redirect loop -- scope enforced before every hop, credentials not forwarded across origins. |
| `traffic_marker.py` | Every request to a target carries a marker header (`traffic_marker.header`, default `X-Harness-Run: <run id>`; on by default): the transport, raw/HTTP-2 sends, tool argv, the egress proxy (plaintext) and the Burp plane add it; a send made without a run (a `GatedAsyncClient` with no run, ffuf or sqlmap for no run) carries `X-Harness-Run: harness-<pid>`. A run refuses to start when it is on but unusable or a send path drops it (`traffic_marker_check.py`). |
| `scope_lock.py` | Single `host_in_scope()` function shared by all validators and the gate. Fail-open when unconfigured; fail-closed once `allowed_hosts` is set. Hostname check only (no DNS pinning). |

### Burp Suite Extension (`burp-extension/`)

Java plugin using Burp's Montoya API. Connects to `http://localhost:8787`. Registers:

- **"LLM Harness" tab** -- `UnifiedHarnessView` combining `AttackSurfacePanel` (site map import, prioritization) and `HarnessPanel` (connection test, analysis results, findings display).
- **"Harness Tools" tab** -- `HarnessToolsPanel` with model selection, discovery controls, active testing toggles, budget/effort display, tool catalog, confidential scan, activity feed.
- **Context menu** -- `HarnessContextMenu` for right-click "Send to LLM Harness" from Proxy/Repeater/Target.
- **`ValidationExecutor`** -- executes test plans returned by the server using Burp's HTTP stack.
- **`logic/` package** -- the client-side modules: most are per-vulnerability-class deterministic checks (SQLi, XSS, SSRF, XXE, JWT forgery, CSRF, mass assignment, etc.), plus shared identity/URL/pool helpers (`IdentityCandidateResolver`, `UrlIdentifierDiff`, `PoolCandidateResolver`) they build on.

### Configuration

Two files: `harness/config.yaml` (safe defaults, checked in) + `harness/config.local.yaml` (operator overrides, git-ignored). `load_config()` deep-merges local over base and tracks which keys were explicitly set.

**Operating profiles** (`config_schema.py`) bundle behavioral toggles:

| Profile | Key settings |
|---|---|
| `none` (default) | All knobs keep their config.yaml values |
| `passive-only` | All active/mutating/discovery/oracle OFF (safety-authoritative -- overrides even explicit settings) |
| `laptop` | Curated routing, serial dispatch, passive only, qwen3:8b |
| `workstation` | Parallel dispatch (3), active validation on, mutating replay off |
| `deep-assessment` | Active + mutating + autonomous discovery + oracle, all on |
| `ci-eval` | Curated routing, serial, deterministic, quarantine unverified leads |

An operator's explicit `config.local.yaml` value wins over a profile preset (except `passive-only`'s safety-authoritative overrides).

## Prerequisites

- **Python 3.11 or newer** (`requires-python` in `pyproject.toml`). CI and the
  lock file use **Python 3.14**, so use 3.14 if you can; see
  [USER_MANUAL.md](docs/USER_MANUAL.md) §8 for the 3.12 proxy-extra caveat.
- **A model backend** -- Ollama with a pulled model (e.g. `ollama pull qwen3:8b`),
  or an OpenAI-compatible server such as llama.cpp's `llama-server`.
- **Docker** (optional) -- the sqlmap validator runs in a container.
- **JDK 17** (optional) -- only to build the Burp extension; the repository ships
  the Gradle wrapper.
- **Burp Suite** (Community or Pro) -- for the extension UI.

## Quick Start

The first-run steps, in order. [docs/USER_MANUAL.md](docs/USER_MANUAL.md) §1 has the
same list with the reasoning. Not yet walked through on a clean machine by someone
new to the tool (**unverified**: the 30-minute target is an owner/live step).

**1. Python.** Python 3.11 or newer; Python 3.14 is what CI tests.

**2. Install from the lock** (from the repo root; the lock is the dependency set CI tests):

```bash
pip install -r harness/requirements.lock
pip install -e . --no-deps
python -m harness.lock_preflight   # warns if installed versions differ from the lock
```

**3. Model and context settings.** Start the backend (`ollama serve`, then
`ollama pull qwen3:8b`) and put your overrides in the git-ignored
`harness/config.local.yaml`:

```yaml
ollama:
  num_ctx: 16384            # context window to ask Ollama for (llama-server: its per-slot window)
  # allow_cloud_models: true   # leave unset unless the engagement permits sending content to Ollama's cloud
```

- `num_ctx`: Ollama loads a model at its own small default window and truncates a
  longer prompt; the harness discards such a reply and marks the run `degraded`, so
  set the window up front. 16384 holds the largest prompt measured.
- Prompt fitting: the harness asks the model server for the window it actually
  has, uses the smaller of that and `num_ctx`, and cuts prompts to fit, listing the
  cuts in the job result's `review_stats.elided`. When it cannot find a window it
  fits to `prompt_budget.unknown_context_tokens` (4096); it never sends unfitted. A call
  that still overflows is discarded and the run is marked `degraded`.
- `ollama.allow_cloud_models` is `false`: a model named `*-cloud` or `*:cloud`
  runs on Ollama's cloud and sends exchange content off this machine, so a run
  that would use one is refused before its first model call (HTTP 409). The unsafe
  agent honours the same switch. With it on, every prompt to a cloud model or a remote
  provider has its cookies, credential headers, bearer tokens, JWTs, API-key-shaped
  strings and the run's session and identity secrets replaced by numbered placeholders
  (`harness/cloud_redaction.py`); the run manifest and `/health/details` record the
  cloud models under `model_egress` with `cloud_redaction: true`.
- `ollama.rate_limit` paces calls to remote and cloud models (shipped: `enabled: true`,
  `burst_calls: 10`, `calls_per_minute: 10`, `max_wait_seconds: 300`,
  `local_models: false`: a model on this machine is not paced). Raising or disabling it
  loosens a safeguard, so do that in `config.local.yaml` only. The run manifest
  records the values under `model_rate_limit`.

**4. Build the Burp extension** (optional; JDK 17 installed, JDK 17-21 on `JAVA_HOME`):

```bash
cd burp-extension
./gradlew shadowJar     # Windows: gradlew.bat shadowJar -> build/libs/*-all.jar
```

The wrapper pins Gradle 8.7 by checksum and the build compiles and tests with a
Java 17 toolchain. Load the `*-all.jar` in Burp Suite > Extensions.

**5. Start the server and pair.**

```bash
python -m harness.server     # 127.0.0.1:8787
```

Every state-changing route needs a token, even from loopback. It is your
`server.auth_token` / `HARNESS_BEARER_TOKEN` if set, else the ephemeral token the
server writes to `harness/.harness_token.lock` at each start. Paste it into the
**Pairing token** field of Burp's LLM Harness tab (or export `HARNESS_BEARER_TOKEN`
before starting Burp). Check it with `GET /pairing/check`, then read readiness at
`GET /health/details` (`/health` is liveness only).

**6. A first `/analyze`.** Save one captured exchange as `exchange.json`:

```json
{"exchange": {"url": "http://127.0.0.1:8080/rest/user/login", "method": "POST",
              "request_headers": {"Content-Type": "application/json"},
              "request_body": "{\"email\":\"a@b.test\",\"password\":\"x\"}",
              "response_status": 401, "response_headers": {"Content-Type": "application/json"},
              "response_body": "{\"error\":\"Invalid email or password.\"}"}}
```

```bash
# $HARNESS_TOKEN is the pairing token from step 5; in PowerShell use curl.exe
curl -s -X POST http://127.0.0.1:8787/analyze \
  -H "Authorization: Bearer $HARNESS_TOKEN" -H "Content-Type: application/json" \
  --data @exchange.json
```

The answer lists `dispatched_agents`, `agent_reports` and a `summary`. If
`degraded` is true or `agent_errors` is non-empty, the model did not answer: fix
that first. The committed defaults are passive, so a first result may be nearly empty.

## Testing

```bash
python -m harness.suite smoke   # fast subset
python -m harness.suite full    # unittest + pytest + evaluation integrity
```

## Project Structure

```
AgenticVibe/
+-- harness/                 # Python backend (FastAPI)
|   +-- agents/              # specialist agents (plugin-discovered)
|   +-- validators/          # deterministic validators
|   +-- server.py            # API entry point (:8787)
|   +-- server_routes_*.py   # API routes, by area
|   +-- orchestrator.py      # Mixin assembly
|   +-- agent_families.py    # Family routing (the default routing mode)
|   +-- config.yaml          # Safe defaults (checked in)
+-- burp-extension/          # Java Burp Suite plugin (Montoya API)
|   +-- src/main/java/com/harness/llm/
+-- testing/                 # Target apps and evaluation harnesses
+-- evaluation_integrity/    # Scoring correctness tests
```
