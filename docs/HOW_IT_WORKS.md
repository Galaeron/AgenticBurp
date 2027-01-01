# How it works, in detail

The step-by-step pipelines and the parts behind them. For the short version see the
[README](../README.md); for which file owns which behaviour see [ARCHITECTURE.md](ARCHITECTURE.md).

## The `/analyze` pipeline (`orchestrator_detect.py: analyze()`)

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

## The engagement investigation (`orchestrator_chain.py: investigate_engagement()`, run as the stages in `orchestrator_chain_*.py`)

`POST /engagement/{host}/investigate` runs a whole-application investigation as a background job, with the supplied identities (roles). In outline:

1. **Build the engagement** -- crawl as every role, discover and probe operations, and build the endpoint graph and its worklist (`engagement_builder.py`).
2. **Header audit** -- run the CORS, CSP and verbose-error validators over every captured exchange.
3. **Worklist sweep** -- the iterative agent investigates the highest-ranked nodes. Each node whose shape warrants it also gets a deterministic confirmation leg, chosen by class: cross-identity replay for access control, sqlmap for SQL injection, the nosql validator for NoSQL injection, a headless browser for XSS, and so on. A NoSQL finding goes to the nosql leg, never to sqlmap.
4. **Capture review** -- the model reviews the captured exchanges. Then chain rounds link findings and re-test with any leaked credential.
5. **Coverage matrix** -- one row per endpoint and check (`coverage_tracker.py`). Optional legs fill in the cells nothing tested (`engagement.coverage_drive_legs`).
6. **Server-error follow-up** (`target_errors.py`, `engagement.server_errors`) -- the transport records the 5xx answers to the run's own requests. It scans the first bodies on each route; it keeps only parameter names, never values. A stack trace or debug page becomes a confirmed `verbose_error_disclosure`. A database error answering suspect input becomes an `sql_injection` / `nosql_injection` lead, bound to the parameter when exactly one parameter carried suspect input. `max_lead_confirmations` leads go to that class's leg, using the route's captured template. The default is 0, because dispatching sends active traffic (`passive-only` forces it to 0). The result's `server_errors` key lists every route that answered 5xx and what each lead became.
7. **Retry rounds** (`run_queue.py`, `RetryRounds`, `engagement.retry_rounds`, off by default) -- when the run is time-boxed (`investigation_seconds`), the time left is spent instead of given back. Until `reserve_seconds` before the deadline, rounds re-sweep the nodes an earlier budget skipped, the probes that ended on a model error or ran out of steps, and the captures whose review failed. Each round grows the budgets. Afterwards the server-error pass runs again, and the coverage matrix is refreshed with what the rounds found. A late unconfirmed detection never overturns a leg's verdict; a late confirmation does outrank a leg's negative.

## Evidence ledger

Every step emits events to an append-only ledger (`evidence_ledger.py`). Events carry a `Provenance` envelope (code version, config fingerprint, model tag). The ledger is wired into agents (HYPOTHESIS events), validators (EXECUTION events), the confirmation gate (FINDING_REVISION events), and the orchestrator (RUN_SUMMARY). Persisted to SQLite and exposed via `GET /findings/{finding_ref}/evidence`. Persisted rows are hash-chained per finding; `python tools/verify_evidence_ledger.py` reports an edited, deleted, inserted or reordered row (see the script header for what the chain cannot show).

## Orchestrator (`harness/orchestrator.py`)

Assembled from the mixins below. `__init__` constructs: `OllamaClient`, the coordinator LLM provider (local Ollama or optional remote), `Coordinator`, `AgentManager`, `AnalysisPipeline`, `FastPathSelector`, `ValidatorRegistry`, `EffortBudget`, GitHub Advisory + KEV + package registry clients, engagement policy, global throttle.

| Mixin | Module | Key methods |
|---|---|---|
| `DetectMixin` | `orchestrator_detect.py` (steps in `orchestrator_detect_steps.py`) | `analyze()`, `_choose_agents()`, `_maybe_adaptive_respin()`, `_resolve_known_vulnerabilities()` |
| `ConfirmMixin` | `orchestrator_confirm.py` | `_validate_findings()`, `run_active_probe()`, `run_retry_agents()`, `_coverage_proof()` |
| `ChainMixin` | `orchestrator_chain.py` (stages in `orchestrator_chain_{discovery,legs,worklist,coverage,finish}.py`) | `plan_engagement()`, `run_engagement()`, `investigate_engagement()` |
| `ReportMixin` | `orchestrator_report.py` | `plan_allocation()`, `estimate_for_urls()`, `list_models()`, `set_coordinator_model()` |

## Agents (`harness/agents/`)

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

## Validators (`harness/validators/registry.py`)

The validators are registered in `ValidatorRegistry.__init__()`, each togglable. Matched to findings via `for_finding()` based on vulnerability class. Categories:

**Passive (no send to the target):** `deserialization` (format fingerprinting), `verbose_error` (stack trace/debug detection), `subdomain_takeover` (the captured host's DNS CNAME chain plus the captured answer; a CNAME into a watched provider whose target is NXDOMAIN, a dangling CNAME, is a strong lead (supported 0.6) from DNS alone, not confirmed, since DNS does not show the provider lets anyone claim the name; the local leg queries CNAME records with dnspython).

**Active (gated by `validators.active_enabled`):**
- **In-band probes:** inband_injection (SQL, LDAP, XPath), graphql, access_bypass, ssti, path_traversal, open_redirect, verb_tamper, cors, csp, crypto, header_injection, csrf, oauth, http_request_smuggling, web_cache_poisoning, api_security, websocket, recon
- **Out-of-band (collaborator callbacks):** ssrf, xxe, command_injection, deserialization_oob -- use an in-process HTTP callback server (`collaborator.py`) on an ephemeral loopback port. With `execution_proof` on (default OFF), `ssti` and `deserialization_oob` also ask whether the input runs a function, by one call to that listener (`execution_proof.py`)
- **Replay/forge:** jwt_forge (incl. guessable HMAC secrets; with `key_sources`, keys named by the token: jku, x5u, kid), sqlmap (Docker), race_condition (concurrent burst), rate_limit, toctou
- **Multi-request:** sequence, auth_sequence, stored_xss, file_upload, reset_token
- **Reset flow:** reset_flow (the mailed link, and what its token opens; accounts and a mailbox of the run, default OFF)
- **Values that leave the application:** mail_header (a header of the mail it sends), mail_command (a command to its mail server),
  export_formula (a formula in an exported table), format_string (all default OFF)
- **What an uploaded file really does** (all default OFF, `validators.upload_depth`): upload_photo (the place in a picture), upload_two_kinds
  (a picture that is also a page, in the browser); on practice targets only: upload_active (a file the server runs), upload_tools (a
  picture tool that fetches an address), remote_include (a page included from our listener); upload_settings (a settings file for one
  folder), upload_archive (an archive entry that leaves its folder), upload_race (a forbidden file that is served for a moment)
- **Two servers that cut a request differently** (all default OFF, `validators.http_request_smuggling`): desync_http2 (HTTP/2 rewritten to
  HTTP/1.1), desync_length (CL.0, 0.CL); on practice targets only: request_capture (one client's request read or answered by another)
- **Encrypted values:** padding_oracle (a wrong padding answered in another way than a right one; default OFF), weak_cipher (ECB, a constant IV, a plain hash of a field; default OFF)
- **Addresses read two ways:** pseudo_headers (a refused page that opens when HTTP/2 pseudo-headers disagree; default OFF)
- **What a server-side fetch reaches** (all default OFF, `validators.ssrf`), on an input for which ssrf saw a call: reach_metadata (one
  harmless field of a cloud's metadata service), reach_services (internal services), reach_protocols (file:, gopher:, dict:, ftp:),
  reach_filter (a way round the filter)
- **Messages** (all default OFF, `validators.message_checks`): soap_action (the SOAPAction names one operation and the body another), xml_value (a
  value that ends its XML element and adds one), stream_event (a line break that makes an event of its own in a stream)
- **Applications with a language model** (all default OFF, once a run): assistant_instructions (a planted value of the hidden instructions comes
  back), prompt_canary with `documents` (an instruction in a document of the run's own is followed), assistant_tools (it calls our listener, or
  reads for one account what another one owns), mcp_server (an MCP server lists its tools without a login)
- **Finished flows:** oauth_flow (OAuth codes redeemed the wrong way, with accounts the run owns; switched on by `validators.oauth.complete_flows`, default OFF)
- **One input read two ways:** type_confusion (a JSON value of another type), repeated_parameters (one name sent twice), parser_disagreement (a JSON field twice, two Content-Type headers, a path that climbs to another object); all default OFF
- **Browser-driven:** browser_xss (headless execution), dom_xss (fragment-only taint), browser_messages (messages from other windows, moved requests, redirects by script; default OFF), client_injection (templates, prototypes, clobbered names, markup without script; default OFF), browser_isolation (what another website can click, read or tell; default OFF), browser_storage (credentials and account pages the browser keeps, script policy, service worker; default OFF)
- **Cross-identity:** cross_identity (Autorize-style, default OFF, opt-in)

Mutating validators are gated by `safety_gate.py` -- hard ceilings on burst size and allowed methods that config cannot raise.

## Safety

| Module | Enforcement |
|---|---|
| `safety_gate.py` | Checkpoint for mutating/amplifying requests. Hard ceilings baked into code; config can only restrict further. Every gated decision is logged. |
| `run_context.py` | Per-run isolation: own safety gate, scope, budget, cancellation. `TargetTransport` wraps httpx with manual redirect loop -- scope enforced before every hop, credentials not forwarded across origins. |
| `traffic_marker.py` | Every request to a target carries a marker header (`traffic_marker.header`, default `X-Harness-Run: <run id>`; on by default): the transport, raw/HTTP-2 sends, tool argv, the egress proxy (plaintext) and the Burp plane add it; a send made without a run (a `GatedAsyncClient` with no run, ffuf or sqlmap for no run) carries `X-Harness-Run: harness-<pid>`. A run refuses to start when it is on but unusable or a send path drops it (`traffic_marker_check.py`). |
| `scope_lock.py` | Single `host_in_scope()` function shared by all validators and the gate. Fail-open when unconfigured; fail-closed once `allowed_hosts` is set. Hostname check only (no DNS pinning). |

## Burp Suite Extension (`burp-extension/`)

Java plugin using Burp's Montoya API. Connects to `http://localhost:8787`. Registers:

- **"LLM Harness" tab** -- `UnifiedHarnessView` combining `AttackSurfacePanel` (site map import, prioritization) and `HarnessPanel` (connection test, analysis results, findings display).
- **"Harness Tools" tab** -- `HarnessToolsPanel` with model selection, discovery controls, active testing toggles, budget/effort display, tool catalog, confidential scan, activity feed.
- **Context menu** -- `HarnessContextMenu` for right-click "Send to LLM Harness" from Proxy/Repeater/Target.
- **`ValidationExecutor`** -- executes test plans returned by the server using Burp's HTTP stack.
- **`logic/` package** -- the client-side modules: most are per-vulnerability-class deterministic checks (SQLi, XSS, SSRF, XXE, JWT forgery, CSRF, mass assignment, etc.), plus shared identity/URL/pool helpers (`IdentityCandidateResolver`, `UrlIdentifierDiff`, `PoolCandidateResolver`) they build on.

## Configuration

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
