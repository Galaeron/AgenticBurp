# Current state — 2026-12-02 (earlier states: git history of this file)

## Branch and base
- `main` holds, merged in this order on 2026-11-26 (owner's OK): #31 (r11 post-mortem docs), #32 (r11
  fixes R11-1 to R11-10), #33 (audit batches a1 to d3, O11, e1 docs/state), #34 (wave 5: ARC-13 ledger
  chain, OPS-5 engagement stores, ARC-9 orchestrator split), #35 (wave 6: ARC-9 module splits) and
  #36 (OPS-1 follow-up: the lock clears pip-audit; four tornado ids allowlisted to 2027-01-31).
  Base before them: `0fb8cd5a` (PR #30, 2026-11-17). Owner decisions each PR lists stay open.
- Branch `ccr-66c758a5-7lmduz` (PR #37) = main `c1d0db3` + the ARTEX, deep-eye and Strix borrow batches
  (plans `.test-work/artex-borrow-20261126/`, `artex-borrow-2-20261128/`, `deep-eye-borrow-20261129/`,
  `strix-borrow-20261130/`, `strix-logic-20261201/`, `guardrail-visibility-20261202/`; onto ARC-9: `integrate-main-20261128/`).
  Off by default except iterative framing/fences/fit, CWE ids, CVSS and the guardrail section (`harness/guardrails.py`).
- Audit and program: `reviews/2026-11-19-principal-audit/REMEDIATION_BACKLOG.md`,
  `.test-work/audit-fix-20261120/PROGRAM.md` (main checkout, untracked); by ID: [CHANGELOG.md](CHANGELOG.md).
- Not on main: `feat/scoreboard-scorer-20261116`, `fcb96d62` (rejected), `WorkingSunday`, `origin/vibe/*`,
  `main-checkout-snapshot-20261101` (~70 files nowhere else; split per docs/I01_CANDIDATE_MANIFEST_2026-10-17.md).
- The main checkout (`reconciliation-backlog`) has many uncommitted files, including its own
  `NOTES.md`, `CLAUDE.md`, `AGENTS.md` and `CURRENT_STATE.md`. Leave them; reconcile on merge.

## What the audit batches changed that a new agent must know
- Every route that sends target traffic needs `validators.active_enabled` (a1); standalone probes
  fail closed on an empty scope (a1, d2). Model-supplied headers cannot set Host, framing or
  credentials (d1). A per-origin throttle and `runs.max_requests: 100000` bound a run (b1).
- `ollama.allow_cloud_models: false` refuses cloud models (a3). Prompts fit the window the server
  reports, else `prompt_budget.unknown_context_tokens` 4096 (a3). `ollama.rate_limit` paces model
  calls: 10 burst, 10 a minute, 300 s wait bound (O11). `/health` is liveness; readiness is
  `/health/details` with the token (a3).
- A finding's identity and class come from the harness, not the model (c1). Only a held control
  refutes (a2). Counts carry units: occurrences, issues, root causes (c2). Burp-plane results need
  the nonce from `POST /test-plans/{id}/dispatch` (c3); the jar and harness upgrade together.
- Ledger: the `HS-*` safety properties and five more live pairs are registered (d3);
  `coverage_manifest --check` blocks on them. Docs: [LIMITATIONS](docs/LIMITATIONS.md).
- Local Ollama needs `ollama.num_ctx: 16384` in harness/config.local.yaml (a call that did not fit is
  discarded and the run is `degraded`); `ollama.api: "openai"` targets llama-server (USER_MANUAL section 1).
- Session handoff is `NOTES.md` (STATE-2). The backlog's open list is generated from its archive
  (`tools/backlog_index.py`). What is redacted before a model call: USER_MANUAL section 5.

## Verification (system Python 3.14.7; CI runs 3.14)
- `ccr-66c758a5-7lmduz`, cloud container, Python 3.13.18 venv (requirements.lock + playwright 1.63.0):
  full exit 0 at `cac35a3` (harness 7673), `6eb849b` (7755) and `7eebc4e` (harness 7854 / 8 skips,
  native 38, evaluation 452 / 18, integrity 60); later tips: NOTES.md. CI (Windows 3.14): test_idle_review's lost cancel was
  anyio's connect swallowing it (fixed `229a500`, cancel-safe backend); green from `91b223f`. main's own gates (#31-#36): git history of this file.
- Not verified: the clean-machine first-run walk-through (DOC-3), `.[dev]` in a clean venv, loading the jar in Burp, TOK-3's live yield over five repeats.
- Verify in an in-repo worktree, `PYTHONPATH=<worktree>`, system Python (not `.venv-rationalisation`); Defender deletes `file_upload_agent.py` under %TEMP%.
  Java: in `burp-extension/`, `gradle --gradle-user-home <main>/.audit-external/gradle-cache --offline --no-daemon clean test shadowJar`, `JAVA_HOME` `.audit-external/toolchains/jdk17`.

## Live runs (owned Juice Shop on 127.0.0.1:3002 only; sqlmap only from `harness/sqlmap:1.10.9`)
- r11 (job d157da1bd9fd on `0fb8cd5a`, gpt-oss-20b, :3002, 2026-11-17/18): 23.1 h, 282,316 requests,
  5,242 model calls (19.9 M tokens); 377 of 1,154 findings proof-bound confirmed. By c2's root-cause
  rules (scratch copy of the store): 117 vulnerability groups are 18 root causes. r10 (`8727c42d`):
  138 of 1,181 confirmed, 13 of 116 solved. Files (main checkout): `.test-work/juice-shop-24h-20261117-r11/`.
- 2026-11-14 oracle run (each leg aimed at its endpoint by hand): 22 of 60 confirmed, 20 of 98 solved.

## Open work (priority order)
0. Owner: STATE-1 (decide the ~40 local-only files, move the root to `main`); the decisions #33-#35 list;
   drop the tornado allowlist entries once mitmproxy allows tornado>=6.6.1 (expiry 2027-01-31 fails main's
   audit); six modules still over ARC-9's limit (#35). Unscheduled: STATE-3, GAP-1, GAP-3, TOK-1, STRAT-1-5.
1. Decisions the audit batches left (each HANDOFF has its own): validators' no-run fallbacks and the no-run
   `GatedAsyncClient` (d2); the library-only modules of ARC-10 (wire in, move or delete); `fail_open_mode:
   curated` needs a GAP-1 recall comparison (b2); pacer defaults (O11); the Burp plane's request budget
   (c3); smoke policy for slow loopback modules (d3); tag audit `needs: full` and an allowlist lifetime (b3).
2. WSTG review: INJT-14 has no row, ATHN-04 no bypass leg (SAML is ATHN-12), WG-4 needs a decision, WG-5 a mail
   sink (backlog WG-*). R11-7b (live trial) remains; R11-8 is still `[ ]` though its sub-items are done.
3. Owner review of `8040dbf5` (policy reads a decoded NUL both ways). r6 follow-ups (briefs T1-T6, `.test-work/r5-r6-detection-analysis-20261109/ANALYSIS.md`);
   sqlmap rows keep confirmed=True for stop logic; a resumed journal can skip the query probe; skipped keys advance the lower-tier rotation.
4. Owner: SESS-05 drives the csrf leg (0.4 observation without a browser PoC; replays need
   `allow_mutating_replay`). Keep it, or set the row back to manual.
5. Proof/issue dedup (owner, 2026-10-28): one vulnerability, one proof, keyed on host, mechanism,
   principal and check family; other routes become affected locations. c2's root causes are the counting half.
6. Coverage drive: request-level legs never credit per-parameter siblings; registry-covered copies with
   0 sends never conclude. `redact_headers` has no X-CSRF-Token entry; `harness/active_verification.py`
   falls back to llama3.1:8b. Code review 02 residuals: docs/CODE_REVIEW_02_TRIAGE_2026-10-19.md.
7. Borrow branch: no live run of any batch (Juice Shop: `coverage_drive_workers` 4 vs 1, `click_explore`,
   `api_harvest`, `query_injection`, the 2026-12-01 logic legs; a report with the CVSS band to decide calibration); discovery's soft-404 comparison keeps a path the SPA shell names; anonymous-control
   results before the cookie fix (`f245b99`) may need re-measuring; owner questions per HANDOFF and NOTES.md.

## Owner decisions in force (detail: the triage docs, the batch HANDOFFs)
- `/analyze`: one shared pile per site; `engagement_id` names a pile. Stored SSTI opt-in (`{ssti: 2}`).
- CSRF on real targets is manual-check only. CORS reflection without credentials confirms with a
  note. An XSS dialog showing the computed value confirms. An MFA step-up redirect is not a denial.
- Missing auth confirms only on `authz.protected_paths`; BOLA/BFLA only against `authz.owners`,
  otherwise a labelled LEAD. Sensitive-file severity by class.
- `privacy.external_lookups` true by default (passive-only: false); connect-time pin on; external
  tools via the counting proxy. Ticket 8 (2026-10-22): full local Juice Shop on port 3002 only.
- One proof per vulnerability (2026-10-28). r11 backlog (2026-11-19): business-flow checks may drive
  multi-step writes on run-owned accounts, restoring where possible; a session JWT with no `exp`, a
  failed-login burst and a password change plus restore may confirm; challenge echo, recovery-lookup
  enumeration and reset-answer guessing confirm by default; credential substitution is allowed inside
  the coverage drive (`engagement.coverage_identity_substitution`, default on). Writes and bursts stay
  behind `active_enabled`, `allow_mutating_replay`, the per-check ceilings and `max_burst_size`.
- Audit batches: no `discovery_enabled` flag (a1); `allow_cloud_models` false, fallback 4096 (a3);
  `runs.max_requests` 100000 (b1); sqlmap "not injectable" stays unverified (a2).
- 2026-11-29/30: backoff → a 503 pauses the origin; neutral label; iterative step lines fenced, prompts fit; harvest rejects
  seed discovery; collaborator may use UDP and TCP on its host; CWE as in cwe_ids.py; SAML ACS posts are mutating; anonymous
  sends keep cookies only across their own redirects; a headerless role is anonymous. No silent LLM fallback.

## Working rules
- Follow AGENTS.md; never read answer keys, blind labels or blind-target code. Preserve prior edits;
  never `git add -A`, install sqlmap on Windows or commit `config.local.yaml`. Record source identity,
  process ownership, commands and logs per live run; kill by PID tree.
