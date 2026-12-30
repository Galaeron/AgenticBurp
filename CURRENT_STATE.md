# Current state — 2026-12-25 (earlier states: git history of this file)

## Branch and base
- `main` holds every live branch: PRs #37 to #44, the owner's 16 answers, BN-1 to BN-3 and BN-5 to BN-7, the
  dependency updates of 2026-12-25 and the short README. It carries #40's one-way database migration: back up
  `harness/harness_state.db` first. The five fix groups of 2026-12-25 (safer active testing, strict settings) are in
  since `93080c70`, rounds 1 to 8 of the full borrow plan since 2026-12-30. Later rounds wait on
  `claude/tender-darwin-8xspa9` for the owner's approval: see NOTES.md.
- Audit and program: the 2026-11-19 principal audit and its remediation program are owner-local
  notes, not in the repository. What changed, by ID: [CHANGELOG.md](CHANGELOG.md) (Unreleased).
- In neither: `feat/scoreboard-scorer-20261116`, `fcb96d62` (rejected), `WorkingSunday`,
  `fix/cross-request-main-issues`, `main-checkout-snapshot-20261101` (split it per
  docs/I01_CANDIDATE_MANIFEST_2026-10-17.md) and the `origin/vibe/*` branches.
- The owner's main checkout (`reconciliation-backlog`, uncommitted files included) is on GitHub as
  `pc-snapshot-20261223`. Compared 2026-12-23: no code is missing here; four documents were taken. Its
  benchmark scripts, old notes and the `improve-loop` command stay on that branch.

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
- `main` with round 8: its content (`3629134f`) passed Windows CI run 52784129923 before the merge. Later rounds: see NOTES.md.
- Not verified: the clean-machine first-run walk-through (DOC-3), `.[dev]` in a clean venv, loading the jar in Burp, TOK-3's live yield over five repeats.
- Verify in an in-repo worktree, `PYTHONPATH=<worktree>`, system Python (not `.venv-rationalisation`);
  Defender deletes `file_upload_agent.py` under %TEMP%. Java: in `burp-extension/`, `gradle
  --gradle-user-home <main>/.audit-external/gradle-cache --offline --no-daemon clean test shadowJar`,
  `JAVA_HOME` at `.audit-external/toolchains/jdk17`.

## Live runs (owned Juice Shop on 127.0.0.1:3002 only; sqlmap only from `harness/sqlmap:1.10.9`)
- r13 (job 979faca0ec90, PR #38 `aea0ec68`, 2026-12-11/12): 23.1 h, 244,030 requests (r11 282,316); 18 root
  causes (17 real; r11 18 of 117 groups), no cross-class rows; XSS/DOM XSS/CSWSH stay candidates; last 7 h
  confirmed nothing. r12 stopped at 6.2 h on ARC-3's 100k `runs.max_requests`. R13-1/2/3/4/6/7 fixed on
  local `claude/r13-fixes-464a1d` (on #38; HANDOFF `.test-work/r13-fixes-20261212/`); post-mortems `.test-work/juice-shop-24h-*-r1[13]/`.
- 2026-11-14 oracle run (each leg aimed at its endpoint by hand): 22 of 60 confirmed, 20 of 98 solved.

## Open work (priority order)
0. Owner: STATE-1 (move the root to `main`; its local-only files are in `pc-snapshot-20261223`); the decisions #33-#35 list;
   Unscheduled: STATE-3, GAP-1, GAP-3, TOK-1, STRAT-1-5.
0b. PR #38 owner: review the cookie design (per-session jars gone; test_run_context's cookie test changed);
   injection legs still read 429 as not_confirmed; `cross_identity._blocked` is string-based.
1. Decisions the audit batches left (each HANDOFF has its own): validators' no-run fallbacks and the no-run
   `GatedAsyncClient` (d2); the library-only modules of ARC-10 (wire in, move or delete); `fail_open_mode:
   curated` needs a GAP-1 recall comparison (b2); pacer defaults (O11); the Burp plane's request budget
   (c3); smoke policy for slow loopback modules (d3); tag audit `needs: full` and an allowlist lifetime (b3).
2. WSTG review: INJT-14 has no row, ATHN-04 no bypass leg, WG-5 needs a mail sink. BN-4 (prove attack chains): approved, not built. R11-7b (live trial) remains; R11-8 is still `[ ]` though its sub-items are done.
3. Owner review of `8040dbf5` (policy reads a decoded NUL both ways). r6 follow-ups (coverage-drive time, end-of-run accounting, passive proofs with artifact ids;
   the T1-T6 briefs are owner-local notes); sqlmap rows keep confirmed=True
   for stop logic; a resumed journal can skip the query probe; skipped keys advance the lower-tier rotation.
4. Owner: SESS-05 drives the csrf leg (0.4 observation without a browser PoC; replays need
   `allow_mutating_replay`). Keep it, or set the row back to manual.
5. Proof/issue dedup (owner, 2026-10-28): one vulnerability, one proof, keyed on host, mechanism,
   principal and check family; other routes become affected locations. c2's root causes are the counting half.
6. Coverage drive: request-level legs never credit per-parameter siblings; registry-covered copies with
   0 sends never conclude. `redact_headers` has no X-CSRF-Token entry; `harness/active_verification.py`
   falls back to llama3.1:8b. Code review 02 residuals: docs/CODE_REVIEW_02_TRIAGE_2026-10-19.md.

## Owner decisions in force (detail: the triage docs, the batch HANDOFFs; validation, 2026-12-08: [guide](docs/VALIDATION_IMPROVEMENT_GUIDE.md#owner-decisions-2026-12-08))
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
- VG-2 (2026-12-08): the ARC-9 ceilings it raised are gone: no module is over 1,200 lines. VG-5 to VG-9 built as the guide's decisions say. 2026-12-09:
  `oracle.read_only_default` ships on; 429/503 is inconclusive; no client keeps a target-set cookie.
- 2026-12-24/25: discovery never guesses state-changing addresses unless `engagement.discovery_state_changing` is on;
  the stored-XSS check keeps its default ceiling of 1 and reports a plant it left; `reporting.severity_calibration`
  stays off; a missing OAuth `state` alone is an observation; second-order SQLi keeps its 2 writes; no browser over
  CDP while exclusions, engagement terms or captured-only mode are set.
- Government and military hosts are never tested, whatever the scope says (2026-12-24, docs/SCOPE_POLICY.md).
- Audit batches: no `discovery_enabled` flag (a1); `allow_cloud_models` false, fallback 4096 (a3);
  `runs.max_requests` 100000 (b1); sqlmap "not injectable" stays unverified (a2).

## Working rules
- Follow AGENTS.md; never read answer keys, blind labels or blind-target code. Preserve prior edits;
  never `git add -A`, install sqlmap on Windows or commit `config.local.yaml`. Record source identity,
  process ownership, commands and logs per live run; kill by PID tree.
