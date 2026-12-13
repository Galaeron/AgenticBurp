# Complexity and architecture review: the top 20 improvements

Reviewed revision: `c1d0db3` (main after #36). Date: 2026-12-12.
Scope: all of `harness/` (329 production modules, 121,687 lines), the Burp extension (11,053 lines of
Java, plus 5,603 lines of Java tests), `testing/`, `evaluation_integrity/`, CI, packaging and docs.

Every number below comes from a command run on this checkout (AST scans, an import graph, `ruff`, `vulture`,
`python -X importtime`, a wheel build and the unittest suite). The scripts are in the "Method" section.
Where a claim rests on reading the code and not on running it, it says **static**.

## Verdict

The safety thinking is still strong. The tool has hard ceilings that config can only lower, it fails
closed on an empty scope, findings need proofs bound to their cases, and tests use negative controls. The
problem is the structure around it. Since August the code has grown from about 20k to 122k lines.
Most growth came from adding a layer on top of the old code, not from changing the old code:

- **ARC-9 split files, not functions.** The 2,600-line `investigate_engagement` was cut into stage modules,
  but each stage is still one function of 300 to 900 lines. They share 113 untyped attributes on an object
  that copies Python's local-variable behaviour (it raises `UnboundLocalError`). The size guard limits
  files (1,200 lines) and not functions, so it was met without lowering complexity.
- **Each concern has two or more owners.** Validators are built in two places and verdicts use four
  vocabularies. Five-plus mechanisms schedule "the time left", there are two hash-chained logs, two
  evaluation-integrity code bases, and oracle logic exists in both Java and Python.
- **Test patch targets hold the code shape in place.** Facades, re-exports and "patch reach" guards exist so
  that 1,815 `patch()` calls keep working. That makes every refactor cost more.

The 20 items below are ranked by impact on correctness and complexity, divided by effort. The section
after them gives a suggested order of work, because some items enable others.

## Measurements at a glance

| Metric | Value |
|---|---|
| Production / test Python lines (`harness/`) | 121,687 / 142,225 |
| Largest import cycle (strongly connected component) | **82 modules** (and others of 14, 4, 4, 3, 2, 2) |
| Modules loaded by `import harness.validators.base` | 89 |
| `import harness.server` | about 1.1 s, and it builds the Orchestrator at import |
| Functions over 200 / 300 / 500 lines | 38 / 14 / 3 |
| Functions with cyclomatic complexity over 50 / 100 | 48 / 8 (highest: 268) |
| Broad `except Exception` / followed only by `pass` | 499 / 65 (the August review counted about 26) |
| ContextVars / `global` statements in production code | 21 / 20 |
| `patch()` calls in tests / patches of private names | 1,815 / 295 |
| Config leaf keys / boolean flags / flags off by default | 227 / 87 / 48 |
| Functions and classes no production caller uses (`vulture`, 60%) | 134 / 49 |
| Modules marked "EXPERIMENTAL, not enforced" | 7 (1,551 lines) |
| Stale harness fork in `testing/blind-test-kit/harness/` | 88 files, 19,896 lines |
| Test modules shipped in the wheel | 485 of 831 files |
| Ticket-ID references in production code | about 2,300 |
| Linting / type checking in CI | none / none |

## The top 20

Effort: S = days, M = 1–3 weeks, L = more than 3 weeks.

### 1. One composition root for validators (M) — its defect is confirmed and fixed

**Problem.** `ValidatorRegistry.__init__` builds each validator from config
(`harness/validators/registry.py:61`, 414 lines). The engagement path builds about 24 of them again, itself,
in `orchestrator_chain_legs.py:80-230`. It reads the same config keys with its own copies of the defaults:
for example, `sqlmap.create_endpoint_max_requests` defaults to 200 in both files. The legs stage never asks
the registry, and it never checks the per-validator `enabled` flags (**static**). The coverage stage has its
own `enabled` check with a special case: `cross_identity`'s flag means one thing in the registry and another
in the drive (`orchestrator_chain_coverage.py:122-132`, "Honouring it here dropped IDOR/BOLA from every drive").

**Defect (confirmed on 2026-12-13, fixed as REV-1).** `validators.<name>.enabled: false` did not stop
that validator on the worklist path. The code path:
1. `_confirm` (`orchestrator_chain_legs.py:591-602`) sends a SQLi finding to the stage's own `_sqlmap`
   instance.
2. It runs through `ns._cached_validate` and then `ExecutionRegistry.run` (`execution_registry.py:290`).
   Neither step checks a per-validator flag.
3. Any exception there ends in a bare `return`.

The global `active_enabled` gate is enforced earlier, at the route, so this affects only the
per-validator switches. `harness/test_engagement_validator_enabled.py` drives `investigate_engagement`:
before the fix, a disabled sqlmap was still called once and confirmed the finding. The fix adds
`ValidatorRegistry.config_disabled` and checks it at the one chokepoint, `_ConfirmationCache.validate`
(`orchestrator_chain_support.py`). This closes the defect, not the item: the legs still build their own
validators.

**Do.** The registry becomes the only factory. It builds per-run instances
(`bind_run_context`, `registry.py:879`, already exists), and every path asks it whether a validator is
available. Give `cross_identity` two names for its two meanings, not one flag with two readings.

### 2. One verdict model (M)

**Problem.** "Confirmed" is stored four ways:
- `ValidationResult.status` (a string), plus `confirmed` (a bool), plus `control_outcome` (a string), in
  `validators/base.py`;
- `evidence.Verdict` (`evidence.py:57`);
- `confirmation_gate.STATE_CONFIRMED/SUSPECTED/LEAD` and the `LEAD_*` reasons (`confirmation_gate.py:325-396`);
- `oracle_framework.STATE_VERIFIED/CANDIDATE` (`oracle_framework.py:61`).

On top of these, `Finding` has `confirmed`, `oracle_verified` and `verification_state`
(`models.py:114,154,155`), and the code compares `status == "confirmed"` as a string 26 times.
ARCHITECTURE.md warns that "confirmation has multiple meanings". The August review (#6) asked for one
source of truth.

**Do.** Use one `Verdict` enum, and treat the proof record as the single source of truth. Turn `confirmed`,
`oracle_verified` and `verification_state` into read-only properties derived from the proof. Keep the wire
format stable with a serializer adapter, and delete the string comparisons.

### 3. Turn the engagement stages into typed components (L)

**Problem.** `EngagementRun` (`orchestrator_chain_support.py:417-434`) is a bag of 113 attributes. Its
`__getattr__` raises `UnboundLocalError` so that `except NameError` guards copied from the old single
function still work. Size of the stage functions:

| Function | Lines | Complexity |
|---|---|---|
| `_engagement_stage_legs` | 715 | 268 |
| `_engagement_stage_coverage` | 592 | 177 |
| `_engagement_stage_finish` | 472 | 131 |
| `_analyze_inner` | 886 | 140 |

The legs stage stores closures (`_probe`, `_confirm`, `_apply`, `_precondition`) on `ns` for later stages to
call. `orchestrator_chain.py` changed 69 times since September, more than any other file.

**Do.**
- Define a typed state object for each stage's output (`DiscoveryResult`, `WorklistResult`, …).
- Move the closures into a `ConfirmationService` class with an explicit constructor.
- Drop the `UnboundLocalError` emulation.
- Add a per-function guard to the ARC-9 per-file guard: a ratchet on ruff `C901` and `PLR0915`
  (see #16).

### 4. Remove ambient state; make the run context explicit (M–L)

**Problem.** Much of what a run needs travels through 21 ContextVars:
- the run (`run_context.py:897`);
- the safety gate (`safety_gate.py:534`);
- the store's engagement owner (`store.py:36`);
- send counters;
- the CORS validator's results, passed through a ContextVar side channel (`cors_validator.py:65,78`).

Building a `ValidatorRegistry` resets the process-wide safety gate (`registry.py:77`). 88 test files reload
modules or reset globals. Validators also keep a second, "no-run" transport path: raw clients, allowlisted
as `legacy_no_run` in `transport_inventory.py:291`. CURRENT_STATE lists this as open decision d2.

**Do.** Pass a `RunContext` explicitly. It holds the gate, scope, budget, store partition and telemetry.
Make it required for every validator, then delete the no-run fallbacks and the no-run `GatedAsyncClient`
mode. Keep ContextVars only for log correlation.

### 5. Declare validators as data (M)

**Problem.**
- `capability_for_check` is a 253-line `if` chain over WSTG IDs, with complexity 131 (`registry.py:555`).
- A leg's tier is found by substring search over free-text marker sets (`confirmation_gate.py:229-330`).
  Ordering hacks keep `dom_xss` from matching `xss` (`leg_tier`, `:466`, R09).
- Each validator's config schema exists only as `cfg.get(..., default)` calls inside the registry.
- The engagement path also picks a validator by substring: `_confirm` uses a long `elif` chain such as
  `"sqli" in low … and "nosql" not in low` (`orchestrator_chain_legs.py:411`, 303 lines, complexity 161).
  That makes three routing mechanisms: `for_finding`, `capability_for_check` and this chain.

**Do.** Each `Validator` class declares a spec: name, a pydantic config model, the checks it handles,
preconditions, tier (live or provisional), and whether it is active or mutating. The registry then becomes
a generic loop. `capability_for_check` becomes a table lookup. Derive `LIVE_VERIFIED_MARKERS` from the
declared tiers, keyed on `categories.canonicalize`, not on substrings.

### 6. One scheduler, not a new pass after each run (L)

**Problem.** Each long live run left time unused, and each time the fix was a new layer:
- `phase_schedule` (after the 8 h run);
- `retry_rounds` (after r3 sat idle for 3.7 h);
- `final_pass` (after r11 had 51 idle minutes, 176 skipped nodes and 283 legs it never tried);
- per-phase deadlines (`_review_deadline`, `_coverage_deadline`, `_worklist_deadline`, `_chain_deadline`, …).

Next to these sit `task_graph`, `run_journal` and `execution_registry`, and `work_queue.py`, a durable leased
priority queue (SC-12) that nothing uses. There are 14 budget, limiter or breaker classes.

**Do.** Make every unit of work a prioritized work item: worklist node, coverage leg, replay, capture
review, chain step. Drain one queue until the deadline. Phases become priority classes, budgets become
admission rules, and retries become re-queues. Then delete `retry_rounds`, `final_pass`, the phase slices
and most per-phase deadlines. This is the change most likely to raise live-run yield.

### 7. Break the 82-module cycle and enforce layers (M)

**Problem.** One strongly connected component holds `store*`, `run_context*`, `safety_gate`, `engagement`,
`experiment`, `server_errors`, the coverage model and some validators. `validators/__init__.py` imports
the registry, so importing the base class loads 89 modules. `EngagementState` types fields as `"object"`
to avoid import cycles (`engagement.py:1007`).

**Do.**
- Quick win: make `validators/__init__.py` stop importing `registry`.
- Then set the layers: domain (`models`, `categories`, `evidence`) → infrastructure (store, transport,
  gate) → validators → engine → API.
- Enforce the layers with `import-linter` contracts in CI.

### 8. Server: an app factory and FastAPI dependencies (M)

**Problem.**
- `server.py:98-99` loads config and builds the Orchestrator at import time.
- Routers are closures inside `build_router(srv)`; `server_routes_investigate.build_router` is 420 lines.
  Each one reads its state through the server module passed in as `srv`, which acts as a service locator.
- Route functions are then copied into `server`'s globals, with reload handling, so tests can call
  `server.<endpoint>` (`server.py:609-645`).
- There are 43 inline `__import__("asyncio")` / `__import__("sqlite3")` calls. The August review flagged
  them; they are still there.

**Do.**
- Write `create_app(config)`.
- Use `Depends(get_orchestrator)` and `Depends(require_auth)`.
- Declare routers at module level.
- In tests, use `TestClient` with `dependency_overrides` instead of the re-exported globals.

### 9. Test through seams, not patches of internals (L, step by step)

**Problem.** The structure is shaped by patch targets:
- `store.py` defines a contract so that `patch.object(store, …)` "reaches every caller".
- `orchestrator.__all__` re-exports private helpers.
- `chain_stage_patch.py` is a production module whose only job is patching stage lookups.
- The ARC-9 tests check "patch reach".

**Do.** Add ports (`Transport`, `ModelClient`, `Store`, `Clock`, `ToolRunner`) with in-memory fakes.
Migrate the most-patched targets first:

| Patch target | Patches |
|---|---|
| `crawler.crawl` | 34 |
| `engagement_builder.build_engagement` | 29 |
| `tool_runner.run_process` | 23 |
| `global_throttle.acquire` | 19 |
| `browser_driver.default_driver` | 19 |

Delete each facade once nothing patches through it. Keep `test_pipeline_gate.py` and its defect-injection
controls (AGENTS.md).

### 10. Typed, strict, single-source config (M)

**Problem.**
- The config has 227 keys and 87 boolean flags.
- The schema allows extra keys and errors don't stop startup; if validation itself raises, `server.py`
  logs "config validation skipped" and starts anyway (`server.py:93-94`).
- 43 production files read raw dicts with `(cfg.get(x) or {}).get(...)`.
- Defaults are repeated in code (see #1).
- Operating profiles cover only about 11 knobs.
- 48 flags are off by default, so whole subsystems (experiments, the iterative agent, the oracle,
  autonomous discovery, retry rounds, the final pass) do not run in the default config.

**Do.** Write one pydantic settings model that mirrors `config.yaml`, with `extra="forbid"` on known
sections. Fail at startup on errors. Pass typed sub-configs to components, and delete the defaults in code.
Make profiles the supported unit, and run the tests for each profile.

### 11. Generate the Python↔Java API contract (S)

**Problem.** `AnalysisModels.java` copies the pydantic models by hand. `test_serialization_roundtrip.py`
checks only the Python half; its docstring says the Java side "stays self-review only". CI now builds and
tests Java (`burp-extension-build`), so a real check is possible.

**Do.** Commit FastAPI's OpenAPI document. Fail Python CI when it drifts. Have Java tests deserialize
JSON fixtures generated from the Python models. Optionally, generate the Java DTOs.

### 12. One oracle authority across the Burp and harness planes (L)

**Problem.** `burp-extension/.../logic/` has 33 `*Logic` classes, such as `CorsMisconfigLogic`,
`OpenRedirectLogic`, `HeaderInjectionLogic`, `MassAssignmentLogic`, `IdentityCompareLogic` and
`JwtForgeryLogic`. They make verdicts that Python validators also make. `ValidationExecutor.java` is 2,034
lines. `execution_planes.py` (experimental, not wired) has `dual_plane_capabilities` and
`authoritative_plane` for exactly this problem.

**Do.** Decide per capability. The suggested rule: the Burp plane executes requests and returns the raw
exchanges, and the Python oracle makes the verdict. Then retire the Java verdict logic, so one rule cannot
give two answers.

### 13. LLM layer: test the 36 agents, prompts as data, one provider port (M)

**Problem.** `ablation_harness.py:3` says: "The 36-agent design is currently an unproven assumption". Only
tests import that harness.
- Agents are Python classes that wrap prompt strings, loaded by a 361-line plugin system.
- Routing runs through `fast_path` (1,027 lines), `coordinator` (531), `agent_families` (277) and the
  fail-open modes.
- A 70-line copy of the routing prompt in `orchestrator_helpers.py:37` is dead; `coordinator.py:209` is
  the live copy.
- `business_logic_agent` and `business_logic_enhanced_agent` overlap.
- 42 modules import `ollama_client`, and `OllamaResult`/`OllamaError` serve as the contract for every
  provider.

**Do.**
- Run the A/B/C ablation on the existing corpus.
- Move prompts to data files with one generic agent class.
- Keep only the specialists the data supports.
- Put a provider-neutral `ModelClient` port in front of Ollama.

### 14. Delete dead, experimental and forked code (S)

**Problem.**
- 7 experimental modules (1,551 lines; ARC-10 open).
- 134 functions and 49 classes that no production code calls (`vulture`).
- 30 production modules imported only by tests.
- The dead routing prompt (#13).
- The `testing/blind-test-kit/harness/` fork (19,896 lines). Its own `HARNESS_IS_STALE.md` says it
  "drifted badly". The August review flagged it.

**Do.** Settle ARC-10 as "delete"; git keeps the history. Replace the fork with an install of a tagged wheel.
Delete production functions that only tests call, unless a roadmap item owns them.

### 15. Separate runtime, evaluation and tests; stop shipping tests (S–M)

**Problem.** The wheel ships 485 test modules and `testing_fixtures` (verified by building the wheel). The
runtime package also holds evaluation and CI tooling: `ar10_*`, `ablation_harness`, `recall_benchmark`,
`eval_*`, `score_provenance`, `coverage_manifest`, `coverage_evidence_case`, `chain_stage_patch`, `suite`,
`audit_allowlist`, `supply_chain`, `lock_preflight`, `verification_snapshot` and `transport_inventory`.
Evaluation-integrity rules exist twice: `evaluation_integrity/{evidence_audit,provenance,health,coverage}`
mirror `harness/{evidence_audit,score_provenance,eval_health,coverage_summary}`.

**Do.** Use `harness/` for runtime, a separate eval package or `tools/`, and a top-level `tests/` directory.
Exclude tests from the wheel. Keep one implementation of each integrity rule.

### 16. Add static gates in CI (S)

**Problem.** CI runs no linter, type checker or import contracts. ruff finds:

| Rule | Count |
|---|---|
| `F401` unused imports (some are deliberate facade re-exports) | 325 |
| `C901` complex functions | 250 |
| `PLR0915` too many statements | 100 |
| `F841` unused variables | 22 |
| `B904` raise without `from` inside `except` | 16 |

61% of functions are fully annotated. Some guards are hand-built instead: `transport_inventory.py` is a
537-line production module that scans the code's AST for raw `httpx` clients, and 20 tests read production
source or its AST.

**Do.**
- Add ruff with a baseline.
- Add mypy over a growing allowlist of modules.
- Add `import-linter` (enforces #7).
- Add a per-function complexity ratchet (enforces #3).
- Move the scanning guard out of the runtime package.

### 17. Persistence: async boundary, numbered migrations, incremental state (M)

**Problem.**
- 22 direct, blocking `store.*` calls run inside `async` functions in 10 files (7 in
  `orchestrator_detect.py`), while 92 other calls go through `to_thread`.
- The engagement state is one JSON blob, rewritten in full on every save (`store_engagement.py:39-49`),
  and the code has instrumentation that measures the cost of these rewrites.
- Migrations are ad hoc: each feature has its own `_X_VERSION` marker,
  `PRAGMA user_version` is "reserved for the fingerprint re-key", and connection setup is about 58
  statements.

**Do.**
- Give the store an async interface, with one writer thread or `aiosqlite`.
- Use numbered migrations recorded in a `schema_migrations` table.
- Save endpoint and finding state as rows, or as patches, instead of whole snapshots.

### 18. A fail-closed error policy (M, step by step)

**Problem.** There are 499 broad excepts and 65 `except: pass`, but only 3 calls to
`telemetry.record_swallowed_exception`. A failed ledger load returns an empty ledger and logs at `debug`
(`evidence_ledger.py:671-673`).

**Do.**
- Define error types: target, policy refusal, infrastructure, bug.
- Allow catch-all handlers only at stage boundaries, and have them set the run to `degraded` with a
  reason.
- Add ruff `BLE001` with a baseline.
- Any path that drops evidence must degrade the run, not log at `debug`.

### 19. Merge the observability streams (M)

**Problem.** Events go to many separate places: `audit_logger`, `telemetry` counters,
`instrumentation`, `activity_feed` (a deque), `model_activity`, the evidence-ledger chain, `run_journal`,
`run_manifest` (JSONL), `job_status` and `run_handoff`. Two of them are hash-chained.

`audit_logger` calls itself "immutable" and "tamper-evident", but it writes through a
`RotatingFileHandler` with `backupCount` (`audit_logger.py:262`), which deletes old files and so breaks the
chain. Only `ollama_client` uses it.

**Do.** Write one event stream per run, correlated by run ID, and build the activity feed, instrumentation
and manifest as views over it. Keep one tamper-evident mechanism, the ledger chain, and correct the
audit logger's claim.

### 20. Comments state invariants; history goes to git; slimmer onboarding (S, then ongoing)

**Problem.**
- The repository tracks 166 Markdown files (36,650 lines), plus 110 session-scratch files under
  `.test-work/`.
- Production code holds about 2,300 ticket-ID references and 10,872 comment lines, many of them history
  ("Session-13: …", "r11 …").
- `CURRENT_STATE.md` points to `reviews/2026-11-19-principal-audit/REMEDIATION_BACKLOG.md` and
  `.test-work/audit-fix-20261120/PROGRAM.md`, which are not in the repository.
- AGENTS.md notes that most token use is in contexts over 150k tokens.

**Do.**
- Comments should explain why the code is as it is now; history belongs in commits and the CHANGELOG.
- Record owner decisions as short ADRs.
- Stop tracking `.test-work/`.
- Fix or remove pointers to untracked files.
- Generate the module map in ARCHITECTURE.md from the import graph.

## Status (updated 2026-12-13)

Done on `claude/friendly-cerf-p0nleg`. Each commit message gives its own verification.

| ID | Item | What landed |
|---|---|---|
| REV-1 | #1 | Per-validator `enabled` flags hold on the engagement legs path. The defect was confirmed by a caller test that failed before the fix. |
| REV-8a | #8 (part) | The 43 inline `__import__` calls became top-level imports. |
| REV-13a | #13 (part) | The dead 60-line copy of the routing prompt was deleted. |
| REV-7a | #7 (first step) | `ValidatorRegistry` is imported lazily: `import harness.validators.base` loads 5 modules, not 89. |
| REV-14a | #14 (part) | Five experimental modules were deleted (ARC-10). `work_queue` stays for #6 and `execution_planes` for #12. |
| REV-14b | #14 (part) | The 19,900-line blind-kit fork was deleted. The kit's driver now runs the real package. |
| REV-16a | #16 (part) | A `lint` CI job runs ruff with the rule sets the tree now passes. Seven undefined annotation names and two duplicate imports were fixed. |
| REV-16b | #16, #3 | A per-function size and complexity ratchet, with a 118-function baseline. |
| REV-11 | #11 | The OpenAPI document is committed; a Python drift test and a Java `ApiContractTest` guard it. |

Open, as separate batches (AGENTS.md: one batch per session):

- **Ready to start**
  - #2 one verdict model;
  - #5 validator specs;
  - #9 test seams;
  - #17 persistence;
  - #18 error policy;
  - #19 observability;
  - #8 the rest (app factory, `Depends`);
  - #16 the rest (mypy allowlist, import-linter after #7, more ruff rule sets).
- **Need an owner decision first**
  - #10: fail-fast config is a behaviour change for existing local configs.
  - #12: which plane owns verdicts.
  - #13: running the ablation needs a model and the corpus.
  - #15: moving 485 test modules to `tests/` touches every suite selection.
  - #20: whether to stop tracking `.test-work/` (110 files), and fixing CURRENT_STATE's pointers to untracked files.
- **Large, after #9**
  - #3 typed stages;
  - #4 explicit run context;
  - #6 one scheduler;
  - #7 the rest (layers).

## Suggested order of work

1. **Weeks 1–2: quick wins that make later work safer.**
   - #16: static gates with baselines.
   - #11: API contract.
   - #14: delete dead code.
   - #7: the `validators/__init__` quick win.
   - #1: the `enabled` defect. Done on 2026-12-13 (REV-1).
2. **Next: the semantic core.**
   - #1: one factory for validators.
   - #2: one verdict model.
   - #5: validator specs.
   - #10: typed config.
3. **Then the structure.**
   - #9: test seams. This comes first, because it lowers the cost of everything after it.
   - #4: explicit run context.
   - #8: app factory.
   - #3: typed stages.
   - #7: enforced layers.
4. **Then the product-level changes.**
   - #6: one scheduler.
   - #13: agent ablation.
   - #12: one oracle authority.
   - #17: persistence.
   - #19: observability.
5. **Ongoing.** #15 package split, #18 error policy, #20 docs.

## What to keep

- The safety design: hard ceilings in `safety_gate.py` that config can only lower, the empty scope that
  fails closed, and refusals of cloud models and of credential headers set by the model.
- Proofs bound to their cases.
- Negative controls in tests, and the defect-injection controls in `test_pipeline_gate.py`.
- The discipline of tying claims to evidence.

None of the 20 items asks to weaken any of these. Several of them (#1, #4, #5, #18) make the safety
guarantees structural, so they no longer depend on every caller remembering a convention.

## Verification and method

- **Environment.** Python 3.13.18 in a fresh virtual environment with `pip install -e ".[dev]"`. This
  succeeded; CURRENT_STATE lists a clean-venv `.[dev]` install as never verified, and this was on 3.13, not
  the 3.14 CI uses. The Java code was not built in this review.
- **Full unittest tier.** `python -m unittest discover -t . -s harness -p "test_*.py"` — **exit 0: 7,593 tests,
  OK, 8 skipped, in 2,572 s (about 43 min)** on Python 3.13.18. The run printed an 18 MB log, mostly
  INFO lines from loopback legs, plus unclosed-socket `ResourceWarning`s: both make failures harder to
  find (see #18 and #19). The smoke, native and evaluation tiers were not run separately.
- **Import graph and cycles.** An AST import graph over `harness/` with Tarjan's strongly connected
  components.
- **Function size and complexity.** An AST walk counting branch points (cyclomatic complexity).
- **Dead code and lint.** `vulture --min-confidence 60`, and `ruff check --select
  F401,F811,F841,B904,PLR0912,PLR0915,C901 --statistics` over production files.
- **Import cost.** `python -X importtime -c "import harness.server"`.
- **Packaging.** `pip wheel --no-deps .`, then listing the archive.
- **Not run.** Live runs, the Burp jar and model accuracy. The `enabled`-flag defect in #1 was later
  confirmed by a caller-level test, which failed before the fix and passes after it (see #1).
