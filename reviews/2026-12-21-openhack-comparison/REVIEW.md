# OpenHack vs AgenticBurp: detection and cleanliness (2026-12-21)

OpenHack: github.com/openhackai/OpenHack at `2789ead` (package 2.1.1, AGPL-3.0), cloned to scratch.
AgenticBurp: this checkout, `c1d0db3` (main after PR #36).

## 1. What was read, and how deeply

| Component | Depth |
|---|---|
| OpenHack docs (README, engine README) | Read in full |
| OpenHack Python pentest engine `src/ph4` (33 files, 7,973 lines) | Every file read in full, including `service/` and `assets/recon_probe.py` |
| OpenHack engine tests (20 files, 3,718 lines) | Read in full. **Not run**: running third-party code in this session was refused, so test results are not claimed |
| OpenHack TypeScript `src/` (55 files, 8,562 lines): pentest harness, code-scanning harness, core, providers, server, CLI, shared | Read in full |
| OpenHack TS tests (43 files, 5,622 lines) | The pentest, code-scanning, chat-actions and server tests read in full; the rest inventoried |
| OpenHack CI (4 workflows), `scripts/`, `install.sh`, `deploy/installer` | Read in full |
| OpenHack web UI (13,900 lines) | Pentest logic read: launch, engagement building, consent, request gate, API client. Run page, graph, form, detail and inbox outlined by function. Generic UI and CSS not read |
| AgenticBurp `harness/` (339 non-test files, 122,530 lines; 485 test files, 142,225 lines) | **Sampled, not read in full.** Read the detection path end to end: `iterative_agent.py` (header, init, prompt, action dispatch), `agents/base_agent.py` and specialist agents, `validators/registry.py` (init, routing), `validators/sqlmap.py` (invocation), `tool_runner.py` (runner and ToolBroker), `experiment.py` (header, kinds), `orchestrator_detect.py` (entry), and the module docstrings of engagement_builder, worklist_investigator, api_surface_*, role_crawl, engagement, fast_path, confirmation_gate, safety_gate and fix_verifier |
| AgenticBurp `burp-extension/` (11,100 main lines, 42 test files) | Inventoried. ValidationExecutor's design comments read |

Verified here: AgenticBurp's `test_iterative_agent`, `test_iterative_typed_actions`,
`test_iterative_header_policy`, `test_safety_gate` and `test_sqlmap_validator` tests:
**196 passed, 22 subtests** (Python 3.13 in a scratch venv; CI uses 3.14).
Function sizes below come from an AST pass over both codebases.
Benchmark figures for either project are **reported, not re-run**.

## 2. The question earlier reviews missed: who drives the tools?

The two projects answer it in opposite ways. This drives most of the detection difference.

### OpenHack: the model holds a shell
- A run is one model with one tool, `bash` (`engine/src/ph4/loop.py:37`). It runs inside a sandbox
  container that holds curl, jq, openssl, nc, Python `requests`/`pyjwt`, Playwright with Chromium,
  sqlmap, jwt_tool, ffuf and SecLists. The model writes free-form commands and scripts, chooses URLs,
  chains requests and decides when to use sqlmap or a browser (`loop.py:81`).
- The validator (`validate.py`) and proof agents (`poc.py`) are also fresh bash agents.
- The harness refuses only a few things:
  - A regex guard refuses destructive SQL, host commands and writes to app files (`guardrails.py:48`).
  - Swarm workers are refused wordlist tools (`swarm.py:117`).
  - Everything else is bounded by the sandbox, the egress allowlist proxy and the per-command timeout.
- The dashboard always runs it the same way (`src/harnesses/pentest/pentests.ts:646-648`):
  - swarm mode with 4 workers;
  - the full run (`whole_run: true`);
  - 2 minutes of mechanical mapping.

### AgenticBurp: the model never runs a tool
- Specialist agents (`harness/agents/*`) are single-shot: one model call over one captured exchange
  returns hypotheses. `validation_hints` may only name registry capabilities and "never a command, URL,
  shell syntax" (`agents/base_agent.py:119`).
- The iterative agent "NEVER controls a raw URL or command" (`iterative_agent.py:16-20`). Its whole
  action space (`iterative_agent.py:575-603`):
  - `mutate`: one query, body, path or JSON value of the captured request;
  - `set_header`: credential and framing headers are refused;
  - `reset`;
  - `stop`;
  - `experiment`: only a mechanism the harness lists as ready. Three kinds exist
    (`experiment.py:51-58`): cross-account private object, browser hash input and browser stored input.
- The harness runs sqlmap, ffuf and the browser, not the model:
  - Routing: the registry matches a finding's class and producing agent to a validator
    (`validators/registry.py:809-865`).
  - sqlmap: "No model-generated command line or URL is ever executed" (`validators/sqlmap.py`,
    class docstring). The harness builds the argv (`:364-375`) and refuses dump and OS flags (`:461`).
  - Containment: tools run through `tool_runner.ToolBroker`, with a pinned image, timeout, output cap
    and egress policy (`tool_runner.py:1077`).
- In Burp, ValidationExecutor has "deliberately no generic 'mutate this request' path controlled by
  model output" (`ValidationExecutor.java:63-65`).

**Consequence.**
- OpenHack's reach is set by the model. It can write a JWT forgery, drive a login in Playwright, chain
  an IDOR into account takeover, or script a two-tenant matrix, all in one turn.
- AgenticBurp's reach is set by its code. A bug is confirmable only if a coded validator or experiment
  covers its class, and the model can only adjust values on endpoints the harness already captured.
- The trade:
  - AgenticBurp gets soundness and blast-radius control: identity, class and verdict come from the
    harness, and only a held control refutes.
  - OpenHack gets open-ended recall, and its soundness depends on the model's own proof script.
- The design choice also follows model size:
  - AgenticBurp runs a local 20B model (gpt-oss-20b in r11) with cloud models refused by default.
  - OpenHack assumes a frontier model: pentests run only on OpenAI or Morph, with reasoning effort
    "high" for OpenAI.
  - Free bash with a small local model would likely do worse, not better. Benchmark it before copying it.

## 3. Detection, component by component

| Area | OpenHack | AgenticBurp | Edge |
|---|---|---|---|
| Surface discovery | `recon.py`/`recon_probe.py`: crawl of 400 pages, JS and Next manifests, robots, sitemap, 10 OpenAPI paths, /graphql, ffuf, per-prefix soft-404 baselines, 405→OPTIONS | `api_surface_*`: spec probe, nested wordlists, Allow mining, response-driven id enumeration, per-prefix soft-404 (`api_surface_probe.py:87-160`), plus Burp proxy history and the site map | About even. AgenticBurp also has captured traffic |
| Role and authorization testing | A fixed AUTHORIZATION_PASS prompt (two tenants plus anonymous, every id route with every method). Carried out by the model | `role_crawl` access matrix keyed by principal, deterministic BFLA and IDOR candidates, cross-identity validator, cross-account experiment with an operator-declared or inferred expectation | AgenticBurp (deterministic, auditable) |
| Exploitation breadth | Anything the model can script with the sandbox tools | Coded validators (44 imported by the registry) plus 3 experiment kinds | OpenHack |
| Work split | Swarm: 7 family intents by priority, graph leases, fair time share, 6 retries, new routes in batches of 60 (`swarm.py:102-345`) | engagement_builder ranking → worklist_investigator drives the iterative agent per node | Different shapes; both prioritise |
| Confirmation | A fresh bash agent replays; a verdict of confirmed needs a control (`validate.py`) | Validator legs plus a 3-state confirmation gate (confirmed, refuted only where the leg is live-verified, unproven capped at medium) | AgenticBurp is stricter |
| Proof | The harness runs the model's PoC twice: plain must print POC-CONFIRMED and exit 0; `control` must not (`poc.py:27,76-79`). Weak point: the same agent writes the attack and the control | ProofRecord from baseline, attack and control sends that the harness built (`experiment.py` header) | AgenticBurp is sounder. OpenHack's covers any class |
| Code-scanning PoC | Written, **never run**; regex warnings only (`tests/harnesses/code-scanning/proof.test.ts`) | None | n/a |
| Severity | Rubric plus CWE and class floors that only raise | Harness-owned class and severity; gate caps unconfirmed findings | Even |
| Dedupe and grouping | LLM duplicate check per arrival, deliberately narrow, fails open (`dedupe.py`); review groups by root cause | c2 root-cause rules; proof and issue dedup still open (CURRENT_STATE open work 5) | OpenHack has it wired in now |
| Coverage | Optional LLM ledger of route × attack class × identity, with gaps fed back | coverage_model and coverage_manifest with registered safety properties (`coverage_manifest --check`) | AgenticBurp is more formal |
| Gray-box | `source_map.py` route extraction for 10 frameworks; `source_hints.py` per-family file pointers | None found | OpenHack |
| Known-issue retest | `issues.py`: mechanical retest with the issue's own PoC and control; a path-stable fingerprint | `fix_verifier.py` exists but is marked EXPERIMENTAL and unwired (ARC-10) | OpenHack |
| Email-dependent flows | Hosted mailbox relay (`mailbox.py`) | None (WSTG WG-5 needs a mail sink) | OpenHack |

Results (reported, not comparable):
- AgenticBurp r11, 23.1 h on Juice Shop: 377 of 1,154 findings confirmed by a proof, 18 root causes.
- AgenticBurp r10 on Juice Shop: 13 of 116 challenges solved.
- OpenHack README: 9 findings confirmed by replay and 8 with a passing PoC, on one 12-minute engagement.

The two have never run on the same target, so no detection ranking by numbers is possible. The
cheapest real comparison is OpenHack on the same owned Juice Shop (`127.0.0.1:3002`), with the
challenge scoreboard as the oracle.

## 4. What AgenticBurp could take from OpenHack
1. **An open-ended exploit leg, kept in a box.** Not free bash on the host. One option is a sandboxed
   bash or Python worker for a single finding, which:
   - gets only the in-scope origin through an allowlisting proxy;
   - must leave a PoC that the harness runs with a control, the way `poc.py` does;
   - covers classes that no coded validator covers. Confirmation would still come from the harness run.
2. **Gray-box route extraction** when source is available: a `source_map.py`-style regex extractor
   feeding engagement_builder.
3. **Known-issue retest**: wire in `fix_verifier.py` or delete it (an ARC-10 decision already open),
   and use a host|CWE|method + normalised-path fingerprint like `issues.py`.
4. **A narrow dedupe as findings arrive**, before validation spend, like `dedupe.py`, which keeps a
   finding when unsure. It is the counting half of open work item 5.
5. **A mail sink** for reset, verify and magic-link flows (WG-5).

## 5. What OpenHack would gain from AgenticBurp
- A harness-built control instead of a model-written one. In OpenHack the same agent writes both the
  attack and the control (`poc.py`), so one wrong check can pass both runs.
- A deterministic access matrix instead of a prompt procedure. OpenHack's own `variants.py` comments
  record IDOR being found unevenly between runs.
- Scope below the host level. OpenHack enforces hosts at the proxy. Out-of-scope paths are only prose
  in the model's notes ("The owner says this is out of scope and must not be tested",
  `web/src/pages/pentests/NewPentest.tsx:233`).

## 6. Cleanliness

| Measure | OpenHack | AgenticBurp |
|---|---|---|
| Non-test code | 7,973 Python lines (engine), 8,562 TS, 13,900 TSX/CSS | 122,530 Python lines, 11,100 Java |
| Test code | 3,718 Python lines, 5,622 TS lines | 142,225 Python lines, 42 Java test files |
| Python functions >100 / >200 lines | 4 / 2 of 348 | 115 / 38 of 4,634 |
| Longest functions | `pentest.py:446 run` 541, `loop.py:359 run` 284; TS `scanner.ts scan()` about 433 | `orchestrator_detect.py:120 _analyze_inner` 886, `orchestrator_chain_legs.py:38 _engagement_stage_legs` 715, `orchestrator_chain_coverage.py:19` 592, `sqlmap.py:228 _validate_request` 474, `orchestrator_chain_finish.py:18` 472, `orchestrator_confirm.py:632 _validate_findings` 450 |
| Ticket and history tags in code | Rare | 879 ticket-id tokens (ARC-9, I05-A2, W-16, ...) across non-test Python |
| Root and docs Markdown | README and engine README | 15 root `.md` files, 35 in `docs/`, plus `reviews/` and `archive/` |

Notes:
- **AgenticBurp's ARC-9 split moved functions into files without splitting the functions.** The
  orchestrator is now 14 files (8,678 lines), but its stages are still single functions of 370 to 890
  lines. That is the biggest readability cost found here.
- AgenticBurp comments explain *why* (good), but many narrate history and ticket ids inline (for
  example `orchestrator_detect.py:56-110`, `iterative_agent.py:618-652`). History belongs in git and
  CHANGELOG, and it makes the control flow hard to follow.
- AgenticBurp has unwired library modules: `fix_verifier.py` says "No production code imports this
  module". The ARC-10 decision on them is still open.
- Doc drift: `api_surface_discovery.py`'s docstring says any non-404 response is a real route, while
  `api_surface_probe.py` does soft-404 calibration.
- OpenHack's provider retry and transient-error loop is copied three times: `openai.ts`,
  `anthropic.ts` and `chat-completions.ts`.
- OpenHack's server maps errors to HTTP status by regex over error messages (`server/index.ts`),
  which is fragile.
- OpenHack has misplaced and duplicated doc comments in `pentests.ts:92-93`,
  `shared/pentest.ts:370-371,396-397` and `workspace.ts`.
- **OpenHack has a dead setting.** An engagement stores `reconMinutes` (default 5,
  `tests/harnesses/pentest/pentests.test.ts:92`), but every run sends `MIN_MAPPING_MINUTES` = 2
  (`pentests.ts:646`, asserted at `pentests.test.ts:213`).
- OpenHack's `runner.ts:149` mounts `/var/run/docker.sock` into the runner container, which gives that
  container control of the host's Docker. The runner holds only the engine, but this is the strongest
  privilege in its design.
- OpenHack's `web/src/pages/pentests/PentestRunPage.tsx` is 1,050 lines with about 30 components in
  one file.
- Both test suites are strong and use fakes, with no model calls:
  - OpenHack: one end-to-end runner test over HTTP with a fake sandbox, model and client
    (`engine/tests/test_service_server.py`), plus TS tests that drive a fake Python harness through the
    real `LocalPentests`.
  - AgenticBurp: more than ten times the test code. Its CI gates (smoke, precondition, coverage
    manifest) are more formal.

**Verdict on cleanliness.** OpenHack is far smaller and easier to read. It has a few long functions
and some copied code. AgenticBurp is much larger and better gated, but its main orchestration
functions are very long. Splitting `_analyze_inner` and the four `_engagement_stage_*` functions into
named steps would do more for readability than any further module split.

## 7. Safety, briefly
- OpenHack:
  - The sandbox is strong: internal network, read-only root, all capabilities dropped, uid 10001,
    memory and pid limits, and egress only through an allowlisting, pacing, DNS-pinning proxy that
    logs every decision.
  - A traffic marker header is checked before the run starts.
  - Two-step consent in the UI, and a chat agent cannot launch a pentest itself.
  - Weak points: the model has a free shell, out-of-scope paths are prose only, and the Docker socket
    is mounted into the runner.
- AgenticBurp:
  - Every send goes through one transport and gate; `active_enabled` is off by default.
  - Hard ceilings in `safety_gate.py` that config cannot raise; mutating replay needs an opt-in.
  - The model can never choose a URL, host, method or credential.
  - Cloud models are refused by default.
  - Its exposure is smaller by construction.

## 8. Open checks
- Run both on the same owned target with the same oracle before drawing detection conclusions from
  numbers.
- OpenHack's test suites were read, not run, in this session.
- AgenticBurp's full suite and its Java tests were not run here. The 196 tests above are the only
  ones run.
