# RedAmon, ARTEX, OpenHack and AgenticBurp: comparison and combined plan

Date: 2026-12-21. Companion to `reviews/2026-12-21-openhack-comparison/REVIEW.md`.

Projects and versions read:

| Project | Commit | Licence | Language |
| --- | --- | --- | --- |
| RedAmon (samugit83/redamon) | `c0dc5f8`, 2026-12-18, v8.0.7 | MIT | Python, TypeScript |
| ARTEX (BaaRai/ARTEX) | `1f3d0d5`, 2026-12-21 | AGPL-3.0 | Go, Next.js |
| OpenHack (openhackai/OpenHack) | as in the companion review | AGPL-3.0 | Python, TypeScript |
| AgenticBurp | this checkout | MIT | Python, Java |

## 1. What was read, and what was not

The method was the same as the OpenHack review: docs first, then architecture and workflow, then code. Every claim below cites a file. RedAmon has about 636k lines of non-test code and ARTEX about 290k, so neither was read line by line. Core files were read in full. Everything else was outlined or measured, and is labelled that way.

**RedAmon**

- Docs read:
  - `README.md`: lines 1–795 in full, the rest by outline.
  - `docs/readmes/README.AGENTIC_SYSTEM.md`: overview, state machine, tool execution and MCP, tool confirmation gate, output analysis, guardrails, Rules of Engagement and stealth mode, about 1,000 of its 4,986 lines. The other chapters by outline.
  - `README.SECURITY_POSTURE.md` §§10–13 and §20 (residual risks).
  - `README.KALI_SANDBOX.md` §7 (the network).
  - `README.TRAFFIC.md`, the proxy_brain sections (lines 1199–1284).
- Code read in full:
  - `agentic/orchestrator_helpers/roe_gate.py` (207 lines)
  - `agentic/prompt_safety.py` (125)
  - `agentic/orchestrator_helpers/finding_guard.py` (43)
- Code read in part:
  - `agentic/project_settings.py:60-110`
  - `agentic/tools.py:2868-3120` (`PhaseAwareToolExecutor.execute`, `_execute_routed`)
  - `agentic/traffic_tools.py:571-623`
  - The headers of `agentic/orchestrator_helpers/productivity.py` and `agentic/code_intel/analyst.py`
  - Outlines of `fireteam_deploy_node.py` and `lats.py`
- Measured: function lengths in `agentic/`, `recon/` and `recon_orchestrator/`.
- Not read: `webapp/` (313k lines), the recon modules, `graph_db/`, plugins, the AI Gauntlet, CypherFix and the vulnerability skill prompts (one was grepped).

**ARTEX**

- Docs read:
  - `README.md` lines 1–387
  - `docs/ARCHITECTURE.md` and `docs/vulnerability-traffic-evidence.md`, in full
  - `docs/SANDBOX.md` lines 1–140
  - `egress-guard/README.md`, in full
- Code read in part:
  - `server/finding_verification.go:143-215`
  - `db/finding_traffic.go:530-640`
  - `agent/toolcatalog.go:1-120`
  - `agent/promptcatalog.go:65-100`
- Outlined or listed: `sandbox/policy.go` (outline), `intercept/target_gate.go` (header), `wire/` (file list), `skills/` (all 18 names and two headers).
- Measured: Go function lengths across the repository.
- Not read: `server/` beyond the verifier, `traffic/`, `web/`, `db/` beyond the two files above, and the Android and Ghidra paths.

Nothing from either project was run. Third-party code stays read-only in this session.

## 2. Who drives the tools

This is the axis that earlier reviews missed. Three of the four projects hand the model real tools; AgenticBurp does not.

| | AgenticBurp | OpenHack | RedAmon | ARTEX |
| --- | --- | --- | --- | --- |
| Model runs a tool | No. Typed actions only: mutate, set_header, reset, stop and three experiment kinds (`harness/iterative_agent.py:16-20`, `:575-603`). | Yes. One `bash` tool in a Docker sandbox (`loop.py`). | Yes. About 22 MCP tools in a per-person Kali container, including a full shell, `execute_code`, Metasploit and Hydra (`project_settings.py:73-88`). | Yes. The SDK's Bash, Read, Write, Edit, Grep and Glob, plus domain tools, RawHTTP and RaceHTTP (`agent/toolcatalog.go:36-46`, `agent/wiretools.go:60-63`). |
| Parallel agents | Specialist agents, single-shot | 4 swarm workers, always | Fireteam: at most 5 members and 3 running at once, no recursion, phase fixed (`fireteam_deploy_node.py:513,533`) | A planner plus N workers, each claiming one intent (`docs/ARCHITECTURE.md` §3) |
| Phases | `active_enabled` off by default | none | informational, then exploitation, then post-exploitation, enforced in the executor (`tools.py:2892-2899`) | Goals, intents and budgets |

## 3. Detection: who decides a finding is real

| | AgenticBurp | OpenHack | RedAmon | ARTEX |
| --- | --- | --- | --- | --- |
| Judge | The harness validator, chosen by class (`validators/registry.py:809-865`) | A harness-run proof (`poc.py`) | The model: a `chain_findings` entry with confidence ≥ 80 records a confirmation (`finding_guard.py:1-9,36-42`) | The server marks a finding verified when three checks pass (`server/finding_verification.go:143-215`), below |
| Control | Built by the harness | Written by the model | None required | A `baseline` role exists but is optional (`docs/vulnerability-traffic-evidence.md`) |
| Proof re-run | Yes | Yes | No | No (a separate `retester` agent can re-run on request) |
| Reach | 44 coded validators | Whatever bash can do | 40+ recon tools, Metasploit, nuclei, a white-box analyst | Kali tools, raw HTTP, HTTP/2 single-packet races (`wire/race.go`), Android, Ghidra |

ARTEX's three verification checks:

1. A `proof` or `verification` exchange is bound to the finding.
2. The model declares a proof level of 3 or more.
3. Every quote the model gives appears verbatim in the bound response body.

This is a receipt check, not a causal one. It shows the quoted text was really served; it does not show the payload caused it.

**Verdict.** RedAmon and ARTEX reach much more of a target than AgenticBurp, but their "confirmed" means "the model says so", or for ARTEX "the model says so, and the quotes are real". Only AgenticBurp and OpenHack re-run the proof against a control. AgenticBurp's is the stricter of the two, because it builds the control itself.

## 4. Safety: where scope is enforced

| | AgenticBurp | OpenHack | RedAmon | ARTEX |
| --- | --- | --- | --- | --- |
| Network | `allowed_hosts` and `safety_gate` on every request; `ToolBroker` egress policy | Egress allowlist proxy and a marker header | The Kali network is a NAT bridge, "not internal (the tools need NAT egress)" (`README.KALI_SANDBOX.md` §7) | Per-task `internal: true` network and an egress proxy that denies by default, with DNS pinning, metadata blocked and a JSONL log (`docs/SANDBOX.md`, `sandbox/policy.go`) |
| Per-call scope check | Yes | Through the proxy | No host check in `execute()` (`tools.py:2868-3115`). Excluded hosts reach only the prompt (`prompts/base.py:945`) and curl session attach (`tools.py:281`). proxy_brain replays are host-pinned (`traffic_tools.py:571-593`). | Target gate on declared targets, plus the egress proxy on sockets |
| Hard floor | `safety_gate` ceilings | `refuse_damage` | gov, mil, edu and intergovernmental block, cannot be turned off (`hard_guardrail.py`) | Never-allowed address ranges (`sandbox/policy.go:174-217`) |
| Agent widens scope | No | Not checked | Not checked; only the prompt forbids it | No. Agent-added scope rows are coverage-only and never reach egress (`egress-guard/README.md`) |
| Human gate | 3-state confirmation gate | none | `DANGEROUS_TOOLS`, confirm per call or per wave | Approval rules by string, regex or argv prefix, recording who decided |
| Prompt injection | Nonce fence (`agents/base_agent.py:414`) | none seen | Nonce fence (`prompt_safety.py`) | Nonce fence (`agent/untrusted_boundary.go`) |

RedAmon's shell tools can reach any host, as long as an operator confirms each call (on by default) and the model obeys the prompt. ARTEX enforces scope in the network. Exploratory mode should take ARTEX's approach.

## 5. Cleanliness

| | AgenticBurp | OpenHack | RedAmon | ARTEX |
| --- | --- | --- | --- | --- |
| Non-test code | 122,530 Python + 11,100 Java | about 30k | 636,092 | 289,557 |
| Test code | 142,225 | not counted | 851,214 | 231,742 |
| Functions over 100 lines (and over 200) | 115 (38) of 4,634 | 4 (2) of 348 | `agentic/`: 76 (16) of 4,163; `recon/`: 144 (53) of 2,716 | 189 (41) of 6,939 |
| Longest function | `_analyze_inner`, 886 | `pentest.run`, 541 | `think_node`, 2,102 (`think_node.py:358`) | `runIngestAndroidSurface`, 531 |

Other notes:

- RedAmon documents 53 residual risks (`README.SECURITY_POSTURE.md` §20). Among them: target-facing containers run without seccomp or AppArmor, scan containers hold the Neo4j credential on the host network, and secrets are stored in plaintext.
- ARTEX keeps an HTTP mux of about 270 routes in one 359-line function (`server/server.go:893`).

Two warnings that affect the plan:

- **Things not to port.** RedAmon's stealth mode is prompt rules for avoiding intrusion detection (`prompts/stealth_rules.py`). ARTEX ships an `edr-bypass-re` skill. Neither is ported.
- **ARTEX provenance.** ARTEX is a community continuation of a deleted repository and depends on `github.com/Autumn-27/norma`. A mirror's description makes claims about its earlier use that this review has not checked. Treat it as reference reading, not something to run.

## 6. What each project does best

- **AgenticBurp.** The harness is the only judge and builds its own controls. It ships 44 validators, safe defaults and Burp integration, and the model never picks a URL.
- **OpenHack.** Real tools with a harness-run proof. Also an egress proxy, gray-box route extraction, and a retest of known issues.
- **RedAmon (MIT, so its code can be reused with attribution).**
  - Productivity score with an axis ledger, which catches slow loops (`productivity.py`).
  - Phase gating plus Rules of Engagement that a checker enforces in code (`roe_gate.py`).
  - proxy_brain: model-written analysis over captured traffic. Sends are host-pinned, gated by phase and capped at 1,000 a session (`api.py:5482,5671,5885`).
  - A white-box analyst whose citations are checked by code (`code_intel/analyst.py:15-17`).
  - Bounded fireteam waves, and recon collected before the agent starts.
- **ARTEX (AGPL, so ideas only).**
  - Egress denied by default for each sandbox, and the agent cannot widen scope.
  - Evidence bound to traffic with SHA-256 and checked offline (`cmd/artex-evidence-verify`).
  - An approval grammar based on argv prefixes, and token and turn budgets per task and per intent.
  - RawHTTP and HTTP/2 single-packet races.
  - An "adversarial gate" prompt: argue against a finding on five axes and state a measured impact (`agent/promptcatalog.go:77-90`).

## 7. Combined plan: Safe mode and Exploratory mode, one judge

Core rule: **in exploratory mode the model may drive tools, but only the harness can confirm a finding.** Whatever exploration produces is a lead until a harness-run proof against a harness-built control reproduces it. Safety lives in the sandbox and egress layer, not in the prompt.

### Phase 0: prerequisites

Finish the OpenHack-review cleanliness items still open on `refactor/integration` (section 8): 21, 23 and 28 are open; 22, 25, 26 and 29 are partly done. Above all, split `_analyze_inner` (872 lines on the branch) and add a registry test for which validator each lead goes to.

### Phase 1: exploratory sandbox, egress first

This is ARTEX's pattern, re-implemented.

- Extend `ToolBroker` (`harness/tool_runner.py:1077`) into a sandbox per run:
  - a read-only root, `cap-drop ALL`, `no-new-privileges`, pids, memory and CPU limits;
  - no `docker.sock` mount (contrast OpenHack `runner.ts:149`);
  - attached only to an `internal` network for that run.
- Add an egress proxy per run:
  - It allows only `allowed_hosts`, denies everything else, and pins DNS.
  - Metadata, loopback, link-local and RFC1918 are denied unless they are in scope.
  - One JSONL line per connection.
- The agent can never add scope. A new host the agent finds is a coverage note until the operator approves it, the rule ARTEX states in `egress-guard/README.md`.
- Acceptance tests:
  - From inside the sandbox, a request to an out-of-scope host, the metadata IP or a rebinding name fails.
  - A scope row the agent proposes does not change egress.

### Phase 2: exploratory agent loop

- Tools, in steps:
  1. `http_send`: a host-pinned replay with mutations through the harness transport, the RedAmon proxy_brain rule (`traffic_tools.py:571-593`).
  2. Read-only analysis code over captured traffic.
  3. A browser.
  4. Behind a second opt-in, `bash` in the Phase 1 sandbox.
- Gates:
  - Reuse the 3-state confirmation gate for a dangerous-tool set.
  - Add approval rules by argv prefix.
  - Phases go from recon to active, and active needs `validators.active_enabled`.
- Budgets: tokens, turns, sends (500 by default), wall clock, and a spend cap for cloud models.
- Loop control: a productivity score with an axis ledger. Port it from RedAmon, which is MIT, keeping its notice.
- Parallelism: bounded waves with no recursion and a fixed phase.
- Prompt: keep AgenticBurp's nonce fence, and add an adversarial-gate checklist written in this project's own words, not copied from ARTEX.

### Phase 3: leads become findings only through the harness

- Build on the leads queue (`harness/leads.py`) and the hash-chained evidence ledger (`harness/evidence_ledger.py`) that main already has. The branch already marks a tool-reported confirmation as suspected, not confirmed.
- A `Lead` records:
  - class, URL and parameter;
  - the IDs of the baseline and proof exchanges;
  - the claimed oracle and a measured impact;
  - an attempt log.
- `validators/registry.py:for_finding` routes the lead:
  - If a coded validator exists, the harness re-runs the proof against its own control. A pass gives the normal *confirmed* tier.
  - If none exists, the harness replays both the baseline and the proof and requires the difference to reproduce. Quotes are checked against the stored bodies, which are hashed. A pass gives a new tier, *exploratory-reproduced*, reported below *confirmed*.
  - Anything else stays a lead, with the counterevidence recorded.
- Precision gate: the *confirmed* tier's false-positive rate in exploratory mode must equal safe mode's on the same targets.

### Phase 4: new detection reach

1. An HTTP/2 single-packet race validator. Today the race validator uses an `asyncio.gather` burst (`validators/race_condition_validator.py:4-9`).
2. A raw-HTTP send primitive for the smuggling validator.
3. A white-box `code_analyst` that only reads, and whose citations code checks (file exists, line in range, symbol nearby). It feeds leads, never findings.
4. Memory across runs of what was tried and failed, kept in local storage rather than Neo4j.
5. A retest of known issues, as in OpenHack `issues.py`.

### Phase 5: models

- Larger models come through the existing opt-in provider (`harness/llm_provider.py`).
- Cloud models stay behind their own switch (`ollama.allow_cloud_models: false` today), with redaction before sending and the Phase 2 spend cap.
- RedAmon's Agent in the Loop (an outside Claude Code or Codex session as the brain) can come later.

### Configuration

- Add an `exploratory:` block to `harness/config.yaml` with `enabled: false`. Turn it on only in `config.local.yaml`.
- Turning it on also needs an engagement acknowledgement: target, dates and the operator's name.
- Every report shows a red banner while the mode is on.
- An `operating_profile` can never turn it on.

### Evaluation

- Run safe and exploratory modes on the `testing/` targets and report each tier's precision and recall separately.
- Never read answer keys; follow the AGENTS.md rules.
- Call exploratory mode done only when it adds confirmed findings without lowering confirmed precision.

### Not ported

- Stealth or evasion modes and EDR-bypass material.
- Metasploit, post-exploitation and reverse shells.
- Credential brute force by default.
- Auto-approval of scope widening (ARTEX Turbo approves only inside the approved scope; keep even that out).
- `docker.sock` mounts.
- Code or prompt text from AGPL projects.

## 8. Improvements, checked against the refactor branch

39 improvements remain after checking against `refactor/integration` at `cfc1d88f` (2026-12-21, 252 commits ahead of `main`). Changes from the earlier 50:

- 9 dropped: 7 already exist, most of them already on `main`, which I had only sampled; 2 don't apply.
- 2 pairs merged.
- 14 narrowed to what is still missing.

Tags: **RA** is RedAmon and **AX** is ARTEX; **[P1]** to **[P4]** name the plan phase; *(check first)* means not yet confirmed.

### Dropped: already done or not applicable

| Earlier item | Where it already exists | Since |
| --- | --- | --- |
| 17 Evidence stored by hash | `harness/evidence_ledger.py`; blob hashes checked by `tools/verify_evidence_ledger.py --check-blobs` | main |
| 18 Offline evidence verifier | `tools/verify_evidence_ledger.py`: hash chain per finding, `--expect-digest` | main |
| 26 Precise negatives | `controlled_negative` results, kept per principal (`confirmation_gate.py:742-744`) | main |
| 27 Facts apart from findings, with provenance | Ledger events HYPOTHESIS, OBSERVATION and VALIDATION_DECISION, each with a provenance envelope (`evidence_ledger.py:47-55`) | main |
| 29 DNS pinned at connect time | AddressPins in `run_context_destination.py` | main |
| 48 Test that every send uses the run's gate | `test_transport_inventory.py`; the branch adds "no validator sends outside its run" | main, tightened on the branch |
| 50 Residual-risks list | `docs/LIMITATIONS.md`, linked from `SECURITY.md` | main |
| 37 Model-based safety checks fail closed | Not applicable: no model-based safety check exists. The branch adds a fail-safe error policy (`docs/ERROR_POLICY.md`) | branch |
| 43 Imports only tighten settings | Not applicable: I found no plugin or document import that sets configuration | — |

### Detection

1. Send race requests as one HTTP/2 single packet; the race validator fires an asyncio.gather burst (AX `wire/race.go`). [P4]
2. Add a byte-exact raw-HTTP send. The smuggling validator itself says ordinary httpx "cannot prove raw desync framing" (`http_request_smuggling_validator.py:203-212`). [P4]
3. Give exploratory mode a host-pinned `http_send` (RA `traffic_tools.py:571-593`). [P2]
4. Let the model search, diff and map parameters over captured traffic, with no sending (RA proxy_brain). [P2]
5. Rate each step and check the rating against harness-owned state growth (RA `productivity.py`). [P2]
6. Track the dimension the agent keeps holding constant, and name it after 3 failures (RA axis ledger). [P2]
7. Fingerprint responses, so identical empty replies count as no progress (RA `_output_fingerprint`). [P2]
8. Make re-plans list at least 2 hypotheses with a probe that separates them, and reject near-copies of the last plan (RA Deep Think). [P2]
9. Set a recon budget that pushes the agent to commit to a class (RA `recon_budget_block_reason`). [P2]
10. Add a read-only white-box analyst whose citations code checks; it feeds leads only (RA `code_intel/analyst.py`). [P4]
11. Remember what failed against each host. `pattern_memory.py` already records, across hosts, which endpoint shapes turned out vulnerable; add the failures, so later runs skip dead ends. [P4] *(narrowed)*
12. Let parallel agents search each other's traces (AX `search_all_worker_traces`). [P2]
13. Run agents in bounded parallel waves with mutex groups for stateful tools (RA fireteam). [P2]
14. Let an operator record an MFA or CAPTCHA login for the harness to replay (AX). *(check first)*
15. Surface "confirmed" in model text that has no structured lead, and never record it for the model (RA `finding_guard.py`). [P3]

### Proof and evidence

16. Give exploratory leads the baseline, attack and control roles the validators already use (`experiment.py`), and require a baseline for *confirmed*. [P3] *(narrowed)*
17. Make a report state the ledger digest it was built from, and flag it stale when a later FINDING_REVISION arrives. *(narrowed)*
18. Check quotes in model-written text (lead explanations, agent rationales) against stored bodies. [P3] *(narrowed)*
19. Add a proof basis (live, lab or static) and an impact level to the existing evidence maturity: unverified, tool_reported, controlled_negative, confirmed_observation. *(merges earlier 21 and 24)*
20. Add counterevidence and confidence-rationale fields (AX).
21. Give every validator a measured impact; the race validator already reports "N of M" (`race_condition_validator.py:620-632`). *(narrowed)*
22. Cap the objects not owned at 3 per finding and record their IDs; cleanup sends already carry a restore reference (branch `ba155875`). *(narrowed)*
23. Don't report low-impact oracles on their own unless they chain into impact (AX). *(check first, against the severity rules)*

### Safety

24. Refuse CGNAT (100.64.0.0/10), NAT64 (64:ff9b::/96) and 6to4. Link-local, multicast, reserved and IPv4-mapped addresses are already refused (`run_context_destination.py:63-76`). [P1] *(narrowed)*
25. Treat any host the agent proposes as a coverage note until the operator approves it (AX). [P1]
26. Add approval rules by argv prefix, and record each decision's actor in the ledger's AUTHORIZATION_DECISION events (AX). [P2] *(merges earlier 32 and 33)*
27. Enforce phases in the executor, not only in the prompt (RA). [P2]
28. Enforce engagement dates and a time window in code; `scope_lock.py` already pins hosts (RA RoE). *(narrowed)*
29. Add a floor for government, military and intergovernmental targets that can't be turned off (RA `hard_guardrail.py`).
30. Give each parallel agent its own confirmation channel (RA).
31. Add a per-intent turn budget and a wrap-up reserve; a global token budget already exists (`effort_budget.total_tokens`). [P2] *(narrowed)*
32. Back off on 429 and 503 from targets. The send ceiling and `global_throttle.py` exist, but I found no handling of a target's throttling replies. [P2] *(narrowed)*
33. Check that an engagement cancel reaches tool process groups. `tool_runner.py` runs tools in their own group, and the branch fixed cancels lost inside httpx (`1ab88345`). *(check first, narrowed)*
34. Seal stored credentials at rest (AX `db/secrets.go`). *(check first)*
35. Refuse model endpoints that resolve to metadata IPs; `llm_provider.py:147,152` pass `base_url` on unchecked (RA `llm_url_guard.py`).

### Operations

36. Let the operator queue a course correction without restarting the run (AX steer box).
37. On an environment failure, stop and ask the operator for one command, never hunt for a bypass (AX). [P2]
38. Record who cancelled a run and why; budget stops already record `stop_reason`. *(narrowed)*

### Cleanliness

39. Add a test that fails when a vulnerability class maps to no validator. The branch's single factory with declared routing (`validators/factory.py`) is the place for it. *(check first)*

### The OpenHack review's 36 on the branch

Across the harness the branch has 107 functions over 100 lines and 31 over 200, of 4,796. Main has 115 and 38, of 4,634. The other items of the 36 are unchanged as far as searches show.

| Item | Status on refactor/integration |
| --- | --- |
| 14 Retest through `fix_verifier.py` | The module is deleted; the retest idea is still open |
| 16 Runnable reproduction script | Partly: `reproduction_recipe` exists in the evidence ledger on main; check the export |
| 21 Split `_analyze_inner` | Open: 872 lines (886 on main) |
| 22 Split the stage functions | Partly: finish 472 → 78 and legs 715 → 475; coverage (586) and worklist (376) unchanged |
| 23 Split the sqlmap and confirm functions | Open: 473 and 461 lines |
| 24 Table-driven validator registry | Done: `registry.py` is 299 lines, plus `validators/factory.py` |
| 25 Function-length gate | Partly: an 80-line limit with a shrink-only ratchet, on the engagement modules only (`ff907fe2`) |
| 26 Ticket ids in comments | In progress: a ratchet; 724 references left in released files |
| 27 Unused modules | Done: deleted |
| 28 `api_surface_discovery.py` docstring | Open: unchanged |
| 29 Consolidate the docs | Partly: 32 files in `docs/` (35 on main); still 15 at the root |
