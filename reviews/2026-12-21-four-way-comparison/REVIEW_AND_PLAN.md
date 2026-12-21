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

Land the safety and cleanliness items 17–30 from the OpenHack review first, so the new mode builds on clean code. Above all, split `_analyze_inner` (886 lines) and add a registry test for which validator each lead goes to.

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

## 8. 50 improvements beyond the OpenHack review

These 50 add to the 36 in `reviews/2026-12-21-openhack-comparison/REVIEW.md` and its doc. Items already there are left out: the retester through `fix_verifier.py`, sandbox hardening, egress logging, function splits and coverage feedback.

How to read the tags:

- **RA** is RedAmon (MIT, so code can be reused with attribution). **AX** is ARTEX (AGPL, so ideas only).
- **[P1]** to **[P4]** name the plan phase that needs the item.
- *(check first)* means AgenticBurp may already have it.

### Detection

1. Send race requests as one HTTP/2 single packet; today the race validator fires an asyncio.gather burst (AX `wire/race.go`). [P4]
2. Add a byte-exact raw-HTTP send for the smuggling validator (AX `wire/rawhttp.go`). [P4] *(check first)*
3. Give exploratory mode a host-pinned `http_send`: the model picks the changes, the harness sends them, and the host is fixed (RA `traffic_tools.py:571-593`). [P2]
4. Let the model search, diff and map parameters over captured traffic, with no sending (RA proxy_brain read functions). [P2]
5. Rate every step and check the rating against harness-owned state growth, not the model's claim (RA `productivity.py`). [P2]
6. Track the dimension the agent keeps holding constant, and name it after 3 failures (RA axis ledger). [P2]
7. Fingerprint responses, so identical "200, empty" replies count as no progress (RA `_output_fingerprint`). [P2]
8. Make a re-plan list at least 2 hypotheses with a probe that separates them. Reject a plan too similar to the last one (RA Deep Think and Jaccard check). [P2]
9. Set a recon budget: after N recon steps, push the agent to commit to a class (RA `recon_budget_block_reason`). [P2]
10. Add a read-only white-box analyst whose citations code checks; it feeds leads only (RA `code_intel/analyst.py:15-17`). [P4]
11. Remember across engagements what failed against a host, so later runs skip dead ends. This differs from OpenHack review item 31, which resumes one run (RA EvoGraph, kept local). [P4]
12. Let parallel agents search each other's traces for hidden parameters and error messages (AX `search_all_worker_traces`). [P2]
13. Run agents in bounded parallel waves: no recursion, a fixed phase, mutex groups for stateful tools (RA fireteam, `TOOL_MUTEX_GROUPS`). [P2]
14. For MFA or CAPTCHA targets, let an operator record the login and the harness replay it (AX browser extension and take-over). *(check first)*
15. When the model's text says "confirmed" but it made no structured lead, surface that next turn and never record it for the model (RA `finding_guard.py`). [P3]

### Proof and evidence

16. Give each bound exchange a role (baseline, proof, verification, supporting), and require a baseline for *confirmed* (AX `traffic_refs`). [P3]
17. Store evidence by hash, apart from captured traffic, so pruning captures never breaks a finding (AX evidence store). [P3]
18. Ship an offline verifier for exported evidence bundles that checks hashes, lengths and manifests (AX `artex-evidence-verify`).
19. Version evidence, and reject a report written against evidence that changed meanwhile (AX `evidence_version`).
20. Check report quotes verbatim against stored bodies in code (AX `finding_verification.go`). [P3]
21. Record a proof level from 0 to 4 on each finding, set by the harness rather than declared by the model.
22. Add counterevidence and confidence-rationale fields to each finding (AX).
23. Require a measured impact with its denominator, such as "3 of 20 payloads returned rows" (AX quality gates).
24. Label how each finding was proven: executed live, executed in a lab, or static only (AX).
25. Set testing bounds: touch at most 3 objects you don't own, record their IDs and restore originals (AX).
26. Record precise negatives ("class X tested on Y with Z: clean"), and count zero findings as a valid result (AX).
27. Keep facts apart from findings, with provenance computed by the harness, not supplied by the model (AX `record_fact`).
28. Don't report low-impact oracles (account enumeration, timing differences, permissive CORS) on their own unless they chain into impact (AX). *(check first, against the severity rules)*

### Safety

29. Pin DNS at connect time, so a rebinding name can't slip through (AX `PinnedDialer`, ADR-002). *(check first, against TargetTransport)*
30. Deny address ranges that are never allowed, including IPv4-mapped and NAT64 forms, CGNAT and management overlays (AX `IsNeverAllowedPrefix`). [P1]
31. Treat any host the agent proposes as a coverage note until the operator approves it (AX egress-guard). [P1]
32. Make approval rules match a command's argv prefix, so pipes, wrappers and `sh -c` never inherit an allow (AX `intercept/argv_compound.go`). [P2]
33. Record who made each approval decision: human, rule, model or system (AX). *(check first, against the confirmation gate)*
34. Enforce phases in the executor, not only in the prompt (RA `tools.py:2892`). [P2]
35. Encode the engagement terms in code: dates, a hard time window, excluded hosts, forbidden tool categories and a maximum phase. RedAmon leaves the window advisory; make it hard (RA `roe_gate.py`).
36. Add a hard floor for government, military and intergovernmental targets that can't be turned off, behind `allowed_hosts` (RA `hard_guardrail.py`).
37. Make any model-based safety check fail closed: an error blocks (RA soft guardrail).
38. Give each parallel agent its own confirmation channel, so approvals don't queue behind one another (RA fireteam).
39. Add token and turn budgets per task and per intent, keep a wrap-up reserve, and restore spend after a restart (AX). [P2]
40. Cap sends per session, and pace each host with backoff on 429 and 503, as courtesy rather than stealth (RA 1,000-send budget; AX noise governor). [P2]
41. Make emergency stop kill child processes, found by a run tag in their environment (RA `REDAMON_RUN`).
42. Seal stored credentials with AES-GCM, tied to their table and column (AX `db/secrets.go`). *(check first)*
43. Let imported documents and plugins only tighten settings, never set scope (RA `tighten_only`).
44. Refuse custom model endpoints that resolve to metadata IPs (RA `llm_url_guard.py`).

### Operations

45. Let the operator queue a course correction that applies before the next tool call, without restarting the run (AX steer box).
46. On an environment failure (a blocked host, a missing binary), stop at the first failure and ask the operator for one command, never hunt for a bypass (AX operator handoff).
47. Record a named cause on every stop and cancel in the trace (AX `WithCancelCause`).

### Cleanliness

48. Add one test that drives every executor path (single call, wave, parallel member) and fails if any path skips the safety gate (RA `test_roe_gate.py`).
49. Add registry tests that fail when a category or class maps to no tool or validator (RA `CATEGORY_TOOL_MAP` test).
50. Keep a residual-risks list in `SECURITY.md` and short decision records (RA security posture §20; AX ADRs).
