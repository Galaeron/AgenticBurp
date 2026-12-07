# Batch: show the tester what a guardrail kept from being tested (G1, guardrail-visibility-20261202)

Owner request, 2026-12-02: "Can we make clear to the tester when something wasn't tested because
of guardrails". This is the core batch. A second batch (G2, `BATCH-legs.md`, written after this
one merges) moves each leg's own gate refusals onto the helper this batch adds.

## Problem
A check can go untested because a guardrail held it back, but the tester cannot tell that apart
from "not applicable", "missing precondition", "not implemented" or "budget exhausted":
- **Readiness** (`ValidatorRegistry.capability_for_check`, registry.py ~686) returns `disabled` /
  `policy_denied` with reason codes (`active_disabled`, `validator_unavailable`,
  `mutating_policy_denied`, `mutating_ceiling_missing`, `scope_rejected`, ...).
  - `coverage_tracker_report.py` (~180-240) folds these into terminal reasons.
  - `validator_unavailable` covers both "turned off in config" and "not built or registered".
  - No row names the setting that would allow the check.
- **Send-time refusals** (`SafetyGate.authorize`: mutating off, ceiling reached, burst size, hard
  deny, scope, target policy) are a free-text `AuthorizationDecision.reason`.
  - `run_handoff.note_send` groups them by capability and reason text only.
- **Legs that check a gate themselves** and return `skipped` say so only in prose (for example
  optimistic_lock_validator.py ~205). The ledger records them as `leg_precondition_unmet`, the
  same as "no JWT in the capture". G2 fixes the legs; this batch gives them the field to fill.
- **Surfaces:**
  - The Markdown report has no coverage section.
  - The handoff section (`reporting.handoff_section`) is off by default.
  - The job result buries the ledger at `coverage.phase_ledger.cells[].terminal_reason`.
  - Nothing tells the tester at run start which checks the configuration will keep from running.

## Requirements
1. **Vocabulary.** New `harness/guardrails.py`: pure, no I/O, no imports of validators.
   - A `Guardrail` record with these fields:
     - `code`
     - `setting`: the dotted config path that would allow the check, or "" when none would;
     - `reason`
     - `unlockable`: whether a setting change could allow it;
     - `consequence`: what turning it on does, e.g. "sends writes to the target, restored afterwards";
     - optional `required`, e.g. a ceiling minimum.
   - Codes, at least:

     | Code | Unlocked by |
     |---|---|
     | `active_disabled` | `validators.active_enabled` |
     | `check_disabled` | `validators.<name>.enabled` (or the leg's own enable path) |
     | `mutating_replay_off` | `validators.allow_mutating_replay` |
     | `ceiling_missing` | `validators.mutating_ceiling_by_check.<check>` |
     | `ceiling_too_low` | the same setting, with `required` |
     | `ceiling_reached` | the same setting (spent at run time) |
     | `burst_limit` | `validators.max_burst_size` |
     | `owner_flag` | a named owner decision, e.g. `validators.graphql_authz.query_as_read` |
     | `scope` | the run's allowed hosts / scope (unlockable, but a scope change, not a toggle) |
     | `target_policy` | the target request policy |
     | `run_budget` | `runs.max_requests` |
     | `destination_blocked` | none (special-purpose address) |
     | `hard_deny` | none, ever |

   - Constructors that map existing outputs onto a Guardrail:
     - from a readiness decision dict plus the check;
     - from an `AuthorizationDecision`;
     - for a leg's own refusal: a `skip(...)` helper that returns a `skipped` ValidationResult
       carrying the guardrail, with `control_outcome` left as legs leave it for an unsent case.
   - Not a guardrail: not applicable, missing capture or credentials, adapter missing, manual-only,
     budget exhausted by the drive's own scheduling. Keep those as they are.
2. **Producers.**
   - **ValidationResult:** a trailing defaulted field `guardrail` (dict or None), so existing
     construction is unchanged.
   - **`capability_for_check`:** every `disabled` / `policy_denied` decision carries
     `guardrail: {...}`.
     - Tell "disabled in config" (the config names the validator and it is false) apart from "not
       registered" (not a guardrail).
     - Existing `status` and `reason_code` values stay as they are; tests pin them.
   - **`AuthorizationDecision`:** gains defaulted `guardrail_code` and `setting`, set on every
     refusal branch. Allowed decisions are unchanged.
   - **The transport's blocked outcome:** carries the guardrail to `run_handoff.observe_execution`
     and `note_send`.
3. **Ledger.** `coverage_tracker_report` rows gain a `guardrail` key (None when not one). The ledger
   and the job result gain `guardrails`, grouped by setting:
   - code
   - the checks
   - the cell count and send count
   - up to 5 example endpoints, redacted as `run_handoff._redacted_path` does
   - unlock text
   - consequence

   Existing terminal reasons stay as they are (tests pin them). Where a row's terminal reason is
   `leg_precondition_unmet` but the leg's result carried a guardrail, the row's `guardrail` says
   so.
4. **Run-start preflight.** No traffic: from the config and the registry, before testing starts.
   - Lists every check the configuration will keep from running this run:
     - legs that are off;
     - `active_enabled` off;
     - legs that need mutating replay while it is off;
     - legs that need a ceiling entry that is missing or too low;
     - owner flags.
   - Goes into the job result (`guardrails.preflight`) and one INFO log line with the count. Use
     the activity feed if one exists for run events.
   - Keep it short: grouped by setting, then the checks.
5. **Run handoff.** `untested.guardrails` (grouped as above), rendered FIRST in
   `run_handoff.render_markdown` under:

   > Not tested because of guardrails (not a negative result)

   Each group gets one line naming the setting and what turning it on does. Tell the tester to set
   it in `harness/config.local.yaml`; never suggest editing `config.yaml`.
6. **Markdown report.**
   - A short section with the same heading, from the latest run for the host.
   - ON by default: `reporting.guardrail_section: true`. This only adds report text and changes
     no testing behaviour, so it is a safe default.
   - When no run is recorded, or nothing was held back, say so in one line.
   - Sanitize as `run_handoff.report_section` does.
   - `reporting.handoff_section` stays off.
7. **Leads.** Where `leads.py` maps `policy_blocked` to OPERATOR_INPUT, the lead text names the
   setting when a guardrail is known.
8. **Wording rule.** A guardrail-held check is never a negative, a pass or "not vulnerable". Say
   "not tested" and name the guardrail.
9. **No behaviour change otherwise.** Same sends, same verdicts, same defaults. Do not loosen any
   gate.
10. **Docs.** A short USER_MANUAL subsection, "Reading what was not tested". Name the new config key
    in its config.yaml comment.

## Tests
Caller-level, each with a negative control:
- Readiness with each gate off yields the matching guardrail code and setting. A not-applicable
  cell and a missing-capture cell yield none.
- "Off in config" vs "not registered" are told apart.
- A gate refusal at send time (mutating off; ceiling reached; burst above max; hard deny) reaches
  the handoff grouped under its setting. An allowed send records nothing.
- Preflight on the committed config lists the off-by-default legs under their enable settings and
  sends nothing (assert zero transport calls).
- Report section: present by default, with the heading and a setting line.
  - Absent when `reporting.guardrail_section: false`.
  - Says "nothing held back" when nothing was.
- Wording: no rendered guardrail line contains "not vulnerable", "passed" or "negative result"
  except inside the heading's "(not a negative result)".

## Environment and rules
- Work in the worktree `.claude/worktrees/guardrail-core` on branch `guardrail-core` (base
  `af6e997`). Use `/home/user/.venv-agb/bin/python` with
  `export PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`. Offline 127.0.0.1 fixtures only. Run
  unittest from the worktree root.
- **Tests to run, all in the FOREGROUND** (timeout up to 600000). Do not end your turn waiting on a
  background task: an earlier batch lost its work that way.
  - `python -m harness.suite smoke`
  - every test module that imports a file you changed, one unittest process per module
  - `harness.test_orchestrator_precondition`, `harness.test_safety_gate`,
    `harness.test_coverage_split`, `harness.test_runtime_split_facade`, `harness.test_validator_split`,
    `harness.test_orchestrator_split_guard`, `harness.test_report_generator`,
    `harness.test_security_and_changelog`
  - the new tests
  - Do NOT run `harness.suite full`.
- **ARC-9:** no module past 1,200 lines. `issues.py` is pinned at 1,226 and `cross_identity` at
  1,381; do not grow them. `run_context.py` and `coverage_model.py` are facades: re-export new
  sibling names (test_runtime_split_facade, test_coverage_split).
- **Rules:**
  - Never read `*ANSWER_KEY*` files or a blind target's app.py.
  - Keep `config.yaml` defaults safe, and never commit `config.local.yaml`.
  - Never `git add -A` or `git add .`.
  - Don't edit CURRENT_STATE.md, NOTES.md or CHANGELOG.md.
  - Don't push, don't switch branches, don't delete regression tests.
- **Commits:** commit on `guardrail-core` in the worktree, adding files by name. End each message
  with:
  ```
  Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
  Claude-Session: https://claude.ai/code/session_01NFkTvzueQrQtBk8de6at2n
  ```
- **HANDOFF:** write `HANDOFF-core.md` beside this file. Cover:
  - the guardrails API exactly: names and signatures, since G2 codes against it;
  - what changed, file by file;
  - a list of every leg whose own refusal still reports only prose, for G2;
  - deviations;
  - the exact tests you ran, with results;
  - questions for the owner.

  Then end with a short report.
