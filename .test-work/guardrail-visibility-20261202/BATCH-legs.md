# Batch: legs report their own guardrail refusals (G2a, G2b; guardrail-visibility-20261202)

Follows G1 (merged as `4e87e07`). Read `HANDOFF-core.md` beside this file first: it has the
`harness/guardrails.py` API you code against. The owner asked that the tester see plainly when
something was not tested because of a guardrail.

## Problem
G1 made readiness, the safety gate and the transport name the guardrail and its setting. But about
40 legs check a guardrail themselves, then return `skipped` / `blocked` / `not_confirmed` with the
reason only in prose. Examples:
- `allow_mutating_replay` off
- a `mutating_ceiling_by_check` entry missing, too low, or without headroom
- `max_burst_size`, or a clamped `authorize_burst`
- `active_enabled`
- `query_as_read`
- a caught `SafetyGateBlocked`

The ledger then records these as `leg_precondition_unmet`, the same as "no JWT in the capture",
and the tester can't tell the two apart.

## Split (disjoint files; run in parallel)
- **G2a**, worktree `.claude/worktrees/guardrail-legs-a`, branch `guardrail-legs-a`. Write, burst
  and identity legs:
  - auth_sequence, business_flow, client_trust, cross_identity, graphql_authz, identity_drift
  - one_time_credential, optimistic_lock, password_change, prototype_pollution, race_condition
  - rate_limit, saml_signature, sequence, toctou, uniqueness_race, workflow_misuse, write_integrity
  - the helpers `encoding_parity.py` and `send_failures.py`. Change them additively only: G2b's
    legs call `send_failures` as it is today.
- **G2b**, worktree `.claude/worktrees/guardrail-legs-b`, branch `guardrail-legs-b`. Injection,
  read and client legs:
  - api_security, authz_reads, browser_xss, challenge_echo, command_injection, cors, csrf
  - deserialization_oob, dom_xss, file_upload, idor_read, jndi_injection, nosql, open_redirect
  - path_traversal, query_injection, reset_token, sqlmap (and `sqlmap_policy.py`), ssrf, ssti
  - stored_xss, verb_tamper, xxe
  - G2b also owns the static guard test (requirement 4).

All of these live in `harness/validators/*_validator.py` unless named otherwise. Don't edit the
other half's files. If a shared file such as `registry.py` must change, keep the edit minimal, and
say so in your HANDOFF.

## Requirements
1. **Every refusal a guardrail causes carries it.** Each path where the leg declines to send, or
   stops sending, because of a guardrail sets `ValidationResult.guardrail`. Either return
   `guardrails.skip(...)`, or set `guardrail=guardrails.make(...).to_dict()` on the result the leg
   already builds. Use the matching code and setting:
   - `validators.<leg>.enabled` (or the leg's own enable path) → `check_disabled`
   - `validators.active_enabled` → `active_disabled`
   - `validators.allow_mutating_replay` → `mutating_replay_off`
   - `mutating_ceiling_by_check.<check>`: missing → `ceiling_missing`; too low → `ceiling_too_low`
     with `required`; spent at run time → `ceiling_reached`
   - burst refused or clamped below 2 → `burst_limit` (use `guardrails.burst_clamped`)
   - `query_as_read` and other owner flags → `owner_flag`
   - a caught `SafetyGateBlocked` / denied `authorize` → `guardrails.from_authorization(decision)`
     (scope, target_policy, hard_deny ...)
2. **No behaviour change.**
   - Same sends, same verdicts, same `status`, `control_outcome`, `confirmed` and `confidence`.
   - Keep the existing summary text; pass it as `summary=`, since tests pin wording.
   - Readiness and gate behaviour are untouched.
   - A guardrail is never a negative: it never sets `control_held`.
3. **Partial runs.** When a leg ran some cases and a guardrail held others, the result keeps its
   verdict from what ran and also carries the guardrail for the held part. Name the held part in
   the summary, as a short added clause. If a result can carry only one guardrail and two applied,
   use the first one met, and record the rest with
   `run_handoff.note_guardrail(None, method=..., url=..., capability=..., guardrail=..., reason=...)`.
   Check that function's signature in `harness/run_handoff.py`.
4. **Static guard (G2b only).** New `harness/test_guardrail_legs.py`, an AST scan over
   `harness/validators/*.py`.
   - Rule: every module whose source reads `allow_mutating_replay`, `mutating_ceiling_by_check`,
     `max_burst_size`, `active_enabled` or `query_as_read`, or that catches `SafetyGateBlocked`,
     must reference `guardrails.`
   - Exempt `registry.py` and `base.py`.
   - Add a TEMPORARY set `_G2A_PENDING`, holding exactly G2a's files above. I remove it after both
     merges.
   - Negative control: a synthetic source that reads the setting without `guardrails.` is
     reported.
5. **Tests.** One table-driven caller-level module per half:
   - G2a: `harness/test_guardrail_legs_writes.py`. G2b: `harness/test_guardrail_legs_reads.py`.
   - For each leg: with its guardrail off, the result carries `guardrail` with the right code and
     setting, and nothing is sent (assert zero transport calls, or the fixture saw nothing).
   - Negative control: with the gate on, no guardrail is set. A leg that is hard to arm may use
     its existing fixture tests instead; name those in your HANDOFF.
   - Cover at least one partial run per half, if any leg in your half has one.
   - One ledger test per half: a leg's guardrail skip reaches the coverage row's `guardrail` key
     and the run handoff's `untested.guardrails`, not `leg_precondition_unmet` alone.

## Environment and rules
- Use `/home/user/.venv-agb/bin/python` and `export PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`.
  Offline 127.0.0.1 fixtures only. Run unittest from your worktree root. Base `4e87e07` plus this
  brief.
- **Tests: all in the FOREGROUND** (Bash timeout up to 600000). Never end your turn while a
  background command is pending: an earlier batch lost its work that way. Run:
  - `python -m harness.suite smoke`
  - every test module that imports a file you changed, one unittest process per module
  - `harness.test_guardrails`, `harness.test_safety_gate`, `harness.test_validator_split`,
    `harness.test_orchestrator_split_guard`, `harness.test_orchestrator_precondition`,
    `harness.test_coverage_split`, `harness.test_run_handoff`
  - your new tests
  - Do NOT run `harness.suite full`.
- **ARC-9:** no module past 1,200 lines. `issues.py` is pinned at 1,226 and
  `cross_identity_validator.py` at 1,381: net zero lines in cross_identity (G2a). Move code to a
  sibling if needed, as `authz_id_variants.py` did. `write_integrity_validator.py` is at 1,177, so
  keep it under 1,200.
- **Rules:**
  - Never read `*ANSWER_KEY*` files or a blind target's app.py.
  - Keep `config.yaml` defaults safe, and never commit `config.local.yaml`.
  - Never `git add -A` or `git add .`.
  - Don't edit CURRENT_STATE.md, NOTES.md or CHANGELOG.md.
  - Don't push, don't switch branches, don't delete regression tests.
- **Commits:** commit on your branch, adding files by name. End each message with:
  ```
  Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
  Claude-Session: https://claude.ai/code/session_01NFkTvzueQrQtBk8de6at2n
  ```
- **HANDOFF:** write `HANDOFF-legs-a.md` or `HANDOFF-legs-b.md` beside this file. Cover:
  - for each leg, the refusal paths and the code you set;
  - partial runs;
  - shared-file edits;
  - deviations;
  - the exact tests you ran, with results;
  - owner questions.

  Then end with a short report.
