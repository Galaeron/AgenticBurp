# O1: guardrail follow-ups

Read `RULES.md` first. Background:
- `.test-work/guardrail-visibility-20261202/HANDOFF-core.md`, `HANDOFF-legs-a.md`, `HANDOFF-legs-b.md`;
- commit `73e2d0e`, which added `callbacks_disabled` and verb_tamper's owner flag.

Worktree `.claude/worktrees/owner-o1`, branch `owner-o1`.

**Files you own:**
- `harness/guardrails.py`
- `harness/orchestrator_chain_support.py`, the preflight log line only
- `harness/run_handoff.py`, rendering only
- `harness/validators/registry.py`, a minimal edit
- the `cross_identity` block of `harness/config.yaml`
- `harness/run_context_send.py`
- `harness/validators/workflow_misuse_validator.py`, only where its guardrail is exported
- the stage that builds the job result for workflow_misuse
- new tests

## 1. Collapse long groups (owner question 3)
On the committed config, the `validators.active_enabled` group names 46 checks on one line.
- A group naming more than 10 checks renders as a count:
  `` `validators.active_enabled` [active_disabled]: 46 checks (names in the JSON). To allow: ... ``
- Apply this in `guardrails.render_lines`, which covers the report section and the run handoff,
  and in the preflight INFO log line.
- The JSON keeps the full `checks` list: the job result, the handoff snapshot and the ledger groups.
- Make the threshold a module constant.
- Tests:
  - the 46-name committed-config group renders a count;
  - a 3-name group still lists its names;
  - the JSON is unchanged.

## 2. cross_identity `auto_arm` (owner question 5, option b)
Today the W-12 path in `registry.py` (around line 1099) arms cross_identity automatically when
`active_enabled` is on and identities are registered for the host. It does this although the
config says `cross_identity.enabled: false`. The owner wants that made explicit and visible,
not removed.
- Add `validators.cross_identity.auto_arm: true` to config.yaml. True keeps today's behaviour.
- Rewrite that block's comment:
  - `enabled` registers the tester-fed instance;
  - `auto_arm` arms it automatically (W-12) when active testing is on and identities exist for
    the host;
  - both still need `active_enabled`, and both send GET only, scoped to `allowed_hosts`.
- With `auto_arm: false`, and cross_identity not registered explicitly:
  - the W-12 path does not arm;
  - the run-start preflight lists `validators.cross_identity.auto_arm` (code `check_disabled`,
    with that setting) when active testing is on;
  - a cross-user cell held this way carries that guardrail in the ledger, not just "precondition
    unmet". Check `capability_for_check` and the readiness path.
- The "no accounts registered" warning keeps firing only when `auto_arm` is on.
- Tests:
  - auto_arm true behaves exactly as today (negative control);
  - false: no auto-arm, the preflight lists it, and nothing is sent.

## 3. Credential refusals (owner question 1)
`harness/run_context_send.py` refuses two kinds of send:
- `credential_destination_blocked`: a session's credentials going to an origin the session is
  not authorized for. This becomes a fixed guardrail:
  - a new code `credential_policy` in `CODES`, with no setting and unlockable False;
  - consequence: "a session's credentials are only sent to the origins it was registered for".
  - It must reach the result, the ledger and the handoff the way `hard_deny` does. Follow how
    `from_outcome` / `AuthorizationDecision.guardrail_code` carry a transport refusal.
- `credentials_require_session` (a credential header with no session reference) stays an error,
  with no guardrail. It signals a bug in a check, not a policy.
- Tests: both refusals; only the first carries a guardrail.

## 4. workflow_misuse in the job result (owner question 4)
workflow_misuse reports outside `ValidationResult`: its guardrail is in
`MisuseReport.to_dict()["guardrail"]` and in the run handoff.
- Make the stage that builds the job result add it to the job result's grouped `guardrails`,
  the same way the other legs' guardrails arrive.
- Test it at the caller level.
