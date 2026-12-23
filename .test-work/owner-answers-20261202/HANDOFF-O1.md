# HANDOFF: O1, guardrail follow-ups

Branch `owner-o1` (worktree `.claude/worktrees/owner-o1`). Brief: [BATCH-O1.md](BATCH-O1.md).
Code commit: `32fb6ee`.

## 1. Collapse long groups (owner question 3)
- `harness/guardrails.py`: `COLLAPSE_CHECKS = 10` and `checks_text(group)`. A group with
  more than 10 checks renders as `<n> checks (names in the JSON)`. `render_lines` uses it,
  so the report section and the run handoff Markdown both collapse. Nothing changed in
  `run_handoff.py`, which already renders through `render_lines`.
- `harness/orchestrator_chain_support.py` (`guardrail_preflight`): the INFO line keeps its
  wording and adds `; held: <setting> [<code>]: <checks_text>; ...` (the line named only
  settings before, so the collapse needed a clause that names checks).
- The JSON is unchanged: preflight `groups`, the handoff snapshot (`untested.guardrails`,
  `untested.guardrail_preflight`), the ledger groups and the job result keep full `checks`.
- On the committed config the `validators.active_enabled` group renders
  `` `validators.active_enabled` [active_disabled]: 46 checks (names in the JSON). To allow: ... ``
- Tests: `CollapseTests` (committed config: render, INFO line, handoff Markdown show the
  count, and the snapshot keeps the names; a 3-name group lists its names; 10 names are
  listed, 11 collapse).

## 2. cross_identity `auto_arm` (owner question 5, option b)
- `harness/config.yaml`: `validators.cross_identity.auto_arm: true`, and the block's comment
  is rewritten as the brief asks.
- `harness/validators/registry.py` (+12 lines, 1,180):
  - `_xid_auto_arm` is read from config. A missing key counts as true.
  - `_xid_held(registry)`: auto_arm is off and cross_identity is not registered.
  - `_disabled_setting` returns `validators.cross_identity.auto_arm` for cross_identity
    when it is held.
  - `capability_for_check`: after the active check, a held cross_identity is `disabled` /
    `validator_unavailable` (the existing codes), with a `check_disabled` guardrail on that
    setting. This holds the coverage drive's cross-user cells (WSTG-ATHZ-02/04) even
    though the drive passes its own engagement-built `ns._xval`.
  - `guardrail_preflight` lists cross_identity under that setting only when active testing
    is on.
  - `for_finding`: the W-12 block is skipped when held. That also skips the "no identities"
    warning, which therefore fires only with auto_arm on.
- Tests: `AutoArmTests`:
  - auto_arm absent or true behaves as today: it arms with identities and warns without
    them; it is not in the preflight; readiness is not held;
  - false: it does not arm, does not warn, and the preflight lists it (code, setting, legs);
  - a passive run does not list it;
  - explicit `enabled: true` is not held;
  - coverage drive: the held cells carry the guardrail, the ledger groups count them, and
    the leg is never dispatched (no send). The auto_arm true control dispatches.

## 3. Credential refusals (owner question 1)
- `harness/guardrails.py`: `CODES["credential_policy"] = ("", False, "a session's credentials
  are only sent to the origins it was registered for")`.
- `harness/run_context_send.py` (`admit_call`): `credential_destination_blocked` refuses with
  `guardrail=make("credential_policy", ...)`. The outcome, artifact kind and error text are
  unchanged. The guardrail reaches the handoff through `observe_execution`, a leg result
  through `from_outcome`, and the ledger and job result from there, the way `hard_deny`
  does. `credentials_require_session` is unchanged: no guardrail, only a comment.
- Tests: `CredentialRefusalTests`, on a real RunContext and a 127.0.0.1 fixture with 0 hits:
  - destination: the outcome's guardrail, the handoff group (1 send, fixed), the job
    result, the rendered "(fixed) ... Fixed:" line, and a ledger cell plus group through
    a leg's `skip`;
  - no session: error only, no guardrail anywhere;
  - own-origin send (control): sent, nothing recorded.

## 4. workflow_misuse in the job result (owner question 4)
- `harness/orchestrator_chain_support.py` (`guardrail_result`, the job result's `guardrails`
  block): each `ns.workflow_results[*].misuse.guardrail` is added as one cell, with check
  `workflow_misuse` and the workflow id as the example. `workflow_misuse_validator.py` is
  unchanged because `to_dict()` already exports the guardrail.
- Tests: `WorkflowMisuseJobResultTests`, which drives `investigate_engagement` on the
  test_workflow_misuse shop with no handoff attached, so the group can only come from
  the result stage:
  - leg disabled: the group appears (check_disabled, 1 cell, example `order`) and only the
    workflow's own 4 sends go out;
  - gates open (control): no misuse group.
- Defect injection: with the new branch disabled in `guardrail_result` or in
  `capability_for_check`, the matching test fails (checked, then restored).

## Shared-file edits and deviations
- No shared file outside the brief's list was edited. No catalog pins changed.
- When a handoff is attached, a held misuse block appears in the job result twice in the
  same group: once as a cell (new) and once as a "send" (G2a's `note_guardrail`). It is
  one group, showing both `1 cell(s), 1 send(s) refused`.
- The test subclass approach failed `test_no_orphan_test_files` (its base-module allowlist),
  so `WorkflowMisuseJobResultTests` is a plain TestCase reusing test_workflow_misuse's
  fixtures (Shop, `_serve`, `declaration`, `_context`).

## Tests run (foreground, `/home/user/.venv-agb/bin/python`, worktree root)
- `python -m harness.suite smoke`: exit 0, 252 tests OK. This is after the final edit; the
  first run failed only on test_no_orphan_test_files, which is fixed above.
- 374 unittest modules, one process each: every `harness/test_*.py` importing guardrails,
  registry, orchestrator(_chain_support), run_context(_send), run_handoff, cross_identity or
  config.yaml, plus the seven named modules and `test_owner_o1`.
  - All exit 0 (6,437 tests), except `test_hardening` (pytest-native):
    `pytest harness/test_hardening.py` gives 8 passed.
  - After the last change, which touched only the test file, I re-ran `test_owner_o1` (11)
    and `test_no_orphan_test_files` (12): OK.
- Not run: `harness.suite full` (per RULES), live runs.

## New owner questions
1. The engagement's finding-driven access-control path (`orchestrator_chain_legs.py`, around
   line 551, `ns._xval`) still runs cross_identity for an access-control finding when
   auto_arm is false. It is built from the engagement's own roles, like the coverage drive's
   leg. That file is outside O1's brief. Should auto_arm false also hold that path (it would
   then be reported with the same guardrail), or does an engagement's declared roles count
   as an explicit opt-in?
