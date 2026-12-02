# HANDOFF: guardrail visibility, core batch (G1)

Branch `guardrail-core` (worktree `.claude/worktrees/guardrail-core`), base `4f3ad60`.
Brief: [BATCH-core.md](BATCH-core.md). G2 (`BATCH-legs.md`) moves the legs' own refusals onto `guardrails.skip`.

## The guardrails API (`harness/guardrails.py`, pure; G2 codes against this)

```python
HEADING = "Not tested because of guardrails (not a negative result)"
LOCAL_CONFIG = "harness/config.local.yaml"
CODES: dict[str, tuple[str, bool, str]]   # code -> (default setting, unlockable, consequence)
#   active_disabled, check_disabled, mutating_replay_off, ceiling_missing, ceiling_too_low,
#   ceiling_reached, burst_limit, owner_flag, scope, target_policy, run_budget,
#   destination_blocked, hard_deny, policy_other  ("{check}" in a setting is filled by make)
MUTATING_LEGS, PARTIAL_WRITE_LEGS, BURST_LEGS: frozenset[str]
CEILING_LEGS: dict[str, tuple[int, bool]]  # leg -> (writes needed, explicit entry required)
OWNER_FLAGS: dict[str, tuple[str, str]]    # leg -> (setting, what it decides)

@dataclass(frozen=True)
class Guardrail:
    code: str; setting: str = ""; reason: str = ""; unlockable: bool = True
    consequence: str = ""; required: int | None = None
    def to_dict(self) -> dict            # + "unlock" (unlock_text)
    @classmethod
    def from_dict(cls, data) -> Guardrail | None   # accepts a Guardrail too

def make(code, *, check="", setting=None, reason="", required=None, consequence=None) -> Guardrail
def unlock_text(g: Guardrail) -> str     # names config.local.yaml, never config.yaml
def from_readiness(decision: dict, check=None, *, gate_config=None, disabled_setting="") -> Guardrail | None
def from_authorization(decision, *, reason=None) -> Guardrail | None   # reads guardrail_code / setting
def from_outcome(outcome) -> dict | None                               # ExecutionOutcome.guardrail
def burst_clamped(decision, requested: int) -> Guardrail | None        # refused, or allowed < 2 copies
def skip(validator, finding_class, guardrail, summary="", **fields) -> ValidationResult
    # status "skipped", control_outcome "", guardrail=to_dict(), limitation = summary;
    # default summary "<leg>: not tested, held by <code> (<setting>); nothing was sent"
class Groups:  add(guardrail, *, check="", example="", cells=0, sends=0); merge(groups); as_list()
def group_rows(rows, *, example_of=None) -> list[dict]
def preflight(*, gate_config, active_enabled, registered: dict, disabled: dict) -> dict
    # {"count", "legs", "groups", "note"}
def render_lines(groups, *, heading_level="###", limit=25) -> list[str]
```

A group: `code, setting, reason, unlockable, consequence, required, unlock, checks[], cells, sends, examples[<=5]`.

For a leg in G2: `return guardrails.skip(self.name, FINDING_CLASS, guardrails.make("ceiling_missing", check=self.name, required=WRITES_CORE))`
(add `raw_output=...` etc. as keyword fields). For a clamped burst: `g = guardrails.burst_clamped(decision, wanted)`.

## What changed, file by file
- `harness/guardrails.py` (new, 398 lines): the vocabulary above.
- `validators/base.py`: `ValidationResult.guardrail: dict | None = None` (trailing, defaulted).
- `validators/registry.py`: `decision()` inside `capability_for_check` adds `guardrail` to every
  `disabled` / `policy_denied` decision (None for "not registered"); `_disabled_setting`,
  `_readiness_guardrail`; `ValidatorRegistry.guardrail_preflight(gate_config=None)`. Status and
  reason codes unchanged. 1,168 lines.
- `safety_gate.py`: `AuthorizationDecision.guardrail_code`, `.setting` (default ""), set on every
  refusal branch (scope, target policy, hard deny, active off, mutating off, ceiling reached,
  burst disabled, burst budget); `SafetyGate._ceiling_setting`; `authorize_burst` notes a refusal,
  or a clamp below 2 copies, in the ambient run's handoff (`_note_guardrail`; decision unchanged);
  `GatedAsyncClient` passes the transport outcome's guardrail on its `SafetyGateBlocked`.
- `run_context_requests.py`: `ExecutionOutcome.guardrail: dict | None = None`.
- `run_context_send.py`: `SendCall.refuse(..., guardrail=None)`; scope, target policy, gate,
  `destination_blocked` and the run ceiling (`runs.max_requests`, only a `RequestBudget` with no
  hold) carry a guardrail. Session, cancel, route and host-pause refusals do not (not guardrails).
- `run_handoff.py`: `note_send(..., guardrail=None)`; `RunHandoff.set_guardrail_preflight`,
  `send_guardrails`, `guardrail_groups`; `finish` keeps the ledger's groups; snapshot
  `untested.guardrails` (sends + ledger + preflight merged) and `untested.guardrail_preflight`;
  `observe_execution` passes the outcome's guardrail; `note_guardrail(...)`;
  `render_markdown` renders the guardrail block first among the untested work;
  `guardrail_report_section(host, config)` (on unless `reporting.guardrail_section` is false).
- `coverage_tracker*.py`: `leg_guardrails` (kept from a leg's result), row key `guardrail`,
  `phase_ledger["guardrails"]` (`_guardrail_groups`, re-exported on the facade).
- `orchestrator_chain_support.py`: `guardrail_preflight(orchestrator, run_context)` (INFO line,
  activity-feed note, handoff) and `guardrail_result(ns)`; called from the discovery stage and the
  finish stage: job result `guardrails = {preflight, groups, note}`.
- `worklist_investigator.py`: a `policy_blocked` skip carries the gate refusal's `guardrail`.
- `leads.py`: that skip's lead fact adds "(not tested: held by <code>; to allow it set <setting>
  in harness/config.local.yaml)".
- `report_generator.py`: appends the guardrail section before the other optional sections.
- `config.yaml`: `reporting.guardrail_section: true` with its comment. `handoff_section` stays false.
- `docs/USER_MANUAL.md`: section 3, "Reading what was not tested".
- Tests: new `harness/test_guardrails.py` (19 tests); `test_scanner_overlap_appendix.py`'s
  byte-identical check now adds the (default-on) guardrail section to the direct render.

## Legs whose own refusals still report only prose (for G2)
Each checks a gate itself (active_enabled, allow_mutating_replay, a ceiling or headroom, a burst
size, query_as_read, or catches SafetyGateBlocked) and returns skipped/blocked without `guardrail`:
api_security, auth_sequence, authz_reads, browser_xss, business_flow, challenge_echo, client_trust,
command_injection, cors, cross_identity, csrf, deserialization_oob, dom_xss, file_upload,
graphql_authz, identity_drift, idor_read, jndi_injection, nosql, one_time_credential,
open_redirect, optimistic_lock, password_change, path_traversal, prototype_pollution,
query_injection, race_condition, rate_limit, reset_token, saml_signature, sequence, sqlmap, ssrf,
ssti, stored_xss, toctou, uniqueness_race, verb_tamper, workflow_misuse, write_integrity, xxe
(`*_validator.py` under harness/validators). Also `encoding_parity.py` and `send_failures.py`
helpers. Readiness already names the setting for these legs' coverage cells; G2 is about the
leg-level result (worklist and finding dispatch, and cells that reach the leg).

## Deviations
- The handoff renders a failed-restore ERROR banner above the guardrail block (a target left
  changed outranks it); the guardrail block is first among the untested lists.
- "Burst above max" is not a gate refusal (authorize_burst clamps and allows). The decision is
  unchanged; authorize_burst notes a clamp below 2 copies (and its refusals) in the handoff as
  `burst_limit`. A leg that sends a smaller burst anyway is G2's call.
- `skip` imports ValidationResult at call time (the module has no validators import at load).
- Preflight lists a leg under every guardrail that holds it; write cases of partly-write legs are
  listed as "<leg> (write cases)" and not counted as held legs. `validators.<x>.enabled: false`
  sections that are not legs (e.g. encoding_parity) are listed as off too.
- Not a guardrail: credentials_require_session, credential_destination_blocked, session
  expired/stale, route circuit, host pause, cancel, and a budget held back for a later stage.

## Tests run (foreground, `/home/user/.venv-agb/bin/python`, worktree root)
- `python -m harness.suite smoke`: exit 0 (252 tests OK), before and after the last edits.
- 377 unittest modules, one process each (every module importing a changed file, the eight the
  brief names, the new tests, plus report/handoff/lead modules): all exit 0 except
  `test_hardening` (pytest-native, 0 unittest tests; `pytest harness/test_hardening.py`: 8 passed).
- Re-run after the final edits: the eight named modules, test_guardrails (19), test_run_handoff,
  test_scanner_overlap_appendix, test_lead_reason_split, test_leads_api: all OK.
- Not run: `harness.suite full` (per the brief), Java, live runs.

## Owner questions
1. The report section is on by default and reads `runs.output_dir` for every host report; a host
   with no run gets one "No run recorded" line. Keep that line, or omit the section when no run exists?
2. Should session/credential refusals (`credentials_require_session`,
   `credential_destination_blocked`) count as guardrails? They have no setting today.
3. Preflight lists `validators.active_enabled` with every active leg (about 50 names on the
   committed config). Collapse that group to a count?
4. `cross_identity` is auto-armed despite `enabled: false`, so the registry never treats it as off
   in config; it is not listed by the preflight. Confirm.
