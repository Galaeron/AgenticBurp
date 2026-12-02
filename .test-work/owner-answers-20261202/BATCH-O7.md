# O7: restores and encoding parity, client_trust ceiling, JNDI LDAP approval, Windows permissions

Read `RULES.md` first. Background:
- `.test-work/encoding-parity-20261201/HANDOFF.md`
- `.test-work/jndi-ldap-20261130/HANDOFF.md`
- `.test-work/recordings-location-20261130/HANDOFF.md`

Worktree `.claude/worktrees/owner-o7`, branch `owner-o7`. Base: after O1-O4 merged.

**Files you own:**
- `harness/validators/sequence_validator.py`
- `harness/validators/encoding_parity.py`
- `write_integrity_validator.py` (about 1,177 lines; use `write_integrity_support.py` /
  `_judges.py` to stay under 1,200)
- the client_trust validator
- the JNDI and collaborator approval code
- the recordings storage code
- `harness/guardrails.py`: the `CEILING_LEGS` table only
- their config.yaml blocks
- new tests

## 1. A restore for sequence (owner question 28)
`sequence`'s captured-body path writes without a restore, so encoding parity cannot retry it.
Give it a restore:
- snapshot the object by its read;
- after the attack, write the snapshot back and verify it.

Retry with encoding parity only when the restore is available. Tests:
- the restore is verified, and the retry runs;
- the restore is unavailable, so no retry (today's behaviour).

## 2. Encoding parity for write_integrity creates (owner question 31)
Extend encoding parity to write_integrity's `forged_authorship` and `cross_identity_write`
creates, on the same rules as the existing modes:
- at most two encodings;
- only after a refusal in the captured encoding;
- the extra writes count against the check's ceiling.

Tests with negative controls.

## 3. client_trust default ceiling (owner question 32)
When client_trust's encoding-parity switch is on and no explicit
`mutating_ceiling_by_check.client_trust` entry exists, use a built-in default of 2 for its
retries. The committed config has no ceiling map; do not add one. Keep `guardrails.CEILING_LEGS`
equal to the leg's constant (`test_leg_constants_match_the_table`). Test:
- switch on: the default applies;
- an explicit entry wins;
- switch off: unchanged.

## 4. The approval names the LDAP port (owner question 50)
An external collaborator already needs an explicit `collaborator.ldap_port` (owner: keep that
rule). Today `approved_origin` names only the HTTP origin.
- Make the approval record name the LDAP endpoint too (`ldap://host:port`).
- A run whose collaborator LDAP port is not in the approval sends no LDAP lookups. Report this as
  a `scope` guardrail with a clear reason.
- Tests: approved port, unapproved port, and no LDAP mode (unchanged).

## 5. Owner-only permissions on Windows (owner question 51)
Where recordings skip `chmod` on Windows:
- set owner-only ACLs: `icacls <path> /inheritance:r /grant:r "<user>:(OI)(CI)F"`, or the Python
  equivalent;
- best effort: log a failure and never block a run.

Tests:
- mock the subprocess call on Linux;
- a real check under `skipUnless(os.name == "nt")`. CI has a Windows runner.
