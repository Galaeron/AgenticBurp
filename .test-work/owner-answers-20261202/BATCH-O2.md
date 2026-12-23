# O2: session ids in URLs, identity drift, password change

Read `RULES.md` first. Background:
- `.test-work/fixation-20261201/HANDOFF.md`
- `.test-work/identity-drift-20261130/HANDOFF.md`

Worktree `.claude/worktrees/owner-o2`, branch `owner-o2`.

**Files you own:**
- the session-fixation validator and its helpers
- `harness/validators/identity_drift_validator.py` and its helpers
- the password-change validators (`password_change*`)
- the catalog files, for one new row
- the fixation, identity_drift and password_change blocks of `harness/config.yaml`
- `harness/leads.py`, a minimal edit
- new tests

## 1. Session id in the URL becomes its own finding (owner question 5)
Today, a session id carried in the URL that the login does not adopt is reported as an
inconclusive fixation lead. It also blocks a held control for the whole fixation check.
- Report a session id exposed in the URL as its own finding class: WSTG-SESS-04, "session id
  exposed in the URL", CWE-598, low severity. If a catalog row already covers SESS-04 exposure,
  use it. Otherwise add one, update the pins, and say so in your HANDOFF.
- Confirm it only when:
  - the URL id is the live session: a read that carries only the URL id answers as the
    logged-in user;
  - and a held control holds: the same read with a made-up id in the URL is denied.
- Otherwise it is an observation, never a negative.
- It no longer blocks the fixation check's own held control.
- Tests:
  - confirmed;
  - control not held, giving an observation;
  - the fixation check's control is unaffected;
  - negative control: no URL id gives no finding.

## 2. Document the extra login (owner question 6)
The made-up-id login (F2) is a second real login per run.
- It counts toward the gate's mutating budget.
- It can trip a low lockout threshold.

Say this in the fixation config comment. No code change.

## 3. No query-string passwords (owner question 46)
When a captured password-change request carries a password in the query string,
`password_change_session` must not replay it. Query strings reach the gate's audit log and
httpx's INFO log.
- Skip with `guardrails.skip(...)`, code `policy_other` (fixed): "a password in the query string
  is never replayed: it would reach the request logs".
- A body-carried password behaves as today.
- If identity_drift can send a query-string password, apply the same rule there.
- Tests: the query-string case sends nothing; the body case is unchanged.

## 4. CWE by cause (owner question 47)
For identity drift:
- CWE-178 (Improper Handling of Case Sensitivity) when the only difference that logged in is
  letter case;
- CWE-289 (Authentication Bypass by Alternate Name) otherwise: Unicode, whitespace, and other
  alternate spellings.

Test both.

## 5. A different-account login becomes a lead (owner question 48)
Today, an identity-drift variant that logs in as a *different* existing account in phase A is
skipped in phase B and recorded only as an observation.
- Make it a LEAD of its own, following `leads.py` conventions.
- Name both accounts masked, as the leg already masks them.
- Tests: the lead appears; the same-account case is unchanged.
