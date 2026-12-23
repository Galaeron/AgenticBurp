# Batch: email and account identity drift on run-owned accounts (identity-drift-20261130)

Worktree `.claude/worktrees/strix-identity`, branch `strix-identity`. The base is the commit that
adds `.test-work/strix-borrow-20261130/PLAN.md`. Owner-approved 2026-11-30.

## Problem
No check asks whether two non-identical email addresses can select the same account. The case
to catch: one component (registration uniqueness, an email change) treats the addresses as
different, while another (the login lookup, a password reset, a session binding) treats them as
the same. The other case to catch is the reverse. Typical causes:
- case folding;
- Unicode compatibility normalisation (NFKC, case-fold specials such as U+212A KELVIN SIGN);
- IDNA A-label and U-label forms of a domain;
- a trailing dot on the domain;
- a database collation that ignores case or accents.

The catalog has no WSTG-IDNT-02 (user registration) or IDNT-05 (username policy) row.

The idea comes from Strix's `skills/vulnerabilities/semantic_confusion.md`, section "Email and
Account Identity Drift", which an LLM follows there. Read it in `/home/user/usestrix/strix`, but
don't copy its text. Its rules to keep:
- report the equivalence you observe, without naming a collation or normaliser the evidence does
  not show;
- a generic success response is not proof;
- derive a bounded variant set; don't spray domains or the whole Unicode range;
- use only a mailbox or domain the operator controls.

## Requirements
1. **Run-owned identities only.**
   - The leg acts on identities with a declared login (`validators/owned_login.py`,
     `owned_logins(run)`) whose user field is an email address.
   - Owner decision 2026-11-19: business-flow checks may drive multi-step writes on run-owned
     accounts, restoring what they can and naming in the finding what they could not.
     `validators/business_flow_validator.py` shows the gate pattern (`active_enabled`,
     `allow_mutating_replay`, an explicit per-check ceiling, no DELETE, `LEFT IN PLACE`).
2. **Variants.**
   - A bounded set, `validators.identity_drift.max_variants` (default 4, hard cap 8), always on
     the identity's own domain:
     - case changes of the local part and the domain;
     - a trailing dot;
     - compatibility or case-fold forms that normalise back to the address;
     - the IDNA A-label or U-label only when the domain is an IDN.
   - **Mail safety.** Registration can send a confirmation mail, so registration variants are
     allowed only on domains the operator lists in `validators.identity_drift.mail_domains`.
     Empty means the registration phase is unavailable, with the reason recorded. Never use any
     other domain.
3. **Phase A: login lookup (no writes).**
   - Send the identity's own declared login, with each variant in place of the address and the
     identity's own password.
   - Record which variants select the identity's own principal. Find how the harness reads "which
     principal is this session" (`principals.py`, the self-ownership and cross-identity reads)
     and use that; a 2xx alone proves nothing.
   - An equivalence on its own is not a finding. Keep it as an observation in the proof, and as
     input to phase B.
   - Respect the failed-login burst limits (`validators.max_burst_size`, the rate-limit leg's
     pacing).
4. **Phase B: registration collision (writes).**
   - **Gates:** `active_enabled`, `allow_mutating_replay`, and
     `validators.mutating_ceiling_by_check.identity_drift`.
   - **Input:** a captured registration request the run itself made for a run-owned account.
     Recognise it from path tokens, an email and password body and a 2xx; say how. Without one,
     phase B is unavailable.
   - **Sends:** replay the registration with each variant and a fresh random password.
   - **Held controls:**
     - **positive:** a fresh unique address on an allowed domain registers and logs in as a new,
       different principal. This proves the replay works; without it, phase B is unavailable;
     - **baseline:** the original identity's own login selects its own principal, before and
       after.
   - **Confirmed (class `account_identity_confusion`, CWE-289) only when, after a variant
   registration:**
     - (i) the variant and its new password log in as the original principal; or
     - (ii) the original address and the original password no longer select the original
       principal; or
     - (iii) the original address and the new password select the original principal.
   - **A labelled LEAD, not a confirmation:** registration accepted a variant that phase A showed
     selects the original principal, but none of (i) to (iii) holds. That is a duplicate account
     by equivalence.
   - **Restore:** accounts cannot be deleted (no DELETE), so name created accounts `LEFT IN
     PLACE`. If (ii) or (iii) changed the original identity's password, try to restore it through
     the run's own password-change support (`password_change_validator.py`). Otherwise name it
     `LEFT CHANGED`, and say what happens to the run's later use of that identity.
   - Passwords and tokens are never logged or written into a finding.
5. **Out of scope.** Recovery, magic links and invitations need a mail sink (backlog WG-5, open).
   Record them as `needs_follow_up` in coverage, never as a negative.
6. **Registry and catalog.**
   - Register the leg like the others, with `validators.identity_drift.enabled: false` by default.
   - Add rows for WSTG-IDNT-02 (registration identity uniqueness) and, if it fits, IDNT-05.
   - Add the class and its CWE to `categories.py`, `cwe_ids.py`, the class gate and the coverage
     tables, following the prototype pollution batch (`git show 804e539 --stat` lists every file
     it touched).
   - Update the pinned counts in `test_wstg_catalog_ids` and `test_execution_planes`.
   - Add a section to `docs/WRITE_CHECKS.md`.

## Tests
Use 127.0.0.1 fixtures (registration, login and a whoami-style read) written for the test. Each
test needs a negative control.
- **Vulnerable 1:** registration upserts by a normalised address, overwriting the original's
  password. Confirmed through (iii) or (ii).
- **Vulnerable 2:** registration checks uniqueness on the exact string, while login looks up a
  folded address and binds the session to the newest match. Confirmed through (i) or (ii).
- **Correct app:** normalises on both sides and refuses the duplicate. Nothing confirms.
- **Distinct accounts:** registration accepts the variant as a distinct account and login keeps
  the two apart. A LEAD only if phase A showed the variant selecting the original, else nothing.
- **Missing inputs:** with no registration capture, or `mail_domains` empty, phase B is
  unavailable and sends no write.
- **Gates off:** with `active_enabled` off, nothing is sent; without `allow_mutating_replay` or a
  ceiling, no registration is sent.
- **Secrets:** no password appears in findings or logs (assert on the captured log output).

## Environment and rules
- Use Python `/home/user/.venv-agb/bin/python` and `export PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`.
  Use offline 127.0.0.1 fixtures only.
- **Tests to run:**
  - `python -m harness.suite smoke`
  - `python -m unittest harness.test_orchestrator_precondition`
  - every test module that imports a file you changed, one unittest process per module
  - `harness.test_wstg_catalog_ids`, `harness.test_execution_planes`, `harness.test_safety_gate`,
    `harness.test_chaining` and `harness.test_orchestrator_split_guard`
  - the new tests

  Do NOT run `harness.suite full`.
- **ARC-9:** no module may grow past 1,200 lines (`business_flow_validator.py` is at 1,141), so
  write this leg as its own module.
- **Rules:**
  - Never read `*ANSWER_KEY*` files or a blind target's app.py.
  - Keep `config.yaml` defaults safe, and never commit `config.local.yaml`.
  - Never `git add -A` or `git add .`.
  - Don't edit CURRENT_STATE.md, NOTES.md or CHANGELOG.md.
  - Don't push, don't switch branches, and don't delete regression tests.
- **Commits:** commit on `strix-identity` in the worktree. End each message with:
  ```
  Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
  Claude-Session: https://claude.ai/code/session_01NFkTvzueQrQtBk8de6at2n
  ```
- **HANDOFF:** write `HANDOFF.md` beside this file, covering:
  - what changed, file by file;
  - sends and writes per identity;
  - deviations from this brief;
  - the exact tests you ran, with their results;
  - questions for the owner.
