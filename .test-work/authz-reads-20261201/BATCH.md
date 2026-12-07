# Batch: read-only authorization checks (B) (authz-reads-20261201)

Worktree `.claude/worktrees/strix-authz-reads`, branch `strix-authz-reads`. Base: the fixation
batch's merge into `ccr-66c758a5-7lmduz`. Owner-approved 2026-12-01 ("afterwards do the others").

## Problem
Four authorization shapes from Strix's IDOR and BFLA skills have no deterministic check here.
All four are GET-only and are judged by WHO OWNS the records that come back, never by a 2xx.
Read the skills in `/home/user/usestrix/strix` (`skills/vulnerabilities/` IDOR, BFLA and mass
assignment material); never copy text.

1. **Identity taken from a request header** (gateway trust). Some back ends trust `X-User-Id`,
   `X-Forwarded-User`, `X-Remote-User`, `X-Auth-User`, `X-Tenant-ID`, `X-Organization`, `X-Role`
   set by a gateway, and the header beats the token when a client sends it directly.
2. **Hidden owner filters on collection reads.** `?userId=`, `?ownerId=`, `?accountId=`,
   `?as_user=`, `?customer_id=`, `?tenant=` added to a list endpoint that did not carry them.
   `idor_read` only swaps an id the request already has.
3. **Duplicated or retyped ids on reads.** The object that passed the access check must be the
   one returned. Try `id=own&id=foreign` in both orders, `id[]=foreign`, `id[0]=foreign`, and the
   foreign id as a string/number/array where the parameter is JSON-ish. `write_integrity` does
   this for writes; `idor_read` and `cross_identity` reads never do.
4. **`expand` / `include` / `fields` / `embed` / `populate` parameters.** Serializer-level
   options that often bypass the object's authorization and return nested owner objects or
   credential fields.

## Requirements
1. **Inputs.**
   - Two run identities with sessions (A = the capture's principal, B = another). B's own account
     id comes from `self_ownership` observing B's own self-scoped read (`/me`, `/whoami`,
     `/userinfo`, ...), or from an operator declaration; never from the model.
   - A's own self-scoped read and A's collection reads come from captures.
   - Without B's id the header and owner-filter checks are unavailable (say so in coverage),
     never negative.
2. **Header identity (1).**
   - As A, send A's own self-scoped read with one header from a short fixed list set to B's id.
   - Confirmed (new class, e.g. `header_identity_trust`, CWE-290) when the response binds to B's
     account (the id/email `self_ownership` recorded for B), not A's.
   - Held controls: the same header set to A's id returns A; a made-up id of the same shape
     returns A or a refusal. If the made-up id ALSO returns some other account, report it as
     confirmed with that wording.
   - If the same header with NO credential at all returns B's account, record that as the
     stronger impact (authentication bypass by header), and an anonymous request without the
     header must be denied (healthy denial).
3. **Owner filters (2).**
   - As A, on a captured collection read that answers a JSON array (or an object holding one),
     add one owner parameter set to B's id.
   - Confirmed (`idor`, CWE-639) when records come back that A's unmodified read does not
     return AND that belong to B: the ownership ledger (operator `authz.owners` or
     self-observed facts, as `query_injection_validator._owners` does) says so, or B's own read
     of the same collection lists them while A's does not.
   - Held controls: the parameter set to A's id returns A's set (nothing added); a made-up id
     adds nothing. An anonymous read of the filtered URL must be a healthy denial, or the
     records are public and nothing confirms.
4. **Id variants (3).** Run as extra variants inside `idor_read` (or a sibling module it calls)
   and the GET path of `cross_identity`, under their EXISTING verdict rules: the foreign object
   differs from both the own and the absent-id controls, the anonymous replay is denied, and the
   ownership ledger shows the foreign object belongs to a different account. A variant that
   returns the own object is a negative for that variant only.
5. **Expansion parameters (4).** On A's own reads, add one of `expand=*`, `include=*`, `fields=*`,
   `embed=*`, `populate=*` and a few named relations seen in the response's keys (`owner`,
   `user`, `customer`, `account`, `author`, at most 3). Confirmed when the expanded response
   contains a record owned by another account (ledger as above) that the unexpanded response
   does not, or a credential field the existing secret/exposure detector recognises (reuse it;
   e.g. `harness/security.py` `SECRET_FIELD_NAMES` / `exposure_leads`) that the unexpanded
   response does not. Pick the existing class for exposure if one fits; justify it in HANDOFF.
6. **Config, catalog, CVSS.**
   - One config section, e.g. `validators.authz_reads: {enabled: false, header_identity: true,
     owner_filters: true, id_variants: true, expansion: true, max_sends_per_endpoint: 24}`,
     off by default (`enabled: false`). GET only; `validators.active_enabled` still gates it.
   - Registry, `categories.py`, `cwe_ids.py`, class gate, coverage tables, catalog rows (the IDOR
     row WSTG-ATHZ-04 gains the new variants; header trust may be ATHZ-02 or ATHN-04; justify),
     `issues.py` `ROOT_CAUSE_MECHANISMS` (keep it at or under its 1226-line pin),
     `harness/cvss_profiles.py` facts that match each new summary (with a test in
     `harness/test_severity_calibration.py` pinning the phrases to the leg's source) and
     `docs/SEVERITY.md`. Follow `git show 804e539 --stat` for the files a new leg touches;
     update the pinned counts in `test_wstg_catalog_ids` and `test_execution_planes`.
   - Never dump another account's record contents into a finding: ids and counts only, as
     `idor_read` does.

## Tests
127.0.0.1 fixtures with two accounts, a self read, a collection read, an object read. Each confirm
has a negative control.
- Header trust: a back end that honours `X-User-Id` confirms; one that ignores it holds; one
  that honours it only without a token confirms with the bypass wording.
- Owner filters: a list endpoint honouring `?userId=` for any caller confirms; one that ignores
  or rejects it holds; public records are not confirmed.
- Id variants: a back end that authorises the first `id` and returns the last confirms (both
  orders tried); a correct one holds; the existing `idor_read` and `cross_identity` tests stay
  green.
- Expansion: `?expand=owner` returning another account's record or a password hash confirms; a
  correct one holds.
- Missing inputs: no B identity or no B id makes the header and owner-filter checks unavailable,
  with no sends.
- Gates: with `active_enabled` off or `authz_reads.enabled` false nothing is sent; nothing but GET
  is ever sent (assert on the fixture).
- Secrets: no credential value or other-account record body appears in findings or logs.

## Environment and rules
- Use Python `/home/user/.venv-agb/bin/python` and `export PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`.
  Offline 127.0.0.1 fixtures only. Run unittest from the worktree root
  (`python -m unittest harness.test_x`), not from `harness/`.
- **Tests to run:**
  - `python -m harness.suite smoke`
  - `python -m unittest harness.test_orchestrator_precondition`
  - every test module that imports a file you changed, one unittest process per module (at least
    the idor_read, cross_identity, self_ownership, principals and ownership tests)
  - `harness.test_wstg_catalog_ids`, `harness.test_execution_planes`, `harness.test_safety_gate`,
    `harness.test_chaining`, `harness.test_orchestrator_split_guard`, `harness.test_cvss`,
    `harness.test_severity_calibration`
  - the new tests

  Do NOT run `harness.suite full`.
- **ARC-9:** no module may grow past 1,200 lines; write the new checks as their own module(s).
- **Rules:**
  - Never read `*ANSWER_KEY*` files or a blind target's app.py.
  - Keep `config.yaml` defaults safe, and never commit `config.local.yaml`.
  - Never `git add -A` or `git add .`.
  - Don't edit CURRENT_STATE.md, NOTES.md or CHANGELOG.md.
  - Don't push, don't switch branches, and don't delete regression tests.
- **Commits:** commit on `strix-authz-reads` in the worktree. End each message with:
  ```
  Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
  Claude-Session: https://claude.ai/code/session_01NFkTvzueQrQtBk8de6at2n
  ```
- **HANDOFF:** write `HANDOFF.md` beside this file, covering: what changed, file by file; sends
  per endpoint for each check; deviations from this brief; the exact tests you ran, with their
  results; questions for the owner.
