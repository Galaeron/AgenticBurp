# O4: read-only authorization

Read `RULES.md` first. Background: `.test-work/authz-reads-20261201/HANDOFF.md`.

Worktree `.claude/worktrees/owner-o4`, branch `owner-o4`.

**Files you own:**
- `harness/validators/authz_reads_validator.py` and its helpers
- `harness/validators/cross_identity_validator.py`: net zero lines, so put new code in a sibling
- the catalog files, for two new rows
- `harness/guardrails.py`: one `OWNER_FLAGS` entry and its preflight line only (O1 owns the rest)
- the `cross_identity` and `authz_reads` blocks of `harness/config.yaml`. O1 adds `auto_arm`
  right after `enabled`; add your key after `max_identities`.
- new tests

Do NOT edit `self_ownership.py`. O5 owns it.

## 1. Learn B's own record (owner question 15)
When `self_ownership` has no binding for identity B:
- send one GET as B to B's own self-read, read-only, through TargetTransport, and bind from the
  answer;
- do not report the checks as unavailable.

Today's path stays for a self-read that cannot be found or is refused.

Tests:
- binding learned, checks run;
- the GET is refused or absent, so unavailable as today.

## 2. Catalog rows for filters and expansion (owner question 16)
Add rows `AV-ATHZ-FILTER-01` (owner filters) and `AV-ATHZ-EXPAND-01` (expansion) that dispatch
to authz_reads, so the coverage drive reaches them.
- Today they only ride access-control findings.
- Update the pins (+2) and the execution planes, and say so in your HANDOFF.

## 3. Role-header variant (owner question 17)
Add a function-level authorization variant on cross_identity's admin-namespace path:
- The low-privilege identity's request is sent with common role headers (`X-Role: admin`,
  `X-User-Role`, ...).
- It confirms only when:
  - the same request without the header is denied, as the held control;
  - and an unrelated value of the header is denied too.
- Off by default: `validators.cross_identity.role_header_variant: false`.
- Report the off switch like verb_tamper's `try_mutating_methods` in commit `73e2d0e`:
  - an `owner_flag` guardrail on the result;
  - an `OWNER_FLAGS` entry;
  - a preflight group for "cross_identity (role headers)".
- Tests:
  - on: confirms against a header-trusting fixture;
  - on: a strict fixture gives no confirmation;
  - off: nothing sent, and the flag is named.
