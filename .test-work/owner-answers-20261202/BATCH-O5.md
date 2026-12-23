# O5: GraphQL ownership, tier, function-level and nested ids

Read `RULES.md` first. Background: `.test-work/graphql-authz-20261201/HANDOFF.md`.
`validators.graphql_authz.query_as_read` stays false (owner, 2026-12-02): every POSTed GraphQL
send is a write and needs `allow_mutating_replay` and the leg's ceiling.

Worktree `.claude/worktrees/owner-o5`, branch `owner-o5`.

**Files you own:**
- `harness/validators/graphql_authz_validator.py` and its helpers
- `harness/graphql_document.py`
- `harness/self_ownership.py` (or wherever the self_ownership rules live)
- the tier and provenance code, for one per-leg entry
- the `graphql_authz` block of `harness/config.yaml`
- new tests

## 1. GraphQL ownership rule (owner question 25)
Bind an account from GraphQL so graphql_authz objects confirm without operator declarations:
- the account comes from a `me` / `viewer` / `currentUser` `{ id }` answer;
- an object is owned when its owner field (`userId`, `ownerId`, `authorId`, `owner { id }`,
  `user { id }`) names that account.

Prefer captured responses: bind passively from the capture. A new probe is a POSTed query, so
under `query_as_read: false` it is a write. Send one only through the leg's existing gate path,
counted in its ceiling, and only if the capture has no answer.

Tests:
- binding from a capture, and a confirmation without declarations;
- no `me` in the capture and writes off: today's behaviour (negative control).

## 2. Provisional tier (owner question 26)
Mark graphql_authz confirmations provisional (fixture-verified only), although the class `idor`
is live-verified. Today the tier is per class; add a per-leg override for this leg. Test it.

## 3. Function-level fields and nested ids (owner question 27)
- **Function level:** a query field that appears only in admin identities' captures is sent by a
  low-privilege identity.
  - It confirms when the low identity gets the data, and a held control holds: the same document
    with an unknown field name, or as anonymous, is refused.
- **Nested ids:** ids inside input objects (`input: {userId: ...}`) become id-swap targets, the
  same as top-level arguments.
- Both stay within `max_sends_per_operation` and the ceiling. Update the measured worst case in
  the config comment.
- Tests for each, with negative controls.
