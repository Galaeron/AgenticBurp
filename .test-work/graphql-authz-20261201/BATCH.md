# Batch: GraphQL object-level authorization (C) (graphql-authz-20261201)

Worktree `.claude/worktrees/strix-graphql`, branch `strix-graphql`. Base: the wave-2 merge into
`ccr-66c758a5-7lmduz`. Owner-approved 2026-12-01 ("afterwards do the others").

## Problem
There is no deterministic GraphQL check, only the LLM `graphql_agent`. `cross_identity` replays
GET reads only, so a GraphQL query sent by POST is never replayed as another identity, and
`idor_read` never swaps an id argument inside a GraphQL document. Strix's GraphQL material:
test each resolver with owned and foreign ids, batched as aliases in one request; decode relay
node ids (base64 `Type:id`) and swap them. Read it in `/home/user/usestrix/strix`; never copy
text.

## The open owner decision, and how this batch handles it
A POSTed GraphQL `query` is classified MUTATING by the safety gate (POST), so it needs
`validators.allow_mutating_replay`. Whether a parsed query-only document may count as a read is
the owner's call. This batch does NOT decide it:
- Add `validators.graphql_authz.query_as_read: false` (default false). With it false, every
  POSTed GraphQL send stays MUTATING and needs `allow_mutating_replay`, exactly as today.
- With it true, and only for this leg's capability, the gate may classify a POST as SAFE when
  its body parses as a GraphQL document whose operations are all `query` (no `mutation`, no
  `subscription`, no persisted-query hash without a document text, no batched array containing a
  mutation), and the `operationName`, if any, names a query. Anything that does not parse is
  MUTATING (fail closed). Implement this as a narrow, separately tested exception in
  `harness/safety_gate.py` `classify`/`authorize` (or a pre-classifier the leg must pass
  through), never a general POST relaxation; hard-deny patterns still apply first.
- GET GraphQL queries (`?query=`) are reads already.
Put the decision in HANDOFF's owner questions.

## Requirements
1. **Parse, don't guess.** A small GraphQL document parser for what the leg needs: operation
   type, operation name, top-level fields, arguments with literal or variable values, aliases.
   No new dependency unless already in `harness/requirements.txt` (check; `graphql-core` is not
   assumed). Unparseable documents are skipped with a reason.
2. **Inputs.** Captured GraphQL requests (POST JSON `{query, variables, operationName}`,
   `application/graphql`, or GET `?query=`) from run identities. Id-like arguments: `id`,
   `*Id`, `*_id`, `uuid`, relay `ID!` node ids (decode base64 `Type:id`; re-encode a swapped
   id the same way).
3. **Checks** (query operations only; a mutation is never sent by this leg):
   - **Cross-identity replay:** B replays A's captured query; judge by the existing
     `cross_identity` rules (ownership ledger: the object belongs to A and B is not entitled;
     B's response returns A's object; anonymous replay denied).
   - **Id swap:** A's query with an id argument swapped to another account's object id (from
     the ownership ledger or B's own captured responses); judge by the `idor_read` rules (the
     foreign object differs from the own and absent-id controls, anonymous denied, ledger
     shows another account).
   - **Alias batch:** one request with A's own id and the foreign id as two aliases of the same
     field; confirmed only when the foreign alias returns the foreign object while the own alias
     returns A's (same rules); counts as one send.
   - GraphQL returns HTTP 200 with `errors` for denials: treat a response whose `data.<field>` is
     null with an authorization-looking error as a denial; a 200 with data is not proof by
     itself.
4. **Class and catalog.** Reuse `idor` / `bfla` classes where the verdict is the same;
   WSTG-APIT-99 (GraphQL) row gains a leg, or add an AV row; justify. Registry, `categories.py`,
   `cwe_ids.py`, class gate, coverage tables, `issues.py` `ROOT_CAUSE_MECHANISMS` (at or under its
   1226-line pin), `harness/cvss_profiles.py` facts matching the summaries (test in
   `harness/test_severity_calibration.py` pinning the phrases to the source),
   `docs/SEVERITY.md`. Follow `git show 804e539 --stat`; update the pinned counts in
   `test_wstg_catalog_ids` and `test_execution_planes`.
5. **Gates.** `validators.active_enabled`, `validators.graphql_authz.enabled: false`, a per-input
   send cap (`max_sends_per_operation`, measure and propose), and the mutating gate as above.
   Never put another account's object contents into a finding (ids and field names only).

## Tests
127.0.0.1 fixture GraphQL server (a few resolvers hand-written for the test: `order(id:)`,
`node(id:)`, `me`). Each confirm has a negative control.
- A resolver with no object check confirms through cross-identity replay, id swap, and alias
  batch; a resolver with the check holds.
- Relay node id swap: decoded, swapped, re-encoded; vulnerable confirms, correct holds.
- Denial with HTTP 200 + `errors` is read as a denial.
- Gate: with `query_as_read` false and `allow_mutating_replay` off, no POST is sent; with
  `query_as_read` true, a query-only POST passes and a document containing a mutation (alone, in
  a multi-operation document, or in a batched array) is still MUTATING; an unparseable body is
  MUTATING. Hard-deny patterns still win.
- No mutation is ever sent by the leg (assert on the fixture).

## Environment and rules
- Use Python `/home/user/.venv-agb/bin/python` and `export PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`.
  Offline 127.0.0.1 fixtures only. Run unittest from the worktree root.
- **Tests to run:** `python -m harness.suite smoke`; `python -m unittest
  harness.test_orchestrator_precondition`; every test module that imports a file you changed, one
  unittest process per module (at least the safety gate, cross_identity and idor_read tests);
  `harness.test_wstg_catalog_ids`, `harness.test_execution_planes`, `harness.test_safety_gate`,
  `harness.test_chaining`, `harness.test_orchestrator_split_guard`, `harness.test_cvss`,
  `harness.test_severity_calibration`; the new tests. Do NOT run `harness.suite full`.
- **ARC-9:** no module may grow past 1,200 lines; write the leg and the parser as their own
  modules.
- **Rules:** never read `*ANSWER_KEY*` files or a blind target's app.py; keep `config.yaml`
  defaults safe and never commit `config.local.yaml`; never `git add -A` or `git add .`; don't edit
  CURRENT_STATE.md, NOTES.md or CHANGELOG.md; don't push, don't switch branches, don't delete
  regression tests.
- **Commits:** commit on `strix-graphql` in the worktree. End each message with:
  ```
  Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
  Claude-Session: https://claude.ai/code/session_01NFkTvzueQrQtBk8de6at2n
  ```
- **HANDOFF:** write `HANDOFF.md` beside this file: what changed, file by file; sends per
  operation; deviations; the exact tests you ran, with results; questions for the owner
  (including the `query_as_read` decision).
