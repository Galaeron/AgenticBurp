# Batch: query-language injection with a balanced true/false matrix (qli-20261130)

Worktree `.claude/worktrees/strix-qli`, branch `strix-qli`. The base is the commit that adds
`.test-work/strix-borrow-20261130/PLAN.md`. Owner-approved 2026-11-30.

## Problem
No leg tests search, filter or selector inputs that a server compiles into a query language:
JSONPath, JMESPath, OData `$filter`, Lucene-style search, LDAP filters, XPath or Cypher. The
catalog has no WSTG-INJT-06 (LDAP) or WSTG-INJT-09 (XPath) row. NoSQL has its own leg
(`nosql_validator.py`) and stays as it is.

The idea comes from Strix's `skills/vulnerabilities/query_language_injection.md`, which an LLM
follows there. For each scalar input, Strix sends four values built from a known-match value `V`
and the record property `p` it matches:
- an always-true pair in both quote styles: `V' || @.p == @.p || 'V` and `V" || @.p == @.p || "V`;
- an always-false pair: `V' && @.p != @.p && 'V` and `V" && @.p != @.p && "V`.

It then compares the identities of the records returned, not the status or length. The true cells
must return records absent from the `V` baseline, and the false cells fewer. An input is never
closed as safe until all four cells have run. Read that file in `/home/user/usestrix/strix` for the
grammar table and the false-positive list, but don't copy its text. Here the matrix becomes a
deterministic oracle with held controls.

## Requirements
1. **Candidates.** Scalar inputs from the run's captures (query parameters first, then JSON and
   form fields), found through the existing injection-target plumbing
   (`validators/injection_targets.py`, `route_candidates.py`).
   - The captured value `V` must have returned a collection of records, and each record must
     have a stable identity: an id-like key, or a canonical digest of the record when it has none.
   - Map `V` to the record property `p` whose value equals or contains `V` in the returned
     records, using the leaf property rather than the transport path (Strix's
     `filters.status` → `@.status`).
   - An input with no collection baseline or no mappable property is unavailable for this leg,
     with the reason recorded. That is never a negative.
2. **Baselines.**
   - `V` is sent twice; both sends must give the same identity set `S_V`, which must be
     non-empty. Otherwise the input is unavailable: unstable data or ordering.
   - A no-match value of the same shape, chosen by the harness at random, gives `S_0`.
   - Keep the method, credentials, sibling fields, pagination and ordering fixed across every send.
3. **Matrix per grammar family.**
   - Start with the JSONPath and JS-filter family, Strix's four cells.
   - Add the XPath, OData, LDAP and Lucene/Cypher families, each with a balanced always-true and
     always-false pair in each quote style the grammar has. LDAP has no quote styles: use a
     paren-balanced true and false pair.
   - Rebalance the suffix; don't rely on comment syntax. Use field comparisons (`p == p`, not
     `1 == 1`), because servers often reject constant-only expressions.
   - Order the families from evidence where some exists (a `$filter` parameter means OData; a
     parser name in an error; a family named in client code). Otherwise try JSONPath first.
   - A family ends at its first confirmed or refuted result. A hard cap on sends per input is
     configurable (`validators.query_injection.max_sends_per_input`); set the default from the
     send counts you measure.
4. **Oracle: confirmed only if all of the following hold.**
   - A true cell returns `S_T`, which holds records absent from `S_V`.
   - Its paired false cell (same family and quote style) returns `S_F`, which is empty or a subset
     of `S_V`, and differs from `S_T`.
   - Repeating the true cell gives the same `S_T`.
   - **Held control (a syntax-inert twin):** the same string with each quote replaced by a letter
     must not broaden; it should behave like `S_0` or `S_V`.
   - If the twin also broadens, the input is a fuzzy or intended advanced search, and the finding
     is refuted.

   A parser error alone, or an error-shape change, is a labelled LEAD with a proof gap; it never
   confirms. An empty false cell with no broadening true cell is not a finding. Record every
   transmitted value, status, count and the identity sets in the proof. If `S_T` holds records
   owned by another configured owner (`authz.owners`), record that as an impact fact
   (`other_owner_records`, count and ids). The CVSS batch reads it.
5. **Classes and CWE.**
   - The finding class is `ldap_injection` (CWE-90) for the LDAP family and `xpath_injection`
     (CWE-643) for XPath.
   - Every other family is `query_language_injection` (CWE-943). Record the family in the proof.
   - Add these to `categories.py`, `cwe_ids.py`, the confirmation gate's class gate and the coverage
     tables, following what the prototype pollution batch did (`git show 804e539 --stat` lists
     every file it touched).
6. **Catalog.**
   - New rows: WSTG-INJT-06 (LDAP injection) and WSTG-INJT-09 (XPath injection). Add one custom
     `AV-QLI-01` row for the other families, with an ExternalRef where WSTG has a close sub-test.
   - Update the pinned counts in `test_wstg_catalog_ids` and `test_execution_planes`.
7. **Sends and gates.**
   - Every send goes through the run's transport, behind `validators.active_enabled`; passive-only
     mode forces the leg off.
   - GET and HEAD inputs only, unless the method is a read by the write-check rules
     (`docs/WRITE_CHECKS.md`). A POST search body needs `allow_mutating_replay`, or must be shown
     to be a read the way those rules define it. Say which rule you used.
   - Config `validators.query_injection` with `enabled` (propose a default in HANDOFF from your
     cost numbers) and the send cap.
8. **Docs.** Add a short section to the right docs page describing the oracle and its controls.

## Tests
Use 127.0.0.1 fixtures written for the test. lxml is not installed, so write minimal evaluators
that concatenate the input into an expression string, the way a vulnerable app does. Each test
needs a negative control.
- **Vulnerable JSONPath-style filter:** the true cell broadens, the false cell narrows, the twin
  is inert, and the result is confirmed with the identities in the proof.
- **Vulnerable XPath and vulnerable LDAP filter:** each is confirmed under its own class and CWE.
- **Parameterised version of each:** the value is compared as data, so nothing confirms.
- **Fuzzy search, where the twin also broadens:** refuted.
- **Unstable ordering or data between the two `V` baselines:** unavailable, not negative.
- **A parser error with no differential:** a LEAD, never confirmed.
- **`active_enabled` off, or passive-only:** nothing is sent.
- **The send cap:** it is respected.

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
- **ARC-9:** no module may grow past 1,200 lines; new code goes in a new or sibling module.
- **Rules:**
  - Never read `*ANSWER_KEY*` files or a blind target's app.py.
  - Keep `config.yaml` defaults safe, and never commit `config.local.yaml`.
  - Never `git add -A` or `git add .`.
  - Don't edit CURRENT_STATE.md, NOTES.md or CHANGELOG.md.
  - Don't push, don't switch branches, and don't delete regression tests.
- **Commits:** commit on `strix-qli` in the worktree. End each message with:
  ```
  Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
  Claude-Session: https://claude.ai/code/session_01NFkTvzueQrQtBk8de6at2n
  ```
- **HANDOFF:** write `HANDOFF.md` beside this file, covering:
  - what changed, file by file;
  - the measured sends per input, and the default you propose;
  - any deviations from this brief, and why;
  - the exact tests you ran, with their results;
  - questions for the owner.
