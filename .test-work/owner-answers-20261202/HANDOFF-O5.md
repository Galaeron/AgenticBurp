# HANDOFF O5: GraphQL ownership, provisional tier, nested ids and function-level fields

Branch `owner-o5`, base `582b001` (O3 and O4 already merged). Code commit `d0c471b`. Not pushed.
`validators.graphql_authz.query_as_read` stays false and the leg stays off by default.

## Answer 25: GraphQL ownership rule
- `harness/self_ownership.py` has a new GraphQL branch in `observe()`. It applies only to a
  harness exchange that `graphql_document.parse_request` reads as a query whose response
  has a `data` object.
  - A `me`, `viewer` or `currentUser` field with no arguments, answered `{ id }`, binds the
    principal to account `id@graphql:<id>`. A relay id is decoded to its raw id.
  - A top-level object answer whose owner field (`userId`, `ownerId`, `authorId`, their
    snake_case forms, `owner { id }`, `user { id }`, `author { id }`) names an account makes
    that account own `<endpoint>/<field or relay type>/<id>`. This is the reference
    graphql_authz decides on.
  - Lists, mutations and viewer fields with arguments are ignored. With no request body
    (REST captures today) the branch is never reached, so the REST rules are unchanged.
- `harness/validators/graphql_authz_checks.py` (new), `bind_accounts`:
  - **Passive binding.** The leg feeds self_ownership its GraphQL captures of the endpoint
    (the capture under test plus `captured`), as `source="capture"`.
  - **Probe.** `query AgbViewer { me { id } }` (then `viewer`, then `currentUser`, or the
    field a capture used) is sent once per still-unbound identity. Every send goes through
    the leg's `_send`, so the gate, the budget and the mutating ceiling all apply. It is sent
    only when all of the following hold:
    - the run has self_ownership (`authz.self_observed_ownership`);
    - A's own answer names an owner;
    - nothing is declared for the object.

    The probe stops when A's schema answers no viewer field. Raw output gets `ownership_binding`.
- No new switch: the rule follows self_ownership's existing switch. With self_ownership off,
  the leg behaves as before.
- Tests (`harness/test_graphql_authz_owner.py`):
  - `GraphQLOwnershipTests`:
    - replay and id_swap confirm from captured `me` answers with no declarations and no probe;
    - a correct resolver holds;
    - no `me` in the capture: one probe per identity, and the sends equal the budget count;
    - with query_as_read false, the probes count against the mutating ceiling (16 confirms;
      3 stops);
    - negative controls:
      - writes off: skipped and nothing is sent;
      - no self_ownership: a lead;
      - no owner field: a lead with no probe;
      - a config declaration decides with no probe.
  - `SelfOwnershipGraphQLRuleTests`: the rule's unit cases and its negatives (mutation,
    viewer with arguments, no body, list answer; a REST `/me` still binds).

## Answer 26: provisional tier for this leg
- `harness/confirmation_gate.py`:
  - `PROVISIONAL_LEGS = {"graphql_authz"}`.
  - `leg_tier(vuln_class, live_verified_markers=None, leg=None)` lowers "live" to
    "provisional" for such a leg. An override that lists the leg name promotes it back. The
    old body is now `_class_tier`.
  - `finding_triage` adds `confirmation_tier` (the confirming leg's tier, "" when the
    finding is not confirmed).
  - `_controlled_negatives` skips a provisional leg's held controls, so they no longer
    refute an idor finding. That finding becomes `inconclusive_unverified` instead of
    `unconfirmed_hypothesis`. This goes beyond the brief and is listed under Deviations.
- `harness/report_generator.py` (shared, 2 lines): `ReportFinding.confirmation_tier`; the
  markdown "Evidence maturity" gains " (provisional leg: fixture-verified only)".
- Tests: `ProvisionalTierTests`:
  - leg_tier per leg, with cross_identity as the negative control and the promotion override;
  - finding_triage;
  - through the dispatch: the confirmed finding's tier, plus the report row and markdown,
    with a cross_identity control;
  - suppression: graphql_authz does not refute, cross_identity does.

## Answer 27: nested ids and function-level fields
- **Nested ids** (`graphql_authz_validator.py`):
  - `Target` gains `top`, `path` and `var_path`.
  - `find_target` still picks top-level ids first. Only then does it look for an id-like
    key inside an input object: a literal, a variable inside a literal, or a variable that
    holds the object (depth 3).
  - `_with_value` and `_alias_batch` rewrite at that path. The alias copies the input type
    for `$agbForeignId`.
  - Summaries name the argument as e.g. `input.orderId`.
- **Function level:** `function_level` check in `graphql_authz_checks.py`, class `bfla`.
  - It is in `CHECKS` but not in the default or shipped `checks`, so it is off.
  - The captured identity must have role trust 3 (`principals.TRUST_BY_ROLE`).
  - The first answered top-level field that no lower-privilege capture asks for is sent
    unchanged as each lower identity (up to max_identities).
  - It confirms when a lower identity gets data and either the anonymous replay is a
    denial, or, failing that, the same document with the field renamed `agbNoSuchField…`
    (sent as the lower identity) is refused.
  - A public field holds. An unknown field answered with data is a candidate.
  - `candidate_shape(exchange, checks)` accepts an id-less query only when function_level
    is listed. The registry passes the leg's checks (one line).
- Tests:
  - `NestedIdTests`: rewrites, top-level precedence, confirm and hold through the dispatch,
    and the negative control "no nested id = not a candidate, nothing sent".
  - `FunctionLevelTests`:
    - confirms with the anonymous control;
    - confirms with the unknown-field control;
    - holds on a correct resolver;
    - negatives: public field, field in a lower capture, non-admin capture, check off;
    - shipped defaults.
- **Sends:** `max_sends_per_operation` 16 -> 20 (the mutating ceiling's hard cap). The
  worst case is in the config comment:

  | Part | Sends |
  |---|---|
  | baseline | 2 |
  | viewer probes | 5 |
  | replay | 2 |
  | id_swap | 7 |
  | alias_batch | 3 |
  | **default checks** | **19** |
  | function_level | +3 = 22, which the cap stops at 20 |

  Measured on the fixture (`SendBoundTests`): a correct resolver with default checks and
  probes uses 11 sends.

## Shared-file edits
- `harness/validators/registry.py`: one line (the shape check gets the leg's checks).
- `harness/issues.py`: `"graphql_authz": ("idor", "bfla")` on the existing line; still 1,226 lines.
- `harness/report_generator.py`: 2 lines (above).

## Deviations
- The tier change also stops graphql_authz held controls from refuting idor findings
  (`_controlled_negatives`).
- No CVSS fact was added for "BFLA confirmed (GraphQL function-level field)". It scores by
  class default; `cvss_profiles.py` is not this batch's file.
- `graphql_document.py` is unchanged. No catalog row changed: the pins stay at 83
  requirements and execution planes (27, 2, 39).

## Tests run (worktree root, `/home/user/.venv-agb/bin/python`, PLAYWRIGHT_BROWSERS_PATH set)
- `python -m harness.suite smoke`: exit 0, 252 tests OK. The first pass failed
  `test_no_orphan_test_files` because the new base class was not recognised; naming
  `unittest.TestCase` on `_OwnerBase` fixed it.
- 177 test modules (every `harness/test_*.py` that mentions confirmation_gate, self_ownership,
  graphql_authz, report_generator, issues, the registry or config.yaml, plus the RULES list:
  guardrails, guardrail_legs, safety_gate, validator_split, orchestrator_split_guard,
  coverage_split, wstg_catalog_ids, severity_calibration, execution_planes,
  catalog_validator_rows), one unittest process each, 4 in parallel: all exit 0, 1,973 tests.
- New `harness.test_graphql_authz_owner`: 23 tests OK. Existing `harness.test_graphql_authz`:
  26 OK.
- Not run: `harness.suite full`, any live target.

## Owner questions
1. Should function_level join the shipped `checks` after a live trial, and should it get a
   CVSS fact of its own?
2. Should the GraphQL rule also own objects from list answers (each item's owner field)?
   Today lists are skipped, as in the REST rules.
