# HANDOFF: GraphQL object-level authorization (graphql-authz-20261201, batch C)

Branch `strix-graphql` (worktree `.claude/worktrees/strix-graphql`), base `3ec22ec`.
Not pushed. Off by default: nothing changes for a run unless
`validators.graphql_authz.enabled` and `validators.active_enabled` are set; a POSTed
query additionally needs `validators.graphql_authz.query_as_read: true` (the open owner
decision, shipped false) or `allow_mutating_replay` plus
`mutating_ceiling_by_check.graphql_authz`. Fixture-verified only; no live target run.

## What changed, file by file

New:
- `harness/graphql_document.py` (723 lines): a dependency-free parser for executable
  GraphQL documents (operations, variable definitions with types and defaults, fields,
  aliases, arguments with literal or variable values, directives, fragments, inline
  fragments, block strings), a printer, `query_only_body()` (the gate's question),
  `parse_request()` (POST JSON, POST application/graphql, GET ?query=) and relay id
  `decode_relay_id` / `encode_relay_id` (std or URL-safe alphabet, padding kept).
  Size, token and nesting limits; anything that does not parse raises. `graphql-core` is
  not in requirements.txt and was not added.
- `harness/validators/graphql_authz_validator.py` (785 lines): the leg (below).
- `harness/test_graphql_authz.py`: 26 tests (fixture server, gate, parser helpers).

Changed:
- `harness/safety_gate.py`: `GRAPHQL_QUERY_READ_CAPABILITIES = {"graphql_authz"}`;
  `SafetyGateConfig.graphql_query_as_read` (from `validators.graphql_authz.query_as_read`,
  literal `True` only); `SafetyGate._graphql_query_read`; `classify(..., validator_name=)`
  returns SAFE for a POST only when all of: the flag is true, `active_enabled` is on, the
  capability is `graphql_authz`, the method is POST, and `query_only_body` accepts the body
  and URL. Hard-deny patterns run first (unchanged order); `authorize` passes the
  validator name and states the exception in its reason. Every other caller is unchanged
  (validator_name defaults to None).
- `harness/validators/registry.py`: registers `graphql_authz` when enabled; `set_ownership`
  reaches it; `capability_for_check` family `graphql_authz` (shape check, then POST
  readiness: policy_denied unless the gate reads it as SAFE or mutating replay is on).
- `harness/config.yaml`: `validators.graphql_authz` (enabled false, query_as_read false,
  checks, max_sends_per_operation 16, max_identities 2, max_foreign_ids 3, candidate_ids).
- Catalog: new row `WSTG-APIT-99` "GraphQL object-level authorization" (class `idor`,
  kind `graphql_authz`, predicate `coverage_model_checks._is_graphql_endpoint`, re-exported
  by the `coverage_model` facade; specific classes graphql idor / bola / object level
  authorization). `categories.py` maps those tokens to `idor`.
- `coverage_tracker_tables._LEG_CONFIRMATIONS` and
  `coverage_tracker_drive._SHARED_LEG_CONFIRMATIONS` gain `graphql_authz` (shared only on
  GET cells; a POST cell runs exclusive). `orchestrator_chain_coverage.py` binds the leg
  for the drive and hands it `ns._all_captured` (other identities' captured reads).
- `execution_planes.py` Python-only entry `graphql_object_authorization`; `issues.py`
  `ROOT_CAUSE_MECHANISMS["graphql_authz"] = ("idor",)` on an existing line (still 1226
  lines); `cvss_profiles.py` facts `graphql_replay_crossing`, `graphql_id_swap_crossing`,
  `graphql_alias_crossing` (each C:L); `docs/SEVERITY.md` facts rows;
  `docs/WSTG_GAP_REVIEW_2026-11-12.md` APIT-99 now V.
- Test pins: `test_wstg_catalog_ids` (77 requirements, ADDED_ROWS entry),
  `test_execution_planes` (34 Python-only), `test_catalog_validator_rows` (arms
  graphql_authz), `test_safety_gate` (`graphql_authz_validator.py` in the gate-routed set,
  with a check that it sends only through `target_transport().send(`, calls
  `query_only_body`, names `allow_mutating_replay` and holds no httpx client),
  `test_severity_calibration` (`GraphQLAuthzFactTests`: phrases pinned to the leg's source).

## The leg

Input: a captured GraphQL query of a run identity A (credentials in the capture). Target:
the first top-level field of the selected operation with an id-like argument (`id`, `*Id`,
`*_id`, `uuid`, `*Uuid`, `*_uuid`, or a variable declared `ID`), literal or variable. A
relay value (base64 `Type:id`) is decoded and swapped ids re-encoded the same way. Ledger
object reference: `<endpoint>/<field>/<id>` (relay: `<endpoint>/<Type>/<raw id>`).

Denial reading: HTTP 401/403, or `data.<key>` null with an error on that path (or a
pathless error) whose message/extensions look like authorization (FORBIDDEN,
UNAUTHENTICATED, not authorized, ...). A null with any other error is "null", not a
denial; a 200 with data is never proof on its own.

Checks, in order; the first confirmation stops; the strongest non-confirmation (lead >
candidate) is reported; a run of only held checks is `not_confirmed` / `control_held`:
- replay: B (each other run identity, up to 2) replays A's query unchanged;
  `identity_compare.evaluate` on the field values; anonymous replay must be a denial;
  ledger must say B is not entitled to A's object (else a `supported` lead).
- id_swap: A's query with the id set to a foreign id (ledger objects of another identity,
  B's captured reads of the same field, `candidate_ids`); idor_read's rules: differs from
  A's object and from a made-up id's answer, anonymous replay of the swap denied, ledger
  places it with another account (else `inconclusive` candidate).
- alias_batch: one request with the target field twice (`agbOwn` = A's id, `agbForeign` =
  the foreign id, as a new `$agbForeignId` variable of the same declared type when the
  capture used a variable); own alias must return A's object, foreign alias judged by the
  id_swap rules (shared absent-id and anonymous controls).
Findings carry ids, field and argument names only.

## Sends per operation (measured on the fixture, `test_graphql_authz` / a scratch run)

| Case | Sends |
|---|---|
| correct resolver, all checks (held) | 5 (baseline, anonymous, replay as bob, swap, alias) |
| no object check, all checks (replay confirms) | 3 |
| first-field-only check, all checks (alias confirms) | 7 |
| no object check, id_swap only | 5 (baseline, anon, swap, absent id, anon swap) |
| no object check, alias_batch only | 5 |
| no ownership, 3 foreign ids (one real), all checks | 11 |

Worst case: 2 + max_identities (2) + id_swap (1 absent + 3 swaps + 3 anonymous) + 3 alias
= 14, so `max_sends_per_operation: 16` (proposed). While a POST is MUTATING the same count
must fit `mutating_ceiling_by_check.graphql_authz` (one case per operation; hard cap 20).

## Gate exception tests (`QueryAsReadGateTests`, `GateTests`)

- Off (default, and a quoted `"true"`): every POST MUTATING; through the leg, with
  `allow_mutating_replay` off, no request reaches the fixture; with it on but the default
  ceiling 1, still nothing; with ceiling 16 the leg runs and confirms.
- On: a query-only POST (JSON, raw `application/graphql`, batched array of queries) is
  SAFE for `graphql_authz` only; another capability, a PUT, or `active_enabled` off stays
  MUTATING.
- Stays MUTATING with it on: a mutation alone (JSON and raw), a mutation in a
  multi-operation document even with operationName naming the query, a batched array
  holding a mutation, a subscription, unparseable text, form-like garbage, a type
  definition, a persisted-query hash with or without text, a `documentId` key, an
  operationName naming nothing, two queries without operationName, an empty batch,
  non-object variables, a JSON string body, and a query-only body whose URL carries
  `?query=`. Hard-deny (`DROP TABLE` inside a query string) still wins.
- Every fixture asserts it never received a mutation or an unparsed body; a captured
  mutation is skipped with nothing sent.

## Deviations from the brief

1. Stricter than the brief's exception: any persisted-query extension (even with the
   text), any key beyond query/variables/operationName/extensions, GraphQL parameters in
   a POST's URL, several operations without operationName, and `active_enabled` off all
   keep a POST MUTATING.
2. Catalog: no APIT-99 row existed, so the batch adds one (WSTG id, ADDED_ROWS) rather
   than an AV row: the leg is GraphQL's object-authorization test. Class `idor`; no BFLA
   variant was built (the checks are object-level only).
3. Class gate / CWE unchanged: `idor` is already confirmable (CWE-639). The tier is per
   class, so a graphql_authz confirmation reads as the live-verified idor tier although
   this leg is fixture-verified only (owner question 3).
4. Replay: an identity whose answer is not an object (denied or null) counts as held for
   that identity; the anonymous control must be an explicit denial (cross_identity's
   evaluate alone accepts any differing answer).
5. Scope of the target: top-level field arguments only (not ids inside input objects or
   nested selections); one target field per operation; batched-array captures are not
   replayed. `checks` config lets an operator (and the tests) run one check alone.
6. B's captured reads reach the leg only on the coverage drive (`ns._all_captured`); the
   per-finding dispatch (`_validate_findings`) has the ledger and `candidate_ids` only.
   The leg is not wired into `orchestrator_chain_legs` (the drive row covers it).
7. self_ownership has no GraphQL observation rule; GraphQL objects get ownership from
   declarations, or from self-observed objects of the same collection stem and id
   (e.g. a REST create of `order` 7 answers for `/graphql/order/7`).

## Tests run (worktree root, `/home/user/.venv-agb/bin/python`, PLAYWRIGHT_BROWSERS_PATH set)

One unittest process per module, 4 in parallel (the machine was shared with sibling
worktrees); per-module logs in the scratchpad's `graphql/logs/`.

- `python -m harness.suite smoke`: exit 0, 252 tests OK.
- 299 test modules (every module whose imports touch a changed file -- safety_gate, the
  registry, coverage_model*, coverage_tracker*, categories, issues, cvss_profiles,
  execution_planes, the orchestrator and its chain stages -- plus the brief's list): all
  exit 0, 5,404 tests, no skips reported. Named ones: test_orchestrator_precondition 74,
  test_wstg_catalog_ids 21, test_execution_planes 26, test_safety_gate 70, test_chaining
  27, test_orchestrator_split_guard 16, test_cvss 4, test_severity_calibration 38,
  test_idor_read_validator 9, test_cross_identity_validator 25, test_coverage_split 44,
  test_catalog_validator_rows 15, test_authz_reads 20, new test_graphql_authz 26: all OK.
  (An earlier pass found test_coverage_split failing on a module-level regex in
  coverage_model_checks that the facade did not re-export; the regex was inlined.)
- Not run: `harness.suite full` (per the brief), any live target, the Java plane.

## Questions for the owner

1. **The `query_as_read` decision**: may a POSTed document that parses as query-only (per
   `graphql_document.query_only_body`) count as a read for this leg? Shipped false: every
   POSTed GraphQL send stays MUTATING and needs `allow_mutating_replay` and
   `mutating_ceiling_by_check.graphql_authz` >= the sends above. Note a GraphQL `query`
   can still have side effects if a server implements writes in query resolvers.
2. Should the leg add a self_ownership rule for GraphQL (e.g. `me { id }` binding an
   account, an object's owner field naming it), so GraphQL objects can confirm without
   declarations?
3. Tier: should graphql_authz confirmations be marked provisional (fixture-only) although
   the class `idor` is live-verified? Today the tier is per class.
4. Add a function-level (BFLA) variant for admin-only query fields, and nested-argument
   targets (ids inside input objects)?
