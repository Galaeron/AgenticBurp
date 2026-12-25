# P04 handoff: GraphQL field names from suggestions

Branch `claude/p04-graphql-suggest`, from `claude/p01-clean-twin` (`77cf4e04`). Built at `24afba2`; the second round follows it.

## What is there
- `harness/validators/graphql_suggestions.py` (new): the word lists, the wordings (each library, version and source file
  is named in its docstring), the echo control, the send limit.
- `harness/validators/graphql_validator.py`: calls it when introspection was refused. Off, the requests are as before.
- `validators.graphql.suggestions: false`, `max_suggestion_sends: 30` (hard cap 60, in code); stub, comment, USER_MANUAL section 3.
- Tests: `harness/test_graphql_suggestions.py` (24), fixture `testing_fixtures/graphql_server.py`, and the clean-twin page
  `accounts-query` (safe and vulnerable form), which runs through the orchestrator.

## Requests per check (writes: none)
| Case | Requests |
|---|---|
| off, or an open schema | as before: GET `{__typename}`, GET introspection, POST introspection where allowed |
| on, page accepts any field, or suggests for the made-up name | those + 1 |
| on, no suggestions | those + 4 (made-up name, 3 root batches) |
| on, clean-twin page, either form | 12 in all, 9 of them suggestion queries |
| on, real graphql-core / graphql-js | 10 / 12 in all |
| on, worst case | those + 30 (cap 60) |

Per recovered root field, at most 5: 1 to check it, 2 for field names, 1 for the credential fields, and up to 6 single
queries when those are refused together. A POST counts toward the leg's write ceiling: a POST-only server needs
`mutating_ceiling_by_check: {graphql: 20}`; at the default of 1 the step ends as not tested and names the ceiling.

## Choices and deviations
- Requirement 7: the run has no place for an endpoint's field names (`RunObservations` keeps redirect targets, refused
  files and public keys). They stay in the evidence and summary; no store was built.
- graphql-java 22.3 and Hot Chocolate 15.1.3 suggest nothing, so there is no wording to read.
- A finding labelled "GraphQL Introspection" is not confirmed by this proof; the proof is filed as class `graphql`.
- Any suggested name that equals a word of the query counts as an echo, the parent field included. An object with a field
  named like its parent is therefore missed.
- A recovered root name that reads as an action (`logoutUser`) is listed and not asked.
- GET answered and the run refused the POST: `not_confirmed` with `partial_coverage` (was `skipped`), only with the switch on.
- The clean twin's active runs switch the setting on.

## Second round, asked for by the verifier (switch on or off, both paths)
- `harness/validators/graphql_credentials.py` (new) judges each value. Not a credential: empty, one repeated character,
  masked wholly or partly, bracketed, a word such as "hidden", the field's own name, or one plain word in every record.
  The evidence names the field and the rule, never the value.
- A token or API key counts only in a list with two different ones, and not from a root field about the caller (`me`,
  `viewer`, `sessions`, `myTokens`) unless the request sent carries no credential at all: then the caller has no account
  to own them. A single object is never shown to be another account's, so it stays an observation.
  Bare `token`, `apiKey` and `resetToken` follow this rule; passwords, hashes, `secret`, client and OTP secrets and
  private keys count in any object. A value the request carried (header, address, body, Basic login) never counts.
- 401, 403, 429, 5xx or a login error as the deciding introspection answer is `inconclusive`, not `not_confirmed`. When GET
  is denied and POST gives an ordinary refusal, POST decides. A schema-path query held that way is listed as not decided.
- No request was added. The engagement path has a test with the switch on: one stored finding, class `graphql`, with its proof.
- 17 breaks in this round (each value rule, the token and own-list rules, carried values, statuses, login errors, binding,
  and the control and switch again), each caught by a test.
- Run at the second round's code: the touched modules, the clean twin's flows group, smoke, `ruff`, `mypy`, import rules.
  The full suite was not repeated; the verifier runs it on the combined tree.

## Checks of the first round
Linux, Python 3.14.6, the lock file, Playwright 1.63.0, clean worktree at `24afba2`:
- `python -m harness.suite full`: exit 0, 904 s. Unit 644 modules, 9,991 tests, 10 skipped, 0 failed; native 38 passed;
  evaluation 453 (18 skipped) and 60 passed.
- `python -m harness.suite smoke`: exit 0, 300 tests. `python -m unittest harness.test_orchestrator_precondition`: 74, OK.
- `ruff check .`, `mypy`, `tools/import_rules.py`, `python -m harness.config_settings_gen --check`: no findings.
- The new page in both forms, five runs, three at a time: same result and request count each time.
- By hand: graphql-core 3.2.6 and graphql-js 16.9.0 on loopback, introspection off: readable field confirmed, masked one not.
- An earlier full run failed: `test_safety_gate` flagged a literal `method = "POST"` in the leg (code restructured, test
  untouched; every send goes through the run's transport), and browser tests failed on a wrong local Playwright version.
- 17 deliberate breaks, one at a time, each failed a test: made-up-name control, repeated-text rule, empty value as proof,
  switch, send limit, any-field page, held as clean, login errors, 401/403/5xx, 429, introspection binding, foreign field,
  action names, proof kept after an echo, POST method, names as proof, object check.

## Not tested
Windows; a live target; the other libraries' real servers (their wordings are fixtures from the sources).
Servers that report only the first unknown field of a query give fewer names.

## Proposed changelog lines
- `graphql`: a placeholder, a value the request carried, and a token that may be the caller's own no longer confirm as
  stored credentials; a denied, throttled or login-refused introspection query ends as not tested.
- `graphql`: with `validators.graphql.suggestions` (off), a server that refuses introspection is asked for misspelt fields,
  and the names in its "Did you mean" errors feed the credential-field question. Names alone are an observation.
- Test: clean-twin page `accounts-query`.

## Questions for the owner
None that blocks the merge.
