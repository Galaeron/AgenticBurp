# P09 handoff: does the server choose its own key?

Branch `claude/p09-token-keys`, from `414b66b3`. All three parts are built, both switches are off.

## What is there
- `harness/validators/jwt_key_sources.py`: the key by address (`jku`, `x5u`) and by name (`kid`), run by `jwt_forge` after its own
  forgeries when none was accepted. `validators.jwt_forge.key_sources`.
- `harness/validators/saml_wrapping.py`: the arrangements, run by `saml_signature` when its variants were all refused.
  `validators.saml_signature.wrapping`.
- `harness/collaborator.py`: `document(body, type)` serves one fixed document at a random address until its block ends. Only a GET of
  exactly that address counts, and only while it is served. It is no callback token.
- `RunContext.key_source_tokens`: requests left per token (by hash) in this run.
- Three pages in the clean twin: `key-address`, `key-name`, `partner`. Both switches are on in the twin's active runs.
- Docs: WRITE_CHECKS (a new SAML section), CONTROL_OUTCOME_INVENTORY, HOW_IT_WORKS, comments in `config.yaml`.

## How a case is decided
- JWT, confirmed: the forged token gets what the captured token gets (`access_shown`); the same token with a second key and
  with a garbage signature are refused; the captured token is accepted before and after; for an address, the
  listener saw the fetch before the acceptance. The claims are the captured ones, unchanged.
- JWT, lead: the address was fetched and the token refused. Undecided: accepted without a fetch, accepted with the second key
  too, no answer, a server error the application does not give every bad token, or another page.
- SAML, how the altered copy is told from the signed original: one display attribute (a name, a title, a town) that the account
  page shows to the captured login and not to an anonymous read holds a random value in the copy. The page shows the random
  value: confirmed. It shows the captured value: the original was read, refused. Neither, or no such attribute: a lead.
- SAML controls: the altered message alone is refused; the captured message logs in afterwards with its own value.

## Requests and writes
| Case | Requests |
|---|---|
| both off | as before; the JWT requests were also compared with the base commit's, equal |
| JWT, RS/PS/ES/EdDSA token, all refused | 7 more GETs (the captured token, 2 addresses, 4 names) |
| JWT, HMAC token, all refused | 5 more GETs |
| JWT, a case whose token is accepted | 3 more GETs for its controls |
| JWT, limits | 14 more per token, 3 tokens in a run, each on the first route it gates |
| SAML | 4 posts as before; with wrapping up to 9, so a ceiling of 9 |

## Deviations and choices
- "At most 14 requests per token" is counted for the new part only: `jwt_forge` alone can already send more.
- `kid` names: `/dev/null` through a path, `NUL` (Windows), and a constant from a query with and without a comment. The check already
  tried `/dev/null` with raised claims; the new case keeps the captured ones, for a server that looks the account up.
- With `key_sources` on, `jwt_forge` declares that it needs a callback. By the owner's rule of 2026-12-08 it is then not sent
  again after a 429/503 park, and the read-only oracle does not re-run it. Off: as before.
- A listener on loopback is not offered to a target on another host. Where the target's reach is unproven and nothing was fetched,
  the result says "not tested" with that reason; the verdict of the other forgeries stands.
- SAML: a ceiling of 4 to 8 with wrapping on runs the four old posts and says that wrapping was not tested.
- SAML: a signature over the whole response is dropped where the assertion has its own, because it no longer fits. A service that needs
  both signatures refuses these arrangements.
- A service may copy the altered attribute into the profile. The last post puts the captured value back, else the result
  says `LEFT CHANGED`.

## Checks
Linux, Python 3.14.6, `harness/requirements.lock`, Playwright 1.63.0. Clean worktree:
- `python -m harness.suite full --strict-skips` on `0d24fe9`, the final code: exit 0, 1196 s; 686 modules, 10,709 tests, 10 skipped,
  0 failed; native 38 passed; evaluation 445 and 60 passed.
- The same on the first commit: exit 1, 3 modules failed. Two were this batch's and are fixed: the unused-module check did not see the
  key-source module's loader, and the test-collection check did not see a test class's base. The third is a wall-clock limit:
  `test_record_ids.test_a_megabyte_of_ids`, 1.02 s against 1.0 s, with other work running beside it. It failed once more
  beside four other test processes, and passed 4 of 4 alone, here and on the base. Not changed.
- `python -m harness.suite smoke`: exit 0, 302 tests. `python -m unittest harness.test_orchestrator_precondition`: 74, OK.
- `ruff check .`, `mypy`, `tools/import_rules.py`, `python -m harness.config_settings_gen --check`: no findings.
- 43 deliberate breaks, one at a time, all caught on the final code. In the first round of 42, 6 survived; tests were added, and one
  led to a stricter rule (another page, no answer or a lone server error is undecided, not a refusal).

## Not tested
Windows; a live target; a real XML signature library (the fixtures sign with an HMAC over the text, as the existing SAML tests do);
a listener on another host than loopback; servers that accept only https key addresses (the listener speaks http).

## Proposed changelog lines
- `validators.jwt_forge.key_sources` (off): tests whether the server takes a token's key from the token itself: an address in `jku` or
  `x5u`, served by the harness's own listener only while the case runs, or a key name (`kid`) that a careless path or query lookup
  turns into a known key. Confirmed only with a second key and a garbage signature refused in the same case; an address
  that is fetched and then refused is a lead.
- `validators.saml_signature.wrapping` (off): posts the captured signed assertion beside an altered, unsigned copy. Confirmed only when the
  account page shows the copy's value. Needs `mutating_ceiling_by_check.saml_signature: 9`.

## Questions for the owner
- With `key_sources` on, may `jwt_forge` still be sent again after a park? It stays GET-only; the rule names read-only checks only.
