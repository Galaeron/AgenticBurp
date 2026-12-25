# R2A: a confirmation needs the thing itself (2026-12-25)

Branch `claude/r2a-false-confirms`, base `2ee3f959`. No setting, default or ceiling changed.

## Behaviour now

| Check | Confirms when | Otherwise |
|---|---|---|
| Object access (`cross_identity`, its id variants, the Burp plane's comparison) | the other account's answer matches the granted one, the granted one is a success, and it holds content that a read of an object that does not exist lacks | inconclusive; two readers who are both declared not entitled give an observation |
| Admin function | the same, against the admin's own answer | as before, reached but not proven |
| Request-spelling bypass | the same, against the allowed identity's answer | an observation |
| JWT forgery | the invalid or forged token gets what the captured token gets now; or the application refuses bad tokens by status and the forged one gets a real answer | a refusal sent with a 200 is a refusal; an unclear 200 is an observation; a captured token that is refused now is inconclusive |
| Username enumeration | the existing account differs from two unknown ones in a part those two share; when only the bodies differ, a second answer for the existing account must differ the same way | inconclusive when one kind of account is answered differently from one request to the next, or only numbers differ |
| Weak password | the answer states the creation (201, a JSON success), or the new account logs in and a wrong password does not | inconclusive |
| OAuth (Python leg) | token in the URL, loose redirect_uri, or no PKCE on a client whose captured token exchange carried no client authentication | missing `state`, short `state` and missing PKCE are observations |
| Second-order SQL injection | both plants are stored, every read is a 2xx answer, the FALSE plant takes content away, and three more reads stay the same | not decided |
| Second-order object access | a declaration says the reader is not entitled, and the page is refused without a credential | a lead |
| Stored template injection | the product stands alone on the page for two reads and is gone once the original value is back | inconclusive |
| A proof on the agent route, or for a lead | the validator's class is the finding's class; a label that names one mechanism (`harness/mechanism_labels.py`) needs a validator that declares it; the API security leg also names which of its checks proved the result | the proof becomes a finding of its own class (a lead stays a lead); a negative of another class refutes nothing |
| Race by read-back | a duplicate entry, a counter past a limit the object names, or a stock below zero | a lead that says which limit would prove it |
| Expansion parameters (`authz_reads`) | the expanded read names an account that the plain read does not name | held |
| TOCTOU | one single write left the field alone and the burst after it flipped it | a field the single write flips is reported as such, with what was left changed |
| Client trust | a page newly shows the smaller amount and not the captured one, or a later page names the smaller one, and only it, as total or due | a refusal is the negative; both amounts, or the amount only in the write's own answer: inconclusive with a manual check; `amount` or `value` alone: no write is sent |

`harness/access_shown.py` holds the shared rule, `harness/body_similarity.py` the similarity it uses.
`harness/testing_fixtures/noisy_denials.py` is the application whose denials are all 200s with a fresh request id.

## Requests and writes per case

- Object and function access: one extra GET per check, only when an answer resembles the granted one. It spends
  the run's budget. Refused or unanswered: inconclusive.
- JWT: one replay of the captured token when a bad token got a 200.
- Enumeration: 2 sends when the answers agree, 3 when the status differs, 4 when only the bodies differ.
- Weak password: 1 registration; at most 2 logins, only when the answer does not state the creation.
- Second-order: 2 writes (unchanged); up to 3 more reads before a confirmation; one anonymous read for the object check.
- Stored template: 2 writes (unchanged); up to 2 more reads.
- TOCTOU: the single write is one of the copies `max_burst_size` allows. Below 3 the check is skipped and says so.
- Client trust: 1 write, always below the captured amount; up to 8 reads before it when the budget allows.

## Existing tests changed (each agreed with the coordinating session unless noted)

- Doubles that answered every address with the owner's object now answer 404 for the absent one; two request counts
  went from 2 to 3: `test_cross_identity_validator`, `test_cross_identity_unsent_rvf`, `test_self_ownership`,
  `test_validator_measured_impact`.
- `test_unsent_not_negative_rvu`: the passive gap that survives a failed probe is now a token in the URL.
- `test_toctou_validator`: the fixture sets the role only for overlapping writes; one more read.
- `test_oracle_gaps_race`: the claim item exposes `maxClaims`; the same run without it is a lead.
- **Not asked about separately**, the same two fixture changes where other files share the pattern:
  `test_race_h2_burst`, `test_transport_burst`, `test_unsent_not_negative_rvp`, `test_validator_measured_impact`.
  Burst sizes and request counts moved by the single write. In `test_unsent_not_negative_rvp` one count went from
  3 to 1 (no burst after an unanswered single write), and a new test covers the unanswered burst itself.

## New tests

`test_access_shown_callers`, `test_second_order_callers`, `test_proof_class_binding`, `test_race_and_trust_callers`,
and cases in `test_access_bypass`, `test_authz_reads`, `test_owner_o4_authz` (role header), `test_toctou_validator`, `test_oracle_gaps_race`, `test_unsent_not_negative_rvu`, `test_unsent_not_negative_rvp`.
Each check has a safe look-alike and a vulnerable twin.

## What is weaker now

- A real single-use race whose object shows no limit and no duplicate entry is a lead, no longer confirmed.
- A real TOCTOU race needs `max_burst_size` 3 or more.
- A free-text lead class that the taxonomy cannot read no longer confirms through a leg picked by URL shape.
- An enumeration that shows only in a number (an error code) is inconclusive.
- A price accepted on a page that also names the captured amount as payable is an inconclusive lead.
- A weak password behind e-mail activation is inconclusive.

## For the owner

A too-short `state` is treated like a missing one. The decision named only the missing one. Recommendation: keep.

## Proposed CHANGELOG lines (Unreleased, Fixed)

- Access control, JWT, enumeration and weak-password checks confirm only when access, or the account, was really
  shown. A refusal sent with a 200 no longer counts as access.
- OAuth: a missing or short `state`, and a missing PKCE on a client not shown to be public, are observations.
- Second-order SQL injection and stored template injection confirm only when the change follows the write. The
  second-order object check needs a declared owner.
- A proof of one class no longer confirms or refutes a finding of another, on the agent route or for leads.
- Race: confirms on a duplicate entry, a passed limit or a negative stock; otherwise a lead that names the limit to
  look for. TOCTOU sends one single write first and needs `max_burst_size` 3 or more.
- Client trust: the tampered amount is always below the captured one, and `amount` or `value` alone is not tampered with.

## Verification

Full suite at `a81795d0` (includes the base fix `eaea0aec`), Linux, Python 3.14.6, locked dependencies, fresh checkout:
`python -m harness.suite full`: exit 0. 637 modules, 9,994 tests, 10 skipped, 0 modules failed; pytest-native 38 passed;
testing 453 (18 skipped); evaluation 60. The commit after it changes only `client_trust_validator.py` and
`test_race_and_trust_callers.py`: eight touched modules, ruff, mypy and import rules pass; the full suite was not repeated there.

- Error policy, history refs and settings stub: exit 0 at `169bacb`. Smoke (302), precondition (74) and `--real-state-empty`:
  exit 0 at `9fc8e4f5`.
- Clean twin merged in a scratch worktree at `f6152134`: noisy (twice at a time), writes and exposure groups pass. The other
  groups were last run at `c60add7a` and passed, `flows` with a visible limit on its `voucher` page.
- Break it on purpose: 22 conditions of the first round and 15 of the later ones removed one at a time; a test fails each time.
- The first-round look-alikes were run against the base commit for each item and confirmed there.

Not tested: Windows, a live target, the Java side of the Burp plane, a real model.

Next step: none open in this batch.
