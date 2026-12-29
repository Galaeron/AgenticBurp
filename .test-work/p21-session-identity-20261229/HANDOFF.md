# P21 handoff: whose session, whose name, which identifier

All seven checks are built, each off by default behind its own switch in `validators.session_identity`.
P22 is not started; it goes to a fresh session.

## Files
- Shared: `harness/validators/run_visitor.py` (a visitor with its own cookies, gates, closing reads), `made_objects.py`.
- Checks: `session_puzzling_validator.py`, `parallel_sessions_validator.py`, `id_kinds.py` with `computable_ids_validator.py`,
  `lookalike_name_validator.py`, `cookie_prefixes.py` (inside the existing crypto check), `captcha_bypass_validator.py`,
  `passkey_key.py` with `passkey_validator.py`.
- Catalog: `coverage_model_catalog_identity.py` (WSTG-SESS-08, WSTG-SESS-11, WSTG-IDNT-05, AV-ID-ORDER-01, AV-CAPTCHA-01, AV-PASSKEY-01).
- Tests: `test_session_identity.py`, `test_session_identity_accounts.py`, `test_clean_twin_identity.py`,
  `test_clean_twin_one_session.py`; fixtures `session_app.py`,
  `passkey_server.py`, `clean_twin_identity.py`.

## Requests and odds
Writes: the table in `docs/WRITE_CHECKS.md`. Reads that judge are not in the write ceiling: 16 closing reads, and 2 to 60 before.
Closing reads: 8 a side in a secret random order, 1 in 12,870 for a page that answers by chance or by turns.
Decided at the write itself (`run_visitor.decide`): six a side for puzzling and a captcha login, five for a captcha on a create, in an
order that never strictly alternates, each side at different places (mod 6) among all requests. By chance at most 1 in 4,096 (puzzling),
about 1 in 4,000 (login) and 1 in 1,000 (create); by turns of 2 or 3, by send or by request, never. Shown in process with fixed seeds:
300 for each of five kinds of luck and three checks in the suite, and once 1,500 more by chance for each check: 0 confirmed.
Passkeys: three to six a side, as the 20 writes leave room; the result says how often ("4 of 4 times"). At three a side a server that takes
a wrong login now and then may be confirmed, which the orchestrating session decided is right.

## CWE choices
Puzzling 841 (the order of the steps is not checked); parallel sessions 613; ids 340; names 1007; prefixes under the existing
crypto class (614, a missing Secure or its scope; 1275 is SameSite, which no prefix asks for); captcha 804; passkeys 287, a used challenge 294.

## Deviations
- One commit for all seven, not one each: they share the visitor, the catalog module and the recorded goldens.
- The passkey check has two write budgets (examination, proof), as `oauth_flow` does: at most 19 and 20.
- UUID 7 and ULID are computed only where one is the last plus a little; otherwise what lies between is random: observation.
- Another letter case is not tried as a look-alike (a reader sees it), except a capital I for a small l.
- "The account's name with a key nobody registered" is a passkey way of its own; its control is a made-up name. It needs a name in the
  options request, else it stays a lead.
- The second passkey account is tried only when no other point was open. The counter is an observation, as asked.
- `made_objects` finds an object at `<create address>/<id>` or at the Location it was given; other layouts end as "not tested".
- All specifications are from memory.
- Goldens: capability (216,783 decisions unchanged, 11,718 new) and routing (0 moved, 117 new) hold additions only.

## Results (Linux, Python 3.14.6, one process a module)
- Final corrections: 27 touched and pinned modules, the clean twin's among them: all pass. Before them, on `d8503897`, 131 modules
  that use the redactors or `mutate` passed. `python -m harness.suite smoke`: 302 tests OK. `harness.test_orchestrator_precondition`: OK.
- ruff, mypy, settings stub, import rules, error policy, history references, API contract: exit 0.
- Conditions removed on purpose, fourteen: each is noticed. "decide" alone is also covered by the closing reads, so it has a direct test.

## Not tested
A live target, a real browser or authenticator, a real captcha service, a real registration that sends mail, Windows.
Reset flows that need a mail. The off state is tested by the switches and by the clean twin at the shipped defaults (0 requests), not by
comparing a whole engagement request by request.
The full suite was not run on this commit: the orchestrating session runs it on the combined one.

## Changelog lines
- `validators.session_identity` (off): session puzzling, several sessions at once, identifiers that can be computed, look-alike
  account names, cookie prefixes, captchas and passkeys that are not checked.
- `engagement_terms.one_session_per_account` (false): where it is true, a second working session is a finding.
- Results, the ledger and stored exchanges keep an address without its one-time values.
- The cookie check's evidence names a cookie and its attributes, not its value.

## For P22
`run_visitor.py` has the visitor, `end_sign` (lockout signs) and the write gates; `factory.SESSION_IDENTITY` shows how a switch
becomes a leg. The tries of P22 are counted in the store before the send, which nothing here does.

## The address repair, as corrected (`harness/one_time_values.py`)
`code`, `*_code`, `state`, `*_state`, `ticket`, `key` and `hash` are withheld only when the value looks random (16 characters or more,
letters and digits, no path, no ":" and no payload), or from 6 characters up beside each other in an authorization answer or in a token
request. Names that are never ordinary keep the stricter rule. A random segment after reset, verify, confirm, activate, invite, magic or
unsubscribe is withheld, the first or the second after it (`/reset/<user>/<token>/`). A word followed by groups of digits is no random value. A value `injection_targets.mutate` put in is not withheld from its own result; a check that builds its request
another way is not covered by that. A request next to a captured authorization request is not recognised as an answer by that alone:
the rule sees one address at a time. A `Location` that is stored still keeps no values.
