# P05: a proven flaw is followed to its impact, and a chain counts only when step B needed step A

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). Backlog item: BN-4 in `docs/IMPROVEMENT_BACKLOG_ARCHIVE.md`.

## Problem
`chaining.py` pairs findings by class and words. It says "worth testing together" and proves nothing. The
engagement chain re-crawls as a leaked session header, but no other value that a proof yields (a reset token, an
API key in a body, a foreign object's id, an accepted forgery) is carried into the request that wants it.

## Requirements
1. **The rule.** A chain A to B is proven only when, in this run: A is confirmed; A's stored response (or the
   accepted forgery) contains the value V; B with V is accepted and returns or changes something that names the
   other principal or the protected object; B without V, and B with a random value of V's shape, are refused,
   sent before and after B with V. A status code alone never proves it. If B answers the same without V, the
   chain is dropped and the reason recorded.
2. **Values.** One place (`chain_values.py` or similar) that lists what a confirmed finding yields, with its
   kind (session, bearer token, API key, one-time or reset token, object id) and the evidence it came from. Take
   values from stored evidence only, never from a model's text. Values of the run's own identities are not a gain.
3. **Matching.** B is a request the run captured or a declared route, whose parameter, header, cookie or body
   field takes that kind of value. Say in the module how a match is made; never spray a value over all routes.
   Never send a value to another origin than the one it came from.
4. **Forged tokens.** After `jwt_forge` proves acceptance, forge a token for the other accounts the run has
   seen (its own identities first, `max_accounts` in all) and read that account's own page with GET. The proof is that
   account's identifier or private content, absent with the unforged token and with a broken signature that a
   correct server refuses.
5. **Business rule.** A business-rule write that was proved to persist (the negative basket quantity) is handed to
   `business_flow` once, through its existing step, settlement control, ceilings and clean-up. No second flow engine.
6. **Reset token.** Only for a run-owned account, only where a leak of the token to somebody else was
   confirmed: use it once, prove it with a login, and restore the password; what cannot be restored is named.
7. **Limits.** `validators.chain_proof: {enabled: false, max_chains, max_sends, max_accounts}`. Steps that write also
   need `active_enabled`, `allow_mutating_replay` and `mutating_ceiling_by_check.chain_proof`. SQL injection stays detection
   only: no data extraction. No password guessing. Depth: A to B, and one more step only if B itself yields a value.
8. **Result.** One record that names the steps, the value's kind (masked), each control and its answer. It
   refers to the findings it joins and is not counted as a further vulnerability; its severity follows what step
   B showed, through the existing impact facts. The class-pair text of `chaining.py` stays a hypothesis and is
   dropped from the report's hypothesis list where a proven chain covers the same pair.
9. Reports, SARIF, the issue export and the Burp text show "proven chain" and "hypothesis" differently.

## Tests
- fixture app: leaked API key opens an admin read; id from a list opens a foreign object; forged token reads another
  account; negative quantity reaches an order and is cleaned up;
- safe twins, each stays unproven: B is public; B accepts any value; B reflects V; B is refused with V; V belongs to
  the caller; the second control is accepted (a server that opened up meanwhile); V expired between the steps;
- secrets in V never reach the log, a report, a prompt for a hosted model or the graph;
- off: the same requests as before, byte for byte; write steps refused without each of the three switches;
- the clean twin gets the safe look-alikes and stays clean.
