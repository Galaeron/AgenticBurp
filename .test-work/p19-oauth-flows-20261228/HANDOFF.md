# P19 handoff: finished OAuth flows with accounts the run owns

Branch `claude/p19-oauth-flows`, from `923d5e9a`. All six parts are built. The switch `validators.oauth.complete_flows` is off.

## What is there
- `harness/validators/oauth_flow_validator.py`: the leg `oauth_flow`, one result a class. `oauth_known.py`: clients, servers and reads
  from the captures and the discovery document. `oauth_walk.py`: sign-in, consent, redirects read and not followed.
  `oauth_finish.py`: the examination, the proof, the account link.
- `harness/private_sends.py`: what the gate's log, the ledger, the evidence and the HTTP client's log write down about these sends
  goes through a keeper first. In an address or a form only the harmless OAuth parameters keep their value. Outside its block nothing changes.
- Six classes and catalog rows (`AV-OAUTH-REDIRECT-01`, `-PKCE-`, `-REPLAY-`, `-BINDING-`, `-LINK-`, `-SCOPE-`), in
  `coverage_model_catalog_oauth.py`, because the catalog module is at its 1,200 lines.
- `RunObservations.redirects_to(host)`: the client's open redirects confirmed in this run.
- Reused: `probe_leg.Sender`, `owned_login`, `random_order.follows` and `shuffled`, `session_owner`'s view of a page, `access_shown.refusal`.
- Eight pages in the clean twin (group `oauth`), and `{base}` in a twin capture for the page's own address.

## How a case is decided
- Redirect address: `Location` carries a new code or token to the changed address, which the client was not seen to use. The control asks
  for the client's own address.
- Verifier, second redemption, binding: a token is issued and opens a captured read that refuses a visitor and a made-up token.
  Controls: the same request with a made-up code, refused twice in a row; the right client with the right values.
- A flow whose challenge was left out is redeemed with a verifier: RFC 9700 (2.1.1, from memory) says a server must refuse that, for public
  and confidential clients alike. `plain` confirms only where the server's document rules it out; else a lead.
- Scope: asked for in the token request only, because consent may not be given for more than the capture shows. The control is the
  ordinary token: it works on its own read and is refused on the other.
- Account link: the second account's page shows the first one's login, each link is taken off with the captured request, and the page has
  to be as before. No such request in the captures: a lead, nothing sent.
- CWE-1390 for the verifier: it is what shows that whoever redeems the code began the flow. Without it the authentication is weak; no
  permission is missing (so not CWE-863), and nothing is replayed (so not CWE-294).

## The odds
3 attacks and 3 controls: one order in 20. A server that takes strict turns cannot pass a redemption proof, whatever the order, because
of the two made-up codes in a row. One that answers by a coin passes the eight answers once in 256 tries, after the examination.
Measured: 0 of 3,060 such servers confirmed (900 in the test, 1,080 each with two other seeds). For the redirect address, the scope and the
link there is no such server: a code at a stranger's address, or a read opened once, is the flaw itself.

## Requests and writes
Measured on the test server, which asks for consent every time; the writes are the gate's count.

| Case | Requests | Writes: examination + proof + revocations |
|---|---|---|
| off | as before; a whole engagement was compared with the base commit's, equal | - |
| nothing found | 36 | 10 + 0 + 4 |
| nothing found, a refusal ends the code | 42 | 14 + 0 + 4 |
| redirect address | 43 | 11 + 6 + 4 |
| verifier | 69 | 10 + 12 + 14 |
| second redemption | 76 | 10 + 15 + 20 |
| another client | 69 | 11 + 12 + 14 |
| scope | 75 | 10 + 12 + 16 |
| account link | 57 | 8 + 6 + 4 |

One sign-in an account and run. The first dispatch of a client examines it; the other classes read that and send only their own proof.

## Deviations and choices
- **Write budget.** The gate allows at most 20 writes a finding. One finding cannot pay for the examination, its proof and the revocations, so
  each of the three is counted under a key of its own, and each stays within 20. See the questions.
- "At most 4 flows a client to examine" counts codes that were issued. Where a refused redemption ends the code, 4 do not cover every way;
  a class nothing is known about goes first, and the result names the rest as not tested. `max_flows` can be raised to 8.
- `oauth_flow` is a leg of its own, so that `oauth_validator`'s results stay as they are. It has no `enabled` of its own.
- Codes and tokens are held as values while the check runs, not only as digests: they have to be redeemed, used, revoked and cut out
  of logs. They are dropped at the end of each dispatch. The cookies of the sign-in stay in the run's memory.
- Where the evidence would hold an answer it holds its status, its size and which kind of fields it had.
- Error pages, `form_post` answers and pushed or signed authorization requests are not read for codes: such a flow is "not tested".
- Pages that need script cannot be walked. The consent button is found by its words, in English.
- The seven changed addresses stop at the first one the server takes: each costs a code.
- Facts about the server (implicit or password grant, open client registration, sign-up, an address matched by its beginning) are listed in the
  result as seen, never as a finding.
- RFC 6749, 7636, 7009, 8252 and 9700 were used from memory; none was opened.
- Changed tests: pinned counts and lists for the new rows and classes; the exception list of `test_safety_gate` has `oauth_known.py` (a
  comparison with `"POST"`, no send). Golden files: only additions; every earlier decision and route is the same.

## Checks
Smoke and the full suite are running on `c47f18ff`; their results follow in the next commit.

## Not tested
Windows; a live target; a real authorization server or library; a server on another host than its client; https; a login page that needs
script; a server that asks for consent in another language than English.

## Proposed changelog lines
- `validators.oauth.complete_flows` (off): finishes the OAuth and OpenID Connect flows the captures show, with accounts the run owns, and
  confirms a server that sends a code to a changed redirect address (CWE-601), takes a code without its verifier (CWE-1390), twice
  (CWE-294), from another client or for another address (CWE-863), or widens the scope in the token request (CWE-863), and a client whose
  callback links a login to somebody else's account (CWE-352). Needs `mutating_ceiling_by_check.oauth_flow: 20`.
- Codes and tokens of these flows are kept out of evidence, ledger and logs (`private_sends`).

## Questions for the owner
- Is one write budget each for the examination, the proof and the revocations right, or should the three share 20? Shared, the proofs of the
  verifier, the second redemption and the scope no longer fit.
- May the check use the server's user-info address (from its document) as a read, when no captured read tells a working token from none?
  Built: no, captured reads only, as the brief says.
