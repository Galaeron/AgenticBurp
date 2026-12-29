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
- Six pages in the clean twin (group `oauth`), and `{base}` in a twin capture for the page's own address.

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

The most it can cost, in writes: 20 in one examination and 20 in one proof (the gate's own limit; 14 and 15 measured);
`validators.oauth.max_writes`, 60, for one client in one run over its examination and all its proofs; 120 for a run with its 2 clients.
Revocations come on top: 2 for each token the check was issued, 20 at most after the examination and after each proof. The total is
kept on the run, so another finding on the same client does not start it again. When it is used up, the open proofs end as leads.

One sign-in an account and run. The first dispatch of a client examines it; the other classes read that and send only their own proof.

## Deviations and choices
- **Write budget**, agreed with the orchestrating session: the examination belongs to a client and a revocation is an undo, so each is
  counted under a key of its own beside the finding's. The gate's 20 is unchanged. An undo of an account link is sent even when the
  client's total is used up. Under the revocations' key nothing goes out but the tokens this flow was issued, twice each at most.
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

## Two repairs beside the batch
- `oauth_validator`'s redirect_uri probe: the finding, its stored proof and the evidence of the exchange name the address and which values
  were there, never the values. Test: `test_oauth_probe_evidence.py` (failed before).
- `security.install_privacy_log_filters`: records of `httpx`, `httpcore`, `websockets` and every logger below them are cleaned where they
  are made (a log record factory), so it does not matter which logger or handler listens, or since when. Headers are also recognised
  in the form these clients print. No level changes. Test: `test_wire_log_privacy.py` (failed before).

## Checks
Linux, Python 3.14.6, `harness/requirements.lock`, a clean worktree.
- **Full suite: by the verifier on the combined commit** (`1864ff21`, which holds this branch's `19a4bc30`). This session has no complete
  run of its own, neither of smoke nor of full:
  - Smoke on `19a4bc30`: exit 1, 302 tests, 10 failed. The full run after it was stopped with 4 modules failed. Cause: this session's
    environment had Playwright 1.66.1, which looks for another Chromium than the installed one; CI pins 1.63.0.
  - With 1.63.0 the modules that failed were repeated, each alone, and pass: `test_leg_live_verification` 53 tests,
    `test_browser_experiments` 28, `test_browser_credential_isolation_callers` 25, `test_chain_coverage_rvm` 14, `test_clean_twin_browser` 3.
  - Smoke and full were started again and stopped, because the verifier's run covers the same code.
- On `19a4bc30`, each alone: `test_oauth_flow`, `test_oauth_flow_drive`, `test_private_sends`, `test_oauth_probe_evidence`,
  `test_wire_log_privacy`, the three golden modules and the catalog, factory, gate and guardrail modules: OK. `test_clean_twin_oauth`: 3, OK;
  its test with every active check takes 276 s. `test_oauth_flow_chance`: 3, OK, before the merge.
- `ruff check .`, `mypy`, `tools/import_rules.py`, `tools/error_policy.py`, `tools/history_refs.py`, `harness.config_settings_gen --check`: no findings.
- `python -m unittest harness.test_orchestrator_precondition`: 74, OK. Each touched test module ran in its own process, OK.
- 32 deliberate breaks, one at a time. In the first round 5 survived; tests were added for them, one led to a stricter rule (no
  proof of a wider scope without a read the ordinary token opens). Then all were caught. They ran before the write total was added.
- Off: a whole engagement against the test server sends the same requests as the base commit's.

## Tried by the verifier
Against a real server (oidc-provider 8.8.1 for node, own sign-in and consent pages): as shipped, with a native client and with the
challenge optional, nothing is reported; with `plain` allowed, a lead; with any redirect address, an address matched by its beginning and
a code usable twice, each is confirmed under its own class.

## Not tested
Windows; a live target; a real authorization server or library by this session (see above); a server on another host than its client; https; a login page that needs
script; a server that asks for consent in another language than English.

## Proposed changelog lines
- `validators.oauth.complete_flows` (off): finishes the OAuth and OpenID Connect flows the captures show, with accounts the run owns, and
  confirms a server that sends a code to a changed redirect address (CWE-601), takes a code without its verifier (CWE-1390), twice
  (CWE-294), from another client or for another address (CWE-863), or widens the scope in the token request (CWE-863), and a client whose
  callback links a login to somebody else's account (CWE-352). Needs `mutating_ceiling_by_check.oauth_flow: 20`.
- Codes and tokens of these flows are kept out of evidence, ledger and logs (`private_sends`).
- The OAuth redirect_uri probe's evidence names the address and which values it carried, no longer the values.
- Log records of the HTTP and WebSocket clients are cleaned for every logger and handler, also ones added later.

## Follow-up
The server's user-info address (from its document) as a read, when no captured read tells a working token from none. Decided: captured reads
only for now.
