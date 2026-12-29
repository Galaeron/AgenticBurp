# P19: complete OAuth and OpenID Connect flows with accounts the run owns

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). For authorised tests of targets in scope only. Everything new is off by default.

## Problem
`oauth_validator.py` reads one captured request and sends one changed `redirect_uri`. Whether the server really hands a code or a token to the wrong place, or takes a code without its
verifier, is only seen when the flow is finished. The owner decided: a missing `state` alone is an observation, never a finding.

## Build: `validators.oauth.complete_flows` (off)
A flow is known when the capture holds its authorization request, or when the target's own discovery document (`/.well-known/openid-configuration`, `oauth-authorization-server`) names its addresses *in
scope*. An issuer that is not in the allowed hosts gets nothing; the result says so. Only run identities with a declared login (`sessions.set_login`) or a stored session take part.
One module walks a flow step by step over the run's transport, follows redirects itself, and **stops before any request leaves for a redirect address**: the `Location` is read, never visited.
1. **Redirect address** (CWE-601). Changed forms of the registered one: another host, a suffix, a path below, user info, a second `redirect_uri`, an open redirect of the client that is already confirmed in this run.
   Proven when a `Location` carries a code or token for an address the client did not register. An error page that merely names our address is nothing.
2. **PKCE** (CWE-1390 or the closest: say why). A flow with a challenge whose code is redeemed: with the right verifier (works), a wrong one, none; and a flow whose challenge is left out or lowered to `plain`. Proven
   when a token is issued where the right client would be refused. Every code is new.
3. **The code itself** (CWE-294, CWE-863). Redeemed twice; redeemed with another client's id where the run knows two clients; redeemed with another `redirect_uri`. A second redemption in a short grace time that
   gives the *same* token is allowed by some servers on purpose: a lead.
4. **Account link** (CWE-352). A callback of the client finished in the session of a second run identity with the first one's code, only when the client sends no `state`, nonce or PKCE that ties it. Proven when the second
   identity's account shows the first one's login. It changes an account: needs writes and a restore, else it stays a lead.
5. **Scope** (CWE-863). A token asked for with more scope than the consent showed, *used* once on a captured read that was refused before.
6. **Auth0 and similar**: only what the target's own pages and discovery document tell (implicit or password grants on, a wildcard callback seen to work, sign-up open). Read-only, no management address, no account made.

## Proof
- A status never confirms: a code or a token has to be there, and a token has to *work* on a captured read that refuses without it.
- `random_order.follows`; 3 a side, each with a new code, because each is a write. State the odds in the handoff. The right client with the right values must succeed among the controls.
- Tokens and codes are secrets: digests in memory, never in results, logs, evidence or prompts; a test greps for them. Tokens the run got are revoked at the end where the server offers it; else the result lists how many
  stay valid and until when.
- Pages that answer by chance or by turns: several hundred cases without waiting, with a **fixed seed** for the order, so that no test fails now and then by design.

## Limits
`active_enabled` and `allow_mutating_replay`, an own entry in `mutating_ceiling_by_check`, at most 4 flows a client to examine, 2 clients a run, one request at a time. A login that fails, a lockout sign, a captcha or a second factor ends the
check for that identity. Consent is given only for the scopes the capture shows. Forced off by passive-only. Each number in config.yaml.

## Look-alikes that stay unconfirmed (tests and clean twin)
A server that redirects to the registered address with an error; one that shows a page with our address; loopback clients with any port (allowed by RFC 8252); a public client without a secret that uses PKCE; a second redemption that revokes
the first token; a token endpoint that answers 200 with an `error`; a token that is issued and works nowhere.

## Tests
A small authorization server and client on 127.0.0.1, written for the test, with one switch for each flaw. From the RFCs (6749, 7636, 8252, 9700); if you cannot open one, say "from memory". New rows or classes in the catalog and
class table, golden fixtures (additions only). The existing passive results do not change. Off: the same requests as before, compared.

If a safety system stops you, stop, push what is finished, and report it. Do not rephrase and do not try another way.
