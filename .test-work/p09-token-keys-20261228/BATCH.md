# P09: does the server choose its own key?

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). Everything new is off by default.

## Problem
`jwt_forge` proves three forgeries. It does not ask where the server takes the key from when the token's header names a
place (`jku`, `x5u`) or a key (`kid`). `saml_signature` proves a removed signature and changed content, not a signed assertion
that was moved so that the server checks one element and reads another.

## Build
1. **Key by address** (`jku`, `x5u`): in `jwt_forge`, for tokens signed with an asymmetric algorithm. The key set is served
   by the harness's own listener (`collaborator.py`): one fixed document with our public key, one address per case, gone when the case
   ends. Without a configured listener that the target can reach: not tested, with the reason.
2. **Key by name** (`kid`): only names that make a correct lookup fail and a careless one give a value known in advance
   (an empty file for a path, a constant for a query). Nothing that writes, waits, or reads a file for its content.
3. **SAML signature wrapping**: a third variant of `saml_signature`, a few fixed arrangements of the captured signed assertion and
   an altered copy. As today: the captured test account stays the subject, so the altered copy differs only in a value that is not
   the identity, and only an authenticated read decides. Say how a server that reads the altered copy is told from one that reads the
   signed original: without such a sign it is a lead, not a finding.
4. Switches: `validators.jwt_forge.key_sources` and `validators.saml_signature.wrapping`, both false. Off: the same requests
   as before, shown by a test.

## Proof
- Confirmed only when the forged token is accepted **and** in the same case: the same token signed with a second key that nobody serves is
  refused, a garbage signature is refused, the original is accepted before and after. Reuse the existing controls and
  `access_shown`.
- `jku`/`x5u`: also the listener saw this case's address. Fetched but refused is a **lead** (the server calls addresses from
  a token), never a bypass. Accepted without a fetch is not this flaw: say what it is or leave it undecided.
- The forged claims: the token's own, unchanged. A role is not raised here; the existing legs do that.
- A preview, scanner or link checker can also fetch the address: the address is random, is in no other request, and only a
  fetch within the case counts.

## Limits
GET for JWT; at most 14 requests per token and 3 tokens in a run. SAML counts its posts against its ceiling; name the new number in
`docs/WRITE_CHECKS.md`. No real key, token or message in evidence, logs or prompts: the token's header and a hash are enough.

## Tests
- A made-up server for each: takes the key from any address; from an allowed address only; ignores the header; fetches and still
  refuses; accepts everything (public page); accepts nothing; path and query lookups by `kid`; a correct key table.
- SAML: a service that checks one element and reads the first; the correct one; one that refuses duplicates; one that reads
  the signed original.
- Clean twin: a page per kind that looks weak and is not.
- Listener: two cases at once do not see each other's fetch; an address is dead after its case; the document holds no private key.
