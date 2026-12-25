# P07: inputs a page accepts but never shows

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). One capability with three parts; build them in this
order and stop after a part if the session gets long (say so in HANDOFF.md).

## Problem
Checks only test inputs seen in captured traffic, a form or an API description. A parameter the server reads but
no page mentions, a body nobody captured and a site served under another host name are never tested.

## A. Hidden parameters (read only)
1. For a GET endpoint in scope, send names from a short built-in list (our own words, at most 200) plus names the
   run already knows: JSON response fields, form and script names, parameters of sibling routes.
2. Send many names in one request, each with its own random value, and halve the group that changes the answer.
3. **A name counts only when** it alone changes the answer, twice, and a random name of the same length sent
   between those two does not. Compare with the page's own natural variation, measured first with repeats.
   A reflected value counts only when its own random value comes back and a random name's does not.
4. The result is not a finding. It is a new input that existing checks receive, marked `discovered`, with its proof.
5. Names that could act (delete, disable, logout, reset, confirm, pay ...) are never sent, by the shared
   classifier; `engagement.discovery_state_changing` keeps its meaning.

## B. Request bodies learned from error messages (writes)
1. For a POST, PUT or PATCH route found without a body: send `{}`, read which fields the refusal names (JSON
   error structures first, plain sentences second), add them with harmless typed values, repeat, at most 6 sends.
2. It is a write: `allow_mutating_replay`, its own entry in `mutating_ceiling_by_check`, never DELETE, never a
   route the classifier calls destructive, and it never fills fields for money, credentials, roles or recipients.
   An accepted request may have created something: stop there and say so in the change log.
3. The learned shape becomes the exchange later checks use.

## C. Virtual hosts
1. Only names that are in the scope list already, or that the target itself named (certificate, redirect, link) **and**
   that are in scope. No guessed names. Sent to the same address with a different Host header.
2. A site counts when its answer differs twice from the answer to a random name under the same domain.

## Limits
- Switch `engagement.hidden_inputs: {enabled: false, max_requests_per_endpoint, max_requests, bodies: false, vhosts: false}`.
- Everything goes through the run's transport, gate, pace and budget. No raw client. Large answers are capped.
- Error messages and names from the target are hostile text: linear parsing, length and count caps, names limited to a
  plain character set before they are ever sent back or shown to a model.

## Tests
- an endpoint with one hidden parameter among 200 names: found; an existing check then uses it and confirms;
- safe pages: one that echoes every name, one that answers differently each time, one that refuses more than N
  parameters, one that rejects any unknown name, one that slows down or starts refusing half way: nothing found;
- bodies: a two-level body learned; a server naming a field `role` or `amount`; a refusal without names; an endless chain
  of new fields stops at the cap; a server that accepts `{}`;
- vhosts: a catch-all server finds nothing; an out-of-scope name in a certificate is never sent;
- off: the same requests as before; each safe page is added to the clean-twin app.
