# control_outcome inventory (EFF-1, 2026-11-20)

`harness/control_outcome.py` makes a `not_confirmed` result tri-state:

- **held**: `control_held`
- **failed**: `control_failed`
- **unknown**: everything else, including `""`, `not_run`, `inconclusive`,
  `named_parameter_untested` and `partial_coverage`

The confirmation gate (`confirmation_gate._controlled_negatives`) counts only
**held** as a controlled negative, the only state that refutes a finding
(`unconfirmed_hypothesis`). A `not_confirmed` result in any other state leaves a
live-class finding `inconclusive_unverified`.

Coverage reads the result separately (`covers_case`): `""` and `control_held`
still count as the case being exercised.

The criterion was applied by reading each validator's code. A control **held**
when the validator did two things:

1. It delivered the attack to this case.
2. It observed the defence working against a reference that it also observed.

The absence of an oracle signal is not a held control. That includes no callback,
no reflection, no evaluated product, no file contents and no sqlmap verdict.

## Results that now say `control_held`

| Validator / path | Held only when |
|---|---|
| `jwt_forge`, all forgeries rejected | the captured token's own replay (`r_sent`) was seen accepted, and the garbage control and every forgery were rejected. Without that replay the outcome stays unset. With `key_sources`, a key-source case that was sent and stays undecided unsets it, and an address that was fetched before the token was refused makes it `inconclusive`. |
| `sequence.validate_from_read`, no field persisted | the write answered 2xx and the independent re-read shows every injected field |
| `auth_sequence`, session fixation (rotation and adoption) | every probe that ran held (fixation-20261201). F1, when a pre-login cookie existed and the successful login (<400) replaced it: the NEW id alone reached an authenticated page (anonymous denied) and the OLD id alone was denied there. F2, for every session cookie the login sets: a login presenting a made-up id got a fresh one, the fresh id alone reached an authenticated page and the made-up id alone was denied there. A rotation alone, a positive control that failed (no page shows the new id authenticated) or a failed old-id read is unset. A URL-carried session id is never held, and one the login replaced no longer blocks the cookie probes' held control (owner, 2026-12-02). |
| `auth_sequence`, session id in the URL (WSTG-SESS-04, CWE-598) | confirmed only: a read carrying just the URL id answered as the logged-in user, the anonymous read was denied, and the same read with a made-up URL id was denied. Anything else is an observation, never a negative. |
| `auth_sequence`, logout invalidation (cookie path and token path) | always. The fresh session was shown authenticated before logout (the positive control) and was denied after it. |
| `auth_sequence`, weak password | the policy-rejection message was observed |
| `auth_sequence`, username enumeration via lookup | the account known to exist got a 2xx that matched the non-existent account's answer |
| `file_upload`, .html stored and served inert | always. The stored copy was served back with our marker, and the inert content type or attachment disposition was observed on that copy. |
| `saml_signature`, every variant refused | the original assertion's session read the authenticated-only page (an anonymous read of it denied), the broken control was refused, and every variant sent was refused with a denial. A broken control that logs in is `control_failed`; a failed positive control is `not_run`. With `wrapping`, an undecided arrangement unsets it, and a login that does not show which copy was read makes it `inconclusive`. |
| `query_injection`, refuted (fuzzy search) | the true cell broadened, its paired false cell narrowed and the true cell repeated, and then the syntax-inert twin broadened too. A clean negative (no broadening pair) stays unset. |
| `cross_identity`, `write_integrity` (pre-existing) | unchanged. Already `control_held` or `inconclusive`. |

## Results that now say `control_failed` or `not_run`

| Validator / path | Outcome |
|---|---|
| `nosql`, "negative control unexpectedly reached an administrator page" | `control_failed` |
| `command_injection`, `xxe` and `deserialization_oob`, an address of our listener was called and so was one in a control with nothing to run | `control_failed`, a lead for `ssrf`. A repeat that was not called or not sent: `inconclusive` |
| `sqlmap`, nonzero exit without its tested-parameter verdict | status `inconclusive`, `not_run` (was `not_confirmed`) |

## Results left unset (unknown, never refutes)

These are absence-of-signal negatives:

- `sqlmap`: a completed "not injectable" verdict. It still exits 1 and stays `not_confirmed`.
- `ssti`, `xxe`, `command_injection`, `ssrf`, `open_redirect`, `path_traversal`
- `deserialization`, `deserialization_oob`
  (with `validators.deserialization.execution_proof` on, a Java object whose lookup did not arrive, or whose inert
  twin was looked up too, is `inconclusive`, never a negative)
- `browser_xss`, `dom_xss`, `stored_xss`, `idor_read`
- `inband_injection`, `graphql`, `access_bypass`: every negative (no differential, no schema, no spelling served)
  (`graphql`: `inconclusive` when the introspection answer was denied, throttled or asked for a login; with `suggestions` on also when a query was held back, and `partial_coverage` when the run refused the POST)
- `nosql`: the operator differential, which keeps its coverage marker, and an operator login that is not admin
  With `validators.timing_proof` on, an input of `inband_injection`, `nosql` or `command_injection` that a proof
  by delay left undecided makes the negative `partial_coverage` (not tested).
- `file_upload`: rejected (4xx), not retrievable, or marker absent
- `auth_sequence`:
  - fixation N/A, either with no cookie or with a minted token
  - fixation: a rotation whose positive control failed, an unrotated or adopted id that never authenticated (a candidate)
  - session id in the URL whose controls did not both hold (an observation)
  - token `exp` present (decoded only, not shown enforced)
  - indistinguishable login answers for an account not known to exist
- `sequence.validate`: write status discarded, and the read-back was either not JSON or does not show the field

The following validators either cover classes the gate never refutes (provisional
or no-leg classes) or return a passive "held" audit:

- `api_security`, `business_flow`, `challenge_echo`, `client_trust`, `content_exposure`
- `crypto`, `csp`, `csrf`, `error_handling`, `exposure_leads`
- `header_injection`, `http_request_smuggling`, `oauth`, `password_change`, `race_condition`
- `rate_limit`, `recon`, `reset_token`, `security_headers`, `subdomain_takeover`
- `toctou`, `verb_tamper`, `verbose_error`, `web_cache_poisoning`, `websocket`
- `service_exposure`, `leaked_key`, `setting_audit` (no control outcome: each confirms, or says in its report why it did not)
- `assistant_instructions`, `prompt_canary`, `assistant_tools`, `mcp_server` (no control outcome: each confirms, or says in its report why it did not)
- `platform_packs` (no control outcome: it confirms, or names in its report what was not seen or did not hold)
- `public_backends` (no control outcome: it reports a confirmation or an observation, never a
  held control; a second identity's read is `cross_identity`'s own result)
- `code_eval`, `argument_option`, `page_directives` (`partial_coverage` when an input or the calls to the listener were
  not tested, else unset: a value that was not processed is absence of a signal, never a held control)
- `workflow_misuse` (`control_held` for a refused or unreached end state behind passed
  positive and prefix controls; `inconclusive` / `not_run` otherwise)
- `uniqueness_race` (`control_held` when N concurrent creates stored one object behind a
  refused sequential duplicate; `inconclusive` when the sequential duplicate was accepted)
- `one_time_credential` (`control_held` for a second use of a TOTP code, or of a rotated
  refresh token, refused behind a passed positive control; `inconclusive` otherwise)
- `optimistic_lock` (`control_held` when the stale-version write is refused with 412/409 or a
  version-conflict error behind a passed positive control and the read still shows the
  control's value; a no-token write accepted is a lead with no control outcome;
  `control_failed` / `not_run` / `""` otherwise)
- `mail_header`, `export_formula` (never `control_held`; `partial_coverage` when a field was left out, `not_run` when nothing could be
  judged; `inconclusive` for the observation that only the author exports), `mail_command`, `format_string` (as `code_eval`)
- `upload_photo`, `upload_two_kinds`, `upload_active`, `upload_tools` (never `control_held`; `not_run` when nothing could be judged)
- `remote_include`, `reach_metadata`, `reach_services`, `reach_protocols`, `reach_filter` (as `code_eval`)
- `xml_value`, `stream_event` (as `code_eval`; a stream that had not ended leaves a negative `inconclusive`), `soap_action` (never
  `control_held`; `not_run` when nothing could be judged)
- `upload_settings`, `upload_archive`, `upload_race` (the same)
- `padding_oracle` (as `code_eval`)
- `weak_cipher` (as `code_eval`)
- `pseudo_headers` (never `control_held`; `not_run` when nothing could be judged)
- `desync_http2`, `desync_length`, `request_capture` (never `control_held`; `not_run` when nothing could be judged)
- `reset_flow` (never `control_held`; `partial_coverage` for a lead, or when headers or the plain flow were not tested
  for want of mails; `not_run` when it is undecided)
- `oauth_flow` (never `control_held`: a negative covers the ways that were tried; `partial_coverage` when one was not,
  `not_run` when none was)
- `type_confusion`, `repeated_parameters`, `parser_disagreement` (never `control_held`: a negative covers the types or
  pairs that were sent; `partial_coverage` when an input was left out, `not_run` when none was decided)
- `browser_messages` (`control_held` when a step up in the address stayed inside the path the page
  builds, as the plain value did; `not_run` when no page was opened; `""` otherwise;
  `inconclusive` when a message handler could not be read and nothing ran)
- `client_injection` (`not_run` when no page was opened; `""` otherwise: a page that shows nothing of
  ours is no refutation; `inconclusive` when a hit did not follow what was sent)
- `browser_isolation` (`control_held` when the browser itself refused to show the page in a frame of
  another site; `not_run` when nothing was opened or the login cookie's attributes are not known; `""`
  otherwise; `inconclusive` when a cookie that may be the login was left out)
- `browser_storage` (`control_held` when what is kept no longer opens the account, the browser asks the
  target again, the policy stopped each form tried or no address takes our script; `not_run` when a part is
  off or a gate refused; `""` otherwise; `inconclusive` when the logout or a page load failed)

Several of these pass `finding.vulnerability_class` through, so a live-class
finding could previously have been refuted by one of them. That can no longer
happen.

## Former refutation hazards

Under the old rule, `""` counted as refuting. These "Lead, not confirmed"
results were labelled `not_confirmed` with an empty outcome, so they could
refute a live-class finding:

- `challenge_echo`
- `rate_limit`
- the username-enumeration lookup lead in `auth_sequence`

They are now unknown.

## Query-language injection oracle (`query_injection`, qli 2026-11-30)

`harness/validators/query_injection_validator.py` (families in
`query_injection_grammar.py`) tests scalar search and filter inputs: GET/HEAD query
parameters, or a POST search body's fields under `allow_mutating_replay`.

- Baselines: the captured value `V` is sent twice. Both sends must return the same
  non-empty JSON collection in the same order, `S_V`. Each record's identity is an
  id-like key, or a digest when there is none. `V` is mapped to the record property
  `p` that it equals or is contained in. A random no-match value gives `S_0`. If any
  of this is missing, the input is `inconclusive` (`not_run`) with the reason. That
  is never a negative.
- Matrix: each grammar family gets one balanced always-true and always-false pair
  per quote style. The families are JSONPath/JS, XPath, OData, LDAP (one
  paren-balanced pair), Lucene and Cypher. Each value is a field comparison and
  rebalances the suffix. Families with evidence go first (a `$filter` parameter, or
  a parser name in a response); otherwise JSONPath goes first. A finding of class
  `ldap_injection` or `xpath_injection` (WSTG-INJT-06 or -09) runs only that family.
- Confirmed when all of these hold:
  - the true cell adds records absent from `S_V`;
  - the false cell returns an empty set or a subset of `S_V`, and a set different
    from the true cell's;
  - the true cell repeats exactly;
  - the held control, the true value with each delimiter replaced by a letter, does
    not broaden;
  - the closing proof: the true cell, and the false cell or the twin, sent again in a
    secret random order (8 times each on a read; on a POST what the write ceiling leaves,
    at least 4), and every answer holds its own cell's records. Otherwise the input is
    undecided.
- `more_languages` (off by default) adds:
  - JMESPath and DynamoDB's PartiQL, as text;
  - for a JSON field that holds a string, the objects of an Elasticsearch `match`
    (`zero_terms_query` all or none), `match_all` and `match_none`, and a DynamoDB scan
    filter's `NE` and `EQ`. The twin spells the operator wrong. When the application's own
    error lists the operator, or a lower-case `ne` widens too, operators are meant: refuted.
  - Their false cell goes out only after a true cell that broadened. The request's own page
    size is lowered to two records more than the baseline. 20 inputs a run.
  - A POST carries them only when its capture is a search (HTTP 200, records out, nothing
    created, no writing word in the address).
- Other outcomes:
  - The twin also broadens: refuted (`control_held`), because the endpoint is a
    fuzzy or intended advanced search.
  - A parser error with no differential: "Lead, not confirmed" (unset outcome).
  - A clean negative: unset outcome, because it is no proof of safety.
  - The send cap (`max_sends_per_input`) cuts an input short: `inconclusive`.
- Proof (`raw_output`): every transmitted value, with its status, count and identity
  list. `other_owner_records` lists broadened records that `authz.owners` declares
  to another owner.
