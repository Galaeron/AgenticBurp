# CVSS and severity calibration

Code: `harness/cvss.py` (the CVSS 3.1 math), `harness/cvss_profiles.py` (the per-class
metrics, the proof facts and the derivation), and `harness/severity_calibration.py` (the
calibration rubric and where its results are shown). Tests: `harness/test_cvss.py` and
`harness/test_severity_calibration.py`. Batch: `.test-work/cvss-calibration-20261130/`.

## What it is

- **A CVSS 3.1 base vector and score for each finding.** The harness derives the metrics
  from its own facts. The model's severity, summary, evidence, confidence and CWE never
  feed a metric (owner rule c1).
- **A calibrated label for each confirmed finding.** It is Strix's severity rubric made
  deterministic. "Downgrade, don't delete" applies: nothing is dropped, and the original
  label is kept beside the calibrated one.

## Inputs (all harness-owned)

| Input | Where it comes from |
|---|---|
| Class | `categories.finding_class` of the stored label, which is the reading `issues.issue_class` groups on |
| Confirming leg | `validator` of the linked proof record |
| Principal | `principal_id` of the proof's case |
| Impact facts | The leg's structured `impact_facts` (`proof_impact_facts` on the row), read first; else phrases of the leg's own result template in `proof_observed_result`, the validator summary stored on the proof |
| Method | The method of the captured request |

## Basis

Every metric of a vector carries a basis:

- `proof:<fact>`: the leg recorded the fact. For example, `proof:object_read_crossing`,
  `proof:principal alice is a run identity` or `proof:ssrf_other_host`.
- `class default`: no proof fact decides the metric, so the class's value stands. Every
  metric of an "if confirmed" vector has this basis.
- `assumed`: a fact would decide the metric but it is unknown, so the class default
  stands in. Today this happens only for PR, when the proof ran as the unnamed capture
  (`captured` or no principal).
- `proof:confirmed (no impact fact recorded)`: C, I or A is the class's `base` triad,
  which is what a bare confirmation proves.

## How each metric is set

**Which vector a finding gets:**

- **Confirmed** (not tool-reported, proof resolved): the **proof** vector.
- **Candidate:** the **if confirmed** vector, from class defaults only.

**AV** is always N.

**AC** is H only when one of these holds:

- the class is a race or timing class (`race_condition`, `toctou`,
  `http_request_smuggling`, `lost_update`);
- the class needs a condition the attacker cannot set: a victim's session token
  (`session_timeout`, `session_expiry`, `session_after_password_change`), a first factor
  and a used code (`otp_reuse`), a rotated refresh token (`refresh_token_reuse`), or a network
  position (`crypto`, `insecure_transport`).

**PR** is set from the proof's principal, in this order:

1. **H** if the principal is privileged. A principal is privileged when it is:
   - named in `reporting.privileged_principals`;
   - a stored identity (POST `/identities`) whose role is `principals.TRUST_BY_ROLE` 3 or
     more (manager, admin, administrator);
   - a role-session id with such a role prefix (`admin#1a2b3c4d`, from
     `role_crawl.RoleSession.principal_id`).
2. **N** if the principal is `anonymous`.
3. **L** for any other named run identity.
4. For the unnamed capture:
   - access-control classes (`idor`, `bfla`) get **L**, because their legs confirm only
     when the anonymous control was denied;
   - other classes get the class default, with the basis `assumed`.

For `jwt` and `saml_signature_bypass`, PR stays at the class default N, because the leg
forges the credential. For `account_identity_confusion` it is N too: the attacker registers
its own variant account, and the run identity the proof names is the victim.

**UI** is R for these classes, and N for every other class:

- `xss`, `dom_xss`, `csrf`, `open_redirect`, `web_messaging`, `client_request_path`;
- `client_template_injection`, `client_prototype_pollution`, `dom_clobbering`, `html_injection`;
- `framed_action`, `script_inclusion`, `cross_site_leak`;
- `stored_credential`, `credential_kept_after_logout`, `cached_account_page`, `script_policy_gap`, `service_worker_script`;
- `two_kind_upload`;
- `csp` (clickjacking), `cors`, `websocket`;
- `header_injection`, `session_fixation`, `subdomain_takeover`, `missing_headers`.

**Decision on stored XSS:** it keeps UI:R. A victim must still load the page, and FIRST's
own 3.1 examples score stored XSS with UI:R. What distinguishes stored XSS (no link needs
delivering) is not a base metric.

**S** is C in two cases, and U otherwise:

- the class is browser-context: `xss`, `dom_xss` or `subdomain_takeover`;
- the leg recorded one of these facts:
  - `ssrf_other_host`: the server fetched the collaborator, which is another host;
  - `active_upload`: an uploaded file is served as active content, which also sets UI:R;
  - `message_script_executed`: a message from another origin ran script in the page.

**C, I and A** start from the class's `base` triad, which is what a bare confirmation
proves:

- an impact fact the leg recorded raises a metric, but never above the class default;
- an access-control crossing made with a state-changing method raises I to L.

**C:H means a broad read, never one record.** An IDOR or cross-identity read of one
other-owner object is C:L. C:H needs one of these:

- `records_read` with a count of 10 or more;
- `sensitive_field` (an unmasked credential field);
- a file read, code execution or query-output fact.

## Per-class table

The profile defaults, and the score of the "if confirmed" vector:

| Class | AC | PR | UI | S | Default C/I/A | Base C/I/A | If confirmed |
|---|---|---|---|---|---|---|---|
| account_identity_confusion | L | N | N | U | H/H/N | L/L/N | 9.1 critical |
| active_upload | L | L | N | U | H/H/H | L/L/N | 8.8 high |
| archive_path_traversal | L | N | N | U | N/H/L | N/L/N | 8.2 high |
| argument_injection | L | N | N | U | H/H/L | L/L/N | 9.4 critical |
| bfla | L | L | N | U | H/H/N | L/N/N | 8.1 high |
| cached_account_page | H | N | R | U | L/N/N | L/N/N | 3.1 low |
| client_prototype_pollution | L | N | R | U | N/L/N | N/L/N | 4.3 medium |
| client_request_path | L | N | R | U | N/L/N | N/L/N | 4.3 medium |
| client_template_injection | L | N | R | U | L/L/N | N/L/N | 5.4 medium |
| cloud_metadata_read | L | N | N | U | H/N/N | H/N/N | 7.5 high |
| code_eval | L | N | N | U | H/H/H | L/L/N | 9.8 critical |
| command_injection | L | N | N | U | H/H/H | L/L/L | 9.8 critical |
| cors | L | N | R | U | H/N/N | L/N/N | 6.5 medium |
| credential_kept_after_logout | H | N | R | U | L/L/N | L/L/N | 4.2 medium |
| cross_site_leak | L | N | R | U | L/N/N | L/N/N | 4.3 medium (the leg caps it: info, or low for an object) |
| crypto | H | N | N | U | L/N/N | L/N/N | 3.7 low |
| csp | L | N | R | U | N/L/N | N/L/N | 4.3 medium |
| csrf | L | N | R | U | N/L/N | N/L/N | 4.3 medium |
| deserialization | L | N | N | U | H/H/H | L/L/L | 9.8 critical |
| dom_clobbering | L | N | R | U | N/L/N | N/L/N | 4.3 medium |
| dom_xss | L | N | R | C | L/L/N | L/L/N | 6.1 medium |
| fetch_filter_bypass | L | N | N | U | L/N/N | L/N/N | 5.3 medium |
| fetch_protocol_reach | L | N | N | U | H/N/N | L/N/N | 7.5 high |
| file_tool_fetch | L | L | N | U | L/N/N | L/N/N | 4.3 medium |
| file_upload | L | N | N | U | H/H/H | N/L/N | 9.8 critical |
| format_string | L | N | N | U | L/L/N | L/N/N | 6.5 medium |
| formula_injection | H | L | R | U | L/L/N | N/L/N | 3.7 low |
| framed_action | L | N | R | U | N/L/N | N/L/N | 4.3 medium |
| h2_downgrade_smuggling | H | N | N | U | L/L/N | L/L/N | 4.8 medium |
| header_injection | L | N | R | U | L/L/N | N/L/N | 5.4 medium |
| header_identity_trust | L | L | N | U | H/H/N | L/N/N | 8.1 high |
| html_injection | L | N | R | U | N/L/N | N/L/N | 4.3 medium |
| http_request_smuggling | H | N | N | U | H/H/N | L/L/N | 7.4 high |
| idor | L | L | N | U | H/H/N | L/N/N | 8.1 high |
| ignored_length_smuggling | H | N | N | U | L/L/N | L/L/N | 4.8 medium |
| info_disclosure | L | N | N | U | L/N/N | L/N/N | 5.3 medium |
| insecure_transport | H | N | N | U | L/L/N | L/L/N | 4.8 medium |
| internal_service_reach | L | N | N | U | L/L/N | L/N/N | 6.5 medium |
| jndi_injection | L | N | N | U | H/H/H | L/L/N | 9.8 critical |
| jwt | L | N (forged) | N | U | H/H/N | L/L/N | 9.1 critical |
| ldap_injection | L | N | N | U | H/L/N | L/N/N | 8.2 high |
| lost_update | H | L | N | U | N/L/N | N/L/N | 3.1 low |
| mail_command_injection | L | L | N | U | L/L/N | L/N/N | 5.4 medium |
| mail_header_injection | L | N | N | U | L/L/N | N/L/N | 6.5 medium |
| metrics_exposure | L | N | N | U | L/N/N | L/N/N | 5.3 medium |
| missing_headers | L | N | R | U | N/L/N | N/L/N | 4.3 medium |
| nosql | L | N | N | U | H/L/N | L/N/N | 8.2 high |
| oauth_account_link | L | L | R | U | H/H/N | L/L/N | 7.3 high |
| oauth_code_binding | H | N | N | U | H/H/N | L/L/N | 7.4 high |
| oauth_code_replay | H | N | N | U | H/H/N | L/L/N | 7.4 high |
| oauth_pkce_bypass | H | N | N | U | H/H/N | L/L/N | 7.4 high |
| oauth_redirect_address | L | N | R | U | H/H/N | L/N/N | 8.1 high |
| oauth_scope_upgrade | L | L | N | U | H/L/N | L/N/N | 7.1 high |
| open_redirect | L | N | R | U | L/L/N | N/L/N | 5.4 medium |
| otp_reuse | H | N | N | U | H/H/N | L/L/N | 7.4 high |
| page_directive_injection | L | N | N | U | H/L/N | L/L/N | 8.2 high |
| padding_oracle | H | N | N | U | H/L/N | L/N/N | 6.5 medium |
| parser_disagreement | L | L | N | U | H/N/N | L/N/N | 6.5 medium |
| pseudo_header_bypass | L | L | N | U | H/N/N | L/N/N | 6.5 medium |
| weak_cipher | H | N | N | U | H/L/N | L/N/N | 6.5 medium |
| path_traversal | L | N | N | U | H/N/N | L/N/N | 7.5 high |
| photo_location | H | N | N | U | L/N/N | L/N/N | 3.7 low |
| prototype_pollution | L | N | N | U | L/L/L | N/L/N | 7.3 high |
| platform_exposure | L | N | N | U | L/N/N | L/N/N | 5.3 medium |
| public_backend_exposure | L | N | N | U | H/N/N | L/N/N | 7.5 high |
| query_language_injection | L | N | N | U | H/L/N | L/N/N | 8.2 high |
| race_condition | H | L | N | U | N/H/N | N/L/N | 5.3 medium |
| rate_limit | L | N | N | U | L/L/N | L/L/N | 6.5 medium |
| refresh_token_reuse | H | N | N | U | L/L/N | L/L/N | 4.8 medium |
| remote_file_inclusion | L | N | N | U | H/H/H | L/L/N | 9.8 critical |
| repeated_parameter | L | L | N | U | H/N/N | L/N/N | 6.5 medium |
| request_capture | H | N | N | U | H/H/N | L/L/N | 7.4 high |
| reset_account_swap | L | L | N | U | H/H/N | L/L/N | 8.1 high |
| reset_link_poisoning | L | N | R | U | H/H/N | L/L/N | 8.1 high |
| reset_token | L | N | N | U | H/H/N | L/L/N | 9.1 critical |
| reset_token_outlives_change | H | N | N | U | H/H/N | L/L/N | 7.4 high |
| reset_token_reuse | H | N | N | U | H/H/N | L/L/N | 7.4 high |
| reset_without_token | L | N | N | U | H/H/N | L/L/N | 9.1 critical |
| saml_signature_bypass | L | N (forged) | N | U | H/H/N | L/L/N | 9.1 critical |
| script_inclusion | L | N | R | U | L/N/N | L/N/N | 4.3 medium |
| script_policy_gap | L | N | R | U | N/L/N | N/L/N | 4.3 medium |
| service_worker_script | L | N | R | U | L/L/N | L/L/N | 5.4 medium (the leg caps it: low where a script has to run on the page first) |
| session_after_password_change | H | N | N | U | L/L/N | L/L/N | 4.8 medium |
| session_expiry | H | N | N | U | L/L/N | L/L/N | 4.8 medium |
| session_fixation | L | N | R | U | H/H/N | L/L/N | 8.1 high |
| session_timeout | H | N | N | U | L/L/N | L/L/N | 4.8 medium |
| soap_action_mismatch | L | L | N | U | H/N/N | L/N/N | 6.5 medium |
| sqli | L | N | N | U | H/H/H | L/L/N | 9.8 critical |
| ssrf | L | N | N | U | H/L/N | L/N/N | 8.2 high |
| ssti | L | N | N | U | H/H/H | L/L/N | 9.8 critical |
| stored_credential | H | N | R | U | L/L/N | L/L/N | 4.2 medium |
| stream_event_injection | L | N | R | U | N/L/N | N/L/N | 4.3 medium |
| subdomain_takeover | L | N | R | C | L/L/N | L/L/N | 6.1 medium |
| toctou | H | L | N | U | H/H/N | N/L/N | 6.8 medium |
| two_kind_upload | L | N | R | C | L/L/N | L/L/N | 6.1 medium |
| type_confusion | L | L | N | U | H/L/N | L/N/N | 7.1 high |
| upload_race | H | N | N | U | L/L/N | N/L/N | 4.8 medium |
| upload_server_settings | L | N | N | U | H/H/N | N/L/N | 9.1 critical |
| web_cache_poisoning | L | N | N | U | L/L/N | N/L/N | 6.5 medium |
| web_messaging | L | N | R | U | L/L/N | L/N/N | 5.4 medium |
| websocket | L | N | R | U | H/L/N | L/N/N | 7.1 high |
| workflow_circumvention | L | L | N | U | L/H/N | N/L/N | 7.1 high |
| xml_value_injection | L | L | N | U | N/L/N | N/L/N | 4.3 medium |
| xpath_injection | L | N | N | U | H/N/N | L/N/N | 7.5 high |
| xss | L | N | R | C | L/L/N | L/L/N | 6.1 medium |
| xxe | L | N | N | U | H/N/L | L/N/N | 8.2 high |

**Classes with no vector.** These get `cvss: null` and a reason:

- `misconfig`, `oauth`, `ai_llm`, `anomaly`, `recon`;
- `supply_chain`, because the component's own advisory carries its vector.

**Umbrella classes.** `auth`, `api_security`, `business_logic` and
`business_logic_enhanced` get a vector only when the leg recorded a fact that names what
it proved:

| Fact | Profile |
|---|---|
| `username_enumeration` | L/N/N |
| `mfa_bypass` | H/H/N |
| `weak_password_policy` | L/L/N |
| `privilege_escalation` | H/H/N with PR L |
| `sensitive_field` | H/N/N |
| `client_trust` | N/L/N with PR L |

## Proof facts

Each fact below is a phrase of a leg's own result template. Facts marked *impact* let a
finding stay High or Critical.

**Structured impact facts (owner answer 2026-12-02).** A leg may record what it proved as
`ValidationResult.impact_facts`, which the proof stores beside the record (table
`proof_impact_facts`) and the findings row carries as `proof_impact_facts`. When a row
carries them, these facts come from them alone and their wording is not read
(`cvss_profiles.STRUCTURED_FACTS`); every other fact still comes from the wording.

| Key | Fact |
|---|---|
| `code_execution` | `os_command_executed`, `code_executed` (deserialization leg) or `template_evaluated` (SSTI leg) |
| `data_read` | `sql_query_output` (sqlmap leg or sqli class), else `arbitrary_file_read` |
| `boolean_differential` | `query_boolean_differential` (LDAP or XPath class), else `sql_boolean_differential` |
| `records` (10 or more) | `query_other_owner_records` (query-injection leg), else `records_read` |
| `field_classes` (non-empty) | `sensitive_field` |
| `token_leak` | `redirect_token_leak` |

The command-injection, deserialization, SSTI, sqlmap (boolean probe, UNION probe and a
reproduced sqlmap point), in-band injection (a SQL boolean differential), path-traversal,
in-band XXE, query-injection, exposure-oracle and authz_reads expansion legs record them. `harness/test_impact_facts.py` pins that, for each
of their fixtures, the structured facts equal the wording-derived ones.

| Fact | Matches | Effect |
|---|---|---|
| `os_command_executed` | `OS command injection confirmed` | H/H/H, *impact* |
| `code_executed` | `Insecure deserialization RCE confirmed` | H/H/H, *impact* |
| `template_evaluated` | `SSTI confirmed` or `Stored SSTI confirmed` | H/H/H, *impact* |
| `code_evaluated` | `Server-side code evaluation in the ...` (code_eval) | H/H/H, *impact* |
| `objects_built` | `Unsafe deserialization confirmed: the server builds objects ...` (deserialization_oob, a lookup) | C:L/I:L. A lookup is not code execution; the finding is capped at High |
| `jndi_lookup` | `JNDI lookup injection ... confirmed` | C:L/I:L. A callback is not code execution |
| `sql_query_output` | a UNION column marker returned as data | C:H, *impact* |
| `sql_boolean_differential` | boolean differential (the leg's own probe, its false predicate the held control) | C:H/I:L, *impact*: blind extraction is possible (owner answer 2026-12-02), so it stays High |
| `query_boolean_differential` | the same proof on an LDAP filter or XPath query (`inband_injection`, `query_injection`; held by the false members and the syntax-inert twin) | C:H, *impact* (owner answer 2026-12-24) |
| `arbitrary_file_read` | the path traversal or in-band XXE file read | C:H, *impact* |
| `xxe_external_fetch` | XXE out-of-band fetch | C:L |
| `ssrf_other_host` | `SSRF confirmed: the server fetched ...` | C:L, S:C |
| `records_read` | `N other-owner records read` (or `returned`), with N of 10 or more | C:H, *impact*. authz_reads' owner-filter summary writes it |
| `sensitive_field` | `returns N unmasked credential field` (the exposure oracle; authz_reads' expansion check) | C:H, *impact* |
| `object_read_crossing` | an IDOR or cross-identity read | C:L ("one other-owner record read") |
| `query_other_owner_records` | `N of the added records are declared to another owner` (query injection), N of 10 or more | C:H, *impact* |
| `account_takeover` | identity drift condition (i) or (iii): the variant's new password reaches the original account | C:H/I:H, *impact*. (ii) alone keeps the base L/L/N |
| `header_identity_swap` | `Header identity trust confirmed (CWE-290): the ...` (authz_reads, with the caller's own credential) | C:L ("one other account answered through an identity header") |
| `header_auth_bypass` | `Header identity trust confirmed (CWE-290), authentication bypass by header` (authz_reads, no credential at all) | C:H/I:H, *impact* |
| `header_any_account` | `a made-up id of the same shape also answered as some other account` (authz_reads) | C:H, *impact* |
| `owner_filter_crossing` | `IDOR confirmed (hidden owner filter)` (authz_reads); its `N other-owner records returned` also matches `records_read` | C:L |
| `expansion_crossing` | `IDOR confirmed (expansion parameter)` (authz_reads) | C:L |
| `graphql_replay_crossing` | `IDOR confirmed (GraphQL cross-identity replay)` (graphql_authz) | C:L |
| `graphql_id_swap_crossing` | `IDOR confirmed (GraphQL id swap)` (graphql_authz) | C:L |
| `graphql_alias_crossing` | `IDOR confirmed (GraphQL alias batch)` (graphql_authz) | C:L |
| `object_write_crossing` | a cross-identity write | I:L |
| `function_crossing` | BFLA | C:L |
| `privilege_escalation` | a mass-assignment or TOCTOU escalation | C:H/I:H, *impact* |
| `signature_not_verified` | `JWT signature not verified`, or the `saml_signature` leg | C:H/I:H, *impact* |
| `mfa_bypass` | the second factor was skipped | C:H/I:H, *impact* |
| `session_fixation` | `Session fixation confirmed` | C:H/I:H, *impact* |
| `duplicate_unique_value` | `Uniqueness race confirmed: N concurrent creates` (uniqueness_race; class race_condition) | I:L |
| `otp_code_reused` | `One-time code reuse confirmed:` (one_time_credential) | C:L/I:L (one authenticated session of the run's account) |
| `refresh_token_reused` | `Refresh token reuse confirmed:` (one_time_credential) | C:L/I:L |
| `workflow_step_skipped`, `workflow_step_repeated`, `workflow_principal_switched` | the workflow-misuse leg's skip, repeat and switch confirmations | I:L (the base; one object's state) |
| `workflow_declared_impact` | a confirmed skip, repeat or switch of a step the misuse block declares a payment, a refund or a privilege change (`impact: {<step>: payment}`) | C:L/I:H (impact fact; 7.1 with PR:L; owner answer 2026-12-24) |
| `graphql_function_field` | a lower-privilege identity read a GraphQL field only the admin identity's captures ask for | C:L |
| `stale_etag_accepted`, `stale_version_field_accepted`, `required_token_omitted` | the optimistic-lock leg's confirmations (stale If-Match ETag, stale version field, no token where declared required) | I:L (the base; one object's state) |
| `stored_xss` | stored XSS | C:L/I:L |
| `script_executed` | the `browser_xss` or `dom_xss` leg | C:L/I:L |
| `message_script_executed` | a message from another origin ran script in the page (browser_messages) | C:L/I:L, S:C, UI:R |
| `active_upload` | an uploaded `.html` file is served as active content | C:L/I:L, S:C, UI:R |
| `redirect_controlled` | open redirect | C:L/I:L |
| `redirect_token_leak` | a token leaked through the redirect | Lifts the open-redirect cap. No leg writes this today |
| `self_xss` | `self-XSS` | Low cap. No leg writes this today |
| others | enumeration, weak password, no expiry, no attempt limit, race read-back, CSRF PoC, client trust, verbose error | L-level C or I |

## Calibration (confirmed findings only)

Calibration takes these steps in order:

1. **CVSS band.** The calibrated label starts as the CVSS band of the proof vector. This
   can be lower or higher than the original label, because the original label never feeds
   it.
2. **Rubric caps** (the rubric's "usually not High" list). The lowest cap that applies
   wins:

   | Condition | Cap |
   |---|---|
   | `open_redirect` with no `redirect_token_leak` | low |
   | `missing_headers`, `csp`, `crypto` (missing headers, CSP, framing, cookie flags) | low |
   | `self_xss` | low |
   | `username_enumeration` with no impact fact (enumeration only) | low |
   | `rate_limit` with no impact fact | low |
   | `info_disclosure` whose only fact is `verbose_error` | low |
   | `session_timeout`, `session_expiry`, `session_after_password_change` (needs the victim's token) | medium |
   | a proof vector with PR:H (already needs a privileged identity) | medium |

3. **High or Critical needs an impact fact.** A held control is already true of every
   confirmed finding. Without an impact fact, the label drops one level and the reason is
   recorded.
4. **Result.** The result is `calibration: {from, to, reasons, vector, score}`, for
   example "High → Medium: one other-owner record read; CVSS band of the proof vector
   (4.3)". `from` is the stored label. The finding is never dropped.

Candidates are not calibrated. The report labels their vector "if confirmed (class
defaults)".

A class with no vector keeps its label, with the reason recorded.

## What is and is not calibrated

These surfaces show CVSS and calibration (when the config switches are on):

| Surface | What it shows |
|---|---|
| Markdown report (`/report`) | A `**CVSS 3.1:**` line and its basis. A `**Calibrated severity:**` line when calibration is on, else a `**CVSS band:**` line beside the label |
| Issue export (`export_issues_for_host`, `report_generator.issue_exports`) | `cvss` (or `cvss: null` with `cvss_reason`), `calibration` and `calibrated_severity` |
| SARIF (`/report/sarif`) | `security-severity` on every result and rule; `cvss` and `calibration` in the result properties; `level` follows the calibrated label when calibration is on |
| Investigation job result | `severity_calibration` |

**Unchanged:**

- The stored and in-run `severity` read by `risk_allocator`, `task_graph`,
  `plan_dispatch`, `resource_governor` and `leads`. Budgets and ordering do not change.
- The export's own `severity`.
- The SARIF `originalSeverity`, so a SARIF import round-trips.
- `original_severity` and `impact_severity`, which belong to `header_noise_gate`.
- The Markdown report's sort order.

The `Finding.calibration` field and the names `calibration` and `cvss` are in
`AGENT_AUTHORITY_FIELDS`, so a model cannot set them.

**SARIF `security-severity` values:**

- a confirmed issue with a proof vector gets the proof score;
- every other issue gets a label map value (the calibrated label when calibration ran):

  | Label | `security-severity` |
  |---|---|
  | critical | 9.0 |
  | high | 7.5 |
  | medium | 5.0 |
  | low | 2.5 |
  | info | 0.0 |

## Config (`reporting.*`)

| Key | Default | Effect |
|---|---|---|
| `cvss` | `true` | Adds the vector, score, basis and `security-severity`. Metadata only |
| `severity_calibration` | `false` | Shows the calibrated label and makes SARIF `level` follow it |
| `privileged_principals` | `[]` | Run identities whose proofs score PR:H |

A key the config does not set takes its shipped value, and so does a call with no config
(`severity_calibration.SHIPPED`, which a test checks against `config.yaml`). This means
omitting the config gives the same export as the shipped config. Only the lower-level
helpers (`generate_markdown_report` and `issue_exports` called with no
`severity_options`) add nothing.
