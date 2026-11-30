# HANDOFF: jndi-ldap (2026-11-30)

Branch `fu-jndi-ldap` (base `2d94180`). Brief: [BATCH.md](BATCH.md). Prior leg: `../jndi-oob-20261129/HANDOFF.md`.

## What was built
- `harness/collaborator.py`: `_LdapRecorder`, a detection-only TCP listener, bound lazily by
  `Collaborator.ldap_endpoint()` -> (advertise_host, tcp port) on `settings.bind_host` and the new
  `Settings.ldap_port` (config `collaborator.ldap_port` / env `AGENTICVIBE_OOB_LDAP_PORT`, default 0 =
  ephemeral; must differ from `port`, which the HTTP listener holds). Nothing binds TCP for LDAP unless
  the jndi leg runs with `ldap` in its modes. `stop()` closes it; `health()` adds `ldap_port`.
  - Reads minimal BER (`ldap_request`): LDAPMessage SEQUENCE (0x30), messageID INTEGER (1..4 bytes,
    non-negative), then a BindRequest (0x60: version INTEGER, name OCTET STRING) or SearchRequest (0x63:
    baseObject OCTET STRING). Nothing past the DN is parsed. Short or 1-2 byte long-form lengths only
    (indefinite and >2-byte lengths refused), every element bounds-checked, DN must be UTF-8.
  - Records a hit when the bind name or search baseObject, stripped and lower-cased, is exactly a
    registered token (same `hits` set as HTTP/DNS). `cn=<token>`, `<token>,dc=x`, prefixes/suffixes
    are not hits.
  - Replies (the only two shapes, `ldap_result`): BindRequest -> BindResponse resultCode 0 (success);
    SearchRequest -> SearchResultDone resultCode 32 (noSuchObject). Both with empty matchedDN and
    diagnosticMessage, no referral, no controls; for msgid 1/2 the exact bytes are
    `300c02010161070a010004000400` and `300c02010265070a012004000400`. Never a SearchResultEntry,
    SearchResultReference, referral or any attribute.
  - Any other op (unbind, abandon, extended/StartTLS, ...) closes the connection without reply;
    malformed input closes it unanswered.
  - Bounds: message <= 4096 bytes (refused from the length header, before the body is read); per-read
    timeout 2 s; per-connection deadline 5 s; <= 4 requests per connection; <= 8 concurrent
    connections (extra ones closed unread). Counters `connections`/`refused` on the recorder.
- `harness/validators/jndi_injection_validator.py`: `modes` (default `("dns",)`, validated by
  `normalize_modes`: non-empty subset of dns/ldap, else ValueError at construction). Per point, per
  enabled mode: lookup `${jndi:<mode>://host:port/<attack token>}` then inert control
  `<mode>://host:port/<control token>`; all sends first, one batched wait (unchanged). Confirmation
  rules unchanged (that attempt's token only; the point+mode's control token must draw nothing within
  min(2 s, timeout)). A mode that cannot run (listener lacks `<mode>_endpoint`, bind fails with
  OSError, or `ldap_unavailable_reason`: an external collaborator with no `ldap_port`) is skipped; if
  no mode can run the leg sends nothing and returns inconclusive "... not a negative result"; if some
  mode ran and nothing hit, the result is inconclusive "a configured mode did not run", never
  not_confirmed. The loopback-listener/remote-target rule applies to both modes.
- `harness/validators/registry.py`: passes `validators.jndi_injection.modes` (default `[dns]`);
  `capability_for_check` uses `readiness_reason` (no I/O): needs_prerequisite/missing_callback_listener
  also when modes are `[ldap]` only and the external collaborator names no `ldap_port`.
- `harness/config.yaml`: `validators.jndi_injection.modes: [dns]` with comment; leg stays `enabled: false`.

## Where the brief and the code differ / choices made
1. The HTTP collaborator already holds TCP `port`, so LDAP cannot share it. Added `collaborator.ldap_port`;
   on an external (approved) collaborator the operator must set it explicitly, otherwise the ldap mode is
   unavailable (treated like the DNS loopback rule: an ephemeral port is not known reachable).
2. Token match is exact on the DN (bind name or baseObject); an RDN form such as `cn=<token>` does not
   confirm. A real JNDI client given `ldap://h:p/<token>` searches baseObject `<token>`.
3. Search reply is noSuchObject (32) rather than success-with-zero-entries; both are allowed by the brief.
4. The catalog row WSTG-INJT-11 text still describes the DNS-only default; not changed.
5. Enabling ldap doubles sends per point (up to 8 points x 2 modes x 2 = 32 per endpoint).

## Verification (worktree, /home/user/.venv-agb/bin/python, one process per module)
Logs: scratchpad `fu-jndi-ldap/`. All OK:
- `python -m harness.suite smoke`: exit 0, 241 tests. `harness.test_orchestrator_precondition`: 74.
- New `harness.test_jndi_ldap_detection`: 22 (run 3 times, all OK, ~23 s).
- test_jndi_injection_oob 23; test_oob_oracle 2; test_cmdi_oob_batching 24; test_callback_configuration 11;
  test_config_schema 21; test_orchestrator_split_guard 16; test_pipeline_gate 10; test_catalog_validator_rows 15;
  test_coverage_model 50; test_execution_registry 62; test_validator_routing 14; test_validators 30;
  test_wstg_catalog_ids 21; test_leg_self_test 16; test_coverage_manifest 38; test_execution_planes 26;
  test_chaining 27; test_confirmation_gate 29; test_safety_gate 70.
- Not run: `harness.suite full`; Java / a real Log4j client (the fixture is a minimal Python LDAP client
  sending BindRequest + SearchRequest); any live target.

## Open questions for the owner
- Is requiring an explicit `collaborator.ldap_port` for an external collaborator the wanted rule, and is
  that port covered by the approval of the collaborator host (the decision says "the detection TCP
  listener on the same approved host")?
- `approved_origin` still names only the HTTP origin; the LDAP port is not part of it.
