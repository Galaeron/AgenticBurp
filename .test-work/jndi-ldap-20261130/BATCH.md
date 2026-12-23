# BATCH: jndi-ldap (2026-11-30)

Follow-up to `.test-work/jndi-oob-20261129/` (branch `fu-jndi-ldap`, base `2d94180`).

## Owner decisions (2026-11-30)
- Add an `ldap://` detection mode to the JNDI lookup leg (`harness/validators/jndi_injection_validator.py`,
  `.test-work/jndi-oob-20261129/HANDOFF.md`), so targets that refuse `jndi:dns` but resolve `jndi:ldap`
  (later Log4j 2.x defaults) are detected.
- The owner's approval of the collaborator covers its UDP recorder (and, by this decision, the detection
  TCP listener below) on the same approved host.

## Detection-only constraints (binding)
- A TCP listener in `harness/collaborator.py`, bound only when the leg asks for it, that reads an LDAP
  BindRequest/SearchRequest just far enough to extract the per-attempt token (from the DN/base object),
  records the hit in the same hits set, and answers with an empty result (e.g. bind success then
  searchResDone with no entries, or noSuchObject). It must NEVER return a search entry, a referral, a
  `javaCodeBase`/`javaSerializedData`/`javaFactory`/`objectClass: javaNamingReference` attribute, or
  anything a JNDI client could load or deserialize. Bound input size, read timeouts, connection cap; parse
  defensively (minimal BER), no third-party LDAP library unless already locked.
- Confirmation rules unchanged: only that attempt's token confirms; the inert control must draw no
  connection/query; foreign tokens never confirm.
- The mode is opt-in within the leg (e.g. `validators.jndi_injection.modes: [dns]` default, `ldap` added
  by the operator), and the leg itself stays `enabled: false` by default.
- Readiness: unavailable (not a negative) when the TCP listener cannot be bound or is unreachable for a
  remote target (same reasoning as the DNS recorder's loopback rule).

## Tests (127.0.0.1, each with a negative control)
- A fixture that, on seeing `${jndi:ldap://host:port/<token>}` in a logged header, opens an LDAP connection
  to the listener (a minimal Python client sending a BindRequest + SearchRequest): confirms; the listener's
  reply contains no entry or reference (assert on the bytes); the inert control draws no connection.
- Malformed/oversized LDAP input is refused without crashing the listener; a foreign token never confirms;
  with `ldap` not enabled, no ldap payload is ever sent.

## Environment and rules
- Python `/home/user/.venv-agb/bin/python`; `PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`. Offline only.
- Tests: smoke, `harness.test_orchestrator_precondition`, every module touching changed files (one unittest
  process per module: test_jndi_injection_oob, test_oob_oracle, test_cmdi_oob_batching,
  test_callback_configuration, test_config_schema, test_orchestrator_split_guard, test_pipeline_gate,
  catalog/registry tests), the new tests. Not `harness.suite full`.
- ARC-9: modules under 1,200 lines. Never read `*ANSWER_KEY*` files or a blind target's app.py; config.yaml
  defaults safe; never commit config.local.yaml; never `git add -A`/`.`; don't edit CURRENT_STATE.md,
  NOTES.md or CHANGELOG.md; don't push; don't switch branches; don't delete regression tests.
- Deliverables: this file and `HANDOFF.md` in this folder, committed.
