# HANDOFF: jndi-oob (2026-11-29/30)

Branch `de-jndi-oob` (base `0ab5ef6`). Brief: [BATCH.md](BATCH.md).

## What was built
- `harness/validators/jndi_injection_validator.py` (new): leg `jndi_injection`, class
  `jndi_injection` (CWE-917). Payload `${jndi:dns://<collab host>:<udp port>/<token>}`, one fresh
  token per attempt. Held control per point: `dns://<host>:<port>/<control token>`, the same
  address and a fresh token with no lookup expression. Points: the logged headers User-Agent, Referer,
  X-Forwarded-For and X-Api-Version (`max_headers` 4; a header the finding names goes first; the
  Authorization, Cookie, Host and framing headers are never touched) plus the captured query/body
  parameters (`max_params` 4, `select_targets`). Every lookup and control is sent first, then a
  single `_wait_for_any` (reused from the cmdi leg, E3 batching) waits for the attack tokens. A hit
  confirms only if that point's control was answered and its token drew no query within
  min(2 s, timeout). If the control was also queried, the result is inconclusive ("held control did
  not hold"). Sends go through `run_context.executor()` (scope, gate, budget, pacing, backoff), or
  GatedAsyncClient outside a run. Inside a run the proof records three exchanges: baseline (sent
  last), attack and control.
- `harness/collaborator.py`: a UDP DNS recorder (`Collaborator.dns_endpoint()`, bound lazily the
  first time it is called). A query whose first label is a registered token is recorded in the same
  `hits` set an HTTP callback writes. Every query gets an NXDOMAIN answer with no records, so the
  recorder never resolves a name. `stop()` closes it. `health()` adds `dns_port`. Other legs are
  unchanged: nothing binds UDP unless this leg runs.
- Registry: the leg is registered with `validators.jndi_injection.{enabled,timeout,max_headers,max_params}`
  and `validators.oob_callbacks_enabled`. `capability_for_check` returns
  `needs_prerequisite/missing_callback_listener` when callbacks are disabled, or when the
  collaborator advertises loopback and the target is not on loopback. It does no I/O. When the leg
  is unavailable, `validate()` sends nothing and returns inconclusive "... not a negative result".
- Catalog: new row **WSTG-INJT-11** "Code injection (JNDI lookup, Log4Shell class)". Phase ENDPOINT,
  applicable to every endpoint, ExternalRef CWE-917, caller-independent. Leg tables: `_LEG_CONFIRMATIONS`,
  the drive lane is `_SHARED_LEG_CONFIRMATIONS` (a read-only OOB-token oracle, so only GET/HEAD/OPTIONS
  requests overlap), and the drive map takes the registry instance (`orchestrator_chain_coverage`).
- Classes: `categories.py` gets the canonical class `jndi_injection` with synonyms (log4shell,
  cve-2021-44228, ...). `confirmation_gate` CONFIRMABLE and PROVISIONAL markers: fixture-verified
  only. `execution_planes` has a python-only entry. `config.yaml` has a block (enabled; still needs
  `active_enabled`, which defaults to false).
- Tests updated only to declare the new row and validator (none deleted): test_chaining
  KNOWN_UNCOVERED, test_execution_planes count 26→27, test_safety_gate gate-routed lists,
  test_wstg_catalog_ids ADDED_ROWS and requirements 67→68.

## Where the brief and the code differ
1. The brief says "a DNS lookup of a unique collaborator HOST" (`token.collab-domain`). The
   collaborator was HTTP-only and no delegated DNS zone exists. I used the JNDI DNS provider's own
   server form, `dns://host:port/<token>`: the target sends one DNS query for the token directly to
   the collaborator's UDP recorder. It is still only a DNS lookup and no class is served. This only
   detects targets where `jndi:dns` is allowed, which is Log4j 2.0 to 2.14.1 with default settings.
   2.15.0 restricts lookups to ldap/ldaps/java on localhost. ldap:// was not added: it would need a
   TCP listener that reads LDAP, which goes past the brief's DNS-only line. That is an owner
   decision.
2. "Without a configured collaborator": the registry always builds a loopback collaborator. The
   readiness reasons I implemented are: callbacks disabled, a listener with no DNS recorder, a
   stopped listener, and a loopback listener with a non-loopback target.
3. With no hit and an unpreflighted listener (the production default), the result stays
   `inconclusive` ("reachability unverified"), the same rule as the cmdi leg. It is never a negative.
   `record_preflight` is HTTP-only, so the DNS channel has no preflight yet.
4. INJT-11 covers code injection generally, but this row tests only the JNDI mechanism. That follows
   the INJT-23 precedent (pickle only). A not_detected cell means "no JNDI lookup", not "no code
   injection".

## Verification (worktree, /home/user/.venv-agb/bin/python, one process per module)
Logs are in the scratchpad's `de-jndi-oob/` folder. The final state of the tree, all OK:
- `python -m harness.suite smoke`: exit 0, 241 tests. `harness.test_orchestrator_precondition`: 74.
- Each module run in its own process: test_jndi_injection_oob 23; test_oob_oracle 2; test_cmdi_oob_batching 24;
  test_callback_configuration 11; test_orchestrator_split_guard 16; test_pipeline_gate 10;
  test_catalog_validator_rows 15; test_coverage_model 50; test_coverage_split 44;
  test_wstg_catalog_ids 21; test_coverage_manifest 38; test_execution_registry 62;
  test_execution_planes 26; test_chaining 27; test_safety_gate 70; test_confirmation_gate 29;
  test_categories 6; test_config_schema 21; test_issues 44; test_report_generator 42;
  test_validators 30; test_validator_routing 14; test_validator_split 22; test_validator_transport 2;
  test_negative_controls 8; test_leg_self_test 16; test_leg_live_verification 50;
  test_coverage_drive_pool 32; test_coverage 14; test_param_dispatch_caller 29; test_spa_route_xss 28;
  test_proof_artifacts 33; test_unsent_not_negative_rvp 68; and 14 more neighbouring modules
  (confirmation_legs, soundness_rvd, host_level_reuse, write_integrity, r11_8b_session_legs, ...).
- Other tests also needed the new leg declared: test_coverage_split (`_any_request` moved to
  coverage_model_checks and re-exported by the facade), test_report_generator (a remediation hint
  for `jndi_injection`), test_param_dispatch_caller and test_spa_route_xss (their "other legs off"
  lists gained `jndi_injection`).
- New: `python -m unittest harness.test_jndi_injection_oob`: 23 tests covering the recorder, the
  verdicts, the held-control and defect-injection negatives, the foreign and unregistered tokens,
  readiness/no-send, batching, the gates and passive-only, and the caller-level run proof.
- Not run: `harness.suite full`; Java; any live target (there is no Log4j fixture, only a Python
  stand-in that sends the DNS query).

## For the orchestrator / other batches
- **cwe-ids batch:** canonical class `jndi_injection` maps to CWE-917 (Expression Language
  Injection). Their "every canonical class mapped or unmapped" test will need this entry after the merge.
- Shared-table edits are additive single entries: categories (class + synonyms),
  confirmation_gate (two marker groups), catalog (row + `_any_request` + caller-independent id),
  coverage_tracker_tables, coverage_tracker_drive, orchestrator_chain_coverage, registry,
  execution_planes, config.yaml. de-saml and de-proto-pollution touch the same tables; expect
  textual conflicts on the same anchors: keep both sides. The requirement counts in
  test_wstg_catalog_ids and test_execution_planes will need summing.
- An external collaborator (`approved_origin` host:port) now also binds UDP on that same host:port
  when this leg runs. The owner should confirm the approval covers UDP.
