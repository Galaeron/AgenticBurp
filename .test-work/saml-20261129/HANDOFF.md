# HANDOFF: saml-20261129 (SAML signature acceptance, session oracle)

Branch `de-saml` (worktree `.claude/worktrees/de-saml`), base `0ab5ef6`. Feature commit `09ab085`.
The HANDOFF is committed after it. Not pushed.

## What was built
- `harness/saml_surface.py` (pure, no I/O) recognises three SAML shapes in captures and crawl endpoints:
  an ACS post carrying `SAMLResponse`, an SSO redirect carrying `SAMLRequest`, and a metadata document
  (`EntityDescriptor`, whose declared ACS and SSO locations are listed but never fetched). It parses with
  the stdlib only, and it refuses DOCTYPE/ENTITY input before parsing.
- `harness/validators/saml_signature_validator.py` (leg `saml_signature`, class `saml_signature_bypass`,
  `active = True`) makes four ACS posts through the run's transport, in this order:
  1. the original, unchanged. This is the positive control: its session must read an
     authenticated-only page. That page is a 2xx naming the captured NameID or e-mail attribute,
     and an anonymous read of the same URL is denied.
  2. the assertion removed (the broken control). It must not read the page.
  3. `signature_removed`: every signature stripped.
  4. `content_altered`: signatures kept, with SessionIndex or IssueInstant changed inside the signed
     assertion.
  - Variants 3 and 4 are reported separately in the evidence.
  - Before any variant is sent, the code checks that its NameID and Issuer are unchanged.
  - Only the authenticated read confirms. The fixture SP answers every post with 302 plus a cookie,
    to prove that a status code alone does not confirm.
  - Every result records CWE-347.
  - The SAML message, the subject and the cookies are not printed.
- How a capture reaches the leg:
  - shape leg: `orchestrator_helpers.shape_precondition_findings`, for an ACS capture;
  - catalog row `WSTG-ATHN-12`, predicate `_is_saml_acs`;
  - readiness: `registry.capability_for_check` → `saml_readiness`;
  - coverage drive: `_val_by_conf` in `orchestrator_chain_coverage`, `_LEG_CONFIRMATIONS`, the
    exclusive lane;
  - execution_planes: Python-only row;
  - additive entries in categories, confirmation_gate, report hints and issues root-cause mechanisms;
  - a `CONTROL_OUTCOME_INVENTORY` row.

## Deviations from the brief (I followed the code)
1. **The row is WSTG-ATHN-12, not ATHN-04.** The vendored WSTG list has `WSTG-ATHN-12 "SAML Authentication"`.
   The ATHN-04 row is shared by the auth_sequence class "auth", and tests pin it as `check_adapter_missing`.
   ATHN-12 carries an ExternalRef to WSTG-ATHN-04 and to CWE-347. ATHN-04 itself still has no generic bypass leg.
2. **`active_enabled` alone does not open the gate.** An ACS post is a POST, and `SafetyGate` classifies every
   POST as mutating. The leg therefore also needs `validators.allow_mutating_replay`, plus
   `validators.mutating_ceiling_by_check.saml_signature >= 4`, because each post is charged to a per-invocation
   case_ref, as in password_change_session. With the defaults, readiness is `policy_denied`.
   `passive-only` forces `active_enabled` off, so the leg is `active_disabled` (tested).
3. **The "cookie-less" posts carry a probe cookie.** The run's anonymous default httpx client
   (`run_context._target_client`) has a cookie jar that keeps Set-Cookie across sends. Without a workaround, a
   later post or the anonymous control rides an earlier session; I observed this in the fixture. Each ACS post
   and the anonymous read therefore carry a unique, meaningless `Cookie: agb_isolated=<random>` through
   `send_creds`. An explicit Cookie header is never merged with a jar.
4. **No signing library.** No XML-signature library is in the lock. The fixture IdP "signs" with HMAC-SHA256
   over the assertion text without its Signature element. The leg never verifies signatures itself, so this
   only stands in for the SP's check.
5. **Ownership is not checked by the code.** It rests on the operator's capture being their own login.
   No `owned_subjects` config was added.

## Tests (one process per module, `/home/user/.venv-agb/bin/python -m unittest harness.<m>`)
- `test_saml_signature_leg`: 14 OK, against a loopback SP and IdP fixture. It covers:
  - a verify-if-present SP: unsigned confirms, altered is refused, the broken control is refused,
    4 posts, never another subject;
  - a never-verify SP: both variants confirm;
  - a correct SP: `not_confirmed`/`control_held`;
  - a log-anyone-in SP: `control_failed`, inconclusive;
  - a bad original signature: the positive control fails;
  - nothing is sent for: no assertion, an unsigned capture, `active_enabled` off, passive-only,
    mutating replay off, no ceiling;
  - the row and readiness, metadata parsing with a DOCTYPE negative, and the variant invariants.
- Also OK:

  | Module | Tests |
  |---|---|
  | test_catalog_validator_rows | 15 |
  | test_categories | 6 |
  | test_config_schema | 21 |
  | test_confirmation_gate | 29 |
  | test_coverage | 14 |
  | test_coverage_blocked_leg_rvf | 10 |
  | test_coverage_capabilities | 28 |
  | test_coverage_drive_pool | 32 |
  | test_coverage_manifest | 38 |
  | test_coverage_model | 50 |
  | test_coverage_shared_class_attribution | 16 |
  | test_coverage_split | 44 |
  | test_coverage_tracker | 42 |
  | test_finding_dedup | 26 |
  | test_issues | 44 |
  | test_orchestrator_split_guard | 16 |
  | test_pipeline_gate | 10 |
  | test_report_generator | 42 |
  | test_root_causes | 19 |
  | test_runtime_split_facade | 34 |
  | test_safety_gate | 70 |
  | test_validator_split | 22 |
  | test_wstg_catalog_ids | 21 |
  | test_execution_planes | 26 |
  | test_chaining | 27 |
  | test_r11_detection_legs | 21 |
  | test_r11_8b_session_legs | 22 |
  | test_orchestrator_precondition | 74 |

- `python -m harness.suite smoke`: exit 0, 241 tests.
- The full suite was not run (as instructed).
- Count pins updated:
  - test_wstg_catalog_ids: requirements 67 → 68; ATHN-12 added to ADDED_ROWS;
  - test_execution_planes: Python-only 26 → 27;
  - test_chaining: saml_signature_bypass added to the no-chain-rule set.
- `issues.py` sits at its ARC-9 ceiling of 1226 lines; the new entry shares an existing line.

## Not verified / open
- No live SP was tested, and no real XML-DSig.
- Real SPs that use a replay cache (one-time assertion IDs), short NotOnOrAfter, or InResponseTo bound to a
  pre-login session will fail the positive control. The result is then inconclusive, not a negative; capture a
  fresh login. With a replay cache, sending the original first can make the variants look refused: a false
  negative, never a false positive. XSW (signature wrapping) and encrypted assertions are out of scope; an
  encrypted assertion gives the readiness reason `missing_assertion`.
- The coverage manifest reports ATHN-12 as `gap_unimplemented`. That status means no `REQUIREMENT_TESTS` spec
  names it, the same as the other recent rows. A spec could point at `test_saml_signature_leg`.
- There is no Java/Burp-plane case.
- Open question for the owner: the run's anonymous client keeping cookies across sends (deviation 3) may affect
  other legs' anonymous controls. It is worth a separate look.
- Open question for the owner: whether an ACS post should count as mutating. I kept the gate's rule.
- Parallel batches (jndi, proto-pollution, cwe-ids) touch the same tables. My entries are additive. Expect a
  count conflict in the test_wstg_catalog_ids requirement total and in the test_execution_planes plane count.
  If cwe-ids adds a CWE table keyed by class, add `saml_signature_bypass → CWE-347`.
