# Handoff: cvss-calibration-20261130

The branch is `strix-cvss` (base `b58dcc6`). The owner's reference is
[docs/SEVERITY.md](../../docs/SEVERITY.md), which holds the full per-class table, the
proof facts, the rubric caps, what "basis" means, and what is and is not calibrated.

## What changed, file by file

**New modules:**

- **`harness/cvss.py`** (113 lines): the CVSS 3.1 math, with no dependency.
  - the base score per FIRST 3.1 section 7.1, with the specification's integer Roundup;
  - `Vector` (with `.parse`, `.string`, `.score` and `.band`) and `band()`.
- **`harness/cvss_profiles.py`**: derives a finding's metrics from harness facts only (c1).
  - `PROFILES`, one per class: the class default C/I/A, the `base` triad a bare
    confirmation proves, and the class's UI, S, AC and PR defaults;
  - `UNMAPPED`, the classes with no vector, each with its reason;
  - `FACTS`, the phrases of each leg's own result template, matched against the
    `proof_observed_result` and `validator` of the store row;
  - `derive()`, which returns the proof vector or the "if confirmed" vector with a basis
    per metric.

  How PR is set:
  - from the proof case's `principal_id`;
  - "privileged" means either of these:
    - named in `reporting.privileged_principals`, or a stored identity whose role has
      `principals.TRUST_BY_ROLE` 3 or more;
    - a role-session id such as `admin#…`.
- **`harness/severity_calibration.py`**: the calibration and where it is shown.
  - `calibrate()`: the CVSS band, then the rubric caps, then the rule that High or
    Critical needs an impact fact (else drop a level). It returns `{from, to, reasons,
    vector, score}`.
  - `Options` and `options_from_config`.
  - The output helpers: `export_fields` (the issue export), `report_lines` (the
    Markdown), `security_severity` and `sarif_level_label` (SARIF), and `job_summary`
    (the job result).

**Edited files:**

- **`harness/models.py`**: a new `Finding.calibration` field (`Optional[dict]`), which no
  in-run code sets. `calibration` and `cvss` are added to `AGENT_AUTHORITY_FIELDS`.
- **`harness/report_generator.py`** (1104 to 1123 lines):
  - `generate_markdown_report(..., severity_options=None)` and `_render_finding`
    gain one hook each, which renders the lines after the CWE line;
  - `issue_exports(..., severity_options=None)` adds the fields from each issue's best
    member;
  - `generate_report_for_host` and `export_issues_for_host` build the options from the
    config.
- **`harness/sarif_adapter.py`**:
  - `security-severity` on results, and on rules (the maximum of their results);
  - `cvss`, `cvssReason` and `calibration` in the result properties;
  - `level` follows `calibrated_severity` when calibration ran;
  - `originalSeverity` and import are untouched.
- **`harness/server_routes_investigate.py`**: the finished job result gains
  `severity_calibration` when either option is on.
- **`harness/config.yaml`**: adds `reporting.cvss: true`,
  `reporting.severity_calibration: false` and `reporting.privileged_principals: []`.
- **`docs/SEVERITY.md`** (new) and its row in `docs/README.md`.

**New tests:**

- `harness/test_cvss.py` (4 tests): the 10 brief vectors and 4 more, Roundup, the bands,
  and malformed vectors.
- `harness/test_severity_calibration.py` (28 tests):
  - per-class coverage;
  - derivation: PR from an anonymous, identity-bound or privileged proof; a model's
    "critical" severity and summary change nothing;
  - S:C for XSS and other-host SSRF; AC:H for race legs;
  - calibration: a one-record IDOR goes High → Medium; an injection with data access
    keeps High (a blind one goes to Medium); the open redirect cap and its token-leak
    control; the header, enumeration and session caps; a candidate is not calibrated;
    downgrade without delete;
  - the in-run severity and allocator are unchanged (row snapshot, `allocate_retry_budget`
    equality, `Finding.severity`), and the in-run modules never import the new modules;
  - SARIF: rules and results, `level`, import round-trip, and no CVSS fields at all with
    `cvss` off;
  - Markdown: on, band-only, and off;
  - caller-level, through `/report`, `/report/sarif` and `job_summary`, on a seeded store
    whose proof ran as alice.

## Class-to-metric table (summary; the full table is in docs/SEVERITY.md)

**What every vector shares:**

- AV is always N.
- AC is H only for:
  - race and timing classes: `race_condition`, `toctou`, `http_request_smuggling`;
  - victim-token session classes: `session_timeout`, `session_expiry`,
    `session_after_password_change`;
  - network-position classes: `crypto`, `insecure_transport`.
- UI is R for these classes:
  - `xss`, `dom_xss`, `csrf`, `open_redirect`;
  - `csp`, `cors`, `websocket`;
  - `header_injection`, `session_fixation`, `subdomain_takeover`, `missing_headers`.
- S is C for `xss`, `dom_xss` and `subdomain_takeover`, and when the leg recorded a
  `ssrf_other_host` or `active_upload` fact.

**Class defaults (the "if confirmed" vector):**

| Group | Classes | Class default |
|---|---|---|
| Code execution | `command_injection`, `deserialization`, `ssti`, `jndi_injection`, `sqli` | H/H/H (9.8 if confirmed) |
| Other injection | `nosql`, `query_language_injection`, `ldap_injection` | H/L/N |
| | `xpath_injection`, `path_traversal` | H/N/N |
| | `xxe` | H/N/L |
| Access control | `idor`, `bfla`, `account_identity_confusion` | H/H/N, PR L |
| Forged auth | `jwt`, `saml_signature_bypass` | H/H/N, PR N |
| Browser context | `xss`, `dom_xss` | L/L/N, UI R, S C (6.1) |
| Low-impact | `csrf`, `open_redirect`, `csp`, `missing_headers` | L-level |

**What a proof needs to keep its impact:**

| Group | Needs |
|---|---|
| Code execution | An execution fact: `os_command_executed`, `code_executed` or `template_evaluated` |
| `sqli` | A query-output fact (a UNION marker returned as data) |
| Access control | One record read is C:L. C:H needs `records_read` of 10 or more, or `sensitive_field` |
| Forged auth | `signature_not_verified` |

**Classes with no vector:**

- `misconfig`, `oauth`, `ai_llm`, `anomaly`, `recon`;
- `supply_chain`: the component's own advisory carries its vector;
- `auth`, `api_security`, `business_logic` and `business_logic_enhanced`: these get a
  vector only when a recorded fact names what was proved (enumeration, MFA bypass, weak
  password, privilege escalation, sensitive field, client trust).

**Coverage:** every class in `categories.py` and in `cwe_ids.CWE_BY_CLASS` and
`cwe_ids.UNMAPPED`, plus the 4 classes other batches are adding, is profiled or
unmapped. Of these, 43 are profiled and 10 unmapped.

## How many confirmed classes a typical report would recalibrate

No evaluation fixture in this checkout holds confirmed findings with proof facts: no
`"confirmed": true` rows were found under `testing/` or `evaluation_integrity/`. The r11
store is not in this worktree. **So this is a synthetic count, not a measurement.** It
assumes one confirmed finding per profiled class, labelled with its class-default band,
with the proof run as a named run identity (PR L):

- With the leg's own template fact recorded, **28 of 43 classes calibrate down**.
  Examples:
  - `idor` and `bfla`, High → Medium;
  - `sqli`, Critical → Medium when the proof is a boolean differential only;
  - `command_injection` and `ssti`, Critical → High, because PR is L;
  - `open_redirect`, `csrf`, `cors`, `csp`, `missing_headers` and `rate_limit`, → Low.
- With no fact recorded (legacy proofs, or a leg whose wording is not in `FACTS`), 32 of
  43 calibrate down.
- Classes that keep their label include `xss`, `dom_xss`, `info_disclosure`, the session
  timeouts, `subdomain_takeover` and `web_cache_poisoning`.

Two side effects:

- Calibration ships OFF. With `cvss` on, the report shows the band beside the label, so
  the owner sees the size of the shift before turning calibration on.
- A model label below the band calibrates UP, for example a SQLi with data access that the
  model labelled Low.

## Deviations from the brief

1. **Calibrated label.** It is the pure CVSS band, followed by the caps and the
   impact-fact rule. It never reads the original label, so it can go up as well as down.
   I read "Calibrated label: the CVSS band" and c1 that way.
2. **`Finding.calibration`.** The field exists and is an authority field, but no in-run
   code fills it. The calibration is stored on the issue exports, SARIF, the report and
   the job result, so the in-run severity provably cannot change. The issue-export field
   is `calibration`, with `calibrated_severity` beside the unchanged `severity`.
3. **Missing keys take the shipped values.** A config with no `reporting.cvss` key, and
   a call with no config at all, both take the shipped values in
   `severity_calibration.SHIPPED` (CVSS on, calibration off), which a test checks against
   `config.yaml`.
   - This keeps the existing invariant "omitting the config equals the shipped config"
     (`test_sarif_endpoint` and `test_writeups` assert it).
   - The shipped default export now carries `cvss` and `security-severity`, as the brief
     asks.
   - The lower-level helpers `generate_markdown_report` and `issue_exports` add nothing
     unless they are passed `severity_options`.
4. **Facts are template phrases, not structured fields.** No confirming leg records
   structured impact facts today: there is no record count and no field class, only its
   `summary` stored as `observed_result`. So the facts are anchored phrases of each leg's
   own result template, in `cvss_profiles.FACTS`.
   - `records_read`, `redirect_token_leak` and `self_xss` have rules but no leg writes
     them yet.
   - The new classes from the other batches (`query_language_injection`, `ldap_injection`,
     `xpath_injection`, `account_identity_confusion`) are profiled, but their legs'
     templates are not in `FACTS`, because those legs do not exist on this base. Until a
     fact is added for each, they score their `base` triad.
5. **SARIF import.** It ignores the new CVSS properties, which stay advisory and are not
   imported. With calibration on, only the inert `imported_level` follows the calibrated
   `level`; `severity` round-trips from `originalSeverity`.
6. **Extra config key.** The brief did not ask for `reporting.privileged_principals`.
   No persisted run-identity-to-role map exists for named principals, so a configuration
   list was the only way to "mark an identity privileged". Stored identities and
   `role#hash` ids are also read.
7. **Differential check.** It ran on all 2,592 base vectors rather than a random sample:
   0 mismatches against PyPI `cvss` 3.6. The check ran in a throwaway venv at
   `/tmp/claude-0/-home-user-AgenticBurp/3e56d70f-f337-5a7f-89f6-4a858d414cff/scratchpad/cvss-venv`
   and used script `cvss_diff.py` beside it. `cvss` is not in the requirements.

## Tests run (exact commands and results)

**Setup:**

- Python `/home/user/.venv-agb/bin/python` with `PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`,
  run from the worktree root.
- One `python -m unittest <module>` process per module.
- The `testing/` modules ran as `python -m unittest discover -s testing -p <file>`.
  Run as dotted modules, `testing.test_score` fails to import its sibling `score`; that is
  pre-existing and has nothing to do with this change.

**Final run** (after the last code change, except the one-line test fix in item 3 below):

- `python -m harness.suite smoke`: exit 0, 241 tests OK.
- `python -m unittest harness.test_orchestrator_precondition`: 74 OK.
- `harness.test_orchestrator_split_guard`: 16 OK.
- New tests: `harness.test_cvss` (4 OK) and `harness.test_severity_calibration` (28 OK).
- Modules that import a changed file, all OK:

  | Group | Modules (test count) |
  |---|---|
  | Models | test_models (3), test_serialization_roundtrip (3), test_arc5_agent_identity (9) |
  | Reports | test_report_generator (42), test_report_batch_reads (6), test_report_gates_wired (3), test_report_share (12), test_scanner_overlap_appendix (16), test_run_handoff (10), test_app_map (5), test_writeups (16) |
  | Issues | test_issues (44), test_issue_identity_routes (8), test_root_causes (19), test_finding_dedup (26), test_header_policy_issues (8) |
  | SARIF | test_sarif_adapter (12), test_sarif_endpoint (7), test_cwe_ids (18) |
  | Routes and jobs | test_server (76), test_smoke_investigate (14), test_job_status_passive (25), test_leads_api (5), test_mcp_adapter (16), test_i16_wiring (14) |
  | Evidence and proof | test_evidence_state_callers (13), test_evidence_ledger_wiring (8), test_coverage_proof_binding (8), test_proof_binding_storage_export (7), test_tool_reported_accounting (4), test_verification_state_consistency (4), test_cross_identity_ownership_gate (8), test_csrf_label_storage_export (8) |
  | Gates and leads | test_gate_generic_guesses (42), test_quarantine_leads (12), test_lead_reason_split (9), test_owner_decisions_rvr (16), test_pipeline_gate (10), test_iterative_attach (5), test_secret_canary_sinks (14) |
  | Evaluation scorer (`testing/`) | test_score (20), test_strict_score (20), test_config_manifest (7), test_blind_eval_harness (30), test_eval_adapter (28), test_remediation_report_clock (4) |

**Failures along the way, and how each was fixed:**

1. The first run had `cvss` off when a config was missing. Two tests failed:
   - `test_sarif_endpoint` (the gate test compares the default route with the no-config
     export);
   - `test_writeups` (the export with writeups off equals the no-config export).

   Fixed by deviation 3: missing keys and a missing config take the shipped values.
2. That fix broke `test_scanner_overlap_appendix.test_off_is_byte_identical_to_the_default_report`.
   It compares the default host report with a bare `generate_markdown_report` call.
3. **One edit to an existing regression test.** In that test, the bare call now passes
   the shipped options:
   `severity_options=severity_calibration.options_from_config(None)`. The test's point (no
   appendix with the option off) is unchanged, and nothing was deleted. The module
   re-ran: 16 OK.

**Differential check:** `cvss_diff.py` in the scratchpad venv compared all 2,592 base
vectors against PyPI `cvss` 3.6: 0 mismatches.

**Not run:** `harness.suite full`, per the brief.

## Questions for the owner

1. **Calibrated label.** Should it be the pure band, which may raise a label (current), or
   min(label, band), which only ever downgrades but lets the model label feed it?
2. **Boolean-blind SQLi.** With no data-read fact it calibrates to Medium (6.5, or 5.4 with
   PR L). Should a proven boolean differential count as an impact fact (blind extraction
   is possible), which would keep it High?
3. **JNDI.** A JNDI lookup callback is scored C:L/I:L, which is reachability and not code
   execution. Should it be treated like Log4Shell-class RCE instead?
4. **Rubric caps.** The cap levels are open-redirect, header, self-XSS, enumeration and
   rate-limit at Low; victim-token session and PR:H at Medium. Is that right? And is the
   "many records" threshold of 10 right?
5. **Stored XSS.** It is scored UI:R, following FIRST's examples. Keep that, or use UI:N?
6. **Structured facts.** Should legs record structured impact facts (a record count,
   field classes, a token leak), so that `FACTS` stops depending on template wording?
7. **When to turn calibration on.** Should `reporting.severity_calibration` be turned on
   after the owner has reviewed the band beside the label on a live report?
