# HANDOFF: cwe-ids-20261129 (CWE ids on issues, the Markdown report and SARIF)

Branch `de-cwe-ids` (worktree `.claude/worktrees/de-cwe-ids`), base `ea05a46`. Not pushed.

## What was built
- `harness/cwe_ids.py` (new, pure): `CWE_BY_CLASS` (class -> `CweRef(number, name, owasp_2021)`)
  and `UNMAPPED` (class -> reason). Exact lookup only (`cwe_for_class`); an unknown or free-text
  class has no CWE. Covers `categories.CANONICAL_CATEGORIES` and `GROUPING_CLASSES`
  (`metrics_exposure`). categories.py is not edited.
- The key is the issue's harness class: `issues.issue_class` = `categories.finding_class` (c1/EFF-2),
  the class the issue already groups on. A model-written `cwe` field is never read (Finding's
  ARC-5 allowlist does not admit one anyway; the tests forge one on the dict).
- Issue export (`issues.export_issue`, so `report_generator.issue_exports`/`export_issues_for_host`,
  MCP, SARIF): new key `"cwe": {"id","name","url","owasp_top10_2021"}` or `null` for an unmapped class.
  issues.py stays at its 1,226-line ceiling (two import lines folded into one).
- Markdown (`report_generator._render_finding`): a `**CWE:** [CWE-n](url) name` line before the
  model's OWASP line; none for an unmapped class. Chain hypotheses get none.
- SARIF (`sarif_adapter.export_issues_to_sarif`): a mapped rule gets `properties.tags`
  `["security", "external/cwe/cwe-<n>"]` and `relationships` (`kinds: ["superset"]`, target id
  `"<n>"`, toolComponent `{name: "CWE", index: 0}`); `run.taxonomies[0]` is a "CWE" toolComponent
  with one taxon per CWE used. An unmapped rule is unchanged and a run with no mapped rule has no
  `taxonomies`. Results are untouched. `validate_sarif_shape` now also flags a rule relationship
  whose taxon the run does not hold.
- No change to verdicts, severity, issue keys/ids or `store.finding_fingerprint` (tested by
  emptying the table: everything but `cwe` is identical; those modules never import cwe_ids).

## Class -> CWE table
| class | CWE | OWASP 2021 |
|---|---|---|
| sqli | 89 | A03 |
| xss, dom_xss | 79 | A03 |
| nosql | 943 | A03 |
| command_injection | 78 (the leg proves an OS command ran) | A03 |
| ssti | 1336 | A03 |
| header_injection | 93 (CRLF; HTTP and mail headers) | A03 |
| idor | 639 | A01 |
| bfla | 285 | A01 |
| path_traversal | 22 | A01 |
| open_redirect | 601 | A01 |
| csrf | 352 | A01 |
| info_disclosure, metrics_exposure | 200 | A01 |
| ssrf | 918 | A10 |
| xxe | 611 | A05 |
| cors | 942 | A05 |
| file_upload | 434 | A04 |
| http_request_smuggling | 444 | A04 |
| deserialization | 502 | A08 |
| jwt, saml_signature_bypass | 347 | A02 |
| reset_token | 330 (the leg proves predictability) | A02 |
| insecure_transport | 319 | A02 |
| session_fixation | 384 | A07 |
| session_timeout, session_expiry, session_after_password_change | 613 | A07 |
| rate_limit | 307 (the leg bursts authentication or reset-answer attempts) | A07 |
| race_condition | 362 | - |
| toctou | 367 | - |
| supply_chain | 1395 | - |

Explicitly unmapped (reason in `UNMAPPED`): auth, business_logic, business_logic_enhanced,
misconfig, ai_llm, anomaly, recon, web_cache_poisoning, oauth, subdomain_takeover, crypto, csp,
missing_headers, api_security, websocket.

## Rows for the orchestrator to add when merging the parallel batches
- `prototype_pollution` (merged on ccr-66c758a5-7lmduz at 804e539) -> `CweRef(1321, "Improperly
  Controlled Modification of Object Prototype Attributes ('Prototype Pollution')")`, OWASP left blank.
- the JNDI class (name not known here) -> `CweRef(917, "Improper Neutralization of Special Elements
  used in an Expression Language Statement ('Expression Language Injection')", "A03:2021-Injection")`.
- `test_cwe_ids.TableTests.test_every_class_is_mapped_or_explicitly_unmapped` fails naming the
  class (`"<cls>: neither mapped nor explicitly unmapped"`) if a merge adds a class without a row.

## Tests
`/home/user/.venv-agb/bin/python`, one unittest process per module, all exit 0, 614 tests in 40
modules: test_app_map 5, test_coverage_proof_binding 8, test_cross_identity_ownership_gate 8,
test_csrf_label_storage_export 8, test_cwe_ids 18, test_evidence_state_callers 13, test_finding_dedup
26, test_gate_generic_guesses 42, test_header_policy_issues 8, test_host_level_reuse 34,
test_i16_wiring 14, test_issue_identity_routes 8, test_issues 44, test_iterative_attach 5,
test_lead_reason_split 9, test_leads_api 5, test_mcp_adapter 16, test_owner_decisions_rvr 16,
test_proof_binding_storage_export 7, test_quarantine_leads 12, test_report_batch_reads 6,
test_report_gates_wired 3, test_report_generator 42, test_report_share 12, test_root_causes 19,
test_run_handoff 10, test_sarif_adapter 12, test_sarif_endpoint 7, test_scanner_overlap_appendix 16,
test_secret_canary_sinks 14, test_tool_reported_accounting 4, test_writeups 16, test_categories 6,
test_issue_accounting 12, test_issue_class_variants 12, test_orchestrator_split_guard 16,
test_pipeline_gate 10, test_orchestrator_precondition 74, test_eff2_class_gate_callers 8,
test_arc5_agent_identity 9. `python -m harness.suite smoke`: exit 0, 241 tests OK. `full` not run.

New: `harness/test_cwe_ids.py`
(18): table coverage + a control that a new class fails it; brief examples; label variants of sqli
carry CWE-89; unmapped and free-text labels carry none; a forged `cwe` is ignored (export and
SARIF); the emptied-table invariance; SARIF tags, relationships, taxonomy and the shape check's
negative; Markdown positive and negative; caller level through `/report/sarif`, `/report` and
`export_issues_for_host` on a seeded store. Defect injection (every class -> CWE-89): the 5 negative
controls fail.

## Deviations, unverified, open questions
- Judgement calls (owner may change): `rate_limit` -> 307 (the class also names WSTG-BUSL-07
  non-auth limits; CWE-770 would fit those); `command_injection` -> 78 although labels "code
  injection"/"rce" fold into the class; `bfla` -> 285 rather than 862; `websocket`, `csp`, `crypto`
  unmapped because each class holds findings of several weaknesses.
- OWASP 2021 categories and CWE names are from memory, offline; not checked against MITRE's or
  OWASP's current lists. SARIF output was not validated against the full 2.1.0 JSON schema (no
  schema is vendored); only the project's `validate_sarif_shape`.
- SARIF import does not read the CWE back (imports stay advisory; not required).
- The Burp extension (Java) does not show the new `cwe` field; not changed, no gradle build.
