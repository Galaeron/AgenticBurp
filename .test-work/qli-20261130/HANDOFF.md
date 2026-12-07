# HANDOFF: query-language injection (qli-20261130)

Branch `strix-qli` (worktree `.claude/worktrees/strix-qli`). Base: `b58dcc6`.

## What changed, file by file
- `harness/validators/query_injection_validator.py` (new, ~490 lines) holds the leg `query_injection`.
  - **Candidates.** GET/HEAD query parameters; on a POST, the query and the captured body's fields.
    Expression-by-design inputs (`$filter`, `$search`, ...) and pagination/order inputs (`page`,
    `limit`, `sort`, ...) are never targets. A guessed body names no inputs.
  - **Inputs.** It uses `injection_targets.param_targets`, `select_targets`, `mutate` and
    `tested_inputs`, so a named or per-parameter case comes first.
  - **Baselines.** `V` is sent twice and must give the same ordered identity list, non-empty.
    `V` maps to a record property (leaf name, then equals, then contains). A random no-match
    value of the same shape gives `S_0`; if `S_0` broadens, the input does not filter and is
    unavailable. Each failure is `inconclusive` (`not_run`) with the reason.
  - **Matrix and oracle.** As in the brief: true broadens; the paired false is empty or a subset
    of `S_V` and differs from `S_T`; the true cell repeats exactly; the syntax-inert twin
    (delimiters replaced by `x`) must not broaden.
  - **Other verdicts.**
    - A twin that broadens is refuted (`control_held`).
    - A parser error or error-shape change with no differential is "Lead, not confirmed" with
      `manual_verification`.
    - A clean negative leaves the outcome unset.
    - Cap or gate cut-offs are `inconclusive` or partial coverage.
  - **Proof (`raw_output`).** Each cell's kind, family, style, value, status, count, ids and
    parser-error flag; `sends_per_input`; `family`; `class`; `cwe`; `other_owner_records`
    ({count, ids}, present only when an ownership ledger is set). For `other_owner_records`,
    a broadened record's `<path>/<id>` is looked up in `authz.owners`, and the sender's own
    principal is excluded.
  - **Class gate.** `claims_class` returns False. Each confirmation names its class in
    `mechanism_classes`, so a generic finding confirmed by the LDAP family splits off as
    `ldap_injection`.
- `harness/validators/query_injection_grammar.py` (new): the families, pairs, twin, evidence
  ordering, parser-error regex, record and identity extraction, property mapping and no-match
  value.
- `validators/registry.py`:
  - import, construction from `validators.query_injection` (`enabled`, `timeout`,
    `max_sends_per_input`, `max_inputs`);
  - added to `POLLING_EXCLUDED_VALIDATORS` and to `set_ownership`;
  - `capability_for_check`: PUT/PATCH/DELETE unsupported, no scalar input
    `missing_parameter`, POST without mutating replay `policy_denied`; mechanism
    `query_injection.balanced_matrix`.
- `validators/injection_targets.py`: `PER_PARAMETER_LOCATIONS["query_injection"]` (query,
  body_form, body_json).
- `config.yaml`: `validators.query_injection` (enabled **false**, timeout 10,
  max_sends_per_input 24, max_inputs 3).
- `categories.py`: canonical `ldap_injection`, `xpath_injection`, `query_language_injection`,
  plus synonyms.
- `cwe_ids.py`: CWE-90, CWE-643, CWE-943.
- `confirmation_gate.py`: confirmable and provisional markers.
- `report_generator.py`: remediation hints.
- `issues.py`: the root-cause mechanism.
- `coverage_model_catalog.py`: rows WSTG-INJT-06 (ldap_injection), WSTG-INJT-09
  (xpath_injection) and AV-QLI-01 (query_language_injection), all Phase.PARAMETER,
  `_accepts_input`, confirmation `query_injection`, with CWE ExternalRefs.
- `coverage_tracker_tables.py`: `_LEG_CONFIRMATIONS`.
- `coverage_tracker_drive.py`: the shared lane (GET/HEAD reads only).
- `execution_planes.py`: Python-only `query_language_injection`.
- `orchestrator_chain_coverage.py`: wired into the drive's validator map.
- Tests updated:
  - pinned counts: `test_wstg_catalog_ids` 70 → 73, plus ADDED_ROWS and INTERNAL_ROWS;
    `test_execution_planes` 29 → 30 Python-only;
  - lists: `test_safety_gate` (gate-routed exception), `test_chaining` (no chain rule),
    `test_param_dispatch_caller` and `test_spa_route_xss` (leg disabled in their configs).
- `harness/test_query_injection.py` (new, 19 tests): fixtures and caller-level tests.
- `docs/CONTROL_OUTCOME_INVENTORY.md`: a held-control row and an "oracle" section.

## Measured sends per input (from the fixture tests)
| Case | Sends |
|---|---|
| no JSON collection for V | 1 |
| unstable baselines | 2 |
| JSONPath confirmed, first style (3 baselines + true + false + repeat + twin) | 7 |
| XPath or LDAP confirmed | 7 |
| LDAP row negative (one paren pair) | 5 |
| XPath row negative (two styles) | 7 |
| generic row negative or LEAD (JSONPath 4, OData 2, Lucene 2, Cypher 4, plus 3) | 15 |
| generic row worst confirm (Cypher's second style) | 17 |
| generic row with LDAP and XPath evidence, negative | 21 |
| generic row with LDAP and XPath evidence, worst confirm | 23 |

Proposed defaults:
- `max_sends_per_input: 24`: the largest path fits, so a full matrix is never cut short.
- `max_inputs: 3`.
- `enabled: false` in config.yaml for now, as for jndi_injection. Per endpoint, all three
  rows together cost up to 27 sends per mapped input (15 + 7 + 5) across 3 inputs, though most
  inputs stop after 1 or 2 sends. I propose `enabled: true` (still behind `active_enabled`)
  after one live Juice Shop trial measures the real per-run cost.

## Deviations
- **Generic families.** A finding of the generic class (AV-QLI-01) tries JSONPath, OData,
  Lucene and Cypher. It tries LDAP and XPath only when evidence names them (a parser name in a
  response). The INJT-06 and INJT-09 rows run only their own family. This keeps each catalog
  row's verdict about its own class.
- **Ordering evidence.** It comes from a `$filter` parameter and parser names in the captured
  response or the baseline. "A family named in client code" is not read: the leg has no
  client-code source.
- **POST rule.** A POST search body is treated as mutating by the gate's method rule
  (safety_gate: POST is MUTATING). It needs `allow_mutating_replay` and is charged to the
  per-finding mutating ceiling, which needs at least 5 sends. A POST is never "shown to be a
  read": docs/WRITE_CHECKS.md defines no such rule.
- **Grammar assumptions.**
  - The LDAP true cell starts with `*`: inside an `(&...)` template, no balanced value that
    keeps `(p=V)` can broaden.
  - Cypher assumes the node variable `n`.
  - Lucene uses a `[* TO *]` presence clause as its field test.
- **Response format.** Only JSON collection responses are read. XML and HTML results are
  unavailable.
- **AV-QLI-01 references.** No WSTG ExternalRef: WSTG has no close sub-test for these grammars.
  It carries a CWE-943 ref instead.
- **Docs location.** The docs section is in CONTROL_OUTCOME_INVENTORY.md; no page covered
  injection oracles.
- **Caller independence.** The rows are not marked caller-independent, because tenant-scoped
  search results depend on the caller.

## Tests run
See the commit message and the summary below (one unittest process per module, Python
`/home/user/.venv-agb/bin/python`). `harness.suite full` was not run (brief). No live run.

All passed (exit 0). Run at the final tree unless noted.
- `python -m harness.suite smoke`: exit 0.
- `harness.test_query_injection` (19 tests), `test_orchestrator_precondition` (74),
  `test_wstg_catalog_ids` (21), `test_execution_planes` (26), `test_safety_gate` (70),
  `test_chaining` (27), `test_orchestrator_split_guard` (16).
- Modules that import the changed files: `test_categories` (6), `test_confirmation_gate` (29),
  `test_coverage_drive_pool` (32), `test_coverage_model` (50), `test_coverage_tracker` (42),
  `test_cwe_ids` (18), `test_execution_registry` (62), `test_issues` (44), `test_report_generator`
  (42), `test_root_causes` (19), `test_coverage` (14), `test_finding_dedup` (26),
  `test_exposure_leads` (21), `test_attempt_facts` (14), `test_dom_xss_query_source` (18),
  `test_sqlmap_path_input` (6), `test_param_dispatch_caller` (29), `test_spa_route_xss` (28),
  `test_prototype_pollution` (17), `test_jndi_injection_oob` (23), `test_nosql_own_request` (6),
  `test_nosql_json_write_leg` (16), `test_oracle_gaps_nosql` (11), `test_r11_8b_session_legs` (22).
- The first `test_orchestrator_split_guard` run failed: `issues.py` grew 1 line past its ARC-9
  ceiling of 1226. Fixed by packing the dict entries (net 0 lines), then re-run green with
  `test_issues` and `test_root_causes`.
- The first batch run timed out in the background after `test_param_dispatch_caller`. The rest
  were re-run.
- Not every module that transitively imports `categories.py` or `registry.py` was run (that is
  most of the suite). `harness.suite full` was not run.

## Owner questions
1. Default `enabled`: keep false until a live trial, or turn it on behind `active_enabled` now?
2. Should a generic finding always try LDAP and XPath, even without evidence? That would cost 6
   more sends per input, and those confirmations would be split off under their own classes.
3. Should a clean negative over the full matrix count as `control_held`? It is not counted now,
   because it is no proof of safety.
4. Should the rows be caller-independent, as NoSQL's INJT-05.6 is?
