# HANDOFF O6: scoring facts and query-injection rows (owner questions 36, 38, 42)

The work is on branch `owner-o6-main` in worktree `.claude/worktrees/owner-o6-main`, based on `origin/main` at
`97d45ad`. The first attempt stopped at a usage limit. It is kept as WIP commit `2914dbb` on `owner-o6`, whose
base is `374e8e2`. I ported it to the new base by hand: main had split the store and added store migrations,
moved the sqlmap probes to `sqlmap_probes.py` and added the `inband_injection` leg.

## 1. Structured impact facts (q42)

**The field.** `ValidationResult` has a new trailing field, `impact_facts: dict | None = None`
(`harness/validators/base.py`). Its keys are all optional:
- `records` (int);
- `field_classes` (list of str);
- `token_leak`, `data_read`, `boolean_differential`, `code_execution` (bool).

**How the facts reach calibration:**
1. `proof_artifact_kwargs` passes the field on to `ProofRecord.from_validation_result`.
2. `ProofRecord.impact_facts` holds it (`harness/evidence.py`). The field is excluded from the hash and from equality.
3. `ProofRecord.assessment()` writes it into the proof's existing `proof_assessment` JSON object. This needed no
   new table and no store migration, so the schema stays at version 4. `from_dict` reads it back through
   `evidence.impact_facts_of`.
4. `store_findings._host_finding_rows` joins `proof_assessment`. The findings row then carries
   `proof_impact_facts`, but only when the leg recorded facts. `store._impact_facts` is re-exported from the facade.
5. `ReportFinding.proof_impact_facts` carries the facts into the Markdown report (`report_generator.py`).

**What calibration reads.** `cvss_profiles.proof_facts` reads the structured facts first:
- `STRUCTURED_FACTS` lists the 10 facts that the structured keys decide;
- `structured_facts()` maps each key to its FACTS name, using the leg or class name;
- when a row carries a dict, those 10 facts come from the dict alone. Every other fact (labels, crossings, caps)
  still comes from the wording;
- when there is no dict, or the value is not a dict, today's wording decides.

**Legs that set the field:**
- `command_injection`: both confirmations;
- `deserialization_oob`;
- `ssti`: in-band and stored;
- `path_traversal` and in-band `xxe`;
- sqlmap: the boolean probe and the UNION probe in `sqlmap_probes.py`. A reproduced sqlmap point copies the
  facts of its reproduction (`sqlmap.py`);
- `query_injection`: records come from the ownership declaration. This goes through the helper `_owner_impact`,
  so `_decide` stays within the complexity ratchet;
- the `api_security` exposure oracle and the `authz_reads` expansion check (`field_classes: ["credential"]`);
- `inband_injection`: a SQL boolean differential only, through `_impact_facts`. Here too `validate` stays within
  the size ratchet.

**Tests.** The new module `harness/test_impact_facts.py` has 12 tests:
- a table over every existing wording fixture of these legs. It checks that wording facts equal structured
  facts and that the calibrated output is the same, as `anonymous` and as `alice`;
- structured facts override the wording;
- with no dict, or a value that is not a dict, the wording decides (negative control);
- record counts below 10, booleans and strings raise nothing;
- the round trip of the leg result through the ProofRecord, the store, the findings row and calibration.

These tests elsewhere also cover it:
- `harness/test_query_injection.py`: the leg run through the orchestrator to the stored row. Without a
  declaration, no facts.
- `harness/test_inband_injection.py`: a boolean proof records the fact; a syntax-error proof and an LDAP
  differential record none.

**Calibrated output is unchanged for every existing fixture, with these exceptions:**
- item 2;
- two places that had no wording fact before: a reproduced sqlmap point (its summary matched no FACTS phrase)
  and an in-band SQL boolean differential. Both now carry the fact they proved.

## 2. Boolean-blind SQL injection stays High (q38)

`cvss_profiles.FACTS["sql_boolean_differential"]` is now `c="H", i="L", impact=True`, labelled "blind
extraction is possible". The proof vectors are:
- AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N = 7.1, High;
- with PR:N, 8.2, High.

Tests:
- `test_severity_calibration.test_injection_with_recorded_data_access_keeps_high`: High now, where it was
  Medium. This is the one existing assertion I changed, as the brief asks. The negative control is a
  confirmation with no fact, which stays Medium.
- In `test_impact_facts`:
  - the leg's own probe, its false predicate the held control, run through the store and the job summary, gives
    High;
  - without the differential fact (an error-based reproduction), the result is Medium;
  - a reproduced sqlmap boolean-blind point carries the fact;
  - an unreproduced point stays tool-reported, with no facts;
  - an in-band SQL differential is High with its fact and Medium without it.

`docs/SEVERITY.md`: the fact row is updated, and a new section lists the structured keys and the legs that set them.

## 3. Query-injection rows are caller-independent (q36)

`WSTG-INJT-06` and `WSTG-INJT-09` (leg `query_injection`) are added to `_CALLER_INDEPENDENT_CHECKS` in
`coverage_model_catalog.py`. Main's in-band rows (`AV-INJT-LDAP-01`, `AV-INJT-XPATH-01`, `AV-INJT-SQL-01`) were
already in that set.

`AV-QLI-01`, the generic families, stays identity-bound, because the answer named LDAP and XPath only. See owner
question 1.

The leg is still off by default, and LDAP and XPath are still tried only with evidence. `config.yaml` is unchanged.

Tests in `harness/test_query_injection.py`:
- the catalog flag for both rows and NoSQL's;
- a credit test through `test_r11_10_identity_credit._drive`. An identity with no capture gets
  `covered_by_identity` for INJT-06 and INJT-09, with nothing sent as it;
- the negative control: `AV-QLI-01` stays `missing_principal`.

## Shared files and deviations

**Shared files edited:**
- `evidence.py`, `store.py`, `store_findings.py`, `report_generator.py`;
- `api_security_validator.py`, `authz_reads_validator.py`, `inband_injection_validator.py`, `sqlmap_probes.py`;
- two test modules: `test_inband_injection.py` (one new test) and `test_query_injection.py`.

**Deviation 1: no new table.** The WIP commit added a `proof_impact_facts` table. On main that would need store
migration 5. I used the existing `proof_assessment` object instead.

**Deviation 2: in-band SQL counts as "the leg's own boolean probe".** I extended q38 to the in-band leg, because
its SQL differential is also two held true/false pairs.

**Pins.** No catalog row was added. `test_wstg_catalog_ids` and `test_execution_planes` pass unchanged; on main,
`test_execution_planes` is gone (the module does not exist). `harness/config.yaml` is untouched.

**Environment.** `/home/user/.venv-agb` lacked `dnspython`, which main needs. I installed `harness/requirements.lock`
into it, plus `requirements-lint.txt` for ruff and mypy.

## Tests run

All from the worktree root, with `/home/user/.venv-agb/bin/python` and
`PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`, in the foreground.

**Smoke:** `python -m harness.suite smoke` gave 291 tests OK.

**Every module:** all 617 `harness/test_*.py` modules ran, one `python -m unittest harness.<module>` process each,
4 at a time.
- **Passed:** every module except those below.
- **Failed and fixed, then re-run OK:**
  - `test_function_complexity_ratchet`: `query_injection._decide` had grown, so its new lines moved to a helper;
  - `test_history_refs`: a docstring named the batch, so I reworded it.
- **No unittest tests** (exit 5, pytest-native): `test_execution_protocol`, `test_hardening` and
  `test_plugin_system`. `python -m pytest` ran them: 38 passed.
- **Failed, known in the cloud container** (one test each, as main's NOTES.md says): `test_cancelled_instrumentation`,
  `test_destination_cancel_guards`, `test_tool_broker`, `test_tool_run_tag`.
- **Failed before my change too:** `test_tool_process_lifecycle`
  (`test_container_tool_job_removes_the_exact_container_first`). It fails the same way with my changes stashed.

**Static checks:** ruff passes; mypy reports no issues; `tools/import_rules.py` reports 0 violations;
`tools/error_policy.py` reports 0; `tools/history_refs.py` reports 0.

**Not run:** `harness.suite full`.

## Owner questions

1. Should the generic `AV-QLI-01` row (JSONPath, OData, Lucene, Cypher) also be caller-independent, as INJT-06
   and -09 now are?
2. Should an LDAP or XPath boolean differential be a structured impact fact too? Today only SQL's counts, and
   the LDAP and XPath classes keep their base triad.
