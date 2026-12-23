# Batch: CVSS 3.1 from proof facts, SARIF security-severity, severity calibration (cvss-calibration-20261130)

Worktree `.claude/worktrees/strix-cvss`, branch `strix-cvss`. The base is the commit that adds
`.test-work/strix-borrow-20261130/PLAN.md`. Owner-approved 2026-11-30.

## Problem
- **No CVSS anywhere.** Findings, issue exports, the Markdown report and SARIF carry no CVSS
  vector or score.
- **No SARIF `security-severity`.** SARIF has no `security-severity` (the 0.0-10.0 string GitHub
  code scanning ranks alerts by).
- **Severity is a label, not a rule.** A finding's severity is the label the model or a seed set;
  `severity` is in `models.AGENT_SETTABLE_FIELDS`. A few harness caps apply: `header_noise_gate`,
  `host_dep_dedup.cap_passive_banner_severity` and the exposure class rules. Nothing ties a High
  or Critical rating to what the proof showed.

Strix's approach:
- **A CVSS breakdown per finding.** It requires one for every finding and computes the vector and
  score with the `cvss` package (`strix/tools/reporting/tool.py`).
- **`security-severity` in SARIF.** It fills it from the CVSS score, else from a label map
  (`strix/report/sarif.py`, `_security_severity`).
- **A calibration rubric.** It applies one (`strix/skills/analysis/severity_calibration.md`):
  - what deserves Critical, High, Medium and Low;
  - a "usually not High" list;
  - "downgrade, don't delete";
  - a checklist that must all hold for High or Critical.

  The model fills Strix's metrics in. Here the harness derives them from its own proof facts (c1).
  Read those files in `/home/user/usestrix/strix`; don't copy their text.

## Requirements
1. **`harness/cvss.py`.**
   - The CVSS 3.1 base score per the FIRST specification, including its Roundup function, the
     vector string `CVSS:3.1/AV:_/AC:_/PR:_/UI:_/S:_/C:_/I:_/A:_`, and the qualitative band.
   - No new dependency. You may install the PyPI `cvss` package in a throwaway venv in the
     scratchpad, never in the requirements, and check a few thousand random vectors against it.
     Say in HANDOFF that you did.
   - Committed tests use fixed vectors with known scores, among them:
     - `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 9.8
     - `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` = 10.0
     - `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` = 6.5
     - `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` = 6.1
     - `AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N` = 5.9
     - `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` = 5.3
     - `AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` = 7.2
     - `AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H` = 9.9
     - `AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` = 8.8
     - an all-`N` impact vector = 0.0
2. **Metrics from harness facts only (c1).** Each metric carries a basis: `proof:<fact>`,
   `class default` or `assumed`. A model's severity, summary or confidence never feeds a metric
   (test that).
   - **Class:** from `categories.finding_class`. Classes with no mapping get no vector, with
     `cvss: null` and a reason (the same pattern as `cwe_ids.UNMAPPED`).
   - **AV:** N.
   - **AC:** H for timing or race legs, or where the proof needed a condition the attacker cannot
     set. Otherwise L.
   - **PR:** from the principal the proof used:
     - N for anonymous;
     - L for an ordinary run identity;
     - H for an identity the configuration marks privileged.

     Find how roles and privilege are known (`authz`, run identities, `principals.py`) and say
     which you used.
   - **UI:** R for reflected and DOM XSS, CSRF, open redirect and clickjacking; N otherwise.
     Stored XSS is a decision: say which you chose and why.
   - **S:** C for browser-context XSS, and for SSRF whose proof reached another host. U otherwise.
   - **C, I and A:** class defaults capped by the impact facts the leg recorded. Inventory what
     each confirming leg records before you design this. The idea is Strix's rule that `C:H` means
     proven broad or systemic read, not one record:
     - a cross-identity or IDOR read of one other-owner object is `C:L`;
     - many records, or a sensitive field class, earns `C:H`.
3. **Two vectors per finding.** Confirmed (proof-bound) findings get the proof-derived vector.
   Candidates get an "if confirmed" vector from class defaults only, labelled as such.
4. **Severity calibration (`harness/severity_calibration.py`).** This is Strix's rubric made
   deterministic, for confirmed findings, at report and export time.
   - **Calibrated label:** the CVSS band of the proof-derived vector.
   - **Rubric caps:** encode its "usually not High" list as class caps, among them:
     - an open redirect with no token leak;
     - missing headers or cookie flags;
     - self-XSS;
     - enumeration only;
     - a session weakness that needs a victim's secret.
   - **High or Critical:** needs a held control (already true for confirmed findings) plus an
     impact fact. Without one, drop a level and record the reason.
   - **Downgrade, don't delete:** never drop a finding, and keep the original label.

   Store the result in a new harness-owned field, e.g. `calibration: {from, to, reasons,
   vector, score}`. Don't reuse `original_severity`, which belongs to `header_noise_gate` and
   feeds `impact_severity`. Add the new field to `AGENT_AUTHORITY_FIELDS`. Candidates are not
   calibrated; the report already shows their label as "Severity if confirmed".
5. **Scope.**
   - Calibration and CVSS affect only:
     - the Markdown report;
     - issue exports;
     - the SARIF export;
     - the job result.
   - **Unchanged:** the in-run severity that `risk_allocator`, `task_graph`, `plan_dispatch`,
     `resource_governor` and `leads` read. Budgets and ordering must not change; prove that with
     a test.
6. **Config (`reporting.*`).**
   - **`cvss: true` (metadata only).**
     - The vector, score and per-metric basis appear in issue exports, the Markdown report and
       the SARIF result properties.
     - SARIF rules and results get `security-severity` from the score of the proof vector when
       confirmed, else from a label map.
   - **`severity_calibration: false`.** When on:
     - the report and exports show the calibrated label with its reason (e.g. "High → Medium:
       one other-owner record read");
     - the SARIF `level` follows the calibrated label.

     When off, still show the CVSS band beside the label, so an owner can judge before turning it
     on.
   - SARIF import (`sarif_adapter.py`) must keep round-tripping; `originalSeverity` stays as it is.
7. **Coverage.** Cover every class that `categories.py` and `cwe_ids.CWE_BY_CLASS` name, plus the
   classes other batches are adding now: `query_language_injection`, `ldap_injection`,
   `xpath_injection` and `account_identity_confusion`.
8. **Docs.** Add `docs/SEVERITY.md`:
   - the per-class metric table;
   - the rubric caps;
   - what "basis" means;
   - what is and is not calibrated.

   Link it from `docs/README.md`.

## Tests
Caller-level where possible, each with a negative control:
- The fixed vectors above.
- Per-class derivation: an anonymous versus an identity-bound proof changes PR; a model severity
  of "critical" changes nothing.
- A confirmed one-record IDOR read calibrates down from High with its reason.
- A confirmed injection with recorded data access keeps High.
- An open redirect is capped.
- A candidate is not calibrated.
- The in-run severity and allocator inputs are unchanged with calibration on.
- SARIF:
  - `security-severity` is present on rules and results;
  - the export imports back unchanged;
  - with `reporting.cvss: false` there are no CVSS fields at all.
- The Markdown report shows the vector and the calibrated line when on, and the band only when off.

## Environment and rules
- Use Python `/home/user/.venv-agb/bin/python` and `export PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`.
- **Tests to run:**
  - `python -m harness.suite smoke`
  - `python -m unittest harness.test_orchestrator_precondition`
  - every test module that imports a file you changed, one unittest process per module (reports,
    issues, SARIF, the evaluation scorer)
  - `harness.test_orchestrator_split_guard`
  - the new tests

  Do NOT run `harness.suite full`.
- **ARC-9:** no module may grow past 1,200 lines, and `report_generator.py` and `issues.py` may be
  near that limit. Put new code in new modules.
- **Rules:**
  - Never read `*ANSWER_KEY*` files or a blind target's app.py.
  - Keep `config.yaml` defaults safe, and never commit `config.local.yaml`.
  - Never `git add -A` or `git add .`.
  - Don't edit CURRENT_STATE.md, NOTES.md or CHANGELOG.md.
  - Don't push, don't switch branches, and don't delete regression tests.
- **Commits:** commit on `strix-cvss` in the worktree. End each message with:
  ```
  Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
  Claude-Session: https://claude.ai/code/session_01NFkTvzueQrQtBk8de6at2n
  ```
- **HANDOFF:** write `HANDOFF.md` beside this file, covering:
  - what changed, file by file;
  - the class-to-metric table;
  - how many confirmed classes a typical report would recalibrate (use the evaluation
    fixtures' findings if there are some);
  - deviations from this brief;
  - the exact tests you ran, with their results;
  - questions for the owner.
