# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-11-30: ARTEX, deep-eye and Strix borrow batches on `ccr-66c758a5-7lmduz` (PR #37)
Base: main `c1d0db3` (#36). Plans: `.test-work/artex-borrow-20261126/PLAN.md`,
`artex-borrow-2-20261128/PLAN.md`, `deep-eye-borrow-20261129/PLAN.md`,
`strix-borrow-20261130/PLAN.md`; one HANDOFF.md per batch.

Merged (all off by default unless noted):
- Pass 1: coverage drive worker pool (`engagement.coverage_drive_workers`, 1); click exploration
  (`driver_capture.click_explore`); harness refusals framed as policy (on); evidence re-hashed on
  every read (on). Ported onto ARC-9 in `integrate-main-20261128/`.
- Pass 2: host backoff, retries, per-origin cap, assessment User-Agent (`transport.*`); iterative
  prompt fence (on); JS bundle API harvesting (`driver_capture.api_harvest`); model-call recorder
  (`ollama.record`). Owner follow-ups: neutral label; step-line fence and context fit (on);
  harvest rejects seed SurfaceDiscovery.
- deep-eye: SAML signature acceptance (ATHN-12, CWE-347); prototype pollution (INJT-22, CWE-1321);
  JNDI DNS-only lookup (INJT-11, CWE-917; `validators.jndi_injection.enabled: false` by default,
  set in the merge for drive cost); CWE ids in issue exports, Markdown and SARIF (on). SAML and
  prototype pollution also need `allow_mutating_replay` and a per-check ceiling.
- Test fixes: test_idle_review timing race (`074547b`); test_report_generator's leaked store path (`7eebc4e`).
- Follow-ups 2026-11-30: JNDI ldap mode; constructor.prototype probe (ceiling >= 5); recordings under
  the engagement directory; export format v2; anonymous sends keep no cookies (`f245b99`, on).
- Strix: query-language injection (INJT-06/09, AV-QLI-01; `validators.query_injection`, off);
  identity drift (IDNT-02; `validators.identity_drift`, off, writes behind the gates); CVSS 3.1
  and SARIF security-severity (`reporting.cvss`, on); calibration (`reporting.severity_calibration`, off).

Verification: full exit 0 at `e3fccc1` (harness 7911 / 8 skips, native 38, evaluation 452 / 18,
integrity 60; 57 min), local Python 3.13 venv `/home/user/.venv-agb`; earlier tips `7eebc4e`, `6eb849b`.
CI (Windows 3.14 full suite, Java, audit): green through `83bd1e4` (runs 350-384); later runs:
`gh api repos/Galaeron/AgenticBurp/commits/<sha>/check-runs`.

Next:
1. PR #37 (open, watched): keep CI green; owner review and merge. A drive-pool timing control
   (`test_coverage_drive_pool` overspend case) failed once under 6-way load; watch it on Windows CI.
2. Live Juice Shop run (owner's machine, :3002): workers 4 vs 1, click_explore, api_harvest,
   query_injection on; read the CVSS band beside each label before turning calibration on.
3. Owner questions (HANDOFFs in qli-, cvss-calibration-, identity-drift-20261130): boolean-blind SQLi
   scores Medium; the calibrated label may rise; identity drift's login POSTs need allow_mutating_replay.

Not verified: any live run, real model, Java build locally (CI builds it).
