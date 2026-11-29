# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-11-29: ARTEX and deep-eye borrow batches on `ccr-66c758a5-7lmduz` (no PR yet)
Base: main `c1d0db3` (#36). Plans: `.test-work/artex-borrow-20261126/PLAN.md`,
`artex-borrow-2-20261128/PLAN.md`, `deep-eye-borrow-20261129/PLAN.md`; one HANDOFF.md per batch.

Merged (all off by default unless noted):
- Pass 1: coverage drive worker pool (`engagement.coverage_drive_workers`, 1); click exploration
  (`driver_capture.click_explore`); harness refusals framed as policy (on); evidence re-hashed on
  every read (on). Ported onto ARC-9 in `integrate-main-20261128/`.
- Pass 2: host backoff, retries, per-origin cap, assessment User-Agent (`transport.*`); iterative
  prompt fence (on); JS bundle API harvesting (`driver_capture.api_harvest`); model-call recorder
  (`ollama.record`).
- Owner follow-ups 2026-11-29: neutral label; step-line fence and context fit (on); harvest rejects
  seed SurfaceDiscovery; test_idle_review timing race fixed (`074547b`).

In progress when this was written (worktrees `.claude/worktrees/de-*`, branches `de-*` at `0ab5ef6`):
SAML signature acceptance, JNDI OOB, server-side prototype pollution, then CWE ids. Each writes
`.test-work/<batch>-20261129/HANDOFF.md`; review, merge `--no-ff`, run full, push.

Verification: full exit 0 at `edba300` (harness 7787 / 8 skips, native 38, evaluation 452 / 18,
integrity 60) and at `6eb849b` (harness 7755), local Python 3.13 venv `/home/user/.venv-agb`.
CI (Windows 3.14 full suite, Java, audit): runs 350-356 green through `edba300`.

Next:
1. Finish, review and merge the four deep-eye batches; full suite; check CI; update this file.
2. Owner: open PR from this branch to main? Questions per batch HANDOFF; question 6 (recordings under
   the engagement directory) is unanswered.
3. Live Juice Shop run (owner's machine, :3002): workers 4 vs 1, click_explore, api_harvest on.

Not verified: any live run, real model, Java build on this branch locally (CI builds it).
