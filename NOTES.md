# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-12: R13-1 to R13-7 fixes, local branch `claude/r13-fixes-464a1d` (not pushed)
Run r13 (job 979faca0ec90, PR #38 `aea0ec68`, 2026-12-11/12, owned Juice Shop): post-mortem and data
in the main checkout's `.test-work/juice-shop-24h-20261211-r13/` (r11: `-20261117-r11/`). The filing is
`12ffa182` on docs branch `docs/r13-postmortem-20261212` (from main, not pushed). This branch's base is
`base/r13-fixes-20261212` @ `8e5048a9` (PR #38 tip `11fa5779` + the filing; not pushed).
A coordinator ran one medium-effort session per stream, each in its own worktree, and reviewed and
merged each branch. HANDOFF (per item SHAs, tests, what is left, the R13-5 kit fragment):
`.test-work/r13-fixes-20261212/HANDOFF.md` in the main checkout.

Done (CHANGELOG, Unreleased; archive entries closed or Progress recorded):
- R13-1 closed: browser_xss/dom_xss/CSWSH proofs name baseline/attack/control when
  `validators.structured_proof_controls` is on (shipped off: no extra sends, they stay candidates);
  token expiry names the captured exchange and groups per token.
- R13-4 closed: path-only finding URLs resolved against the target origin where findings are collected.
- R13-7 closed: a write_integrity restore is judged on its restored field; other differing fields named.
- R13-3 progress: PRIOR ATTEMPTS block has a 2,400-char budget (`harness/iterative_prompt.py`); no cap changed.
- R13-6 closed: analysis note `.test-work/r13-fixes-20261212/R13-6-analysis.md` (SUPPORTED).
- R13-2 progress: `harness/late_hours.py`; repeat suppression and polling-shape skip on (remove sends);
  `engagement.late_hours.unconfirmed_streak` shipped 0 (off).

Verification on the tip (system Python 3.14): smoke 242 OK; precondition 74 OK; 144 tests of the touched
modules (late_hours, config_schema, r13_structured_proofs, iterative_prompt, write_integrity(_update),
pipeline_gate, split_guard, onboarding_state) OK. No full suite locally: CI runs it once pushed.

Owner decisions:
1. PR #37 vs PR #38 integration order (this branch stacks on #38).
2. The iterative reply cap (`max_output_tokens` 2048 / reasoning effort); R13-3 only bounded the prompt.
3. Push `base/r13-fixes-20261212`, `docs/r13-postmortem-20261212` and this branch; open a PR.
4. R13-5 next-kit fragment (in HANDOFF): business_flow 8, password_change_session 2,
   structured_proof_controls true, late_hours.unconfirmed_streak 20, on a fresh container.
5. Remove container `av-js-24h-r13` and the r12/r13 worktrees.
6. File R13-6's 11 proposals and stream B's possible item: a leg's snapshot taken while another leg is
   mid-write gets restored as the "original".

Exact next step: owner decides 1-3; then the next live 24 h run uses the R13-5 fragment, and its
post-mortem checks R13-2 (late-hours yield) and R13-3 (at most 10 replies lost at the cap).
Edit the backlog through `docs/IMPROVEMENT_BACKLOG_ARCHIVE.md`, then `python tools/backlog_index.py --write`.
