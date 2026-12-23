# Latest session — 2026-12-13..22: architecture refactor (20 review items), orchestrated
Owner, 2026-12-13: "Here are 20 things to fix ... Use sub-sessions with Opus 5.5 medium as
implementor you are the orchestrator. Go through all of them."
- Plan, batch map, rules, full status log: `.test-work/refactor-20261213/PLAN.md`, `COMMON.md`;
  one folder per batch with BATCH.md + HANDOFF.md (+ NEXT.md brief for the next part).
- Integration: local branch `refactor/integration` (from `origin/main` c1d0db35), worktree
  `.claude/worktrees/refactor-integration`, draft PR #40. Web UI: draft PR #41 (`claude/web-ui-runs`,
  base refactor/integration); keep it merged up from integration.
- Items done: 1-6, 8-19 (12 bar owner-pending arms). 20: 3353 -> 1 ref (validators/factory.py;
  ratchet in CI). In progress: 7 (cycle 20/4/17; 3D2 + D2 left), 3 (S9d, S9f, S9g left).
- Owner decided 2026-12-21 (A): the safety proxy reads config.yaml + config.local.yaml like the server; G2-5 does it
  (fail-closed on a bad overlay, logs the effective policy, PROXY_SETUP.md step 4 -> config.local.yaml).
- Gate: scratchpad `gatefull.sh <worktree> <base> <outdir>` (sel.py modules + rest + eval); static 7/7; run-output +0;
  comment-only merges: AST compare (scratchpad astcmp.py <wt> <base> <head>).
## Next (exact)
1. 2026-12-23: stage (tmp-bisect) = integration = f970a5eb, pushed as #40 (gate47 + 7 cross-merge test fixes;
   items 7, 12, 20 done). Web UI 68bbc047 (stage merged, static 8/8, 202 UI/server OK), pushed as #41.
   Remove tmp-bisect at the very end.
2. 2026-12-23 done: stage = integration 9b43d056 pushed as #40 (gate50 green + 19-module temp-store fix + BN-1..7
   backlog items). Web UI bd9a13fd pushed as #41. 20 items done. Bench done: AgenticBurp 20 vs OpenHack 3 solved by
   120 min, precision 74% vs 89% (all 11 false from api_security excessive-data-exposure -> BN-1 first); kit and
   QUALITY-LONG.md in .test-work/bench-openhack-20261223. Follow-up: final_pass tests leave .test-work/final_pass_*.
   Remove .claude/worktrees/tmp-bisect at the very end.
   Decisions:
   .test-work/refactor-20261213/DECISIONS-2026-12-22.md. S2a local_1bbe2613, J2-3C local_1fe0607f refuse archive.
3. Owner to do: live egress proof (tools/egress_proxy_live_proof.py, before U5 is turned on); merge #40/#41 out of
   draft once green; try the web UI and Burp agent screens (new jar + harness together); U7 safe-vs-unsafe eval.
   Still open: smuggling precision; M1 skip note in run_manifest (optional).
   Dead refs: AGENTS.md:27, REVIEW.md. Remove `.claude/worktrees/tmp-bisect` at the end.
## Carried over (2026-12-12): accounting branch + r13 push/PR; PR #37 vs #38; r14 kit not launched (r13 HANDOFF).
