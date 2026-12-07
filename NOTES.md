# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-07: implementation guide for the validation improvements
Branch `claude/happy-maxwell-qy5idp`, base `c1d0db3`. Docs only; no code changed.

Done:
- `docs/VALIDATION_IMPROVEMENT_GUIDE.md`: step-by-step tasks VG-0 to VG-4 for a less capable
  agent, with files, test code, stop points, owner-only items and a HANDOFF template.
  Indexed in `docs/README.md`.
- Trials run in this checkout, then reverted: VG-1's two caller tests fail before the change
  and pass after it; VG-3's test passes as written (3 tests, about 10 s); VG-2's test fails
  as the guide says before the declarations exist.

Exact next step (implementing agent): VG-0, then VG-1, one task per session, starting from
`grep -n "^## VG-" docs/VALIDATION_IMPROVEMENT_GUIDE.md`.

Still open for the owner (carried over from 2026-11-26):
1. Check main's CI on #36's merge commit (full suite and `dependency-audit-blocking`).
2. The owner decisions #33, #34 and #35 list (CURRENT_STATE.md open work 0 and 1).
3. Before 2027-01-31: drop or renew the tornado entries in `.github/pip-audit-allowlist.toml`.
4. The guide's "Owner decisions" list (none of it is to be built without you).

Not verified this session: the full suite (no code changed); VG-4 was specified, not trialled.

Edit the backlog through `docs/IMPROVEMENT_BACKLOG_ARCHIVE.md`, then `python tools/backlog_index.py --write`.
