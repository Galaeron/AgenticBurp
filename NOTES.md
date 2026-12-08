# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-08: owner's validation decisions recorded; guide tasks VG-5 to VG-9 added
Branch `claude/happy-maxwell-qy5idp`, base `c1d0db3`. Docs only; no code changed.

Done:
- `docs/VALIDATION_IMPROVEMENT_GUIDE.md`: the owner's 12 decisions of 2026-12-08 (section
  "Owner decisions (2026-12-08)") and five new tasks: VG-5 SPA block-page label, VG-6
  subdomain_takeover without a raw-client fallback, VG-7 callback-only SSRF/XXE capped at medium,
  VG-8 oracle for read-only checks, VG-9 one resend after a park for opted-in read-only checks.
- Trials in this checkout, then reverted: VG-1, VG-5, VG-6, VG-7 and VG-8 tests fail before their
  change and pass after it; VG-3's test passes as written. VG-4 and VG-9 are specified only.
- CURRENT_STATE.md points at the decisions; its WG-5 line now says local mail catcher.

Exact next step (implementing agent): VG-0, then the task table in order, one task per session,
starting from `grep -n "^## VG-" docs/VALIDATION_IMPROVEMENT_GUIDE.md`.

Open for the owner:
1. Decision #6 (general attack-versus-control check): explained in chat 2026-12-08, not decided.
2. #5 (group by root cause before proof) and #8 (split sqlmap's flag) need a design session or a
   stronger agent; the guide says why.
3. Check main's CI on #36's merge commit (full suite and `dependency-audit-blocking`).
4. The owner decisions #33, #34 and #35 list (CURRENT_STATE.md open work 0 and 1).
5. Before 2027-01-31: drop or renew the tornado entries in `.github/pip-audit-allowlist.toml`.

Not verified this session: the full suite (no code changed).

Edit the backlog through `docs/IMPROVEMENT_BACKLOG_ARCHIVE.md`, then `python tools/backlog_index.py --write`.
