# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-23: reconciliation merge done; autonomous unsafe agent unfinished
Owner's ask: merge every branch's latest state into reconciliation, and make unsafe mode equal to the
autonomous modes of Strix, ARTEX and OpenHack. Base everything on code, not docs.

Branches (all pushed; no PR opened):
- `reconciliation-integration` = `claude/wonderful-gauss-a591kn` = `f707d727`: the merge.
- `claude/unsafe-mode-unfinished`: the merge + the unsafe agent + this handover. Do not merge it yet.
Left out: `main-checkout-snapshot-20261101` (1,267 lines found nowhere else), WorkingSunday, vibe/*,
feat/scoreboard-scorer.

State of the merge: 613 modules run one by one, 601 ok. Four real failures:
- `test_server_routes_ui`: fixed on the unsafe branch only (marker-check stub in setUp).
- `test_orchestrator_split_guard`: issues, role_crawl, auth_sequence_validator, business_flow_validator and
  exposure_leads are too long. `test_function_size_ratchet` and `test_function_complexity_ratchet`:
  server_routes_ui.build_router. Split them, or the owner raises the ceilings.
Not from the merge: 5 modules also fail on plain refactor/integration in the cloud container
(cancelled_instrumentation, destination_cancel_guards, tool_broker, tool_process_lifecycle, tool_run_tag);
3 run only under pytest (execution_protocol, hardening, plugin_system).

State of the unsafe agent: existing unsafe-mode tests and mypy pass. Code in `harness/unsafe_agent/`: agents,
notebook, memory, identities, toolbox, tools_traffic, tools_recon, tools_attack. Open:
- Tests for each new tool, each with a case that must be refused (off target, over budget, denied write).
- The web UI does not offer `auto` or a start without a capture (server_routes_ui.py, ui/unsafe_agent.js).
- README and USER_MANUAL still describe the old agent. The shell tools are unchanged.

Run on the unsafe branch: smoke 282 OK, precondition 74 OK, ruff, mypy, import rules, error policy.
Not run: full and evaluation suites; a real model or target; the Docker image and egress proof (no Docker
daemon there); `gradle shadowJar`.

Owner decisions: module ceilings; the snapshot branch; #40's one-way database migration (older builds cannot
read a migrated database); the relaxed denied-user rule in test_principal_matrix_readers; `reconciliation-backlog`
(no shared history with main). Earlier R13 decisions: `git show f707d727:NOTES.md`.

Exact next step: owner runs docs/UNSAFE_MODE_GUIDE.md parts 1 to 4; an agent settles the three size checks on
the merge, then writes the unsafe agent's tests, then runs `python -m harness.suite full`.
