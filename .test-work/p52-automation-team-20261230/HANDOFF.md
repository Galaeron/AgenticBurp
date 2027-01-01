# P52 and P53: handoff

Branch `claude/r11b-automation-team`: P53 part 1 (`f3bafe7`), P52 (`f6a510c`), P53 part 2 (`4c4fba6`), the repairs
after the reviews (`5dfda9c` and the last code commit). Manual: [docs/TEAM.md](../../docs/TEAM.md). Everything is behind `team.enabled` (off).

## Files

- Who asks: `team_access.py` (the account bound to a request, `hidden(host)`), `team_db.py` (the private file),
  `team_accounts.py` (command), `store_team.py` (whose host an id leads to).
- The guard: `server_team.py`; the least role of every route: `server_team_table.py`; process-wide views: `server_team_views.py`.
- Programs: `team_profiles.py` (saved runs, command), `server_routes_automation.py`, `harness_client.py`, `mcp_server.py`,
  `change_check.py`, `run_focus.py` (a run for a few routes), `docs/examples/change-check.yml`.
- Shared work: `team_work.py`, `team_audit.py`, `server_routes_team.py`, `ui/team.js`.
- Small changes: `server_app.py` (one call into the guard, the token checks, the job list), the reads in `store_*.py` and
  `job_status.py`, the routes that name a target in their body, `security.py` (an account's token by its form, the server's access log).

## Requests and writes

With the switch off a run sends what it sent before: `run_focus` is None for every start but one by a saved run with route
names. P52 adds no check and no new kind of request; a focused run asks the affected GET routes in discovery under discovery's rules.
Nothing contacts an outside service.

## Decisions taken here, for the verifier and the owner

1. A host belongs to one client. The operator assigns it, or a run with `engagement.client` claims a host nothing is stored for.
2. Owner only: direct probes, the per-run operating profile, knowledge notes, named identities, settings, models, cache,
   effort, deletion, saved declarations, the unsafe agent, the run manifest.
3. A tester's run: no unsafe mode, no own `protected_paths` or `owners`, no limit above the default, no capture, login or steering
   address of another client's host (404). Every run and analysis, the owner's and a saved one too, gets the scope entries of its
   target's client only (`server_team.work_on`): the run context and the orchestrator read the same narrowed list. The owner's direct
   probes keep the whole scope.
4. The audit log is a file of its own that keeps every archive; the general one deletes old ones.
5. `change_check`: a proof anywhere in the run is code 1; a change without a known route is code 2.
6. The focus limits the worklist. Discovery, the coverage drive and the other stages follow the saved run's limits.
7. The reports do not show judgements.
8. With `team.enabled`, work for a client reads and writes that client's knowledge notes, never the shared ones.

## For the merge with the report formats

`test_team_route_table` fails for each new route with the line to add to `ROUTES`; `test_server_create_app` pins the route list too.
A report over more than one host asks `team_access.hidden` for each.

## Changelog lines

- Accounts for a team (`team.enabled`, off): readers and testers with their own token, for the clients they were given; one table holds the
  least role of every route, and a route without an entry is refused.
- An MCP server on standard input and output, saved runs, and `harness.change_check`, which tests the routes a code change touches.
- Shared work on issues with a version, a Team tab, and a hash-chained audit log of every change and refused try.

## Tests

`python -m harness.suite full` once, on `29241a6` (Linux, Python 3.14.6, 43 minutes): **exit code 1**. Unit part: 839 modules, 12,856
tests, 10 skipped, 4 modules failed. The pytest-native and evaluation parts passed.

| Failed module | Cause | Now |
|---|---|---|
| `test_engagement_stage_contracts` | this batch: `_add_engagement_store_routes` was 81 lines, 80 are allowed | repaired, passes |
| `test_source_fix` | this batch: only the source map's command may import `source_fix`; `change_check` did too | repaired (it asks `source_map.__main__.changed`), passes |
| `test_execution_proof_table` | fails the same way on the base commit `5926953` | not touched |
| `test_prompt_files` | fails the same way on the base commit `5926953` | not touched |

The two repairs came after the suite; it was not run again. After them these ran in their own process with exit 0: both repaired modules,
`test_source_map`, `test_change_check`, `test_change_check_run`, `test_team_work`, `test_store_facade`, `test_server_create_app`,
`test_orchestrator_precondition` and the nine modules named for every push.

Each touched module in its own process: exit 0 (see the messages of the session). The guards were taken out one by one (15 places: host check, role,
missing route, reads in the store and the job store, versions, token state, program's routes, "not tested", the log's plain text, the mark of
the data): a test failed each time.

## Not tested

Windows (file rights, the log's lock); Burp with an account (its code was read, the jar not built); a real assistant as MCP client; the example
workflow on a runner; a tunnel or proxy; code 0 of `change_check` with the real investigation (1 and 2 are).

## Questions for the owner

- Should a proof on a route the change does not touch end the check with 1, as now?
