# P46 to P49: handoff

Branch `claude/r9b-agents-and-memory`, one commit a part. Every switch ships off.

## What is there
| Part | Switch | Code |
|---|---|---|
| P46 workers | `concurrency.max_parallel_iterative` (1) | `iterative_workers.py`, `worklist_investigator.py` (`begin`, `finish`) |
| P46 backup models | `model_backups.*` (empty) | `backup_settings.py`, `backup_models.py`, `ollama_client.py` |
| P47 memory | `engagement.client` (empty) | `client_name.py`, `client_memory.py` (command: show, delete) |
| P47 graph, questions | `engagement.knowledge.facts`, `.questions` | `fact_graph.py`, `threat_questions.py`, `run_knowledge.py` |
| P48 steering | `engagement.steering` | `run_steering.py`, `leave_out.py`, `server_routes_steering.py` |
| P48 web search | `web_search.enabled` | `web_search.py`, `iterative_extras.py` |
| P48 planted secrets | `engagement.planted_secrets` | `planted_secrets.py` (command: new, list, remove) |
| P49 scripts | `unsafe_agent.scripts` | `unsafe_agent/tools_script.py` |
| P49 fuzzing | a command | `function_fuzz.py`, `function_fuzz_driver.py` |

Manual: USER_MANUAL.md, from "Several iterative agents, and backup models" to "Scripts an agent writes".

## Requests and writes
- Workers, memory, facts, questions, steering, backup models: no request to the target of their own.
- Web search: one GET a question to the operator's service, 10 a run.
- Planted secret: at most 5 sends a value seen (ordinary request, two or three without a login, the
  repeat). In the unsafe agent only reads are repeated; in the iterative agent a repeated write passes the
  gate and needs `allow_mutating_replay`.
- Script: the sends of one bash command, at most 5 repeated requests, then the planted secret's or the check's.

## Decisions taken here, to be checked
- While a proof runs, no other agent of the sweep sends. An endpoint has one worker at a time.
- A backup further out than the role's own model (this machine, own server, any other or a cloud model) must be
  named. With `max_cost_usd` set, one off this machine needs a stated cost or its own price. All checked at the start.
- The effort budget's last tokens go to one call; without a worker pool its admission is as before.
- Only the iterative agent reads facts; the passive agents run before the graph exists.
- An address keeps known route words only, products come from a fixed list, a role that is no common role word is
  kept as "other", hosts as digests. Segments an API description writes as fixed text are not added to the words.
- The memory file is written as the token file is (owner only, Windows too); its folder is 0700 on POSIX only.
- An address nobody altered proves nothing for the account that reads it, but for an access-control class with
  `--not-for`.
- `leave_out` works on an address, for every method; a send that restores something still goes out.
- A planted value serves the next run on its host. Its proof is filed under the class the operator named,
  as leg `planted_secret`; it is not a validator of the registry and has no row in the catalog.
- The proxy's log holds no addresses, so a script prints the requests it wants repeated.

## Not covered
- Backup models: a coordinator with a remote provider, and the unsafe agent.
- A container tool already running when an address is left out is not stopped.
- A finding stored first by the role's own model keeps that label when a backup model repeats it.
- The agent-shell image gained python3: an older image must be built again (named in the result until then).
- Not run for real: Docker (scripts and fuzzing use a stand-in for the container), any model, any search service.

## Checks
Each new module in its own process: test_iterative_workers 14, test_backup_models 19, test_run_knowledge 22,
test_run_steering 10, test_web_search 10, test_planted_secrets 11, test_unsafe_agent_scripts 10,
test_function_fuzz 8. One worker: 12 prompts and 8 requests of a loopback sweep are identical to `f634a3a`
(compared once by hash; the request list is pinned in the test). ruff, mypy, import rules, error policy, history
references and the settings stub pass. Smoke and the full suite: last lines.

## Changelog lines
- Several iterative agents at once, and backup models by role (P46).
- Memory of one client, a graph of facts for the agents, threat-model questions (P47).
- Steering a run, web questions and planted secrets (P48).
- Scripts an agent writes on practice targets, and fuzzing a pure function in the sandbox (P49).

## Full suite
Linux, Python 3.14, on `2a48469`: smoke exit 0. `python -m harness.suite full --strict-skips` exit 1: 813 modules, 12351
tests, 10 skipped, 2 modules failed (`test_api_contract`, `test_server_routes_unsafe_agent`): `api/openapi.json` lacked the
two steering routes. The evaluation tests passed (445 and 60). The document was then written anew by
`python -m harness.api_contract` (177 lines added, none removed); both modules and every other module that reads it pass.
The whole suite was not run again after that one file. Not run: Windows, Docker, the Java extension.
