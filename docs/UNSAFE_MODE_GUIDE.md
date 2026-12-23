# Unsafe mode: finish and prove what is blocked in the cloud container

Two things could not be done there: the Docker checks, and a run against a real target with a real model.
This guide does them, in the order that is safest: look only, then active, then the shell. Stop at any check that fails.

**What it does not cover:** giving the agent more attack ability (more tools in its shell image, https
targets from the shell, a workspace kept between commands). An automatic safety check stopped an earlier step of that work.

**Only use targets you own or have written permission to test.** The examples use a throwaway Juice Shop
on your own machine.

You need: git, Python 3.11 or newer (CI uses 3.14), Docker running, and Ollama with `qwen3:8b` pulled.

## Part 1. Get the code and check it

    git fetch origin claude/unsafe-mode-unfinished
    git switch claude/unsafe-mode-unfinished

Install and check:

    pip install -r harness/requirements.lock
    pip install -e . --no-deps
    python -m unittest harness.test_unsafe_agent harness.test_unsafe_agent_gate harness.test_unsafe_agent_ops harness.test_unsafe_agent_shell harness.test_server_routes_unsafe_agent harness.test_lead_proof harness.test_unsafe_mode

**Expect:** OK, with one skipped test (the live shell test, Part 4). `test_unsafe_agent_gate` matters most:
it proves the 501st request is refused when the cap is 500.

Three code-size checks still fail: `test_orchestrator_split_guard`, `test_function_size_ratchet` and
`test_function_complexity_ratchet`. They come from the merge. Split the long files, or raise the limits as owner.

## Part 2. First real run: look, do not touch

Start the practice target, reachable from your machine only:

    docker run --rm -d --name unsafe-lab -p 127.0.0.1:3000:3000 bkimminich/juice-shop

Create `harness/config.local.yaml` (git ignores it; never commit it). If you already have one, back it up
and merge these keys in. Use today's date and a short window.

    server:
      allowed_hosts: ["127.0.0.1"]
    unsafe_mode:
      enabled: true
    engagement_terms:
      target: "http://127.0.0.1:3000"
      operator: "your name"
      start: "2026-12-23T00:00:00Z"
      end: "2026-12-24T23:59:00Z"
    validators:
      active_enabled: false
    runs:
      output_dir: "run-output"
    unsafe_agent:
      shell_tools: false
      limits:
        max_turns: 20
        max_sends: 100
        wall_clock_seconds: 900

Use `127.0.0.1` everywhere. `localhost` is treated as a different host and refused.

**Check the lock first.** This must be refused, and it sends nothing:

    python -m harness.unsafe_agent --target http://example.com/ --no-prompt

Expect `refused: target host 'example.com' is not the acknowledged target`. If it is not refused, stop.

Then run it:

    python -m harness.unsafe_agent --target http://127.0.0.1:3000/ --mode single --no-prompt > run1.json

With `active_enabled: false` the run cannot leave its look-only phase. `--no-prompt` refuses everything
that needs your approval. Exit code 0 means finished, 2 refused, 3 paused (the message gives the resume file).

In `run1.json` check:

| Field | What you want |
|---|---|
| `budgets` | sends at or below 100 |
| `tool_gate` | no approved writes |
| `notebook` | pages and coverage noted, so the crawl worked |
| `stop_reason`, `paused` | a normal finish |

Also run `docker logs unsafe-lab` and confirm the lab is still up. Ctrl+C stops a run.

## Part 3. Active run, with you approving each write

Only after Part 2 is clean. Set `active_enabled: true`, then create `approvals.yaml`:

    rules:
      - tool: http_send
        method: DELETE
        decision: deny

Every other write already needs your yes. This rule also covers the `fuzz` and `run_check` tools, and a rule
can only make the agent stricter. Run without
`--no-prompt`; the terminal asks you each time, and no answer within 120 seconds counts as no.

    python -m harness.unsafe_agent --target http://127.0.0.1:3000/ --mode single --approvals approvals.yaml > run2.json

Check that every write in `tool_gate` is one you approved. Say no at least once and confirm it was not sent.

Only then try `--mode auto`, with the same limits. All agents share one budget, so `budgets` must still be
within 100 sends. Raise limits a little at a time.

**Never count a lead as a finding on the model's word.** Look at its proof state in `leads`, then
reproduce it by hand.

## Part 4. Docker checks for the shell and browser tools

These tools stay off until this passes on your machine. From the repo root:

    docker build -t harness/sqlmap:1.10.9 -f tools/sqlmap.Dockerfile tools
    docker build -t harness/ffuf:2.1.0 -f tools/ffuf.Dockerfile tools
    docker build -t harness/agent-shell:1 -f docker/agent-shell.Dockerfile docker
    python tools/egress_proxy_live_proof.py --build --out proof-out

The first two images are needed by the proof itself. The proof uses only a small server it starts locally.

**Expect:** exit code 0 and every entry under `checks` true. The six that protect you most:

| Check | Proves |
|---|---|
| `agent_get_passes` | the shell can reach the target |
| `agent_marker_set` | its requests carry the run's marker, not a forged one |
| `agent_write_refused` | a write without approval is blocked |
| `agent_tunnel_refused` | it cannot tunnel out |
| `agent_out_of_scope_refused` | other hosts are blocked |
| `agent_budget_capped` | the request cap holds |

Then the live test. macOS or Linux:

    HARNESS_LIVE_AGENT_SHELL=1 python -m unittest harness.test_unsafe_agent_shell.LiveAgentShellTest

PowerShell:

    $env:HARNESS_LIVE_AGENT_SHELL="1"; python -m unittest harness.test_unsafe_agent_shell.LiveAgentShellTest

When both pass, set `shell_tools: true` and repeat Part 3. It works for plain http targets only.

| Problem | What to do |
|---|---|
| `docker not available` | start Docker, then run it again |
| only the "reaches the target" checks fail on native Linux | likely cause (not tested): the proof server listens on 127.0.0.1, which containers may not reach there; use Docker Desktop |
| `the egress proxy image changed since the live egress proof` | run the proof again; every rebuild needs a new one |
| `made on another machine` | run the proof on this machine |
| any `refused` check is false | leave `shell_tools: false` and fix it first |

Do not edit `~/.agenticvibe/egress-proof.json` by hand. It is what keeps these tools locked.

## Part 5. Does it find more?

1. Save one capture file: a JSON list with `method`, `url`, `request_headers`, `request_body`,
   `response_status`, `response_headers`, `response_body`.
2. Restart the lab container before every run, so each starts clean.
3. On branch `reconciliation-integration` (the old agent), run three times with `--capture` and `--mode single`.
4. On `claude/unsafe-mode-unfinished`, do the same three runs with the same model, limits and capture.
5. Compare leads you reproduced by hand, false ones, and requests used. Then repeat with `--mode auto`.

Three runs is a first look, not proof: model results vary between runs.

## Part 6. Before merging it

- Write tests for each new tool, each with a case that must be refused: crawl leaves the target, fuzz goes over
  budget, a denied write, a sub-agent going over the shared budget, a secret shown in output.
- Run `python -m harness.suite smoke`, then `python -m harness.suite full`.
- Update README, `docs/USER_MANUAL.md`, CHANGELOG and `CURRENT_STATE.md`.

## Clean up

Delete `approvals.yaml`, `run1.json`, `run2.json` and `proof-out/`; do not commit them.

    docker stop unsafe-lab

Set `unsafe_mode.enabled`, `active_enabled` and `shell_tools` back to `false`.
