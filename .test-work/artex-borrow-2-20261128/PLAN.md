# ARTEX borrow plan, pass 2 — 2026-11-28

Second read of ARTEX: the mirror `acheong08/artex` (`f457a6d`) and the maintained continuation
`BaaRai/artex` (`e5c7bfc`, AGPL-3.0). Ideas only; no ARTEX code or prompt text is copied.
Base: `ccr-66c758a5-7lmduz` at `1680be7` (main `0fb8cd5` + the four pass-1 batches).

| Batch | Gap | ARTEX source of the idea | Default |
|---|---|---|---|
| [transport-politeness-20261128](../transport-politeness-20261128/BATCH.md) | No per-host backoff on 429/503 or `Retry-After`, no per-host in-flight cap; no way to identify an authorized assessment to the target's SOC | fork `egress/egress.go` (profiles, backoff); `docs/scanner-user-agent.md` | off (today's behaviour) |
| [iterative-fence-20261128](../iterative-fence-20261128/BATCH.md) | The iterative agent puts raw target text into its prompt; the passive agents fence it | fork ADR-001 (`agent/untrusted_boundary.go`); here `agents/base_agent.py:66-85` | on (prompt text only) |
| [js-api-harvest-20261128](../js-api-harvest-20261128/BATCH.md) | Script bodies are read for client routes only; server API paths in bundles and never-loaded lazy chunks are not harvested | fork `skills/api-recon/SKILL.md` phases 1, 1b, 5c | off |
| [llm-recorder-20261128](../llm-recorder-20261128/BATCH.md) | Model calls keep token counts but never the prompt or reply | fork `llmrec/llmrec.go` | off |

Not taken (reasons in the pass-2 chat answer and CURRENT_STATE): context telemetry (present),
RSI lessons (suppression exists; no LLM planner), per-endpoint fingerprint dedup (conflicts with
one proof per vulnerability), secrets at rest (none stored), operator mid-run questions, traffic
tooling, notifications, archives, compaction/steering.

## Execution
- One subagent per batch, own worktree, fast-forwarded to the branch tip (this plan commit) first; no pushes. At most 3
  at once: wave 1 transport-politeness, iterative-fence, js-api-harvest; wave 2 llm-recorder.
- Each batch: smoke, precondition, targeted modules. Full suite once on the merged branch (twice
  if the first run shows a failure that does not reproduce).
- Environment as pass 1: `/home/user/.venv-agb`, `PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`; no
  Juice Shop, Ollama or Docker, so offline fixtures only.
