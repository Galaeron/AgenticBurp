# Handoff: opt-in model-call recorder (2026-11-28)

Branch `pass2-llm-recorder`, base `688d5af`. Brief: [BATCH.md](BATCH.md).

## What was built
- `harness/llm_recorder.py` (new, ~400 lines): settings parser, `Recorder` (bounded queue +
  one background writer thread), `call_slot` / `note` (the seam hooks), `RecordingProvider`.
- Config: `ollama.record` in `harness/config.yaml` (`enabled: false`, `directory:
  "harness/llm-recordings"`, `bodies: true`, `max_call_bytes: 262144`, `max_run_bytes:
  67108864`). Strict like the other ollama keys (unknown key, quoted boolean, cap < 4096 or
  run cap < call cap raise at startup). Passed through `ollama_client_wire.backend_options`,
  so every OllamaClient construction site (orchestrator, analysis_pipeline, writeups) gets it.
- `.gitignore`: `harness/llm-recordings/`. USER_MANUAL section 5: one "On disk" bullet.

## Where the seam is (the brief assumed one; there are two)
- Every local call (Ollama and `api: "openai"` llama-server) passes `OllamaClient._chat`
  (`harness/ollama_client.py`). `_chat` now opens a `call_slot` and delegates to
  `_chat_measured` (the old body, unchanged apart from handing the measurement to the slot);
  `_send_with_retries` notes the payload messages, `_send_once` the reply content and
  `done_reason` (after the reasoning trace is stripped, before the context/JSON checks, so a
  discarded or unparseable reply is still recorded). `OllamaProvider` needs no wrapper.
- A remote coordinator/critique role (`provider: openai|anthropic`) never touches OllamaClient.
  `llm_provider.build_provider` wraps it in `RecordingProvider` when the client has a recorder;
  `openai_provider` / `anthropic_provider` each gained two `llm_recorder.note(...)` lines.
  So `ollama.record` also covers remote roles (documented in config.yaml).
- Run id: `run_context.current_run_context().run_id` (the job id for server jobs;
  `server_routes_investigate` creates the RunContext with `run_id=job_id`). E9
  `instrumentation.py` has no run identity of its own. Calls outside any RunContext go to
  `no-run-<pid>-<start time>.jsonl`. Stage: the E9 `model_stage` label (ContextVar).

## Storage choice: per-run JSONL, not the store
Recordings are large, append-only diagnostics read with `jq`/grep and deleted per run. The
store is shared SQLite with a schema, migrations and engagement close-time exports (OPS-5):
megabytes of prompts would bloat every export and contend with the store's connection, and a
write from a background thread would need its own connection. A file per run makes the run
cap trivial and deletion obvious. Open question below on per-engagement placement.

## Guarantees and how they are tested (`harness/test_llm_recorder.py`, 21 tests)
- One call -> one record with run_id, stage, provider, api, model, messages exactly as the fake
  server received them, reply, prompt/completion tokens, latency/queue/generation ms, outcome,
  error_class, context_truncated, done_reason, truncated. Negative control: shipped config and
  a config without `record` build no recorder and write no file.
- Credentials: a record has no header field at all (the remote API key is in a header only);
  texts are the boundary-sanitised messages, sanitised again with `security.sanitize_data`
  (remote API key as a known value). Planted Cookie / Bearer / password / query token /
  X-Api-Key values in an exchange, in raw header lines and in the reply never reach the file;
  a direct slot that bypasses the boundary is still scrubbed; the remote API key really was
  sent but is not recorded. Negative control: with `sanitize_text`/`sanitize_data` patched to
  identity the planted cookie does reach the file (the assertion can fail).
- Caps: a record is cut to `max_call_bytes` (longest texts cut first to an equal share, each
  cut marked `...[recorder truncated N bytes]`, listed in `truncated.fields`); a run file stops
  below `max_run_bytes` with exactly one `run_cap_reached` line; another run has its own
  budget. Negative control: a small call is `truncated: false`.
- Failure isolation: the call path only snapshots plain values and `put_nowait`s; the writer
  thread scrubs, caps and writes. An unwritable directory, a 1.5 s write, a recorder bug and a
  full queue (1000) each leave the call's result intact and undelayed (counted in
  `Recorder.counts`: write_errors, dropped_queue_full, dropped_run_cap, truncated). One warning
  per recorder, then debug.

## How to read a recording
Enable in `harness/config.local.yaml`:
```yaml
ollama:
  record: {enabled: true}
```
Restart the server (reload=False). Then, per run:
```sh
f=harness/llm-recordings/<job_id>.jsonl
jq -c '{seq, stage, model, outcome, error_class, prompt_tokens, completion_tokens, latency_ms, truncated}' $f
jq -r 'select(.stage=="routing") | .messages[1].content' $f | less   # one stage's prompts
jq -r 'select(.outcome!="ok") | [.seq, .error_class, .reply] | @tsv' $f
```
Fields: `v`, `type` (`model_call` | `run_cap_reached`), `seq` (per run), `ts` (UTC, call
start), `run_id`, `stage`, `provider` (`local` | `openai` | `anthropic`), `api` (`ollama` |
`openai` for local; the provider name for remote), `model`, `messages` [{role, content}],
`reply` (null when none came back), `message_bytes`, `reply_bytes` (sizes before redaction
and cut), `prompt_tokens`, `completion_tokens`, `latency_ms` (whole logical call, retries
included), `queue_ms`, `generation_ms`, `outcome` (`ok` | `error` | `cancelled` |
`context_truncated`), `error_class`, `context_truncated` (`prompt` | `reply` | null),
`done_reason`, `thinking_chars`, `bodies`, `truncated` (false or {fields, max_call_bytes}).
`bodies: false` keeps everything but the texts (sizes still recorded).

## Deviations from the brief / honest limits
- Two seams, not one (above). A call refused before sending (SEC-1 cloud refusal) is not
  recorded; a prompt that fails `prompt_validator` is recorded with empty messages (nothing
  was sent); a pacer timeout is recorded with the messages and no reply.
- "Nothing it writes can carry a credential" holds for headers and secret-named values only.
  Redaction is by name (USER_MANUAL section 5): an unlisted-name secret or one in prose that the
  model saw is in the record. That is inherent: the record is what the model saw.
- Retries: one record per logical call; the reply is the last attempt's. Attempt count is not
  recorded (the measurement has none).
- Records still queued when the process is killed are lost; `atexit` flushes for up to 2 s.
- `Recorder.counts` is not yet surfaced in `metrics_snapshot` / the run manifest
  (ollama_client.py is at 1174 lines; ARC-9 limit 1200).

## Verification (this worktree, Python `/home/user/.venv-agb/bin/python`)
`export PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers PYTHONPATH=<worktree>`, run from the worktree:
- `python -m harness.suite smoke`: exit 0, 241 tests OK (coverage gate passed).
- `python -m unittest harness.test_orchestrator_precondition`: 74 OK.
- `python -m unittest harness.test_llm_recorder`: 21 OK (re-run after the last edit).
- Per-module sweep, one process each: the 76 test modules that import ollama_client,
  llm_provider, openai_provider, anthropic_provider or llm_recorder, plus precondition,
  pipeline_gate, no_orphan_test_files, config_schema: 80 processes, all exit 0, 1,224 tests.
- Doc checks touching USER_MANUAL: test_data_handling_docs, test_first_run_docs,
  test_security_and_changelog OK.
- Not run: `harness.suite full` (by instruction). No live run; no Ollama; no remote API.

## Open questions for the owner
1. With `HARNESS_ENGAGEMENT_ID` set, should recordings go under `harness/engagements/<key>/`
   so close-engagement exports/wipes them? Today they stay in the configured directory.
2. Surface `Recorder.stats()` in the run manifest?
3. Default caps (256 KiB per call, 64 MiB per run). r11 averaged about 3,800 tokens per call
   (19.9 M over 5,242 calls; historical), roughly 15 KB of text per record, so 64 MiB would hold
   about the first 4,000 calls of such a run. Raise `max_run_bytes` for a full 24 h recording.
