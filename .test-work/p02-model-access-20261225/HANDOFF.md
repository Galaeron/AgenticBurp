# HANDOFF: key login, off-machine rule and money limit for every model role (P02)

Branch `claude/p02-model-access`, base `2ee3f959`. Not merged. No target traffic changes: every
request this batch adds or changes goes to the model server.

## Per requirement

1. **Key by variable name.** `ollama.api_key_env`; read when a client is built. Not set, plain http off
   this machine, or a value that is no variable name: the server does not start (`model_access.read_key`).
   Tool processes do not inherit the variable (`tool_runner_tags.child_env`).
2. **Where the key goes.** `ModelAccess.headers_for`: only to `base_url`'s scheme, host and port. Chat,
   model list, health check and window lookups. No redirect is followed. A trailing `/v1` is not doubled.
3. **Off-machine by address.** `model_access.ModelAccess.destination` (`this_machine`, `own_host`,
   `off_machine`), read by the client, the run-start check, `model_egress`, `/health/details`, the pacer,
   write-ups and the unsafe agent. `own_hosts`, `forwards_remote`. A refused server gets no request at all.
4. **Private routing.** `provider: {data_collection: "deny", zdr: true}` when the host is openrouter.ai
   (or below it). A refusal for lack of such a provider reads "no private provider".
5. **Money limit.** `model_cost.py`: one ledger per run, shared with the coordinator's own provider.
   `model_cost` in the engagement result, the analysis response, the unsafe agent's result, the manifest and the
   job summary; `errors` rows `model_cost` / `model_access`; the run is `degraded`.
6. **Model differences.** `ollama_client_service.py`: one resend without `response_format`, remembered per
   run and model; 401 "key refused", 402 "out of credit", also inside an HTTP 200; `reasoning` dropped.
7. **Docs.** USER_MANUAL sections 3 and 5, SECURITY, LIMITATIONS, README (one line), `config.yaml`, the stub.

## How far the money limit can be passed

- `price_per_million` and `max_output_tokens` set: **not at all**, with any number of calls in flight, as
  long as the price is not below the real one and the service keeps `max_tokens`. Each call's maximum (prompt
  bytes at the input price, the cap at the output price) is set aside before it is sent. The run can stop
  early by up to one call's maximum.
- One of them missing: **by the last call's own cost at most.** Calls then run one at a time while a limit
  is set, because nothing bounds a call. That is slower; the manual says so.
- A stated cost above the configured price passes the limit by the difference on the calls in flight.
- The coordinator's `provider: openai` sends no output cap, so its calls run alone while a limit is set.
- A timeout, a dropped connection or a cancelled call is charged its maximum, else the dearest call seen.
- Per run. A resumed engagement job starts a new limit; a resumed unsafe-agent run carries its spending.
  Calls outside any run (`/prioritize`, allocation ranking, write-ups, a plan's retry) share one further
  limit of the same size until the server restarts.

## OpenRouter field names: to be checked

openrouter.ai is blocked by this session's network, so its pages were **not read**. The names come from
web-search summaries of these pages, on 2026-12-25, and must be compared with the pages themselves:

- `provider.data_collection: "deny"`, `provider.zdr: true`:
  https://openrouter.ai/docs/guides/routing/provider-selection . The summary adds that providers which keep
  prompts only for abuse checks may still be eligible unless the account's privacy settings say zero retention only.
- `usage.cost`, `usage.is_byok`, `usage.cost_details.upstream_inference_cost`:
  https://openrouter.ai/docs/cookbook/administration/usage-accounting
- The text of the refusal ("No endpoints found matching your data policy", HTTP 404) comes from third-party
  reports, HTTP 402 for no credit from the brief. The matching words are in
  `ollama_client_service._PRIVACY_WORDS` and `_FORMAT_WORDS`.

## Decisions and deviations

- The coordinator's own `provider:` keeps its opt-in (the provider name plus its key variable) and does not
  need `allow_cloud_models`. It now shares the https rule for its key, private routing, 401/402 and the money
  limit; its masking was there. A limit with a coordinator service that states no cost needs `price_per_million`.
- HTTP 401 and 402 end the run's later calls to that service, instead of one refused request per call.
- Write-ups go to an off-machine server when `allow_cloud_models` is true (every role on one service).
- One price covers all models: the manual says to give the dearest.
- Existing tests that used a made-up host name for a local server now use a `.localhost` name, or list it in
  `own_hosts` (the pacer, proxy, retry, usage and fake-model tests). `test_dropped_model_connection` now expects the
  named cause for 401 and keeps the old text for 403. `testing_fixtures/fake_model.py` was not touched; its caller passes `own_hosts`.
- `ollama_client.py` stays under the limit: the counters moved to `ollama_client_metrics.py`.
- `/analyze` answers carry one more field, `model_cost`, `{}` for an untracked local server.

## Settings an operator writes

See USER_MANUAL section 3, "Every model role on OpenRouter": key in `OPENROUTER_API_KEY`, then in
`harness/config.local.yaml` `ollama.base_url: "https://openrouter.ai/api/v1"`, `api: "openai"`,
`api_key_env: "OPENROUTER_API_KEY"`, `allow_cloud_models: true`, `num_ctx`, `max_output_tokens`,
`max_cost_usd`, `price_per_million`, and a model for `coordinator`, `agent_defaults` and `surface_prioritization`.

## Proposed changelog lines

- Added: every model role can use a hosted, OpenAI-compatible service. `ollama.api_key_env` names the
  variable that holds the key; it is sent only to that service, over https.
- Added: `ollama.max_cost_usd` limits what one run's model calls cost; the run's cost is shown in its result.
- Added: `ollama.private_routing` (on) asks OpenRouter for providers that neither train on nor keep prompts.
- Changed: a model server on another machine needs `ollama.own_hosts` (your own server) or
  `ollama.allow_cloud_models: true` (its prompts are then masked). **If your Ollama runs on another machine,
  add its host to `ollama.own_hosts`.**
- Added: `ollama.forwards_remote` marks a local relay that passes prompts on.

## Verification

Linux, Python 3.14.6, a clean checkout of `0c2a08d` (later commits change this file only).

- `python -m harness.suite full`: **exit 0**. 636 modules, 9988 tests, 10 skipped, 0 failed; the coverage gate;
  38 native tests; 453 evaluation tests (18 skipped); 60 evaluation-integrity tests.
- The smoke modules and `harness.test_orchestrator_precondition`, each in its own process: 23 of 23 pass. The
  smoke command itself was not run as one command; its coverage gate ran in the full suite.
- An earlier full run, on `33d1a2c`, failed in 8 modules: the committed `api/openapi.json` was stale, one test pinned
  the old HTTP 401 text, and the others used a stand-in model host or client that did not fit the new rule. Fixed since.
- ruff, mypy, import rules, error policy, history references, the settings stub: pass.
- Deliberate breaks, each caught by a test: the set-aside removed from the limit; unbounded calls no longer
  alone; masking by name only; the key's origin check removed; the variable left in tool processes; the limit
  error counted as an outage.

New tests: `test_model_access.py`, `test_model_key.py`, `test_model_cost.py`, with the stand-in
`testing_fixtures/model_service.py`. Merged into this branch: `eaea0aec` (a test's temporary store).

## Not tested

A real service, a real key, real prices; Windows; Burp's Java client with the new response field.

## Questions for the owner

1. Should a coordinator on its own `provider:` also need `allow_cloud_models`? Recommended: no, naming the
   provider and setting its key is already a decision; requiring both would stop existing setups.
2. Should `max_cost_usd` without `price_per_million` or `max_output_tokens` be refused instead of running
   calls one at a time? Recommended: keep it; it works and the manual says what it costs in time.
3. `ollama.reasoning_effort` is sent in llama-server's form, which a hosted service may ignore. Recommended:
   a small follow-up once the service's field can be read in its documentation.
