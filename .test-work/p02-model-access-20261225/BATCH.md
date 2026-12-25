# P02: key login for every model role

Base: `main` once the 2026-12-25 fix groups are merged. Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md).

## Problem
`openai_provider.py` can log in to an OpenAI-compatible service, but only the coordinator uses it. The
agents, surface prioritisation, write-ups and the unsafe agent go through `OllamaClient`, whose
`ollama.api: "openai"` mode sends no key. A hosted service such as OpenRouter therefore cannot run them.

## Requirements
1. **Key by variable name.** `ollama.api_key_env` names an environment variable. The value is read at start, never
   from a file, and never appears in settings, logs, errors, audit records, recordings or the run manifest.
   Named but unset: the server does not start, and says which variable is missing.
2. **Where the key goes.** Only to the origin of `ollama.base_url`, over https; plain http only to this machine.
   Redirects are not followed with the key. It covers chat, the model list and the health check.
   A `base_url` ending in `/v1` must not produce `/v1/v1`.
3. **Off-machine means off-machine.** Today's opt-in and masking follow the model's name (`*-cloud`). Make them follow
   the destination as well:
   - any `base_url` not on this machine needs `allow_cloud_models: true` and gets `cloud_redaction`, whatever
     the model is called;
   - `ollama.forwards_remote: true` treats a server on this machine as off-machine (a relay);
   - `ollama.own_hosts: []` lists the operator's own model servers on their network, which keep today's behaviour.
   This changes behaviour for a model server on another machine: the refusal names `own_hosts`, and the
   handoff carries a changelog line. `model_egress`, `/health/details` and the rate limiter use the same rule.
4. **Private routing.** `ollama.private_routing: true` (the default) adds OpenRouter's no-training and
   zero-retention request fields when the host is `openrouter.ai`. Check the field names against its
   current documentation and cite the page in the handoff. A refusal for lack of such a provider is shown as that.
5. **Money limit.** `ollama.max_cost_usd: null`. Cost comes from the reply when it states one, otherwise from
   `ollama.price_per_million: {input, output}`. At the limit no further call is sent and the run finishes with
   what it has, saying why. A limit without any price source is a settings error. Cost is shown per run.
6. **Model differences.** A service that rejects `response_format` gets one retry without it, remembered for the run.
   Reasoning text is dropped as it is today. HTTP 402 and 401 are shown as "out of credit" and "key refused"
   and are not retried.
7. **Docs:** USER_MANUAL (model setup, what leaves the machine), SECURITY.md, a commented example in
   `config.yaml`. The settings stub is regenerated.

## Tests
A loopback stand-in for the service, with DNS and TLS replaced at the client boundary:
- the key reaches chat, list and health on the right origin, and never a second origin or a redirect;
- seeded cookies, tokens and session values are absent from what an off-machine host receives, for all roles
  including the unsafe agent; the same prompt to a local server is unchanged;
- each refusal (no opt-in, plain http, missing variable, no price) sends nothing;
- the money limit stops at the limit with several agents running at once;
- with no new setting, requests to a local Ollama are byte for byte what they were.
- search every log, record and manifest the test run wrote for the key: no match.

`harness/ollama_client.py` is close to the 1,200-line limit: new code goes in its own module.
