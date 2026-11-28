# Batch: opt-in recording of model calls (2026-11-28)

## Problem
Model calls record per-stage token counts and truncation (`harness/ollama_client.py:42`,
`context_overflow` at `:186`) but never the prompt or the reply. Diagnosing a model miss (r10
confirmed no XSS) or comparing models (AR10 spec, docs/AR10_INTEGRATED_ACCEPTANCE_SPEC.md) needs
the exact exchange the model saw.

## Idea (from the ARTEX fork, not its code)
`llmrec/llmrec.go` decorates the provider: every call's full request and accumulated reply are
persisted with timing and usage; body recording is a separate switch from size telemetry.

## Requirements
1. Opt-in (off by default) recorder at the provider seam (`harness/llm_provider.py`
   `build_provider`, `OllamaClient`, `openai_provider`, `anthropic_provider`: find the one place
   every call passes), recording per call: run/job id, stage/role, provider, model, messages as
   sent, reply text, token counts, latency, error class, truncation flag.
2. Prompts already pass the security sanitisers; verify that nothing the recorder writes can
   carry a credential (headers, cookies, tokens) and add a test that plants one.
3. Bounded: per-call and per-run byte caps, truncation marked; a per-run JSONL file in a
   configurable directory (ignored by git), or the store if that fits better; say which and why.
4. Failure to record never fails or delays the model call beyond a small bound.
5. Document the keys in `harness/config.yaml`; say in HANDOFF how to read a recording.

## Tests (each with a negative control)
- With recording on, a fake provider call produces one record with the fields above; off: none.
- A planted secret in a captured header never reaches the record.
- Caps truncate and mark; a write failure does not fail the call.
