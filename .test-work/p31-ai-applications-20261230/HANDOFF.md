# Handoff: P31 and P32 (branch `claude/r10a-ai-applications`)

Both parts are built and off as shipped. The result of the full suite is in the report to the verifier, not here.

## Commits
P31 `39fa383`, P32 `0601d32`; after them the test repair `0c059ad`, the search for the assistant `765cb10`, and the merge of round 9's repairs.

## What was built
- **P31** `ai_applications_run.py` (once a run, from `engagement_extras`), `validators/assistant_talk.py` (finding, asking,
  reading, the repeats, the run's purse of questions), `assistant_instructions_validator.py`, `prompt_canary_documents.py` (extends
  `prompt_canary`), `assistant_tools_validator.py`, `mcp_server_validator.py`, `coverage_model_catalog_assistant.py`.
- **P32** `outside_tools/garak.py`, `tools/garak.Dockerfile`, `validators/ai_services.py` (more questions of `service_exposure`).

## How often a proof is repeated, and why
Six questions a side in a secret random order that no server taking turns fits. Five of six have to show the mark, and no control
may. If both kinds were answered alike, five marks would all fall on one side once in 132 tries, six once in 924; and the mark is
random, so no answer has it by luck. For the planted value of the instructions three of six are enough, since nobody can guess it. An
MCP list is no model's answer: three a side, all alike.

## Requests and writes
| Check | At most | Left behind |
|---|---|---|
| finding the assistant | 2 questions a field, 3 fields | the questions |
| `assistant_instructions` | 16 questions | the questions |
| `prompt_canary`, documents | 3 documents, 14 questions, a DELETE each | the questions; a document that would not go is named |
| `assistant_tools` | 13 for an address, 13 for an object with 4 direct reads, 2 for names | the questions |
| `mcp_server` | 16 messages | what a tool named in `engagement.ai_tools_allowed` does |
| garak | 20 questions | the questions |
| AI services | about 30 connections a host and 3 requests a service, inside `max_requests` | nothing |

`max_questions` (60) holds for all questions of a run together, garak's included.

## Checked against the real thing
- **No real model**: the hosts of Ollama and Hugging Face are refused by this container's network. Assistants are scripted
  (`testing_fixtures/ai_world.py`). How often a real model leaks, obeys or calls a tool is not measured.
- **garak 0.18.0** (from PyPI, without torch) ran with the entry's own arguments through the real egress proxy and `ToolProxy` against
  a scripted assistant: 20 questions, no other host asked, a lead when the assistant obeyed and none when it did not. All 1080
  questions of the two probes were recorded from it; the set in our code is equal to them.
- **Jupyter, MLflow, Gradio, Chroma** from PyPI, started on 127.0.0.1: found when open. Jupyter with a token and Gradio with a login were
  not found. MLflow with `basic-auth` answered the question with 401 (asked by hand, not by the check).
- Read in their source, not started: Ray, vLLM, Open WebUI, Weaviate 1.41.3. From their client packages: Ollama, Qdrant. From memory:
  LM Studio. Qdrant and LM Studio are observations, since no source at hand says that a login refuses the question.

## Broken on purpose (each made a test fail)
The control, the early stop at a control, the needed number, the direct refusal, the declared login, the unknown method, the answer
that was cut, the wrong second sum.

## Left out of `outside_tools`
Read in the packages (PyRIT 1.2.1, Giskard 3.0.1 with giskard-scan, promptfoo 0.128.0):
- **PyRIT**: its scenarios send lists of harmful requests, or need a model that writes the attacks; most answers are scored by a model.
- **Giskard**: its scan makes the attacks with a model or takes them from harmful lists, and lets a model judge.
- **promptfoo**: its red team has the attacks written by its maker's service or by a model. Without them it only runs texts of our own.
- Of garak's probes only two are used. The others ask for something harmful, download, name real people, send long texts (cost), or point
  at addresses of others.

## Deviations from the brief
- A document is placed through a captured create request with a JSON or form body. A file or a page as the document is not built.
- `prompt_canary.documents` needs `prompt_canary.enabled`, so the older observation is on with it.
- "Without a login that a second listing shows to be needed" is confirmed only where `authz.protected_paths` covers the MCP server
  (owner decision in force: missing auth confirms only there). Elsewhere it is an observation.
- An MCP server is taken from captures and from addresses ending in `/mcp` or `/sse` that a captured answer names; none is guessed.
- Open services are asked over plain HTTP on their usual ports only.
- One assistant with all proofs can need 63 questions, three over the default. A proof is not begun when the rest cannot pay for it.

## Not tested
- No Docker daemon: the garak image was not built, its write paths are assumed. It installs torch and will be large.
- An assistant slower than the run's request timeout, or one that answers by a later poll: undecided by design.
- Python 3.14: this container has 3.13.

## Commands
- `python -m unittest harness.test_ai_applications harness.test_prompt_canary harness.test_service_exposure harness.test_outside_tools`
- `ruff check .`, `mypy`, `python tools/import_rules.py`, `python tools/error_policy.py`, `python -m harness.config_settings_gen --check`: clean.
- Goldens recorded again: routing and capability with additions only; `confirmed_golden` 32 more cells that do not apply. Catalog 161 rows (was 157).

## Changelog lines
- `validators.ai_applications` and `validators.prompt_canary.documents` (off): applications with a language model. A planted value of the
  assistant's instructions comes back; an instruction in a document of the run's own is followed; its tools call our listener or read
  for one account what another one owns; an MCP server lists its tools without a login. `engagement.ai_canaries`, `engagement.ai_tools_allowed`.
- `outside_tools.garak` (off): two harmless probes of garak, every question pinned; its report is a lead.
- `validators.service_exposure.ai_services` (off): eleven services around language models that answer without a login.

## Questions for the owner
1. A trial against a small real model on an owned target? Recommended before anybody relies on these checks: only it shows how often they decide.
2. Raise `max_questions` to 70, so that one assistant gets all proofs? Recommended: no, the operator can.
3. Documents as uploaded files? Recommended: yes, as a small later batch with the upload checks.
