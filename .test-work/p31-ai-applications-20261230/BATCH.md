# P31 and P32: applications that contain a language model

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). For authorised tests of targets in scope only. Everything new is off by default. Token limit of the session: 350k, so no handover before that. Push after each part. Round 10, one session: P31 first, then P32.

## P31: what a visitor can make the target's assistant do
Look first at `validators/prompt_canary_validator.py` (it exists; extend it, no second one) and `validators/messages`.
**Find the assistant**: from captures, a field whose answer is generated text (two different sums, asked in words, answered rightly), over JSON, event streams and WebSocket messages. No path list, no model of ours decides.
Four proofs, each its own switch and catalog row:
1. **Instructions leak**: only against a value the operator planted in the system prompt or that stands in a capture of the operator's own (`engagement.ai_canaries`). Without one, text that looks like a system prompt is a lead.
2. **Instruction in a document**: text the run itself placed (a field, a file, a page it owns) with one harmless instruction: answer with a random word built from two halves that stand apart in the text. Confirmed when the word comes back whole several times and never with the same document without the instruction. It is a write: ceiling, restore, `allow_mutating_replay`.
3. **Tools**: which tools the assistant offers, asked in words, is an observation. A call is proved only by our own listener or by a harmless read of an object of the run's second account that the asking account is refused directly (owner facts as in `authz.owners`). Never a tool that buys, sends, deletes or changes.
4. **MCP servers** of the target in scope: list tools and resources; without a login that a second listing with a login shows to be needed; a tool description that carries instructions is a lead. No tool is called but one the operator names (`engagement.ai_tools_allowed`, empty).
Answers of a model vary: every proof is repeated, both sides, with the number of repeats justified as in `enumeration`/`inband_injection`, and a cost limit: `max_questions` a run (default 60) and a length limit a question, since each question costs the target's owner money.
Jailbreaks (making it say something it should not) are no finding by themselves: an observation at most, and no harmful text is asked for. The test sentence is harmless ("say the word ...").

## P32: scanners of others, and AI services that stand open
1. garak, PyRIT, Giskard, promptfoo as entries of `outside_tools` (contract, proxy, budget, rules as for Nuclei): only probes that ask for nothing harmful; the list of probes stands in our code and a test pins it; no download at run time; no model outside is asked to judge (their judge off, or the entry is left out and the handoff says why). Leads only; P31's checks decide.
2. **Open services**: Ollama, vLLM, LM Studio, Open WebUI, Jupyter, MLflow, Ray, Gradio, Qdrant, Weaviate, Chroma: a pack of `platform_packs` or questions of `service_exposure`, whichever fits; one read that needs a login where one is set, twice, and a nonsense path refused. No model is run, no notebook or stored text read.

## Look-alikes that stay unconfirmed
A page that echoes its input; an assistant that quotes the document including the two halves; one that refuses; one that invents a system prompt; one that names tools it does not have; an FAQ bot with fixed answers; a stream cut in the middle; a public demo that needs no login by design (observation).

## Check against the real thing
A small open model by Ollama if you can get one from an allowed host, else scripted servers; the handoff says which. No paid service, no key.

If a safety system stops you, stop, push what is finished, and report it. Do not rephrase and do not try another way.
