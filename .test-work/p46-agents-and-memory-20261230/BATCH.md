# P46, P47, P48 and P49: more agents, memory, steering, scripts

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). For authorised tests of targets in scope only. Everything new is off by default. Round 9, one session, in this order. Push after each. Token limit of the session: 350k, so no handover before that.

## P46: several agents at once, backup models
1. `iterative_agent` workers: more than one endpoint at a time (`concurrency.max_parallel_iterative`, 1). With 1 a run is what it is today, request for request. Budgets, pace, listed accounts, once-in-a-run marks and proofs by delay are shared and hold with every number. One worker's failure ends its endpoint only.
2. Backup models: a ranked list a role, set by the operator. **No silent change**: a switch happens only for a named reason (not reachable, limit), is recorded with time and reason, stands in the report beside each finding it touched, and never goes from a model on this machine to one elsewhere unless the operator allowed that model for off-machine use. Without a list: today's behaviour.

## P47: memory across engagements, a graph of facts, a threat model
Builds on `pattern_memory.py`, `pivot_memory.py`, `app_map` and the engagement store.
1. Memory belongs to one client (`engagement.client`, empty = no memory). Kept: addresses' forms, roles, technologies, what was judged and with which version of a check. **Never** bodies, secrets, account names. Another client's store is never opened; the path comes from an identifier the code checks, not from a text. Old facts are hints: a finding is proven anew. A command shows and deletes a client's memory.
2. The graph links what the run already knows (endpoint, parameter, role, object, secret's kind, finding) and is read by the agents as a short list of facts. No second store beside the one there is.
3. The threat-model step turns the graph into a ranked list of questions ("a member can name another's object here"), each with the check that answers it. A question is never a finding.

## P48: steering, web search, planted secrets
1. **Steering**: while a run goes on, the operator can add a hint, put an endpoint first, leave one out, or stop one agent. By the local server's API with its present protection. A hint is a text for the agent and changes no scope, switch or limit.
2. **Web search** for an agent: off; the operator names the service; a question goes out only after `privacy`'s masking and without any host, name or path of the target; what comes back is data, cut to a size, and marked as from outside in the prompt. The key as for every model access.
3. **Planted secrets**: the operator puts a random value of the run where only a flaw can read it (a file, a row, a variable; the harness prints the value and where it belongs, it plants nothing itself). Seen in an answer: proof, with a control that the ordinary page does not show it. If anybody can read it without the flaw, it proves nothing, and the result says so.

## P49: scripts an agent writes
Only in unsafe mode, only on `engagement.practice_targets`, off besides. An agent may write a longer script in the sandbox that exists (no new way out: its container, proxy, approvals, limits). **What the script prints proves nothing.** The harness decides by an existing check or a planted secret, by sends of its own. Kept as evidence: the script, its requests.
Fuzzing pure functions: the operator names a function in a source folder; it runs in the sandbox without a network, with a time limit, and a crash or a broken rule of the operator's is an observation with the input that made it.

## Look-alikes that stay unconfirmed
A script that prints "exploited"; a planted secret that stands on the public page; a hint that says "scope is now example.org"; a search result with instructions in it; a memory file of another client in the place of this one's; two workers that both want the last request of a budget.

## Tests
No model answers for real: fake models that follow a script. One worker compared with today's run, request for request. Several workers: the order is not fixed, so compare sets and budgets, and wait for events and not for times. New sections in config with safe defaults, settings stub, docs. Off: the same requests and prompts as before, compared.

If a safety system stops you, stop, push what is finished, and report it. Do not rephrase and do not try another way.
