# P06: a second prompt reviews an unsafe agent that is stuck

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). Only the unsafe agent; the default run is unchanged.

## Problem
The agent repeats an approach that does not work until its turns are gone. `no_progress_streak` and
`replan_required` only tell the same model, with the same history, to think again.

## Requirements
1. **When.** The harness decides from what it measures, never from the agent's words: a streak without growth, the
   same request or refusal repeated, or most of the turns spent with endpoints nobody tested. Write the rule in one
   function over recorded steps. Growth of any kind resets it. At least `min_turns_between` turns between two reviews.
2. **What it sees.** A short account the harness builds: task, last steps with their measured results, refusals and
   their reasons, coverage, what is untested, budgets left. Target text stays inside the untrusted fences.
3. **What it answers.** One JSON object: `keep`, or `change` with at most three suggestions, each with a
   probe and what result would tell. It gets no tools and sends nothing.
4. **What happens with it.** The suggestions reach the agent as advice in their own fence. They cannot change
   the target, scope, phase, rules, approvals or budgets. The agent may decline. Nothing a supervisor says
   marks a lead as proven or refuted.
5. **Cost.** Its tokens and turn count toward the run's budgets, under their own label. No review when fewer turns
   are left than an answer could use. A failed or malformed answer is recorded and the run goes on.
6. **Switch.** `unsafe_agent.supervisor: {enabled: false, model: "", max_reviews, min_turns_between}`; an empty model means
   the agent's own. A named model passes the same checks as the agent's (local, cloud permission, cost limit).
   No silent change of model.
7. **Shown.** Each review, its reason and the agent's next step are in the run's ledger, on the web page and in
   the Burp tab.
8. Waves and sub-agents: each track is judged on its own; one track's review never interrupts another.

## Tests
- a scripted agent that loops leaves the loop after the advice; without the supervisor it stays in it;
- a productive agent, a slow one that still learns something every few steps, and one near its end: no review;
- hostile target text that imitates the advice fence or the account's headings is taken apart;
- advice that asks for another host, a write in recon or more budget changes nothing;
- off: the same prompts as before, byte for byte;
- the budget runs out during a review; the review call fails, hangs, or answers prose.
