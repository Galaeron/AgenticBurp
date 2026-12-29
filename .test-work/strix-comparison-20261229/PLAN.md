# Comparison with Strix

**Decision of 2026-12-29: the owner runs the comparison by hand, with about 5 USD of a DeepSeek model for Strix. No session
buys or spends anything for it. What follows is the earlier proposal, kept for its scoring rules.**

Question: on a site neither tool has seen, with the same model and the same money, what does each find, what does each
report wrongly, and what does each miss?

## Set-up
- **Site:** new, built by a session of its own that builds nothing else here. Ordinary shop-like application, two user
  roles, about 20 planted flaws of mixed kinds and about 20 look-alikes that are safe. Its answer list is not committed,
  not read by the verifier or by any session that works on the harness, and is opened once, after the last run.
- **Tools:** the harness at a named commit of `main`, and Strix at a named release. Neither is changed between the runs.
- **Model:** the newest DeepSeek Pro model that OpenRouter offers on the day, by its exact dated name, the same for both.
- **What each gets:** the address, two accounts, the same scope text. No source code, no hints, no list of addresses.
  The harness uses its own discovery. Writes are allowed for both; the site is reset before each run.
- **Limits:** the same amount per run: `ollama.max_cost_usd` for the harness, `--max-budget` for Strix; 3 hours each.
  Strix checks its limit after each answer and can go slightly over. The key gets a limit of its own at OpenRouter.
- **Runs:** one short trial each, then three each, because the results of both vary from run to run.

## What is counted
Planted flaws found (per run, in all three, in any), wrong reports, look-alikes reported, whether the proof given can be
repeated by hand, cost and time. A report counts as found only when address, input and kind fit. The scoring rules are
fixed before the first run. The owner gets the losing numbers too.

## Cost
Six runs at 5 USD and two trials at 1 USD: 32 USD at most, so a limit of 35 USD on the key. Not known beforehand: whether
5 USD is enough for either tool to finish. The trials show it; a higher amount is asked for, never taken.

## Needs from the owner
1. An OpenRouter key limited to 35 USD, entered through the secure form or on the owner's computer, never in chat.
2. A place with Docker, which Strix requires. The cloud sessions have none, so the runs happen on the owner's computer.

## Order
Site: any time. Runs: after round 7 is in `main`, on that commit.
