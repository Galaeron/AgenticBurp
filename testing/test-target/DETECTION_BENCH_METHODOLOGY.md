# Detection benchmark — how to check if a change actually improves detection

This is the fast feedback loop for "did my change help or hurt detection?"
It is designed so you almost never re-run all the slow LLM agents.

**If you are a less-powerful model: follow the numbered steps literally. Do not
improvise. The commands are copy-paste. The decision table tells you exactly
which command to run for what you changed.**

---

## Why it's fast (the one idea)

Each LLM agent takes ~55s per call and the GPU can't parallelize, so a full
fresh run is ~2 hours. But the agents are **deterministic** (same input → same
output), so their outputs are **cached** in a fixture keyed by
`(exchange, agent, model, prompt_version)`. `prompt_version` is a hash of the
agent's prompt, so:

- **Editing one agent's prompt** changes only its key → the bench re-runs
  **only that agent**, reads the rest from cache.
- **Changing the `anomaly` agent** (pure Python) or **routing** or **gating**
  runs **zero** LLM calls → the bench finishes in **seconds**.

You pay the full ~2h **once** to build the fixture. After that, iteration is
fast.

---

## Files (all in `testing/test-target/`)

| File | What it is |
|---|---|
| `detection_fixture.py` | The cache. Builds/serves agent findings. Run its `build` once. |
| `bench.py` | The evaluator. Run this every time you want a score. |
| `fixture/detection_fixture.json` | The cache data (auto-created). |
| `fixture/bench_last.json` | Last run's result, for the flip-diff (auto-created). |
| `ab_routing_recall.py` | The **slow, full** recall gate (~1.5h). Ship-gate only. |

The "answer key" is the exchange labels themselves (`TP1: SQLi ...`,
`TN4: ... attack attempt`), already in `C:\tmp\pixelmart_exchanges.json`.

---

## Step 1 — First-time setup (do this ONCE, ~2 hours)

Pre-warm the cache. Run it in the background and leave it.

```bash
cd testing/test-target && python detection_fixture.py build
```

Optional, better but ~4h: `--samples 2` runs each pair twice and flags any
agent/exchange that is NOT deterministic (`*** FLAKY ***`). Flaky pairs can't be
trusted from cache — you'll `--refresh` them when they matter.

Check what's cached anytime:

```bash
cd testing/test-target && python detection_fixture.py stats
```

---

## Step 2 — The daily loop: run bench, read the flip-diff

After the fixture exists, get a score with:

```bash
cd testing/test-target && python bench.py --smoke
```

`--smoke` uses 8 representative exchanges (fast). Drop `--smoke` for all 18.

**Pick the command by what you changed:**

| You changed... | Command | Time | Why |
|---|---|---|---|
| `anomaly_detector.py` | `python bench.py --smoke` | ~seconds | anomaly runs live; LLM agents from cache |
| routing (`fast_path.py`, coordinator) | `python bench.py --smoke` | ~seconds | only re-selects cached findings |
| confidence gating / presentation | `python bench.py --smoke` | ~seconds | pure recompute |
| **one** agent's **prompt** (e.g. `sqli_agent.py`) | `python bench.py --smoke` | ~minutes | prompt hash changed → only that agent re-runs |
| shared agent code (`base_agent.py` user-prompt, `security.redact_headers`) | `python bench.py --smoke --refresh all` | ~full | prompt hash can't see it; force fresh |
| an agent's **model** (in `config.yaml`) | `python bench.py --smoke` | ~minutes | model is in the key → auto re-runs |

You almost never need `--refresh`. Use it only for the "shared agent code" row,
or to re-run a specific flaky agent: `--refresh sqli,xss`.

---

## Step 3 — Read the output

```
TP recall: 7/8    TN false positives: 1/6
FLIPS vs last run:
   TN4: FP -> clean
   TP5: HIT -> miss
```

- **TP recall** = how many true vulns were detected (any confidence). Higher is
  better. This is the number that must NOT drop.
- **TN false positives** = benign exchanges that produced a finding at/above the
  confidence gate (`--conf`, default 0.5). Lower is better.
- **FLIPS** = the exchanges whose result changed since your last run. **This is
  the signal.** `TN4: FP -> clean` means your change fixed a false positive.
  `TP5: HIT -> miss` means your change **broke a detection** — investigate or
  revert.

A change is good only if it flips a TN toward `clean` (or improves recall)
**without** flipping any TP toward `miss`.

---

## Step 4 — Before you ship: the two-gate rule

The smoke bench is a fast approximation. Before declaring a change done:

1. **FP gate:** `python bench.py` (full 18, not just smoke). FP must be down.
2. **Recall gate:** `python ab_routing_recall.py` (~1.5h, the authoritative
   recall check). TP recall must stay **9/11**.

**Never ship a change that lowers recall to fix a false positive.** If the two
gates disagree with the smoke run, trust the full gates.

---

## Pitfalls (read before trusting a number)

- **A `miss` can be model noise, not your change.** If a TP flips to `miss` and
  your change had nothing to do with that agent, re-run to confirm it's real
  before reacting. (This is rare — agents are mostly deterministic — but the
  `--samples 2` flaky flag tells you which agents to distrust.)
- **Smoke ≠ ship.** 8 exchanges is a directional signal, not proof. Always run
  the full two gates (Step 4) before calling a change done.
- **If you changed shared code and forgot `--refresh all`,** the bench will
  read stale cache and show no change. When in doubt after a base_agent /
  security / config edit: `--refresh all`.
- **Don't chase one exchange.** If a single TP flips run-to-run with no related
  code change, that's inherent single-pass variance, not a bug. Do not add
  prompt hacks to fix it.
- **This benchmark measures detection, not proof-of-exploitation.** A `HIT`
  means an agent named the vuln class, not that it was confirmed exploitable.

---

## Safety

`detection_fixture.py` calls agents directly, so no validators, no mutating
replay, and no autonomous discovery ever fire — it sends **no traffic to any
target**. State/cache DBs are redirected to `C:\tmp\detbench_*.db`, so the
tracked project DBs are never touched. Nothing here needs a target to be
running.
