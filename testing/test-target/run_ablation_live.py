#!/usr/bin/env python3
"""
A-F architecture ablation -- OWNER/LIVE run (P2-2, via RB-7).

Drives harness.ablation_harness's variants through the REAL orchestrator with
a real (unstubbed) Ollama model, over the existing captured PixelMart
(test-target) corpus, and renders RB-7's comparison table. Reuses
harness.ablation_harness (variant definitions, RunMetrics, aggregate,
render_table, run_variant_async) and testing.score.score() (scoring math,
via run_variant_async) -- this script only supplies corpus loading, per-run
DB isolation and a live entrypoint, mirroring how
testing/blind-target-2/run_blind_eval.py plugs a live model into an
otherwise-importable, side-effect-free module (ablation_harness.py
deliberately ships no `__main__` block of its own).

E (minus-graph-loop) is NOT run here: ablation_harness.NO_GRAPH_RESIDUAL
documents why analyze() cannot distinguish it from A (the graph loop is only
reachable via investigate_engagement, a separate entry point). Its row is
omitted rather than printed as an unmeasured duplicate of A's.

Corpus: C:\\tmp\\pixelmart_exchanges.json -- 22 exchanges captured previously
by testing/test-target/capture_exchanges.py against a live PixelMart
instance. This run does NOT need PixelMart running: it replays the captured
request/response pairs through the orchestrator, exactly like
blind-target-2's own driver. Ground truth comes from
testing.score._LABEL_CATEGORY (TP1..TP12 minus TP8, matched by each
exchange's label prefix before its ": description") -- never from
ANSWER_KEY.md, which this script does not read.

Each (variant, repeat) gets its own fresh state+cache DB: harness.cache keys
a cached AnalysisResponse by exchange-content-hash + model + prompt version
only, NOT by config (harness/cache.py:compute_exchange_hash) -- sharing a
cache across variants would let variant A's real result silently get served
back for variant C's supposedly-agent-free run of the same exchange.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

DEFAULT_EXCHANGES_PATH = r"C:\tmp\pixelmart_exchanges.json"
DEFAULT_DB_ROOT = Path(r"C:\tmp\ablation_live")
DEFAULT_OUT_JSON = r"C:\tmp\ablation_results.json"
DEFAULT_OUT_MD = r"C:\tmp\ablation_table.md"

# E excluded -- see module docstring / ablation_harness.NO_GRAPH_RESIDUAL.
VARIANT_KEYS_TO_RUN = ("A", "B", "C", "D", "F")


def build_label_category(exchanges: list[dict]) -> dict[str, str]:
    """Map each exchange's exact `label` string to its OWASP ground-truth
    category via testing.score._LABEL_CATEGORY, matched on the label's
    "TPn"/"TNn" prefix before the first ':'. Labels with no TP-mapped prefix
    (TN*, the 4 unlabeled "setup: ..." exchanges, TP8) are left out of the
    map -- testing.score.score() treats an unmapped label as benign, which is
    correct for TN*/setup and matches score.py's own TP8 exclusion (race
    condition, not provable from one sequential exchange)."""
    from testing.score import _LABEL_CATEGORY
    out = {}
    for e in exchanges:
        label = e.get("label") or ""
        prefix = label.split(":", 1)[0].strip()
        cat = _LABEL_CATEGORY.get(prefix)
        if cat:
            out[label] = cat
    return out


def load_base_config() -> dict:
    import yaml
    with open(PROJECT_ROOT / "harness" / "config.yaml") as f:
        return yaml.safe_load(f)


def load_exchanges(path=DEFAULT_EXCHANGES_PATH) -> list[dict]:
    with open(path) as f:
        return json.load(f)


async def _run_one(variant, cfg: dict, exchanges: list[dict], label_category: dict,
                    *, state_db, cache_db):
    """Run one (variant, repeat) with its OWN isolated circuit-breaker state and
    a loud starvation check, returning (RunMetrics, health).

    Isolation is the fix for the 2026-09-22 failure documented in
    reviews/2026-09-22/ABLATION_P2-2.md: because the "ollama" breaker is a
    process-wide singleton, variant A's timeout cascade tripped it OPEN and
    every later variant in the same process (D, F) then silently degenerated to
    C's zero-agent floor -- indistinguishable in the numbers from "the model
    found nothing." `scoped_ollama_breaker` (B2-2) gives this run a fresh CLOSED
    breaker and rolls its state back on exit, so no variant can poison the next.
    We additionally take a before/after failure delta so a run that tripped and
    then healed within the 60s cooldown is still FLAGGED, not silently averaged
    in (report rec #3: a starvation cascade must be surfaced in the output).
    """
    from harness import store
    from harness import cache as cache_mod
    from harness.ablation_harness import MARKER, run_variant_async
    from harness.orchestrator import Orchestrator
    from harness.circuit_breaker import (
        scoped_ollama_breaker, raise_if_ollama_starved, CircuitStarvationError,
        CircuitState,
    )

    store._DB_PATH = str(state_db)
    cache_mod.init_cache(db_path=str(cache_db))

    clean_cfg = {k: v for k, v in cfg.items() if k != MARKER}
    orch = Orchestrator(clean_cfg)

    with scoped_ollama_breaker() as breaker:
        before = breaker.get_stats()
        calls0 = orch.ollama.model_call_count
        ptok0 = orch.ollama.model_prompt_tokens
        ctok0 = orch.ollama.model_completion_tokens
        metrics = await run_variant_async(
            variant, exchanges, orch, label_category=label_category)
        after = breaker.get_stats()
        # Real model-call count + token usage for THIS run, read off the single
        # OllamaClient every call (agent/coordinator/critique) shares. This is
        # the cost axis P2-2 needs -- the effort budget's agent-token wiring is
        # inert, so RunMetrics.cost_tokens is 0; these are the real numbers.
        model_calls = orch.ollama.model_call_count - calls0
        model_prompt_tokens = orch.ollama.model_prompt_tokens - ptok0
        model_completion_tokens = orch.ollama.model_completion_tokens - ctok0
        # Deltas within THIS run's window (scoped reset zeroed the consecutive
        # counters but not the process-lifetime totals, so read a delta).
        failures = after.total_failures - before.total_failures
        opened_during = any(
            st == CircuitState.OPEN
            for st, _ in after.state_changes[len(before.state_changes):]
        )
        ended_open = breaker.is_open
        try:
            raise_if_ollama_starved(context=f"variant {variant.key}")
            starved_error = None
        except CircuitStarvationError as e:
            starved_error = str(e)
    health = {
        "breaker_failures": failures,
        "breaker_opened_during_run": bool(opened_during),
        "breaker_ended_open": bool(ended_open),
        "starved": bool(opened_during or ended_open),
        "starved_error": starved_error,
        "model_calls": model_calls,
        "model_prompt_tokens": model_prompt_tokens,
        "model_completion_tokens": model_completion_tokens,
        "model_total_tokens": model_prompt_tokens + model_completion_tokens,
    }
    return metrics, health


def run_live(*, repeats: int = 1, variant_keys=VARIANT_KEYS_TO_RUN,
             exchanges_path=DEFAULT_EXCHANGES_PATH, db_root: Path = DEFAULT_DB_ROOT,
             out_json: str = DEFAULT_OUT_JSON, out_md: str = DEFAULT_OUT_MD,
             num_ctx: int | None = 8192) -> dict:
    from harness.ablation_harness import VARIANTS, VariantResult, aggregate, render_table

    base_config = load_base_config()
    # Owner-run override, held in memory only -- config.yaml stays at its safe
    # committed default (AGENTS.md config hazard). Pinning num_ctx keeps the
    # model fully GPU-resident on this box (qwen3:8b: 6.2GB/100% GPU at 8192 vs
    # 10GB/41%-CPU at its 32768 default), which is what prevents the per-call
    # timeouts that tripped the breaker on 2026-09-22. Harness prompts here
    # measured p99 < 4k tokens, so 8192 is ample headroom. num_ctx=None leaves
    # Ollama's default untouched (to reproduce the original slow path).
    if num_ctx:
        base_config.setdefault("ollama", {})["num_ctx"] = int(num_ctx)
    exchanges = load_exchanges(exchanges_path)
    label_category = build_label_category(exchanges)
    print(f"[*] {len(exchanges)} exchanges, {len(label_category)} scored labels "
          f"(TP/TN via testing.score._LABEL_CATEGORY)")
    print(f"[*] variants: {', '.join(variant_keys)}  repeats={repeats}  "
          f"num_ctx={num_ctx or 'ollama-default'}")

    variants = [v for v in VARIANTS if v.key in variant_keys]
    results = []
    starved = []  # per-run records excluded from any aggregate, surfaced loudly
    health_by_run = []
    for v in variants:
        cfg = v.config_transform(base_config)
        runs = []
        for i in range(repeats):
            run_dir = db_root / v.key / f"run{i}"
            run_dir.mkdir(parents=True, exist_ok=True)
            t0 = time.monotonic()
            print(f"[{time.strftime('%H:%M:%S')}] variant {v.key} ({v.name}) "
                  f"repeat {i + 1}/{repeats} starting...", flush=True)
            metrics, health = asyncio.run(_run_one(
                v, cfg, exchanges, label_category,
                state_db=run_dir / "state.db", cache_db=run_dir / "cache.db",
            ))
            el = time.monotonic() - t0
            flag = "  [!! STARVED -- EXCLUDED]" if health["starved"] else ""
            print(f"[{time.strftime('%H:%M:%S')}] variant {v.key} repeat {i + 1}/{repeats} "
                  f"done in {el:.1f}s: tp={metrics.tp} fp={metrics.fp} fn={metrics.fn} "
                  f"model_calls={health['model_calls']} "
                  f"model_tokens={health['model_total_tokens']} "
                  f"wall={metrics.wall_time_s:.1f}s "
                  f"ttff={metrics.time_to_first_finding_s} "
                  f"breaker_failures={health['breaker_failures']}{flag}", flush=True)
            rec = {"variant": v.key, "repeat": i, **health,
                   "tp": metrics.tp, "fp": metrics.fp, "fn": metrics.fn,
                   "wall_time_s": metrics.wall_time_s}
            health_by_run.append(rec)
            if health["starved"]:
                # A starved run's tp/fp/fn are the zero-agent floor by artifact,
                # NOT a measurement of this variant -- never let it into the mean
                # (exactly the misreading the 2026-09-22 report had to undo).
                starved.append(rec)
            else:
                runs.append(metrics)
        results.append(VariantResult(variant=v, runs=runs))

    table = render_table(results)
    print("\n" + table)
    if starved:
        print(f"\n[!!] {len(starved)} run(s) STARVED (breaker tripped) and were "
              f"EXCLUDED from the table above -- these are not valid measurements:")
        for r in starved:
            print(f"     - variant {r['variant']} repeat {r['repeat']}: "
                  f"failures={r['breaker_failures']} ended_open={r['breaker_ended_open']}")
    else:
        print("\n[ok] no run was starved -- every row above is a clean, "
              "breaker-healthy measurement.")

    # Per-variant model-cost means over the CLEAN (non-starved) runs only, so
    # the cost axis matches the recall/precision rows (same excluded runs).
    cost_by_variant = {}
    for v in variants:
        clean = [r for r in health_by_run
                 if r["variant"] == v.key and not r["starved"]]
        if clean:
            n = len(clean)
            cost_by_variant[v.key] = {
                "n_clean": n,
                "model_calls_mean": round(sum(r["model_calls"] for r in clean) / n, 2),
                "model_total_tokens_mean": round(
                    sum(r["model_total_tokens"] for r in clean) / n, 1),
                "model_calls_per_exchange_mean": round(
                    sum(r["model_calls"] for r in clean) / n / max(len(exchanges), 1), 3),
            }
        else:
            cost_by_variant[v.key] = {"n_clean": 0}

    out = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "repeats": repeats,
        "num_ctx": num_ctx,
        "variants_run": list(variant_keys),
        "variants_skipped": [v.key for v in VARIANTS if v.key not in variant_keys],
        "corpus": str(exchanges_path),
        "n_exchanges": len(exchanges),
        "n_scored_labels": len(label_category),
        "results": [aggregate(r) for r in results],
        "model_cost_by_variant": cost_by_variant,
        "run_health": health_by_run,
        "starved_runs_excluded": starved,
    }
    Path(out_json).write_text(json.dumps(out, indent=2))
    Path(out_md).write_text(table + "\n")
    print(f"\nresults -> {out_json}\ntable -> {out_md}")
    return out


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--repeats", type=int, default=1)
    p.add_argument("--variants", default=",".join(VARIANT_KEYS_TO_RUN))
    p.add_argument("--num-ctx", type=int, default=8192,
                   help="Ollama options.num_ctx to pin (owner override; keeps "
                        "the model GPU-resident on VRAM-limited hardware). "
                        "Pass 0 to leave Ollama's default untouched.")
    args = p.parse_args()
    run_live(repeats=args.repeats, variant_keys=tuple(args.variants.split(",")),
             num_ctx=(args.num_ctx or None))
