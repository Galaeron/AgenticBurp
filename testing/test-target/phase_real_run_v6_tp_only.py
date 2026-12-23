"""
Same as phase_real_run_v5.py, but scoped to just the 12 true-positive
exchanges (not the full 22) -- a faster, still-meaningful sample given
this hardware's real per-call latency at concurrency=1, chosen after 3
full-22-exchange attempts all got corrupted by the circuit breaker
(root cause: a stray duplicate `ollama serve` process, fixed) and a 4th
clean attempt proved too slow to finish in a reasonable session window.
"""
import asyncio
import json
import sys
import time
import yaml
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
HARNESS_DIR = PROJECT_ROOT / "harness"
TEST_TARGET_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(HARNESS_DIR))
sys.path.insert(0, str(TEST_TARGET_DIR))

import store
store._DB_PATH = "/tmp/pixelmart_real_state_v6.db"
import cache
cache.init_cache(db_path="/tmp/pixelmart_real_cache_v6.db")

import orchestrator as orch_mod
from models import HttpExchange

with open(HARNESS_DIR / "config.yaml") as f:
    config = yaml.safe_load(f)

orch = orch_mod.Orchestrator(config)


async def main():
    with open("C:/tmp/pixelmart_exchanges_tp_only.json") as f:
        exchanges_raw = json.load(f)

    results = []
    for idx, e in enumerate(exchanges_raw):
        exchange = HttpExchange(
            url=e["url"], method=e["method"], request_headers=e["request_headers"],
            request_body=e["request_body"], response_status=e["response_status"],
            response_headers=e["response_headers"], response_body=e["response_body"],
        )
        t0 = time.monotonic()
        try:
            result = await orch.analyze(exchange)
            elapsed = time.monotonic() - t0
            results.append({
                "exchange_index": idx, "label": e["label"],
                "dispatched_agents": result.dispatched_agents,
                "findings": [f.model_dump() for r in result.agent_reports for f in r.findings],
                "summary": result.summary, "elapsed_seconds": round(elapsed, 1), "error": None,
            })
            print(f"[{idx:2d}] {elapsed:6.1f}s  {e['label']}", flush=True)
            print(f"      dispatched: {result.dispatched_agents}", flush=True)
            for r in result.agent_reports:
                for f in r.findings:
                    print(f"      -> {f.vulnerability_class} (conf={f.confidence}, sev={f.severity})", flush=True)
        except Exception as exc:
            elapsed = time.monotonic() - t0
            results.append({
                "exchange_index": idx, "label": e["label"], "dispatched_agents": [],
                "findings": [], "summary": None, "elapsed_seconds": round(elapsed, 1), "error": repr(exc),
            })
            print(f"[{idx:2d}] {elapsed:6.1f}s  {e['label']}  ERROR: {exc!r}", flush=True)

    with open("/tmp/pixelmart_real_results_v6_tp_only.json", "w") as f:
        json.dump({"results": results}, f, indent=2)

    total_time = sum(r["elapsed_seconds"] for r in results)
    n_errors = sum(1 for r in results if r["error"])
    print(flush=True)
    print(f"Ran {len(results)} TP exchanges through the REAL orchestrator with REAL Ollama calls.", flush=True)
    print(f"Total wall time: {total_time:.1f}s. Errors: {n_errors}.", flush=True)
    print(f"Full results -> /tmp/pixelmart_real_results_v6_tp_only.json", flush=True)


asyncio.run(main())
