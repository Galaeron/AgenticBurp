"""
Resumes run_harness.py from exchange index START_INDEX, using the SAME
state/cache DBs as the original run (so per-host accumulated findings
context carries over), appending to the same results.jsonl. Needed
because the original run crashed at exchange 42 on a request_body
serialization bug (fixed in exchanges.json directly), losing nothing --
42 real results were already flushed to results.jsonl before the crash.
"""
import asyncio
import json
import sys
import time
import traceback
from pathlib import Path

import yaml

START_INDEX = 42

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
HARNESS_DIR = PROJECT_ROOT / "harness"
RUN_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(HARNESS_DIR))

import store
store._DB_PATH = str(RUN_DIR / "juiceshop_full_state.db")
import cache
cache.init_cache(db_path=str(RUN_DIR / "juiceshop_full_cache.db"))

import orchestrator as orch_mod
from models import HttpExchange

with open(HARNESS_DIR / "config.yaml") as f:
    config = yaml.safe_load(f)

config.setdefault("validators", {})["active_enabled"] = True
config["validators"]["allow_mutating_replay"] = True
config["validators"]["max_burst_size"] = 1

orch = orch_mod.Orchestrator(config)


async def main():
    with open(RUN_DIR / "exchanges.json") as f:
        exchanges_raw = json.load(f)

    jsonl_f = open(RUN_DIR / "results.jsonl", "a")

    run_start = time.monotonic()
    for idx in range(START_INDEX, len(exchanges_raw)):
        e = exchanges_raw[idx]
        exchange = HttpExchange(
            url=e["url"], method=e["method"], request_headers=e["request_headers"],
            request_body=e["request_body"], response_status=e["response_status"],
            response_headers=e["response_headers"], response_body=e["response_body"],
        )
        t0 = time.monotonic()
        try:
            result = await orch.analyze(exchange)
            elapsed = time.monotonic() - t0
            entry = {
                "exchange_index": idx,
                "label": e["label"],
                "ground_truth": e.get("ground_truth"),
                "ground_truth_note": e.get("note", ""),
                "dispatched_agents": result.dispatched_agents,
                "findings": [f.model_dump() for r in result.agent_reports for f in r.findings],
                "components": [c.model_dump() for r in result.agent_reports for c in r.components],
                "validation_reports": [v.model_dump() for v in result.validation_reports],
                "summary": result.summary,
                "elapsed_seconds": round(elapsed, 1),
                "error": None,
            }
        except Exception as exc:
            elapsed = time.monotonic() - t0
            entry = {
                "exchange_index": idx, "label": e["label"],
                "ground_truth": e.get("ground_truth"), "ground_truth_note": e.get("note", ""),
                "dispatched_agents": [], "findings": [], "components": [],
                "validation_reports": [], "summary": None,
                "elapsed_seconds": round(elapsed, 1),
                "error": repr(exc), "traceback": traceback.format_exc(),
            }

        jsonl_f.write(json.dumps(entry) + "\n")
        jsonl_f.flush()

        total_elapsed = time.monotonic() - run_start
        print(f"[{idx+1:2d}/{len(exchanges_raw)}] {entry['elapsed_seconds']:6.1f}s (total {total_elapsed/60:5.1f}m)  gt={entry['ground_truth']:16s} {e['label']}", flush=True)
        if entry["error"]:
            print(f"      ERROR: {entry['error']}", flush=True)
        else:
            print(f"      dispatched: {entry['dispatched_agents']}", flush=True)
            for fnd in entry["findings"]:
                print(f"      -> {fnd.get('vulnerability_class')} (conf={fnd.get('confidence')}, sev={fnd.get('severity')}, confirmed={fnd.get('confirmed')})", flush=True)
            for v in entry["validation_reports"]:
                print(f"      VALIDATOR {v.get('validator')} -> status={v.get('status')} confirmed={v.get('confirmed')} conf={v.get('confidence')}", flush=True)

    jsonl_f.close()

    # Rebuild the combined results.json from the full, now-complete jsonl.
    all_results = [json.loads(line) for line in open(RUN_DIR / "results.jsonl")]
    with open(RUN_DIR / "results.json", "w") as f:
        json.dump({"results": all_results}, f, indent=2)

    total_time = sum(r["elapsed_seconds"] for r in all_results)
    n_errors = sum(1 for r in all_results if r["error"])
    total_findings = sum(len(r["findings"]) for r in all_results)
    confirmed_findings = sum(1 for r in all_results for f in r["findings"] if f.get("confirmed"))
    total_validations = sum(len(r["validation_reports"]) for r in all_results)
    confirmed_validations = sum(1 for r in all_results for v in r["validation_reports"] if v.get("confirmed"))
    print()
    print(f"DONE. Ran {len(all_results)} exchanges total through the REAL orchestrator, REAL Ollama calls, active validators ON.")
    print(f"Total per-exchange time: {total_time:.1f}s ({total_time/60:.1f}m). Errors: {n_errors}.")
    print(f"Findings: {total_findings} total, {confirmed_findings} confirmed=True.")
    print(f"Validation runs: {total_validations} total, {confirmed_validations} confirmed=True.")
    print(f"Full results -> {RUN_DIR / 'results.json'}")


asyncio.run(main())
