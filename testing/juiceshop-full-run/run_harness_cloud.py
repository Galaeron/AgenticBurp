"""
Cloud-model variant of run_harness.py: same 50 captured Juice Shop
exchanges, but coordinator + all specialist agents forced to cloud
models (gemma4:31b-cloud / glm-5.3-flash:cloud) instead of the local
qwen3:8b defaults. Fresh, isolated state/cache DBs so this run doesn't
collide with the existing qwen3:8b run's persisted findings.
"""
import asyncio
import json
import sys
import time
import traceback
from pathlib import Path

import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
HARNESS_DIR = PROJECT_ROOT / "harness"
RUN_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(HARNESS_DIR))

import store
store._DB_PATH = str(RUN_DIR / "juiceshop_cloud_state.db")
import cache
cache.init_cache(db_path=str(RUN_DIR / "juiceshop_cloud_cache.db"))

import orchestrator as orch_mod
from models import HttpExchange

with open(HARNESS_DIR / "config.yaml") as f:
    config = yaml.safe_load(f)

config.setdefault("validators", {})["active_enabled"] = True
config["validators"]["allow_mutating_replay"] = True
config["validators"]["max_burst_size"] = 1

AGENT_MODEL = "qwen3:8b"
COORD_MODEL = "gemma4:31b-cloud"

config["coordinator"]["model"] = COORD_MODEL
config["agent_defaults"]["model"] = AGENT_MODEL
for agent_cfg in config["agents"].values():
    agent_cfg["model"] = AGENT_MODEL
config["critique"]["model"] = AGENT_MODEL
config["surface_prioritization"]["model"] = AGENT_MODEL

orch = orch_mod.Orchestrator(config)


async def main():
    with open(RUN_DIR / "exchanges.json") as f:
        exchanges_raw = json.load(f)

    jsonl_path = RUN_DIR / "results_cloud.jsonl"
    jsonl_f = open(jsonl_path, "w")

    results = []
    run_start = time.monotonic()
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

        results.append(entry)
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

    with open(RUN_DIR / "results_cloud.json", "w") as f:
        json.dump({"results": results}, f, indent=2)

    total_time = sum(r["elapsed_seconds"] for r in results)
    n_errors = sum(1 for r in results if r["error"])
    total_findings = sum(len(r["findings"]) for r in results)
    confirmed_findings = sum(1 for r in results for f in r["findings"] if f.get("confirmed"))
    total_validations = sum(len(r["validation_reports"]) for r in results)
    confirmed_validations = sum(1 for r in results for v in r["validation_reports"] if v.get("confirmed"))
    print()
    print(f"DONE. Ran {len(results)} exchanges through the REAL orchestrator, cloud models ({COORD_MODEL} coordinator / {AGENT_MODEL} agents), active validators ON.")
    print(f"Total per-exchange time: {total_time:.1f}s ({total_time/60:.1f}m). Errors: {n_errors}.")
    print(f"Findings: {total_findings} total, {confirmed_findings} confirmed=True.")
    print(f"Validation runs: {total_validations} total, {confirmed_validations} confirmed=True.")
    print(f"Full results -> {RUN_DIR / 'results_cloud.json'} (also streamed to results_cloud.jsonl)")


asyncio.run(main())
