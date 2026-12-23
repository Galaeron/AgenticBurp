"""
False-positive benchmark (POST-CRITIQUE, the number a user actually sees).

The routing A/B measured FP on RAW agent.run output, which bypasses the
critique pass -- that is why it read 6/6. This runs the true negatives through
the REAL orchestrator.analyze() pipeline (critique ON), which is what the Burp
extension calls, and reports the findings that actually survive, bucketed by
confidence. Use this as the BEFORE/AFTER gate for any FP-reduction change.

Safety: active validation, mutating replay, and autonomous discovery are all
force-disabled in memory, and state/cache go to temp DBs -- so this sends NO
traffic to any target and does not touch the tracked DBs.

Run TNs only (default, ~20 min) or add TPs with INCLUDE_TP=1 (adds ~30 min) to
watch recall at the same time.
"""
import asyncio, json, os, sys, statistics
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
HARNESS_DIR = PROJECT_ROOT / "harness"
sys.path.insert(0, str(HARNESS_DIR))

import store
store._DB_PATH = r"C:\tmp\fp_bench_state.db"
import cache
cache.init_cache(db_path=r"C:\tmp\fp_bench_cache.db")

import yaml
from orchestrator import Orchestrator
from models import HttpExchange

EXCHANGES = r"C:\tmp\pixelmart_exchanges.json"
OUT = r"C:\tmp\fp_benchmark_results.json"
THRESHOLDS = [0.0, 0.5, 0.7]
INCLUDE_TP = os.environ.get("INCLUDE_TP") == "1"

cfg = yaml.safe_load(open(HARNESS_DIR / "config.yaml"))
# Force every side-effecting subsystem OFF -- this benchmark only measures the
# passive analysis pipeline's findings, never sends real traffic.
cfg.setdefault("validators", {})["active_enabled"] = False
cfg["validators"]["allow_mutating_replay"] = False
cfg.setdefault("autonomous_discovery", {})["enabled"] = False

orch = Orchestrator(cfg)
raw = json.load(open(EXCHANGES))
wanted = ("TN", "TP") if INCLUDE_TP else ("TN",)
tests = [e for e in raw if e["label"][:2] in wanted and not e["label"].startswith("TP8")]

async def main():
    rows = []
    for k, e in enumerate(tests):
        ex = HttpExchange(url=e["url"], method=e["method"], request_headers=e["request_headers"],
                          request_body=e["request_body"], response_status=e["response_status"],
                          response_headers=e["response_headers"], response_body=e["response_body"])
        res = await orch.analyze(ex)
        findings = []
        for ar in (res.agent_reports or []):
            for f in (ar.findings or []):
                findings.append({"agent": ar.agent, "class": f.vulnerability_class,
                                 "confidence": f.confidence, "severity": f.severity, "basis": f.basis,
                                 "summary": (f.summary or "")[:120]})
        rows.append({"label": e["label"], "findings": findings})
        top = max((f["confidence"] for f in findings), default=0.0)
        print(f"[{k:2}] {e['label'][:46]:46} findings={len(findings):2} top_conf={top:.2f}")
        for f in findings:
            print(f"        {f['agent']:16} {f['class']:28} conf={f['confidence']} sev={f['severity']}")
        json.dump({"rows": rows}, open(OUT, "w"), indent=2)

    print("\n================ FP BENCHMARK ================")
    tn = [r for r in rows if r["label"].startswith("TN")]
    tp = [r for r in rows if r["label"].startswith("TP")]
    for th in THRESHOLDS:
        fp = sum(1 for r in tn if any(f["confidence"] >= th for f in r["findings"]))
        print(f"TN false-positive exchanges @conf>={th}:  {fp}/{len(tn)}")
    if tp:
        for th in THRESHOLDS:
            hit = sum(1 for r in tp if r["findings"] and any(f["confidence"] >= th for f in r["findings"]))
            print(f"TP exchanges with a finding @conf>={th}:  {hit}/{len(tp)}  (recall proxy -- grade classes separately)")
    print(f"\nfull rows -> {OUT}")

asyncio.run(main())
