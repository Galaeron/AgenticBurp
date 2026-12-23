"""
A/B: does the cloud-32B coordinator's tighter routing (~4.0 agents) cost any
DETECTIONS vs fast_path's blunt routing (~5.8 agents)?

Design (noise-free, single-pass): for each labeled PixelMart exchange, run
the UNION of (fast_path-set UNION coordinator-set) specialist agents exactly
ONCE, then compute each arm's result by set-selection over the SAME agent
outputs. Because both arms read one identical execution, any per-agent LLM
sampling noise is shared by both arms -- so the only thing that can differ
between arm A and arm B is which agents were dispatched. That isolates the
routing effect exactly.

Arm A = fast_path routing.   Arm B = cloud-32B coordinator routing.
A TP is "detected" by an arm iff some agent IN THAT ARM produced a finding
whose class matches the TP. If recall(B) == recall(A), the 31% cut costs no
detections; any miss is printed with the exact dropped agent responsible.

Agents run DIRECTLY (not orch.analyze) to isolate routing from active
validation / early termination / autonomous discovery / prior-findings.
No target traffic. State/cache go to temp DBs (tracked DBs untouched).
"""
import asyncio, json, sys, time, statistics
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
HARNESS_DIR = PROJECT_ROOT / "harness"
sys.path.insert(0, str(HARNESS_DIR))

import store
store._DB_PATH = r"C:\tmp\ab_routing_state.db"
import cache
cache.init_cache(db_path=r"C:\tmp\ab_routing_cache.db")

import yaml, fast_path
from orchestrator import Orchestrator
from coordinator import Coordinator
from models import HttpExchange

COORD_MODEL = "gemma4:31b-cloud"
EXCHANGES = r"C:\tmp\pixelmart_exchanges.json"
OUT = r"C:\tmp\ab_routing_recall_results.json"
MAX_BODY = 6000

# TP -> substrings that count as a correct detection of that TP's vuln class.
# TP8 (race condition) excluded: not provable from a single sequential exchange.
KEYWORDS = {
    "TP1": ["sql"], "TP2": ["sql"],
    "TP3": ["idor", "object-level", "object level", "access control", "bola", "authorization"],
    "TP4": ["idor", "object-level", "object level", "access control", "bola", "authorization"],
    "TP5": ["xss", "cross-site script", "cross site script", "scripting"],
    "TP6": ["xss", "cross-site script", "cross site script", "scripting"],
    "TP7": ["business", "logic", "workflow"],
    "TP9": ["ssrf", "request forgery", "server-side request"],
    "TP10": ["path", "traversal", "directory", "file inclusion", "lfi", "disclosure", "source"],
    "TP11": ["jwt", "alg", "signature", "token", "authentication bypass"],
    "TP12": ["auth", "access control", "misconfig", "exposure", "disclosure", "sensitive"],
}

cfg = yaml.safe_load(open(HARNESS_DIR / "config.yaml"))
orch = Orchestrator(cfg)
AVAIL = sorted(orch.agent_manager.get_enabled_agents())
coord = Coordinator(orch.ollama, {"model": COORD_MODEL, "temperature": 0.1, "max_body_chars": MAX_BODY})

raw = json.load(open(EXCHANGES))
tests = [e for e in raw if e["label"][:2] in ("TP", "TN") and not e["label"].startswith("TP8")]

def prefix(label): return label.split(":")[0].strip()
def matches(cls, kws):
    c = (cls or "").lower(); return any(k in c for k in kws)

async def run_agent(name, ex):
    rep = await orch.agent_manager.get_agent(name).run(ex, MAX_BODY, "", None)
    return [f.vulnerability_class for f in rep.findings], rep.raw_error

async def main():
    rows = []
    tp_A = tp_B = tp_n = 0
    tn_fp_A = tn_fp_B = tn_n = 0
    fpsz, cosz = [], []
    misses = []
    for k, e in enumerate(tests):
        ex = HttpExchange(url=e["url"], method=e["method"], request_headers=e["request_headers"],
                          request_body=e["request_body"], response_status=e["response_status"],
                          response_headers=e["response_headers"], response_body=e["response_body"])
        fp_agents, _ = fast_path.select_fast_path_agents(ex, set(AVAIL))
        fp_set = set(fp_agents) if fp_agents else set(AVAIL)
        co_list, reason = await coord.choose_agents(ex, AVAIL)
        co_set = set(co_list); fb = reason.startswith("fallback")
        union = fp_set | co_set
        fpsz.append(len(fp_set)); cosz.append(len(co_set))

        t0 = time.time(); by_agent = {}; errs = 0
        for name in sorted(union):
            classes, err = await run_agent(name, ex)
            by_agent[name] = classes
            if err: errs += 1
        dt = time.time() - t0

        lab = e["label"]; pfx = prefix(lab)
        if pfx.startswith("TP"):
            kws = KEYWORDS[pfx]
            detectors = {n for n, cs in by_agent.items() if any(matches(c, kws) for c in cs)}
            a = bool(detectors & fp_set); b = bool(detectors & co_set)
            tp_n += 1; tp_A += a; tp_B += b
            drop = sorted((detectors & fp_set) - co_set)
            if a and not b:
                misses.append((lab, drop))
            print(f"[{k:2}] {lab[:46]:46} fp={len(fp_set)} co={len(co_set)}{' FB' if fb else '  '} "
                  f"A={'HIT' if a else 'miss'} B={'HIT' if b else 'miss'}  {dt:4.0f}s"
                  + (f"  <-- B DROPPED {drop}" if (a and not b) else ""))
            rows.append({"label": lab, "fp": sorted(fp_set), "co": sorted(co_set),
                         "detectors": sorted(detectors), "armA": a, "armB": b, "fallback": fb})
        else:  # TN
            any_find = {n for n, cs in by_agent.items() if cs}
            fpv = bool(any_find & fp_set); bpv = bool(any_find & co_set)
            tn_n += 1; tn_fp_A += fpv; tn_fp_B += bpv
            print(f"[{k:2}] {lab[:46]:46} fp={len(fp_set)} co={len(co_set)}{' FB' if fb else '  '} "
                  f"FP_A={'yes' if fpv else 'no'} FP_B={'yes' if bpv else 'no'}  {dt:4.0f}s")
            rows.append({"label": lab, "fp": sorted(fp_set), "co": sorted(co_set),
                         "fp_A": fpv, "fp_B": bpv, "fallback": fb})
        json.dump({"rows": rows}, open(OUT, "w"), indent=2)  # checkpoint

    print("\n================ A/B RESULT ================")
    print(f"dispatch size/exchange:  fast_path mean {statistics.mean(fpsz):.1f}   coordinator mean {statistics.mean(cosz):.1f}")
    print(f"TP DETECTION RECALL (n={tp_n}):  fast_path {tp_A}/{tp_n}   coordinator {tp_B}/{tp_n}")
    print(f"TN false-positive exchanges (n={tn_n}):  fast_path {tn_fp_A}/{tn_n}   coordinator {tn_fp_B}/{tn_n}")
    if misses:
        print("DETECTIONS THE CUT COST (arm A hit, arm B missed):")
        for lab, drop in misses:
            print(f"   {lab}  -- coordinator dropped: {drop}")
    else:
        print("DETECTIONS THE CUT COST: NONE -- coordinator's tighter routing lost no TP detection.")
    print(f"\nfull rows -> {OUT}")

asyncio.run(main())
