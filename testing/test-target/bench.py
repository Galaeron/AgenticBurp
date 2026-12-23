"""
Swift detection benchmark.

Reads agent findings from the fixture cache (detection_fixture.py) and only
pays real LLM cost for what changed:
  - Edit an agent's prompt  -> the fixture key changes, so a normal run
    re-runs ONLY that agent. No flag needed.
  - Change the anomaly detector (pure Python) -> it always runs live; every
    LLM agent is served from cache. So this run is ~seconds.
  - Change shared code the prompt hash can't see (base_agent user-prompt,
    redaction, truncation) -> force it: --refresh all  (or --refresh sqli,xss).

Grades against the PixelMart answer key (labels are self-describing) and prints
recall (TP), false positives (TN), and a FLIP-DIFF vs the previous run -- the
list of exchanges whose result changed. That flip-list is the signal that your
change actually did something to detection.

Recall counts a TP as HIT if ANY matching finding was produced (any confidence)
-- that measures detection capability. A TN counts as a false positive only if
a finding lands at/above the confidence gate (--conf, default 0.5) -- that
matches what the analyst actually sees after low-confidence gating.

Usage:
  python bench.py                 # full set, cache-only where possible
  python bench.py --smoke         # 8-exchange smoke set (fast inner loop)
  python bench.py --refresh sqli  # you edited a non-prompt part of sqli
  python bench.py --refresh all   # you changed shared agent machinery
"""
import asyncio, argparse, json
from pathlib import Path
import detection_fixture as fx

# label prefix -> substrings that count as a correct detection (TP8 excluded:
# race condition, not provable from one sequential exchange).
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
LAST = fx.FIXTURE_DIR / "bench_last.json"

def matches(cls, kws):
    c = (cls or "").lower()
    return any(k in c for k in kws)

async def run(labels, refresh_set, refresh_all, conf):
    results = {}   # label -> "HIT"/"miss"/"FP"/"clean"
    detail = {}
    for lab in labels:
        dispatch = fx.dispatch_for(lab)
        allf = []
        for a in sorted(dispatch):
            refresh = refresh_all or (a in refresh_set)
            for f in await fx.findings_for(a, lab, refresh=refresh):
                allf.append({**f, "agent": a})
        if lab.startswith("TP"):
            kws = KEYWORDS.get(lab, [])
            hits = [f for f in allf if matches(f["class"], kws)]
            res = "HIT" if hits else "miss"
            detail[lab] = ", ".join(sorted({h["agent"] for h in hits})) if hits else ""
        else:
            fps = [f for f in allf if f["confidence"] is not None and f["confidence"] >= conf]
            res = "FP" if fps else "clean"
            detail[lab] = ", ".join(f'{f["agent"]}:{f["class"]}({f["confidence"]})' for f in fps)
        results[lab] = res
        mark = {"HIT": "HIT ", "miss": "miss", "FP": "FP  ", "clean": "ok  "}[res]
        print(f"  {lab:6} {mark}  {detail[lab][:80]}")
    return results

def report(results):
    tp = {k: v for k, v in results.items() if k.startswith("TP")}
    tn = {k: v for k, v in results.items() if k.startswith("TN")}
    recall = sum(1 for v in tp.values() if v == "HIT")
    fp = sum(1 for v in tn.values() if v == "FP")
    print("\n================ DETECTION BENCH ================")
    print(f"TP recall: {recall}/{len(tp)}    TN false positives: {fp}/{len(tn)}")

    prev = json.load(open(LAST)) if LAST.exists() else {}
    flips = [(k, prev.get(k), v) for k, v in results.items() if k in prev and prev[k] != v]
    new = [(k, v) for k, v in results.items() if k not in prev]
    if flips:
        print("FLIPS vs last run:")
        for k, o, n in flips:
            print(f"   {k}: {o} -> {n}")
    elif prev:
        print("FLIPS vs last run: none (identical result)")
    if new:
        print("New exchanges this run: " + ", ".join(f"{k}={v}" for k, v in new))
    json.dump(results, open(LAST, "w"), indent=1)
    print(f"(saved this run to {LAST} for next comparison)")

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--smoke", action="store_true")
    ap.add_argument("--refresh", default="", help="'all' or comma list of agents to force-rerun")
    ap.add_argument("--conf", type=float, default=0.5, help="confidence gate for counting a TN false positive")
    args = ap.parse_args()
    refresh_all = args.refresh.strip() == "all"
    refresh_set = {a.strip() for a in args.refresh.split(",") if a.strip() and a.strip() != "all"}
    labels = sorted(fx.SMOKE_LABELS) if args.smoke else sorted(fx.EXCHANGES_BY_LABEL)
    res = asyncio.run(run(labels, refresh_set, refresh_all, args.conf))
    report(res)
