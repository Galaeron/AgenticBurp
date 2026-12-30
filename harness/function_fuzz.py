"""Fuzzing one pure function of the operator's source folder.

    python -m harness.function_fuzz --source src --function shop.prices:parse --args str,int \\
        --rule "result >= 0" --expected ValueError

The folder's Python files are handed to a fresh sandbox container without a network
(`--network none`, nothing of the host mounted, a time limit), where function_fuzz_driver
calls the function with made-up inputs. An exception that is not `--expected`, a call that
does not end, a dead interpreter or a broken rule is an *observation*, with the input that made
it. It is never a finding: whether an attacker reaches the function is not known here.
Nothing of the source runs on this machine.
"""
from __future__ import annotations

import argparse
import base64
import io
import json
import re
import subprocess
import tarfile
from pathlib import Path
from typing import Any

from harness import function_fuzz_driver as driver

IMAGE = "harness/agent-shell:1"
KINDS = tuple(driver.ODD)
_MAX_PACKED = 90_000        # one argument of a command holds 128 KB
_NAME = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*:[A-Za-z_]\w*")


def pack(source: Path) -> str:
    """The folder's .py files as base64 of a tar; links and everything else stay out."""
    source = source.resolve()       # the folder itself may be named by a link; what is in it may not
    out, packed = io.BytesIO(), 0
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for path in sorted(source.rglob("*.py")):
            if path.is_file() and not any(p.is_symlink() for p in (path, *path.parents) if source in (p, *p.parents)):
                tar.add(path, arcname=path.relative_to(source).as_posix(), recursive=False)
                packed += 1
    if not packed:
        raise ValueError("--source holds no Python file")
    text = base64.b64encode(out.getvalue()).decode("ascii")
    if len(text) > _MAX_PACKED:
        raise ValueError("the folder's Python files are too large: name a smaller folder")
    return text


def job_of(source: Path, function: str, kinds: list[str], *, rule: str = "", expected: tuple[str, ...] = (),
           cases: int = 2000, seconds: int = 2, seed: int = 1) -> dict[str, Any]:
    if not _NAME.fullmatch(function):
        raise ValueError("--function is module:name")
    if not kinds or set(kinds) - set(KINDS):
        raise ValueError(f"--args is a list of {', '.join(KINDS)}")
    if not source.is_dir():
        raise ValueError("--source is no folder")
    if not (1 <= cases <= 20_000 and 1 <= seconds <= 30):
        raise ValueError("--cases is 1 to 20000 and --seconds 1 to 30")
    if rule:
        compile(rule, "rule", "eval")
    module, _, name = function.partition(":")
    return {"source": pack(source), "module": module, "function": name, "kinds": kinds, "rule": rule,
            "expected": list(expected), "cases": cases, "seconds": seconds, "seed": seed}


def in_sandbox(job: dict[str, Any], *, timeout: float) -> tuple[int | None, str, str]:
    """(exit code, stdout, stderr); the code is None when the time limit ended it."""
    from harness import tool_runner
    try:
        return tool_runner.run(IMAGE, ["python3", "-c", Path(driver.__file__).read_text(encoding="utf-8"), json.dumps(job)],
                               timeout=timeout, add_host=False, egress=tool_runner.EgressPolicy(network="none"),
                               max_output=4_000_000)
    except subprocess.TimeoutExpired as e:
        got = getattr(e, "result", None)
        return None, str(getattr(got, "stdout", "") or ""), str(getattr(got, "stderr", "") or "")


def fuzz(job: dict[str, Any], *, timeout: float = 120.0, runner: Any = in_sandbox) -> dict[str, Any]:
    """Run the job and read its report: {"function", "cases_run", "complete", "observations"}."""
    code, out, err = runner(job, timeout=timeout)
    last, done, broke = -1, False, []
    for line in out.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict):
            continue
        if isinstance(row.get("at"), int):
            last = row["at"]
        elif isinstance(row.get("broke"), int) and 0 <= row["broke"] < job["cases"]:
            broke.append((row["broke"], str(row.get("kind"))[:80], str(row.get("where"))[:120]))
        elif "done" in row:
            done = True
    if not done and last >= 0:
        broke.append((last, "time limit of the whole run" if code is None else f"the interpreter ended (exit code {code})", ""))
    return {"function": f"{job['module']}:{job['function']}", "cases_run": last + 1, "complete": done,
            "problem": "" if last >= 0 else (
                f"the image {IMAGE} has no python3: build it again (docs/TOOL_SANDBOX.md)" if code == 127
                else (err.strip().splitlines() or ["nothing ran"])[-1][:300]),
            "observations": [{"status": "observation", "what": "the rule does not hold" if kind == "rule" else kind,
                              "where": where, "case": number, "rule": job["rule"] if kind == "rule" else "",
                              "input": [repr(a) for a in driver.case(job["kinds"], job["seed"], number)]}
                             for number, kind, where in broke]}


def main(argv: list[str] | None = None, runner: Any = in_sandbox) -> int:
    parser = argparse.ArgumentParser(prog="python -m harness.function_fuzz", description="Fuzz one pure function in the sandbox.")
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--function", required=True, help="module:name")
    parser.add_argument("--args", required=True, help="the kinds of its arguments, comma-separated: " + ", ".join(KINDS))
    parser.add_argument("--rule", default="", help="a Python expression over `args` and `result` that must hold")
    parser.add_argument("--expected", default="", help="exception names that are no crash, comma-separated")
    parser.add_argument("--cases", type=int, default=2000)
    parser.add_argument("--seconds", type=int, default=2, help="the limit of one call")
    parser.add_argument("--timeout", type=float, default=120.0, help="the limit of the whole run")
    parser.add_argument("--seed", type=int, default=1)
    a = parser.parse_args(argv)
    try:
        job = job_of(a.source, a.function, [k.strip() for k in a.args.split(",")], rule=a.rule, cases=a.cases,
                     expected=tuple(e.strip() for e in a.expected.split(",") if e.strip()), seconds=a.seconds, seed=a.seed)
        report = fuzz(job, timeout=a.timeout, runner=runner)
    except (ValueError, SyntaxError, RuntimeError, OSError) as e:
        print(f"refused: {e}")
        return 2
    print(json.dumps(report, indent=2))
    return 2 if report["problem"] else 1 if report["observations"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
