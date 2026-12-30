"""Runs inside the sandbox (function_fuzz.py sends this text there): calls one function with
made-up inputs and prints what broke. Standard library only."""
import base64
import importlib
import io
import json
import os
import random
import signal
import sys
import tarfile
import tempfile

ODD = {"str": ["", " ", "0", "-1", "None", "\x00", "\n", "%s%n", "a" * 5000, "\u202e", "\ud7ff", "İ", "ß", "'\"<>\\", "../", "1e999"],
       "int": [0, 1, -1, 2**31 - 1, -2**31, 2**63, -2**63 - 1, 10**30],
       "float": [0.0, -0.0, 1.5, float("inf"), float("-inf"), float("nan"), 1e308, 5e-324],
       "bytes": [b"", b"\x00", b"\xff" * 9, b"\x80abc", b"a" * 5000], "bool": [True, False]}


def one(kind, rng):
    if kind == "bool" or rng.random() < 0.4:
        return rng.choice(ODD[kind])
    if kind == "int":
        return rng.randint(-10 ** rng.randint(0, 20), 10 ** rng.randint(0, 20))
    if kind == "float":
        return rng.uniform(-1, 1) * 10 ** rng.randint(-10, 10)
    text = "".join(chr(rng.choice((rng.randint(32, 126), rng.randint(0, 255), rng.randint(0, 0xD7FF))))
                   for _ in range(rng.randint(0, 40)))
    return text if kind == "str" else text.encode("utf-8", "replace")


def case(kinds, seed, number):
    """The arguments of one case: the same for the same seed and number, on any machine."""
    rng = random.Random(f"{seed}:{number}")
    return [one(kind, rng) for kind in kinds]


def main():
    job = json.loads(sys.argv[1])
    folder = tempfile.mkdtemp()
    with tarfile.open(fileobj=io.BytesIO(base64.b64decode(job["source"]))) as tar:
        # The image's Python may be older than the filter; this folder is gone with the container.
        tar.extractall(folder, **({"filter": "data"} if hasattr(tarfile, "data_filter") else {}))
    sys.path.insert(0, folder)
    os.chdir(folder)
    out, sys.stdout = sys.stdout, sys.stderr        # what the function prints is not a report

    def say(**row):
        out.write(json.dumps(row) + "\n")
        out.flush()

    def late(*_):
        raise TimeoutError("one call took longer than %d s" % job["seconds"])
    signal.signal(signal.SIGALRM, late)
    function = getattr(importlib.import_module(job["module"]), job["function"])
    rule = compile(job["rule"], "rule", "eval") if job["rule"] else None
    seen = set()
    for number in range(job["cases"]):
        args = case(job["kinds"], job["seed"], number)
        say(at=number)
        signal.alarm(job["seconds"])
        try:
            result = function(*args)
            signal.alarm(0)
            if rule is None or eval(rule, {"args": args, "result": result}):
                continue
            kind, where = "rule", ""
        except Exception as e:  # boundary: what the function under test raises is the result
            signal.alarm(0)
            kind = type(e).__name__
            if kind in job["expected"]:
                continue
            trace = e.__traceback__
            while trace.tb_next:
                trace = trace.tb_next
            where = "%s:%d" % (os.path.basename(trace.tb_frame.f_code.co_filename), trace.tb_lineno)
        if (kind, where) not in seen:
            seen.add((kind, where))
            say(broke=number, kind=kind, where=where)
    say(done=job["cases"])


if __name__ == "__main__":
    main()
