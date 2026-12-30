"""Pick the rows of Nikto's db_tests that only read, when the image is built (nikto.Dockerfile).

    python3 nikto_tests.py <db_tests>        the kept file goes to the output

Left out: requests that write or carry a body, those that name another address (remote files
to include, a cloud's metadata by way of the target), which would end the run, and those that
ask for a command, code or a delay (payload_rules.py). Nikto writes "+" and "&" plainly.
"""
from __future__ import annotations

import csv
import re
import sys

try:
    from payload_rules import refusal as payload_refusal
except ImportError:         # imported by a test, from the repository root
    from tools.payload_rules import refusal as payload_refusal

_ELSEWHERE = re.compile(r"https?:|@RFIURL", re.I)


def refusal(line: str) -> str:
    """Why a row stays out, or ""."""
    row = next(csv.reader([line]), [])
    if len(row) < 12:
        return "unreadable"
    target, method, body, headers = row[3], row[4], row[11], row[12] if len(row) > 12 else ""
    if method not in ("GET", "HEAD", "OPTIONS") or body:
        return "writes"
    if _ELSEWHERE.search(target) or _ELSEWHERE.search(headers):
        return "names another address"
    sent = [(n.strip(), v.strip()) for n, _, v in (h.partition(":") for h in headers.replace("\\r\\n", "\n").split("\n") if h)]
    # A name such as @CGIDIRS stands for a folder.
    why = payload_refusal(re.sub(r"\A@[A-Z]+", "/", target).replace("&amp;", "&"), sent)
    return f"asks for {why}" if why else ""


def main(argv: list[str]) -> int:
    kept, out = 0, {}
    with open(argv[0], encoding="latin-1") as source:
        for line in source:
            why = "" if line.startswith("#") or not line.strip() else refusal(line)
            if why:
                out[why] = out.get(why, 0) + 1
                continue
            kept += 1
            sys.stdout.buffer.write(line.encode("latin-1"))
    print(f"kept {kept}, left out {out}", file=sys.stderr)
    return 0 if kept > 1000 else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
