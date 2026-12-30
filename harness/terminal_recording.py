"""Recorded output of an outside tool as an asciinema v2 file (`.cast`), made afterwards.

The source is a record that exists already: the redacted request and response blobs of a
finding's evidence (tool_artifacts), or a JSON or JSON-lines file of a run, such as a saved
run result or the audit log. No screen and no keyboard is recorded, and nothing runs here.
Only what the record holds can be shown: some records keep the head of an output only. The
record holds no times, so the lines are spread evenly and the title says so. Escape
sequences and control characters are taken out: a player runs in a terminal, and the text is
the target's.

    python -m harness.terminal_recording --finding REF --out FOLDER
    python -m harness.terminal_recording --file RESULT.json --out FOLDER
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

WIDTH, HEIGHT, STEP = 120, 32, 0.05
_MAX_LINES = 5000
_ESCAPES = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b[P^_X][^\x1b]*(?:\x1b\\)?|\x1b\[[0-?]*[ -/]*[@-~]|\x1b.?", re.S)
# The fields of a stored record that hold what the tool wrote, and the command it ran.
_OUTPUT = ("stdout", "output", "raw_output", "printed", "output_head", "stderr")
_COMMAND = ("command", "argv", "cmd")


def _plain(text: Any) -> list[str]:
    from harness.report_formats.items import _visible
    from harness import issues
    clean = issues.redact(_visible(_ESCAPES.sub("", str(text)), "\n\t"))
    return clean.expandtabs(4).split("\n")


def _command(request: dict[str, Any]) -> str:
    value = next((request[n] for n in _COMMAND if request.get(n)), "")
    return " ".join(_plain(" ".join(map(str, value)) if isinstance(value, list) else value)).strip()


def cast(request: dict[str, Any], response: dict[str, Any]) -> str:
    """The file's text; "" when the record holds no output of a tool."""
    lines = [line for name in _OUTPUT if response.get(name) for line in _plain(response[name])]
    if not lines:
        return ""
    tool = _plain(request.get("tool") or response.get("tool") or "tool")[0][:80]
    header: dict[str, Any] = {"version": 2, "width": WIDTH, "height": HEIGHT,
                              "title": f"{tool}: made from its stored output; the times are not real"}
    command = _command(request)
    shown = ([f"$ {command}"] if command else []) + lines[:_MAX_LINES]
    if len(lines) > _MAX_LINES:
        shown.append(f"[{len(lines) - _MAX_LINES} more lines are in the evidence]")
    return "\n".join([json.dumps(header), *(json.dumps([round(n * STEP, 2), "o", line + "\r\n"])
                                            for n, line in enumerate(shown))]) + "\n"


def _blob(digest: Any) -> dict[str, Any]:
    from harness import store
    try:
        found = json.loads(store.get_evidence_blob(digest) or b"{}") if digest else {}
    except ValueError:      # a picture, for instance
        return {}
    return found if isinstance(found, dict) else {}


def of_finding(ref: str, *, engagement_id: str = "") -> list[str]:
    """The recordings of the tool runs stored under a finding or case, oldest first."""
    from harness import evidence_ledger
    events = evidence_ledger.ledger_from_store(ref, engagement_id=engagement_id).events_for(ref)
    records = [e.data for e in events if (e.data or {}).get("tool") and e.data.get("response_blob")]
    return [text for d in records if (text := cast(_blob(d.get("request_blob")), _blob(d["response_blob"])))]


def of_document(document: Any) -> list[str]:
    """The recordings of every tool record inside a JSON document, in its order: an object
    that holds both a command and an output."""
    if isinstance(document, list):
        return [text for part in document for text in of_document(part)]
    if not isinstance(document, dict):
        return []
    here = cast(document, document) if any(document.get(n) for n in _COMMAND) else ""
    return ([here] if here else []) + [text for part in document.values() for text in of_document(part)]


def _read(path: str) -> Any:
    text = Path(path).read_text(encoding="utf-8")
    try:
        return json.loads(text)
    except ValueError:
        return [json.loads(line) for line in text.splitlines() if line.strip()]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m harness.terminal_recording",
                                     description="Write recorded tool output as asciinema v2 files.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--finding", metavar="REF", help="a finding's or case's reference")
    source.add_argument("--file", metavar="JSON", help="a saved run result, or an audit log")
    parser.add_argument("--engagement-id", default="")
    parser.add_argument("--out", required=True, metavar="FOLDER")
    args = parser.parse_args(argv)
    found = of_document(_read(args.file)) if args.file else of_finding(args.finding, engagement_id=args.engagement_id)
    if not found:
        print("No output of an outside tool is recorded there.", file=sys.stderr)
        return 1
    folder = Path(args.out)
    folder.mkdir(parents=True, exist_ok=True)
    for n, text in enumerate(found, 1):
        (folder / f"tool-run-{n}.cast").write_text(text, encoding="utf-8", newline="\n")
    print(f"{len(found)} recording(s) in {folder}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
