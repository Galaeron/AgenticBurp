"""python -m harness.source_fix write | try | pull-request (each by the operator, one after another)"""
from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from harness.config_model import ConfigError, load_config
from harness.source_map.folder import Limits

from . import judge, pull_request, sandbox
from .forms import Request
from .write import Finding, NotWritten, write


def _limits(settings: Any) -> Limits:
    return Limits(**{name: getattr(settings.source, name) for name in Limits.__dataclass_fields__})


def _folder(settings: Any) -> str:
    if not settings.engagement.source:
        raise ValueError("engagement.source names no folder")
    return settings.engagement.source


def findings_of(path: str) -> list[dict]:
    """The findings of a run's result, or a file with one finding."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    for key in ("result", "findings"):
        data = data.get(key, data) if isinstance(data, dict) else data
    return [row for row in (data if isinstance(data, list) else [data]) if isinstance(row, dict)]


def places(row: dict) -> list[list]:
    return [[p["file"], p["line"]] for p in row.get("source_places") or [] if isinstance(p, dict) and "file" in p and "line" in p]


def request_of(row: dict, *, body: str = "", headers: list[str] | None = None, value: str = "1") -> Request:
    """The request of the finding, with a plain value in its input."""
    known = Finding.of(row)
    method, _, route = known.route.partition(" ")
    parts = urlsplit(known.url)
    path = parts.path or "/"
    if known.where == "path":       # the concrete address, open at the one input
        wanted, asked = route.split("/"), path.split("/")
        path = "/".join(w if w == "{" + known.name + "}" else a for w, a in zip(wanted, asked)) if len(wanted) == len(asked) else re.sub(
            r"\{(\w+)\}", lambda m: m[0] if m[1] == known.name else "1", route)
    given = dict(h.partition(":")[::2] for h in headers or [])
    return Request(method, path + (f"?{parts.query}" if parts.query else ""), known.where, known.name, value, body, {k.strip(): v.strip() for k, v in given.items()})


async def _write(args: argparse.Namespace, settings: Any) -> int:
    from harness.ollama_client import OllamaClient
    from harness.ollama_client_wire import backend_options
    rows = findings_of(args.result)
    able = [row for row in rows if row.get("confirmed") is True and places(row)]
    if not able:
        raise NotWritten("the file holds no confirmed finding with a place in the source")
    if args.number is None and len(able) > 1:
        for number, row in enumerate(able, 1):
            print(f"  {number}: {row.get('vulnerability_class')} {row.get('source_route') or ''} {places(row)[0][0]}:{places(row)[0][1]}")
        raise NotWritten("choose one with --number")
    if not 1 <= (args.number or 1) <= len(able):
        raise NotWritten(f"--number is 1 to {len(able)}")
    row = able[(args.number or 1) - 1]
    finding, files = Finding.of(row), sandbox.read_copy(_folder(settings), _limits(settings))
    # No list of backup models here: one of them could be off this machine.
    client = OllamaClient(base_url=settings.ollama.base_url, timeout_seconds=settings.ollama.timeout_seconds, num_ctx=settings.ollama.num_ctx, **backend_options(settings.ollama))
    edits, why = await write(finding, files, client, settings.source.fix.model or settings.agent_defaults.model, outside_allowed=settings.source.text_to_outside_models is True)
    text = judge.diff(files, judge.apply(files, edits))
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    others = [p for other in rows if other is not row for p in places(other) if p not in places(row)]
    (out / "fix.json").write_text(json.dumps({"kind": finding.kind, "host": finding.host, "finding": row, "edits": [vars(e) for e in edits], "why": why, "diff": text, "verdict": {},
                                              "others": others}, indent=1), encoding="utf-8")
    (out / "patch.diff").write_bytes(text.encode("utf-8", "surrogateescape"))      # the ends of its lines as they are, on Windows too
    print(f"{text}\nWritten: {out / 'patch.diff'}. No file of the source was changed. Whether it is a fix is not known yet: python -m harness.source_fix try {out}")
    return 0


async def _try(args: argparse.Namespace, settings: Any) -> int:
    place = Path(args.fix) / "fix.json"
    kept = json.loads(place.read_text(encoding="utf-8"))
    section = settings.source
    commands = sandbox.Commands(section.start, section.build, section.test, section.fix.image, section.fix.port, section.fix.max_seconds, section.fix.ready_seconds)
    print(f"In a container without a network, on a copy:\n{sandbox.shown_commands(commands)}")
    asked = request_of(kept["finding"], body=args.body, headers=args.header, value=args.value)
    files = sandbox.read_copy(_folder(settings), _limits(settings))
    verdict, text = await judge.judge(kept["kind"], asked, files, judge.patched_only(kept["edits"], {file for file, _ in places(kept["finding"])}), lambda copy: sandbox.in_containers(copy, commands), _limits(settings))
    kept.update(verdict=verdict.to_dict(), diff=text)
    place.write_text(json.dumps(kept, indent=1), encoding="utf-8")
    print("It is a fix: " + f"{len(verdict.after)} forms were tried, none works after it, and the plain request and the tests are as before." if verdict.fixes
          else "Rejected: " + "; ".join(verdict.reasons))
    return 0 if verdict.fixes else 1


def _pull_request(args: argparse.Namespace, settings: Any) -> int:
    repository = settings.source.pull_request_repository
    fix = pull_request.fix_of(json.loads((Path(args.fix) / "fix.json").read_text(encoding="utf-8")))
    pull_request.propose(fix, repository, None)         # refuse before anybody is asked
    public = pull_request.is_public(repository)
    proposal = pull_request.propose(fix, repository, public is not False)
    if not pull_request.confirmed(proposal, public, sys.stdin, sys.stdout):
        print("Nothing was opened.")
        return 1
    print(pull_request.open_it(proposal))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m harness.source_fix", description="From a confirmed finding to a proved fix. See docs/USER_MANUAL.md.")
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("write", help="a model writes a patch, as text")
    one.add_argument("result", metavar="RESULT.json", help="the result of a run with engagement.source, or one finding of it")
    one.add_argument("--number", type=int, help="which of its confirmed findings")
    one.add_argument("--out", required=True, metavar="FOLDER", help="where the patch goes, for example beside the run's files")
    two = commands.add_parser("try", help="try the application before and after the patch")
    two.add_argument("fix", metavar="FOLDER")
    two.add_argument("--body", default="", help="the plain body of the request, for a finding that is no GET")
    two.add_argument("--header", action="append", metavar="'Name: value'")
    two.add_argument("--value", default="1", help="a plain value of the input that the application answers")
    three = commands.add_parser("pull-request", help="open a pull request with a proved patch, after you typed yes")
    three.add_argument("fix", metavar="FOLDER")
    args = parser.parse_args(argv)
    try:
        settings = load_config().typed
        if args.command == "pull-request":
            return _pull_request(args, settings)
        return asyncio.run(_write(args, settings) if args.command == "write" else _try(args, settings))
    except (ValueError, KeyError, ConfigError) as exc:
        print(f"Not done: {exc}", file=sys.stderr)
    except OSError as exc:
        print(f"Not done: {exc.filename or 'file'}: {exc.strerror or exc}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
