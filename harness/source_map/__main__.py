"""python -m harness.source_map FOLDER [--json FILE]"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from harness.config_model import ConfigError, load_config

from . import rules
from .build import SURE, SourceMap, build
from .folder import Limits

_SHOWN = 200


def _route_rows(found: SourceMap, most: int) -> list[str]:
    routes = [r for r in found.routes if not r.test]
    named = ", ".join(f"{n} {name}" for name, n in Counter(r.framework for r in routes).most_common())
    out = [f"\nRoutes: {len(routes)}" + (f" ({named})" if named else "")]
    for r in routes[:most]:
        asked = ", ".join(f"{name} ({where})" for where, name in r.params)
        lock = f"login: {r.login}" + (f", role: {r.role}" if r.role else "")
        out.append(f"  {r.method:6} {r.path}  {r.file}:{r.line}  {lock}" + (f"  inputs: {asked}" if asked else ""))
    if len(routes) > most:
        out.append(f"  ... and {len(routes) - most} more")
    return out


def _call_rows(found: SourceMap) -> list[str]:
    calls = [c for c in found.calls if not c.fixed and not c.test]
    out = [f"\nDangerous calls: {len(calls)}"]
    for kind in rules.CLASSES:
        places = [f"{c.file}:{c.line}" for c in calls if c.kind == kind]
        if places:
            more = f" and {len(places) - 20} more" if len(places) > 20 else ""
            out.append(f"  {rules.WORDS[kind]} ({kind}): {', '.join(places[:20])}{more}")
    return out


def _path_rows(found: SourceMap, most: int) -> list[str]:
    paths = found.open_traces
    out = [f"\nPaths from an input to such a call: {len(paths)}. Each is a lead, not a finding: only a live check confirms."]
    for t in paths[:most]:
        route = f"{found.routes[t.route].method} {found.routes[t.route].path}" if t.route >= 0 else "no known route"
        out.append(f"  {t.kind}: {t.name or 'an input'} ({t.where}) of {route} -> {t.callee}  {t.file}:{t.line}  [{SURE[t.sure]}]")
        out.extend(f"      {s.file}:{s.line} {s.what}" for s in t.steps)
    return out


def _rest(found: SourceMap) -> list[str]:
    cleaned = sum(t.clean and not t.test for t in found.traces)
    tests = sum(t.test for t in found.traces) + sum(r.test for r in found.routes)
    out = [f"\nEnded by a clean-up (no lead): {cleaned}. In test folders (no lead): {tests}."]
    if found.not_understood:
        out.append("Not understood:")
        out.extend(f"  {n} x {what}" + (f": {', '.join(found.examples[what])}" if found.examples.get(what) else "")
                   for what, n in sorted(found.not_understood.items()))
    if found.left_out:
        out.append("Not read: " + ", ".join(f"{n} x {why}" for why, n in sorted(found.left_out.items())))
    if found.ended:
        out.append(f"Ended early: {found.ended}. The map holds what was read until then.")
    return out


def as_text(found: SourceMap, *, everything: bool = False) -> str:
    most = 10 ** 9 if everything else _SHOWN
    files = ", ".join(f"{n} {name}" for name, n in sorted(found.files.items())) or "no file that is read here"
    return "\n".join([f"Source: {found.root} ({files})", *_route_rows(found, most), *_call_rows(found), *_path_rows(found, most), *_rest(found)])


def change_text(row: dict) -> str:
    """What a change touches, for the terminal."""
    out = [f"Changed since {row['since'][:12]}: {len(row['files'])} source files" + (f", {len(row['files_gone'])} gone" if row["files_gone"] else "")]
    out += [f"  {name}" for name in row["files"][:_SHOWN]]
    out.append(f"Routes it touches: {len(row['routes'])}")
    out += [f"  {name}" for name in row["routes"][:_SHOWN]]
    out.append(f"Checks to run again: {len(row['checks_to_run_again'])}")
    out += [f"  {c['class']}  {c['route']}" + (f"  input {c['input']}" if c["input"] else "") + f"  ({c['why']})" for c in row["checks_to_run_again"][:_SHOWN]]
    return "\n".join(out)


def changed(folder: str, since: str, found: SourceMap, limits: Limits) -> dict:
    """What the change since a commit touches: its files, routes and the checks to run again."""
    from harness.source_fix import change
    made = change.since(folder, since, limits)
    return change.touched(found, made).rows(found, made)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m harness.source_map", description="Read an application's source: routes, dangerous calls and the "
                                     "paths from an input to them. Nothing of it is run, and nothing is sent.")
    parser.add_argument("folder", metavar="FOLDER")
    parser.add_argument("--json", metavar="FILE", help="write the whole map as JSON")
    parser.add_argument("--since", metavar="COMMIT", help="also say which routes and paths the change since then touches, and which checks to run again")
    parser.add_argument("--all", action="store_true", help=f"print every row, not the first {_SHOWN}")
    args = parser.parse_args(argv)
    try:
        limits = Limits(**{name: getattr(load_config().typed.source, name) for name in Limits.__dataclass_fields__})
        found = build(args.folder, limits)
        rows = found.rows()
        if args.since:
            rows["change"] = changed(args.folder, args.since, found, limits)
            print(change_text(rows["change"]))
        else:
            print(as_text(found, everything=args.all))
        if args.json:
            Path(args.json).write_text(json.dumps(rows, indent=1), encoding="utf-8")
    except (ValueError, ConfigError) as exc:
        print(f"Not read: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Not read: {exc.filename or 'file'}: {exc.strerror or exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
