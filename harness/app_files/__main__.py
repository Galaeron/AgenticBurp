"""python -m harness.app_files FILE ... [--json FILE] [--target URL --out FILE]"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from harness.config_model import ConfigError, load_config

from .box import MB, Limits
from .crawl import run_body
from .reading import read
from .report import Report, as_text


def _load(name: str, most: int) -> bytes:
    """The file, or one byte past the limit of it: `read` then says that it is too large."""
    if not Path(name).is_file():
        raise ValueError(f"{name}: no file")
    with open(name, "rb") as file:
        return file.read(most + 1)


def _snapshot(settings: Any) -> Any:
    if not settings.snapshot_path:
        return None
    from harness.advisory_snapshot import AdvisorySnapshot
    return AdvisorySnapshot.from_file(settings.snapshot_path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m harness.app_files", description="Read files of the application offline. "
                                     "Nothing of them is run or written to the disk, and nothing is sent.")
    parser.add_argument("files", nargs="+", metavar="FILE", help="an Electron, Android or iOS program, a contract, a firmware image, a network capture, a program, or an archive of such")
    parser.add_argument("--json", metavar="FILE", help="write the whole report as JSON")
    parser.add_argument("--target", metavar="URL", help="the application the routes belong to, in server.allowed_hosts")
    parser.add_argument("--out", metavar="FILE", help="write the body of POST /engagement/{host}/investigate with the routes of --target")
    args = parser.parse_args(argv)
    if bool(args.target) != bool(args.out):
        parser.error("--target and --out belong together")
    try:
        loaded = load_config().typed
        limits, hosts = Limits(**loaded.app_files.model_dump()), loaded.server.allowed_hosts
        snapshot = _snapshot(loaded.github_advisories)
        reports: list[Report] = []
        for name in args.files:
            report = read(_load(name, limits.max_file_mb * MB), Path(name).name, limits=limits, allowed_hosts=hosts, snapshot=snapshot)
            reports.append(report)
            print(as_text(report.rows()))
        if args.json:
            Path(args.json).write_text(json.dumps([r.rows() for r in reports], indent=1), encoding="utf-8")
        if args.out:
            body, left = run_body(reports, args.target, hosts)
            Path(args.out).write_text(json.dumps(body, indent=1), encoding="utf-8")
            print(f"Written: {args.out} with {len(body['seed_exchanges'])} routes to start a run from; nothing was sent."
                  + (" Left out: " + ", ".join(f"{n} ({why})" for why, n in left.items()) if left else ""))
    except (ValueError, ConfigError) as exc:
        print(f"Not read: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Not read: {exc.filename or 'file'}: {exc.strerror or exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
