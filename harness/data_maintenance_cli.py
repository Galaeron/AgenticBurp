"""Command line of harness.data_maintenance (`python -m harness.data_maintenance`).

The file work (backup, restore, wipe-context, the engagement-store close) lives in
harness.data_maintenance, below the store; the commands that select, list, close or
expire engagement stores go through harness.store. This module sits above both, so
data_maintenance never imports the store.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path

from harness import data_maintenance


def configured_engagement_retention_days(config_path: Path | None = None,
                                        local_path: Path | None = None) -> float:
    """store.engagement_retention_days of config.yaml with config.local.yaml
    merged over it (0 = off, the shipped default). The whole config is loaded
    and parsed strictly (config_model.load_config): a misspelt or wrong-typed
    key anywhere raises ConfigError, a ValueError."""
    from harness import config_model, store
    return store.engagement_retention_days(config_model.load_config(config_path, local_path))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=data_maintenance.__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("plan", help="Print supported scope and exclusions; reads no files")
    wipe = commands.add_parser("wipe-context", help="Explicit deletion of engagement-attributed SQLite rows only")
    wipe.add_argument("--source", type=Path, required=True)
    wipe.add_argument("--engagement-id", required=True)
    commands.add_parser("engagements", help="List engagement stores (metadata only)")
    close = commands.add_parser("close-engagement",
                                help="Export, then remove, one engagement's store and attributed rows")
    close.add_argument("--engagement-id", required=True)
    close.add_argument("--confirm", required=True, help="The same engagement ID again")
    close.add_argument("--export-dir", type=Path, default=None)
    retention = commands.add_parser("retention", help="List engagement stores past the retention TTL; "
                                                      "--apply closes them (export first)")
    retention.add_argument("--days", type=float, default=None,
                           help="Override store.engagement_retention_days (0 = off)")
    retention.add_argument("--export-dir", type=Path, default=None)
    retention.add_argument("--apply", action="store_true")
    for command in ("backup", "restore"):
        action = commands.add_parser(command)
        action.add_argument("--source", type=Path, required=True)
        action.add_argument("--destination", type=Path, required=True)
        if command == "restore":
            action.add_argument("--expected-sha256", required=True)
    args = parser.parse_args(argv)
    if args.command == "plan":
        print(json.dumps(data_maintenance.maintenance_plan(), sort_keys=True))
        return 0
    try:
        if args.command == "wipe-context":
            result = data_maintenance.wipe_context(args.source, args.engagement_id)
        elif args.command in ("engagements", "close-engagement", "retention"):
            from harness import store
            if args.command == "engagements":
                result = {"active": store.active_engagement(), "stores": store.list_engagement_stores(),
                          "interrupted_closes": [str(path) for path in store.interrupted_closes()]}
            elif args.command == "close-engagement":
                if args.confirm != args.engagement_id:
                    raise ValueError("--confirm must repeat the engagement ID")
                result = store.close_engagement(args.engagement_id, export_root=args.export_dir)
            else:
                days = configured_engagement_retention_days() if args.days is None else \
                    store.engagement_retention_days({"store": {"engagement_retention_days": args.days}})
                result = store.apply_engagement_retention(days, apply=args.apply, export_root=args.export_dir)
        else:
            result = data_maintenance.snapshot(args.source, args.destination,
                              expected_sha256=getattr(args, "expected_sha256", None))
    except (OSError, ValueError, LookupError, sqlite3.Error) as exc:
        # Exception strings may contain raw database values or operator paths.
        print(json.dumps({"status": "failed", "error_type": type(exc).__name__}))
        return 1
    print(json.dumps({"status": "ok", **result}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
