"""python -m harness.source_tools FOLDER [--json FILE]: the scanners and package checks switched on under `source`."""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from harness import engagement_terms
from harness.config_model import ConfigError, load_config
from harness.source_map.build import build
from harness.source_map.folder import Limits

from .stage import as_text, run


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m harness.source_tools", description="Run the scanners and package checks that `source` in the settings "
                                     "switches on over an application's source. The scanners get no network.")
    parser.add_argument("folder", metavar="FOLDER")
    parser.add_argument("--json", metavar="FILE", help="write the report as JSON")
    args = parser.parse_args(argv)
    try:
        loaded = load_config()
        settings = loaded.typed
        if not (settings.source.scanners.enabled or settings.source.packages.enabled):
            print("Nothing is switched on: source.scanners.enabled, source.packages.enabled (docs/USER_MANUAL.md).", file=sys.stderr)
            return 1
        engagement_terms.set_default(engagement_terms.EngagementTerms.from_config(loaded.data))
        found = build(args.folder, Limits(**{name: getattr(settings.source, name) for name in Limits.__dataclass_fields__}))
        report = asyncio.run(run(settings, args.folder, found))
        print(as_text(report))
        if args.json:
            Path(args.json).write_text(json.dumps(report, indent=1), encoding="utf-8")
    except (ValueError, ConfigError) as exc:
        print(f"Not read: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Not read: {exc.filename or 'file'}: {exc.strerror or exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
