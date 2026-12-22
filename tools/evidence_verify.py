"""Verify an exported evidence bundle offline, or export one.

    python tools/evidence_verify.py BUNDLE_DIR                      # verify
    python tools/evidence_verify.py BUNDLE_DIR --expect-digest HEX  # and compare its digest
    python tools/evidence_verify.py BUNDLE_DIR --json               # machine-readable result
    python tools/evidence_verify.py --export OUT_DIR [--db PATH]    # export the store's evidence

Verification reads only the bundle directory: no store, no network. It checks the
manifest against MANIFEST.sha256, every listed file's presence, length and sha256,
and that no unlisted file is present. Exit 0: the bundle verifies; 1: it does not (the
first problem is printed); 2: bad usage or the export failed.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Verify an exported evidence bundle offline.")
    parser.add_argument("bundle", nargs="?", help="the bundle directory to verify")
    parser.add_argument("--expect-digest", help="the bundle digest recorded earlier")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    parser.add_argument("--export", metavar="OUT_DIR", help="export the store's evidence to OUT_DIR")
    parser.add_argument("--db", help="store file to export from (default: the live store)")
    args = parser.parse_args(argv)
    from harness import evidence_bundle
    if args.export:
        try:
            result = evidence_bundle.export_bundle(args.export, db_path=args.db)
        except (OSError, ValueError) as exc:
            print(f"export failed: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(result) if args.json else
              f"exported {result['entries']} file(s) to {result['path']}\ndigest: {result['digest']}")
        return 0
    if not args.bundle:
        parser.print_usage(sys.stderr)
        return 2
    report = evidence_bundle.verify_bundle(args.bundle, expect_digest=args.expect_digest)
    if args.json:
        print(json.dumps(report, indent=1))
    else:
        print(f"files checked: {report['checked']}  digest: {report['digest'] or '-'}")
        if report["first_problem"]:
            print(f"PROBLEM: {report['first_problem']}")
        print("RESULT: " + ("OK" if report["ok"] else "FAILED"))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
