"""The harness API contract: the OpenAPI document `create_app()` serves,
committed as api/openapi.json (refactor item 11).

The Python server is the single source of the API's shapes. The Burp
extension's wire classes (burp-extension .../model/AnalysisModels.java) are
checked against the committed file by ApiContractDriftTest, and
harness/test_api_contract.py fails when the committed file differs from what
`create_app()` produces now.

    python -m harness.api_contract          # rewrite api/openapi.json
    python -m harness.api_contract --check  # exit 1 if it is stale

The document is built from config.yaml alone (not config.local.yaml), with no
token published, so it does not depend on the machine it is built on.
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
CONTRACT_PATH = REPO / "api" / "openapi.json"


def build_openapi(app=None) -> dict:
    """The OpenAPI document of `app`, or of a fresh `create_app()` over the
    shipped config.yaml."""
    if app is None:
        from harness import server
        config = yaml.safe_load((REPO / "harness" / "config.yaml").read_text(encoding="utf-8"))
        # The dependency-lock report create_app() logs is not part of the contract.
        logging.basicConfig()  # so create_app()'s own basicConfig keeps this level
        lock_log = logging.getLogger("harness.server")
        level = lock_log.level
        lock_log.setLevel(logging.ERROR)
        try:
            app = server.create_app(config, publish_token=lambda token: False)
        finally:
            lock_log.setLevel(level)
    return app.openapi()


def render(document: dict) -> str:
    """The committed text form: sorted keys, two-space indent, final newline."""
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def stale_reason(committed: str, generated: str) -> str:
    """"" when the committed text matches the generated one, else a short
    description of the first difference."""
    if committed == generated:
        return ""
    a, b = committed.splitlines(), generated.splitlines()
    for i, (x, y) in enumerate(zip(a, b), 1):
        if x != y:
            return f"line {i}: committed {x.strip()!r} != generated {y.strip()!r}"
    return f"length differs: committed {len(a)} lines, generated {len(b)} lines"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="exit 1 if api/openapi.json is stale")
    args = parser.parse_args(argv)
    generated = render(build_openapi())
    if args.check:
        committed = CONTRACT_PATH.read_text(encoding="utf-8") if CONTRACT_PATH.exists() else ""
        reason = stale_reason(committed, generated)
        if reason:
            print(f"api/openapi.json is stale ({reason}); run python -m harness.api_contract", file=sys.stderr)
            return 1
        print("api/openapi.json is current")
        return 0
    CONTRACT_PATH.parent.mkdir(parents=True, exist_ok=True)
    CONTRACT_PATH.write_text(generated, encoding="utf-8", newline="\n")
    print(f"wrote {CONTRACT_PATH.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
