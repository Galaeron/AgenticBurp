"""python -m harness.unsafe_agent --target URL --capture FILE [options]

Runs the unsafe agent against the acknowledged target with the local model
named by --model (default: coordinator.model), on the config files' merged
config (config.yaml plus config.local.yaml, where unsafe mode is enabled).
Prints the result as JSON. Exit 0 on a finished run, 2 when refused.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from harness.unsafe_agent import MODES, UnsafeAgentRefused, run_unsafe_agent


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m harness.unsafe_agent",
                                description="Run the unsafe-mode agent against the "
                                            "acknowledged target.")
    p.add_argument("--target", required=True, help="the acknowledged target URL")
    p.add_argument("--capture", required=True, type=Path,
                   help="JSON file: a list of captured exchanges (method, url, "
                        "request_headers, request_body, response_status, response_headers, "
                        "response_body)")
    p.add_argument("--model", default="", help="a local model (default: coordinator.model)")
    p.add_argument("--mode", choices=MODES, default="single")
    p.add_argument("--limits", default="", help='JSON limits, e.g. {"max_sends": 200}')
    p.add_argument("--no-record", action="store_true",
                   help="do not write the unsafe-run index or lead outcomes")
    return p


async def _main(args: argparse.Namespace) -> int:
    from harness import config_model, model_egress
    from harness.ollama_client import OllamaClient, backend_options
    from harness.unsafe_agent.loop import LocalModel

    loaded = config_model.load_config()
    config = loaded.data
    settings = config_model.section_of(config, "ollama")
    name = args.model or config_model.section_of(config, "coordinator").model
    model_egress.refuse_model_endpoints(config)
    client = OllamaClient(base_url=settings.base_url, timeout_seconds=settings.timeout_seconds,
                          num_ctx=settings.num_ctx, seed=settings.seed,
                          transient_retries=settings.transient_retries, think=settings.think,
                          **backend_options(settings))
    captured = json.loads(args.capture.read_text(encoding="utf-8"))
    if not isinstance(captured, list):
        raise UnsafeAgentRefused("refused: --capture must hold a JSON list of exchanges")
    runs_dir = config_model.section_of(config, "runs").output_dir
    output_dir = None if args.no_record or not runs_dir else Path(runs_dir)
    result = await run_unsafe_agent(
        config, target_url=args.target, captured=captured, model=LocalModel(client, name),
        mode=args.mode,
        limits=json.loads(args.limits) if args.limits else None, output_dir=output_dir)
    print(json.dumps(result.to_dict(), indent=2, default=str))
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return asyncio.run(_main(args))
    except UnsafeAgentRefused as e:
        print(str(e), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
