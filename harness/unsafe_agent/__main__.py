"""python -m harness.unsafe_agent --target URL [--capture FILE] [--mode auto] [options]

Runs the unsafe agent against the acknowledged target with the local model
named by --model (default: coordinator.model), on the config files' merged
config (config.yaml plus config.local.yaml, where unsafe mode is enabled).
Prints the result as JSON.

Operator controls: --approvals FILE (approval rules, approvals.py), the
terminal approver (a confirmation not answered "y" in --confirm-timeout
seconds is refused; --no-prompt refuses every confirmation), --steer FILE (each
line appended is an operator note for the next turn). Every gate decision is
written to the run's evidence ledger. Leads with a coded validator are proved
by it (validators.registry.ValidatorRegistry).

Exit 0 on a finished run, 2 when refused, 3 when the run paused on an
environment failure: stderr names the cause and the state file, and
`--resume FILE` continues it.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from harness.unsafe_agent.precondition import UnsafeAgentRefused
from harness.unsafe_agent.run import MODES, run_unsafe_agent

EXIT_REFUSED = 2
EXIT_PAUSED = 3


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m harness.unsafe_agent",
                                description="Run the unsafe-mode agent against the "
                                            "acknowledged target.")
    p.add_argument("--target", default="",
                   help="the acknowledged target URL (required unless --resume)")
    p.add_argument("--capture", type=Path,
                   help="JSON file: a list of captured exchanges (method, url, "
                        "request_headers, request_body, response_status, response_headers, "
                        "response_body); without it the agent crawls the target itself")
    p.add_argument("--model", default="", help="a local model (default: coordinator.model)")
    p.add_argument("--mode", choices=MODES, default="single",
                   help="single: one agent; wave, parallel: bounded waves of agents; auto: "
                        "agents that start sub-agents for tasks of their own")
    p.add_argument("--limits", default="", help='JSON limits, e.g. {"max_sends": 200}')
    p.add_argument("--no-record", action="store_true",
                   help="do not write the unsafe-run index, lead outcomes or evidence copies")
    p.add_argument("--approvals", type=Path, help="approval rules file (YAML or JSON)")
    p.add_argument("--steer", type=Path, help="a text file; each appended line is an "
                                              "operator note for the next turn")
    p.add_argument("--confirm-timeout", type=float, default=120.0,
                   help="seconds to wait for a confirmation answer (default 120)")
    p.add_argument("--no-prompt", action="store_true",
                   help="ask nothing: every confirmation is refused")
    p.add_argument("--resume", type=Path, help="a pause state file to continue")
    return p


async def _main(args: argparse.Namespace) -> int:
    from harness import config_model, model_egress
    from harness.ollama_client import OllamaClient, backend_options
    from harness.unsafe_agent import approvals, operations
    from harness.unsafe_agent.loop import LocalModel
    from harness.validators.registry import ValidatorRegistry

    resume = None
    if args.resume is not None:
        try:
            resume = operations.load_pause(args.resume)
        except (OSError, ValueError) as e:
            raise UnsafeAgentRefused(f"refused: --resume {args.resume}: {e}") from e
    elif not args.target:
        raise UnsafeAgentRefused("refused: --target is required (or --resume FILE)")
    try:
        rules = approvals.RuleSet.load(args.approvals) if args.approvals else None
    except (OSError, approvals.ApprovalsError) as e:
        raise UnsafeAgentRefused(f"refused: --approvals: {e}") from e
    loaded = config_model.load_config()
    config = loaded.data
    settings = config_model.section_of(config, "ollama")
    name = args.model or (resume.model if resume else "") \
        or config_model.section_of(config, "coordinator").model
    model_egress.refuse_model_endpoints(config)
    client = OllamaClient(base_url=settings.base_url, timeout_seconds=settings.timeout_seconds,
                          num_ctx=settings.num_ctx, seed=settings.seed,
                          transient_retries=settings.transient_retries, think=settings.think,
                          **backend_options(settings))
    captured: list = []
    if resume is None and args.capture is not None:
        captured = json.loads(args.capture.read_text(encoding="utf-8"))
        if not isinstance(captured, list):
            raise UnsafeAgentRefused("refused: --capture must hold a JSON list of exchanges")
    runs_dir = config_model.section_of(config, "runs").output_dir
    output_dir = None if args.no_record or not runs_dir else Path(runs_dir)
    approver = None if args.no_prompt else approvals.CliApprover(timeout=args.confirm_timeout)
    result = await run_unsafe_agent(
        config, target_url=args.target, captured=captured, model=LocalModel(client, name),
        mode=args.mode,
        limits=json.loads(args.limits) if args.limits else None, output_dir=output_dir,
        approver=approver, rules=rules, decision_sink=approvals.ledger_sink,
        steer=operations.SteerBox(path=args.steer) if args.steer else None,
        registry=ValidatorRegistry(loaded), pause_dir=Path(runs_dir) if runs_dir else None,
        resume=resume)
    print(json.dumps(result.to_dict(), indent=2, default=str))
    if result.paused:
        where = result.paused.get("state_file") or "(no runs.output_dir: state not saved)"
        print(f"paused: {result.paused['cause']}: {result.paused['detail']}\n"
              f"state: {where}\nresume with --resume {where}", file=sys.stderr)
        return EXIT_PAUSED
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return asyncio.run(_main(args))
    except UnsafeAgentRefused as e:
        print(str(e), file=sys.stderr)
        return EXIT_REFUSED


if __name__ == "__main__":
    sys.exit(main())
