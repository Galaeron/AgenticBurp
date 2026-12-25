"""What `python -m harness.server` prints when it starts: at most six plain lines.

Five are known at once. The sixth, whether the model server answers, is printed by a daemon
thread when the answer is in, so a slow or dead model server never delays the start.
"""
from __future__ import annotations

import asyncio
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from harness.server_app import HarnessServer

MODEL_WAIT_SECONDS = 5.0
_LOCAL_CONFIG = "harness/config.local.yaml"
_MANUAL = Path(__file__).resolve().parent.parent / "docs" / "USER_MANUAL.md"
_SHOWN = 5


def local_models(srv: "HarnessServer", probe: dict) -> tuple[list[str], list[str]]:
    """(the configured models that must be on the model server, those `probe` did not list).
    Models off this machine are not pulled locally and are left out. A tag matches its
    untagged name: `llama3` is there when `llama3:8b` is."""
    from harness import model_egress
    from harness.ollama_client import is_cloud_model
    present = set(probe.get("models") or [])

    def is_present(model: str) -> bool:
        base = model.split(":")[0]
        return model in present or any(tag == model or tag.split(":")[0] == base for tag in present)

    configured = {srv.orchestrator.coordinator_model}
    configured.update(a.model for a in srv.orchestrator.agent_manager.agents.values())
    off_machine = model_egress.access_of(srv.settings).off_machine
    wanted = sorted(m for m in configured if m and not off_machine and not is_cloud_model(m))
    return wanted, [m for m in wanted if not is_present(m)]


def _some(names: list[str]) -> str:
    more = len(names) - _SHOWN
    return ", ".join(names[:_SHOWN]) + (f" and {more} more" if more > 0 else "")


def _page(host: str, port: int) -> str:
    host = {"0.0.0.0": "127.0.0.1", "::": "::1"}.get(host, host)
    return f"http://{f'[{host}]' if ':' in host else host}:{port}/ui"


def _token(srv: "HarnessServer", lockfile: Path) -> str:
    """Where the token is, never the token."""
    if srv.settings.server.auth_token:
        return f"the one you set as server.auth_token in {_LOCAL_CONFIG}"
    if srv._BEARER_TOKEN:
        return "the one you set in the environment variable HARNESS_BEARER_TOKEN"
    if srv._token_published:
        return f"in the file {lockfile} (new at every start)"
    return f"its file could not be written; set server.auth_token in {_LOCAL_CONFIG} and start again"


def start_lines(srv: "HarnessServer", lockfile: Path) -> list[str]:
    """The five lines that need no other machine."""
    server = srv.settings.server
    hosts = list(server.allowed_hosts)
    return [
        f"Page: {_page(server.host, server.port)}",
        f"Token: {_token(srv, lockfile)}",
        "Active checks: " + ("on" if srv.orchestrator.validator_registry.active_enabled else
                             f"off (validators.active_enabled in {_LOCAL_CONFIG} switches them on)"),
        "Scope: " + (_some(hosts) if hosts else
                     f"no host; active checks send nothing until server.allowed_hosts in {_LOCAL_CONFIG} names one"),
        f"Manual: {_MANUAL if _MANUAL.is_file() else 'docs/USER_MANUAL.md in the project folder'}",
    ]


def model_line(srv: "HarnessServer", probe: dict) -> str:
    """Whether the model server answered `probe` (OllamaClient.health_check), and what to do."""
    from harness import model_egress
    from harness.ollama_client_wire import API_OPENAI
    client = srv.orchestrator.ollama
    url = urlsplit(client.base_url)   # without a user name or key the address may carry
    where = f"{url.scheme}://{url.netloc.rpartition('@')[2]}"
    if not probe.get("reachable"):
        todo = ("check ollama.base_url, ollama.allow_cloud_models and the network"
                if model_egress.access_of(srv.settings).off_machine else
                f"start it (`ollama serve`) or correct ollama.base_url in {_LOCAL_CONFIG}")
        return f"Model: no answer from {where}; {todo}"
    missing = local_models(srv, probe)[1]
    if missing:
        todo = ("load it on that server" if client.api == API_OPENAI else f"run `ollama pull {missing[0]}`")
        return f"Model: {where} answers but does not have {_some(missing)}; {todo}"
    return f"Model: {where} answers"


async def _probe_and_say(srv: "HarnessServer", say: Callable[[str], Any], wait: float) -> None:
    try:
        probe = await asyncio.wait_for(srv.orchestrator.ollama.health_check(timeout=wait), wait)
    except Exception:  # boundary: a start-up note; any failure reads as "no answer"
        probe = {"reachable": False}
    say(model_line(srv, probe))   # here, not after the loop: closing it can wait for a stuck name lookup


def announce(srv: "HarnessServer", lockfile: Path, *, say: Callable[[str], Any] | None = None,
             wait: float | None = None) -> threading.Thread:
    """Say the five lines now and the model line once it is known; the thread that says it.
    `wait` (default MODEL_WAIT_SECONDS) is how long the model server gets."""
    limit = MODEL_WAIT_SECONDS if wait is None else wait
    if say is None:
        def say(line: str) -> None:
            print(line, flush=True)
    for line in start_lines(srv, lockfile):
        say(line)
    thread = threading.Thread(target=lambda: asyncio.run(_probe_and_say(srv, say, limit)),
                              name="harness-start-model-line", daemon=True)
    thread.start()
    return thread
