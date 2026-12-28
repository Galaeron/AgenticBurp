"""Run tags for tool processes: every tool the harness starts carries its run's tag
(HARNESS_RUN) and a launch tag (HARNESS_TOOL) in its environment, and the owned
trees running under each tag are registered here, so kill_run(tag) stops every tree
of one run and emergency_stop() stops all of them. On Linux a process that left its
tree is still found by its environment and killed."""
from __future__ import annotations

import contextvars
import os
import sys
import threading
import time

from harness.model_key_env import without_model_keys

_POLL_SECONDS = 0.05   # as tool_runner_tree's process-tree poll

RUN_TAG_ENV = "HARNESS_RUN"
TOOL_TAG_ENV = "HARNESS_TOOL"
_PROCESS_TAG = f"harness-{os.getpid()}"
_RUN_TAG: contextvars.ContextVar[str] = contextvars.ContextVar("harness_run_tag", default="")
_LIVE: dict[str, set] = {}        # run tag -> the OwnedTree objects running under it
_LIVE_LOCK = threading.Lock()


def bind_run_tag(tag: str) -> contextvars.Token:
    """Tag every tool this context (task, or a thread call_cancellable starts) runs."""
    if not isinstance(tag, str) or not tag or "\x00" in tag or "=" in tag:
        raise ValueError(f"invalid run tag {tag!r}")
    return _RUN_TAG.set(tag)


def unbind_run_tag(token: contextvars.Token) -> None:
    _RUN_TAG.reset(token)


def current_run_tag() -> str:
    """The bound run tag, else this harness process's own tag."""
    return _RUN_TAG.get() or _PROCESS_TAG


def new_launch_tags() -> tuple[str, str]:
    """(run tag, a fresh launch tag) for one tool launch."""
    import uuid
    return current_run_tag(), uuid.uuid4().hex


def child_env(env=None, *, run_tag: str | None = None, tool_tag: str = "") -> dict:
    """`env` (default: this process's environment) with the run and launch tags set and
    without any model provider key (model_key_env)."""
    out = without_model_keys(env)
    out[RUN_TAG_ENV] = run_tag or current_run_tag()
    if tool_tag:
        out[TOOL_TAG_ENV] = tool_tag
    return out


def register(tag: str, tree: object) -> None:
    with _LIVE_LOCK:
        _LIVE.setdefault(tag, set()).add(tree)


def unregister(tag: str, tree: object) -> None:
    with _LIVE_LOCK:
        trees = _LIVE.get(tag)
        if trees is not None:
            trees.discard(tree)
            if not trees:
                del _LIVE[tag]


_UNSTOPPED: dict[str, list[str]] = {}     # run tag -> tools that could not be proved stopped


def note_unstopped(what: str) -> None:
    """Keep that a tool of the current run may still be running."""
    with _LIVE_LOCK:
        _UNSTOPPED.setdefault(current_run_tag(), []).append(what[:300])


def unstopped(tag: str) -> list[str]:
    """What could not be proved stopped under run tag `tag`."""
    with _LIVE_LOCK:
        return list(_UNSTOPPED.get(tag, ()))


def live_trees(tag: str | None = None) -> int:
    """Tool trees running now (under `tag`, or under any tag)."""
    with _LIVE_LOCK:
        return sum(len(t) for k, t in _LIVE.items() if tag is None or k == tag)


def kill_tagged(name: str, value: str) -> int:
    """Linux: SIGKILL every process (not this one) whose environment has name=value.
    Finds a process that left its tree; 0 where /proc is not available."""
    if not sys.platform.startswith("linux") or not value:
        return 0
    import signal
    needle = f"{name}={value}".encode()
    killed = 0
    try:
        pids = [int(p) for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return 0
    for pid in pids:
        if pid == os.getpid():
            continue
        try:
            with open(f"/proc/{pid}/environ", "rb") as handle:
                entries = handle.read().split(b"\x00")
        except OSError:
            continue
        if needle in entries:
            try:
                os.kill(pid, signal.SIGKILL)
                killed += 1
            except (ProcessLookupError, PermissionError):
                pass
    return killed


def kill_run(tag: str, *, wait: float = 0.0) -> dict:
    """Stop every tool tree running under run tag `tag`: each owning run_process
    terminates its tree and raises ToolRunCancelled. With `wait`, wait up to that
    many seconds for them to finish. On Linux, any process still carrying the tag
    is then killed. Returns {"trees", "stopped", "escaped_killed"}."""
    with _LIVE_LOCK:
        trees = list(_LIVE.get(tag, ()))
    for tree in trees:
        tree.kill_requested = True
    end = time.monotonic() + max(0.0, wait)
    while wait > 0 and live_trees(tag) and time.monotonic() < end:
        time.sleep(_POLL_SECONDS)
    escaped = kill_tagged(RUN_TAG_ENV, tag)
    return {"trees": len(trees), "stopped": live_trees(tag) == 0, "escaped_killed": escaped}


def emergency_stop(*, wait: float = 0.0) -> dict:
    """kill_run for every run tag with a tool running, and this process's own tag."""
    with _LIVE_LOCK:
        tags = set(_LIVE) | {_PROCESS_TAG}
    results = {tag: kill_run(tag) for tag in sorted(tags)}
    end = time.monotonic() + max(0.0, wait)
    while wait > 0 and live_trees() and time.monotonic() < end:
        time.sleep(_POLL_SECONDS)
    return {"runs": results, "stopped": live_trees() == 0}
