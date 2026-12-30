"""The unsafe agent's bash and browser tools: commands in the sandbox container only.

Off by default. A run offers them only when all of these hold, checked at the
start and again before every command (`refusal`), else every call is refused
with the reason:

- the setting `unsafe_agent.shell_tools` is true (on top of unsafe mode and its
  acknowledgement, which the agent's precondition already requires);
- a passing live egress proof is recorded on this machine for the proxy image
  installed now (tool_runner_sandbox.proof_problem; the refusal names the proof
  command);
- the target is plain http: the proxy must read every request to count it,
  mark it and hold its writes, so a TLS tunnel is not offered;
- Docker answers and the agent-shell and proxy images are present.

Each command runs in a fresh container (AGENT_IMAGE): every hardening flag of a
tool container, a read-only root, a non-root uid, tmpfs scratch space that is
gone when the command ends, nothing from the host mounted, never the docker
socket. Its only network is an internal docker network whose one way out is an
egress proxy in agent-shell mode (egress_proxy.AgentPolicy) allowing the pinned
host and port alone. The proxy must report that host pinned to an address, or
the command does not start. In that mode the proxy refuses tunnels, passes
one request per connection with the run's traffic marker, refuses a write
(a method other than GET/HEAD/OPTIONS) unless the operator approved writes for
this command, and lets at most the command's share of the run's send budget
through.

Sends. Before a command, up to PER_COMMAND_SENDS of the run's remaining sends
are reserved and given to the proxy as its cap; after it, the requests the proxy
let through are charged and the rest is given back. Commands run one at a time.

Ending. A cancel or a pause of the run ends a command that is running: its process tree
and container are stopped and proved gone before the run says it is cancelled or paused
(tool_runner.call_cancellable); when that fails, the run says so.

Limits. The engagement's target policy (excluded paths, window and daily hours, excluded
hosts, max_phase, captured-only) is judged before a command starts and by the proxy for
every request while it runs, by the same code the run's transport uses. It stands above the
rules below: no "allow" rule and no approval lifts it. The result names what it refused.

Rules. The proxy also applies the operator's path rules to every request, and counts a
method override as the method it asks for; an older proxy image is refused.

Writes. `bash {"command", "writes": true}` asks the operator first through the
tool gate (the same confirmation an http_send write needs); refused or
unanswered, the command does not run. Without it, and always for the browser,
the proxy refuses every write and the result says how many it refused.

Audit. Every command, refused or run, is written to the audit log with its
output summary (exit code, sizes, digests, the first lines) and the proxy's
counts; the full output stays in the step's result, capped (MAX_OUTPUT_BYTES per
stream from the container, MODEL_OUTPUT_CHARS to the model), and a command
stops after COMMAND_TIMEOUT seconds.
"""
from __future__ import annotations

import asyncio
import hashlib
import subprocess
import uuid
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from harness import scope_lock
from harness.unsafe_agent.operations import SANDBOX_UNAVAILABLE, EnvironmentPause
from harness.target_request_policy import TargetRequestPolicy
from harness.unsafe_agent.precondition import PinnedTarget, UnsafeAgentRefused

SETTING = "unsafe_agent.shell_tools"
SHELL_TOOLS = frozenset({"bash", "browser"})
AGENT_IMAGE = "harness/agent-shell:1"
COMMAND_TIMEOUT = 60.0
MAX_OUTPUT_BYTES = 64 * 1024
MODEL_OUTPUT_CHARS = 4000
MAX_COMMAND_CHARS = 4000
PER_COMMAND_SENDS = 50
TERMS_CATEGORY = "agent_shell"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

PROMPT = """

Sandbox tools (this run has them; each call runs in a fresh, throwaway container whose
only network is a proxy to the pinned target, plain http; nothing else is reachable):
- bash {"command": shell command, "writes"?: true}: run a command (curl is there).
  Address the target as {origin}. A write (POST, PUT, ...) is refused unless you pass
  "writes": true, which asks the operator first. Every request counts against the send
  budget; output is cut to {chars} characters.
- browser {"path": "/..."}: load a page of the target in a headless browser and read its
  DOM. The browser never sends writes."""

_BROWSER_FLAGS = ("--headless=new", "--no-sandbox", "--disable-gpu",
                  "--disable-background-networking", "--disable-component-update",
                  "--disable-default-apps", "--disable-sync", "--no-first-run",
                  "--metrics-recording-only", "--proxy-bypass-list=<-loopback>")


class ShellRefused(Exception):
    """A shell or browser call that may not run; nothing was started."""


@dataclass
class Launch:
    """What the sandbox launch reports: the container's exit and output, and the
    proxy's decision lines (time, method, host, port, decision, reason)."""
    returncode: int | None
    stdout: str
    stderr: str
    decisions: list[dict] = field(default_factory=list)
    timed_out: bool = False
    stopped: bool = False       # ended by the run's pause or cancel
    counted: bool = True        # the proxy's decision lines were read


def setting_on(config: Any) -> bool:
    from harness import config_model
    return bool(getattr(config_model.section_of(config, "unsafe_agent"), "shell_tools", False))


def container_origin(target: PinnedTarget) -> tuple[str, str, int]:
    """(origin, host, port) of the target as a container sees it: a loopback
    target is reached through the docker host alias."""
    from harness import tool_runner
    origin = tool_runner.localhost_url(target.origin)
    parts = urlsplit(origin)
    host = scope_lock.canonical_host(parts.hostname or "") or ""
    return origin.rstrip("/"), host, parts.port or (443 if parts.scheme == "https" else 80)


def environment_problem(target: PinnedTarget, *, proof_problem: Callable[[], str] | None = None,
                        docker_ok: Callable[[], tuple[bool, str]] | None = None,
                        image_ok: Callable[[str], bool] | None = None) -> str:
    """Why the sandbox cannot run agent commands for `target` now, or ""."""
    from harness import tool_runner, tool_runner_sandbox
    if target.scheme != "http":
        return ("refused: the bash and browser tools need a plain http target: the egress "
                "proxy must read each request to count it, mark it and hold its writes")
    problem = (proof_problem or (lambda: tool_runner_sandbox.proof_problem(
        image_id=lambda: tool_runner_sandbox.proxy_image_id(tool_runner.DOCKER))))()
    if problem:
        return (f"refused: {problem}. The owner runs `{tool_runner_sandbox.PROOF_COMMAND}` "
                "on this machine before these tools can run")
    ok, why = (docker_ok or tool_runner.available)()
    if not ok:
        return f"refused: no sandbox: Docker is not available ({why})"
    present = image_ok or tool_runner.image_present
    for image in (AGENT_IMAGE, tool_runner_sandbox.PROXY_IMAGE):
        if not present(image):
            return f"refused: no sandbox: the image {image} is not built"
    return ""


SETTING_OFF = f"off: the setting {SETTING} is false (the default; set it in config.local.yaml)"


def status(config: Any, target_url: str, *, environment: Callable[[PinnedTarget], str] | None = None) -> dict:
    """Whether a run against `target_url` would get the bash and browser tools now:
    {"on", "setting", "target", "reason"}, `reason` being the first unmet condition in
    the order a run checks them (setting_on, then environment_problem), "" when on.
    Read-only: it starts and changes nothing."""
    view = {"on": False, "setting": setting_on(config), "target": target_url, "reason": SETTING_OFF}
    if not view["setting"]:
        return view
    try:
        target = PinnedTarget.from_url(target_url)
    except UnsafeAgentRefused as exc:
        return {**view, "reason": str(exc)}
    problem = (environment or environment_problem)(target)
    return {**view, "on": not problem, "reason": problem}


def browser_argv(url: str, proxy_url: str) -> list[str]:
    return ["chromium", *_BROWSER_FLAGS, f"--proxy-server={proxy_url}", "--dump-dom", url]


def launch_in_sandbox(argv: list[str], *, image: str, host: str, port: int, run_id: str,
                      tool_tag: str, marker: tuple[str, str] | None, max_requests: int,
                      allow_writes: bool, policy: TargetRequestPolicy, origin: str,
                      timeout: float = COMMAND_TIMEOUT, target_url: str = "", receipt: dict | None = None,
                      argv_for: Callable[[str], list[str]] | None = None,
                      entrypoint: str = "", cancel: Any = None, rules: list | None = None,
                      approved: bool = False) -> Launch:
    """Run `argv` in `image` behind an agent-mode egress proxy pinned to (host, port).

    Raises EgressProxyUnavailable (nothing launched) when the proxy cannot be set
    up or does not pin the host; ToolCleanupFailed when the container cannot be
    proved removed. `argv_for(proxy_url)`, when given, builds the argv once the
    proxy's address is known (the browser's proxy flag); `entrypoint` replaces
    the image's (the live proof runs its probe with the sqlmap image's python).
    `policy` is the engagement's target policy, judged on `origin`, the target's own.
    `cancel` (polled) ends the command. `rules` and `approved` are for the proxy
    (egress_proxy.AgentPolicy)."""
    from harness import tool_runner, tool_runner_sandbox
    net = tool_runner_sandbox.ProxyNetwork(
        docker=tool_runner.DOCKER, image=tool_runner_sandbox.settings().proxy_image,
        destinations=[(host, port)], run_id=run_id, tool_tag=tool_tag,
        min_interval=tool_runner_sandbox._pacing_interval(), host_alias=tool_runner._HOST_ALIAS,
        marker=marker, agent={"max_requests": max_requests, "allow_writes": allow_writes,
                              "rules": list(rules or ()), "approved": bool(approved),
                              "policy": policy.to_plain(), "origin": origin})
    net.up()
    try:
        problem = net.pin_problem(host) or net.policy_problem()
        if problem:
            raise tool_runner_sandbox.EgressProxyUnavailable(problem)
        egress = tool_runner.EgressPolicy(allowed_hosts=(host,)).through_proxy(
            net.network, net.proxy_url)
        name = f"harness_agent_{uuid.uuid4().hex[:12]}"
        try:
            rc, out, err = tool_runner._launch(
                image, tool_runner.validate_image_ref(image),
                argv_for(net.proxy_url) if argv_for else list(argv), name,
                timeout=timeout, add_host=False,
                extra=["--entrypoint", entrypoint] if entrypoint else None, egress=egress,
                cancel=cancel,
                receipt=receipt, max_output=MAX_OUTPUT_BYTES, category=TERMS_CATEGORY,
                phase="exploitation", target_url=target_url)
            result = Launch(rc, out, err)
        except subprocess.TimeoutExpired as exc:
            partial = getattr(exc, "result", None)
            result = Launch(None, str(getattr(partial, "stdout", "") or ""),
                            str(getattr(partial, "stderr", "") or ""), timed_out=True)
        except tool_runner.ToolRunCancelled as exc:
            partial = getattr(exc, "result", None)
            result = Launch(None, str(getattr(partial, "stdout", "") or ""),
                            str(getattr(partial, "stderr", "") or ""), stopped=True)
    finally:
        net.down()
        net.write_log(tool_runner_sandbox.settings().log_dir)
    if net.leftover:
        raise tool_runner.ToolCleanupFailed(
            f"the egress proxy container {net.leftover} could not be proved removed")
    result.decisions, result.counted = list(net.decisions), net.counted
    return result


def _audit_default(entry: dict) -> None:
    from harness import audit_logger
    audit_logger.get_audit_logger().log(
        audit_logger.AuditEventType.SECURITY_WARNING, audit_logger.AuditLogLevel.INFO,
        service="unsafe_agent", run_id=str(entry.get("run_id") or "") or None,
        data={"event_type": "unsafe_agent.shell", **entry},
        success=not entry.get("refused"))


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _clip(text: str, limit: int) -> tuple[str, bool]:
    return (text, False) if len(text) <= limit else (text[:limit], True)


@dataclass
class AgentShell:
    """One run's bash and browser tools. `launcher` runs a command in the sandbox
    (launch_in_sandbox; tests pass a fake); `audit(entry)` writes the audit log."""
    target: PinnedTarget
    run_id: str
    marker: tuple[str, str] | None = None
    audit: Callable[[dict], None] = _audit_default
    launcher: Callable[..., Launch] = launch_in_sandbox
    check: Callable[[], str] | None = None
    image: str = AGENT_IMAGE
    timeout: float = COMMAND_TIMEOUT
    max_chars: int = MAX_COMMAND_CHARS
    # Set by the run: whether it is paused or cancelled, and the proxy's path rules.
    stopped: Callable[[], bool] = lambda: False
    rules: list[dict] = field(default_factory=list)
    # The engagement's limits; without them no command runs.
    policy: TargetRequestPolicy | None = None
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    def refusal(self) -> str:
        """Why no command may run now (re-checked before every call), or ""."""
        return (self.check or (lambda: environment_problem(self.target)))()

    def _limit(self, url: str, at_site: bool = False) -> str:
        """Why the engagement's limits refuse a command aimed at `url` now, or "". `at_site`: a
        bash command names no address of its own; the proxy judges each it asks for."""
        if self.policy is None:
            return "the engagement's target policy is not known"
        parts = urlsplit(url)
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        terms = self.policy.terms
        listed = "" if at_site else self.policy.listed_wire_denial(self.target.origin, path)
        return listed or self.policy.wire_denial(self.target.origin, path) or (
            terms.tool_denial(category=TERMS_CATEGORY, phase="exploitation")
            if terms is not None else "")

    def prompt(self) -> str:
        origin, _, _ = container_origin(self.target)
        return PROMPT.replace("{origin}", origin).replace("{chars}", str(MODEL_OUTPUT_CHARS))

    @staticmethod
    def wants_writes(tool: str, args: dict) -> bool:
        return tool == "bash" and (args or {}).get("writes") is True

    def _plan(self, tool: str, args: dict) -> tuple[list[str], Callable | None, str]:
        """(argv, argv_for, url) of a call; raises ShellRefused for a bad call."""
        origin, _, _ = container_origin(self.target)
        if tool == "bash":
            command = args.get("command")
            if not isinstance(command, str) or not command.strip():
                raise ShellRefused("bash takes {\"command\": a non-empty shell command}")
            if len(command) > self.max_chars:
                raise ShellRefused(f"the command is longer than {self.max_chars} characters")
            return ["bash", "-c", command], None, origin + "/"
        path = args.get("path")
        try:
            url = origin + self.target.url(str(path or ""))[len(self.target.origin):]
        except ValueError as e:
            raise ShellRefused(f"browser takes {{\"path\": \"/...\"}} on the target: {e}") from e
        return [], lambda proxy: browser_argv(url, proxy), url

    async def run(self, tool: str, args: dict, budgets: Any, *, agent: str = "agent",
                  writes_approved: bool = False, approved: bool = False) -> dict:
        """Run one bash or browser call; the result the agent sees. `approved`: the
        operator was shown this command and said yes."""
        from harness import tool_runner, tool_runner_sandbox
        entry: dict = {"run_id": self.run_id, "agent": agent, "tool": tool,
                       "command": str(args.get("command") or args.get("path") or "")[:500],
                       "writes": bool(writes_approved)}
        try:
            argv, argv_for, url = self._plan(tool, args)
            reason = self._limit(url, tool == "bash") or self.refusal()
            if reason:
                raise ShellRefused(reason.removeprefix("refused: "))
        except ShellRefused as e:
            return self._refused(entry, f"refused: {e}")
        assert self.policy is not None      # _limit
        async with self._lock:
            if self.stopped():
                return self._refused(entry, "refused: the run is paused or cancelled")
            remaining = budgets.limits.max_sends - budgets.sends
            if remaining <= 0:
                return self._refused(entry, f"refused: send budget spent ({budgets.sends} of "
                                     f"{budgets.limits.max_sends} sends); nothing was run")
            reserved = min(remaining, PER_COMMAND_SENDS)
            budgets.sends += reserved
            _, host, port = container_origin(self.target)
            try:
                launch = await tool_runner.call_cancellable(
                    self.launcher, argv, image=self.image, host=host, port=port,
                    run_id=self.run_id, tool_tag=f"agent_{tool}:{agent}", marker=self.marker,
                    max_requests=reserved, allow_writes=bool(writes_approved),
                    timeout=self.timeout, target_url=url, argv_for=argv_for,
                    cancel=self.stopped, rules=self.rules, policy=self.policy,
                    origin=self.target.origin,
                    approved=bool(approved or writes_approved))
            except Exception as e:  # boundary: a sandbox failure refuses or pauses, never a crash
                if not isinstance(e, tool_runner.ToolCleanupFailed):    # it may have sent
                    budgets.sends -= reserved
                if isinstance(e, tool_runner_sandbox.EgressProxyUnavailable):
                    return self._refused(entry, f"refused: no sandbox: {str(e)[:300]}")
                if isinstance(e, (tool_runner.ToolCleanupFailed,
                                  tool_runner.ToolContainmentUnavailable)):
                    self._refused(entry, f"sandbox failure: {str(e)[:300]}")
                    raise EnvironmentPause(SANDBOX_UNAVAILABLE, str(e)[:300]) from e
                if isinstance(e, tool_runner.ToolRefusedByTerms):
                    return self._refused(entry, f"refused: {str(e)[:300]}")
                raise
            counts = _proxy_counts(launch.decisions)
            if launch.counted:      # else the whole share counts as sent
                budgets.sends -= reserved - min(reserved, counts["sends"])
        return self._result(entry, launch, counts)

    def _refused(self, entry: dict, reason: str) -> dict:
        self.audit({**entry, "refused": reason})
        return {"refused": reason}

    def _result(self, entry: dict, launch: Launch, counts: dict) -> dict:
        out, out_cut = _clip(launch.stdout, MODEL_OUTPUT_CHARS)
        err, err_cut = _clip(launch.stderr, MODEL_OUTPUT_CHARS // 4)
        result: dict = {"exit_code": launch.returncode, "stdout": out, "stderr": err,
                        "truncated": out_cut or err_cut, "sends": counts["sends"],
                        "writes": counts["writes"]}
        if launch.timed_out:
            result["timed_out"] = f"stopped after {self.timeout:.0f}s"
        if launch.stopped:
            result["stopped"] = "the run was paused or cancelled: the command was ended"
        if counts["refused"]:
            result["refused_requests"] = counts["refused"]
            notes = []
            if counts["limits"]:
                result["limits_refused"] = counts["limits"]
                notes.append("the engagement's limits refused requests (limits_refused says why): "
                             "no rule or approval lifts them, do not try another spelling")
            if counts["refused"].get("write_needs_approval"):
                notes.append("writes were refused: pass \"writes\": true to ask the "
                             "operator, or use http_send")
            if notes:
                result["note"] = "; ".join(notes)
        self.audit({**entry, "exit_code": launch.returncode, "timed_out": launch.timed_out,
                    "stdout_bytes": len(launch.stdout), "stderr_bytes": len(launch.stderr),
                    "stdout_sha256": _digest(launch.stdout),
                    "stderr_sha256": _digest(launch.stderr),
                    "output_head": launch.stdout[:200], "sends": counts["sends"],
                    "writes": counts["writes"], "refused_requests": counts["refused"],
                    "limits_refused": counts["limits"]})
        return result


def _proxy_counts(decisions: list[dict]) -> dict:
    """Requests the proxy let through (sends), of which writes, its refusals by reason
    and, of those the engagement's limits made, the limit's own words."""
    from harness.egress_proxy import POLICY_REFUSED
    allowed = [d for d in decisions if d.get("decision") == "allowed"]
    reasons = [str(d.get("reason") or "").partition(":") for d in decisions
               if d.get("decision") == "refused" and d.get("method") != "PIN"]
    refused = Counter(code for code, _, _ in reasons)
    limits = Counter(why.strip() for code, _, why in reasons if code == POLICY_REFUSED)
    return {"sends": len(allowed),
            "writes": sum(1 for d in allowed
                          if str(d.get("method") or "").upper() not in SAFE_METHODS),
            "refused": dict(refused), "limits": dict(limits)}
