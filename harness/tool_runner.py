"""
Container tool-runner -- run external security tools in ephemeral Docker
containers instead of on the host.

Why: host installs of offensive tools (sqlmap, nikto, nuclei, ...) are exactly
what endpoint protection quarantines -- Windows Defender removed a host-installed
sqlmap on this machine -- and they pollute the host with tool versions that drift.
A tool run in a throwaway Linux container is isolated from the host AV, pinned to
an image digest, and leaves nothing behind (`--rm`).

This module is the seam every containerised validator goes through. It does NOT
decide policy (which tools, whether to use containers) -- callers do, from config.

Networking note (Docker Desktop on Windows/macOS): a container cannot reach the
host's 127.0.0.1 directly. The host is `host.docker.internal`; `localhost_url`
rewrites a loopback target URL to it, and `--add-host host.docker.internal:
host-gateway` makes that name resolve on plain Linux Docker too. A container tool
therefore tests the SAME target the host means by localhost, transparently.

Run tags: every process run_process starts carries its run and launch tags and is
registered under the run tag while it runs (tool_runner_tags: kill_run, emergency_stop).

Engagement terms: run_process refuses (ToolRefusedByTerms, nothing launched) a
tool whose category, phase, target or time the engagement terms forbid.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from harness import engagement_terms, tool_runner_sandbox, traffic_marker
from harness.tool_runner_tree import BoundedSink, OwnedTree, ToolContainmentUnavailable, drain, wait_empty
from harness.tool_runner_tags import (TOOL_TAG_ENV, child_env, current_run_tag, kill_tagged,
                                      new_launch_tags, note_unstopped, register, unregister)
from harness.model_key_env import without_model_keys


def _resolve_docker() -> str:
    """Resolve the docker CLI cross-platform: PATH first, then the OS-specific
    default install location so this works from a shell whose PATH doesn't
    include it (previously this hardcoded the Windows Docker Desktop path, which
    does not exist on macOS/Linux). Falls back to the bare name "docker" so
    available() reports a clear "not found" rather than importing a Windows path
    on every platform."""
    found = shutil.which("docker")
    if found:
        return found
    if sys.platform == "win32":
        candidates = [r"C:\Program Files\Docker\Docker\resources\bin\docker.exe"]
    elif sys.platform == "darwin":
        candidates = ["/usr/local/bin/docker", "/opt/homebrew/bin/docker",
                      os.path.expanduser("~/.docker/bin/docker")]
    else:
        candidates = ["/usr/bin/docker", "/usr/local/bin/docker", "/snap/bin/docker"]
    for path in candidates:
        if os.path.isfile(path):
            return path
    return "docker"


DOCKER = _resolve_docker()

_LOOPBACK = {"127.0.0.1", "localhost", "0.0.0.0", "::1"}
_HOST_ALIAS = "host.docker.internal"


# E9 tool lifecycle. Measured on job 383f0ebff8e8: `docker version` ran before
# every container launch and no tool run had a recorded duration, so sqlmap
# startup could not be measured. Both stores are bounded and hold only counts
# and timings (never argv, output or URLs).
_LIFECYCLE: deque = deque(maxlen=500)     # one record per run()
_CHECKS: deque = deque(maxlen=500)        # one record per available() call
_STATE_LOCK = threading.Lock()
# A positive docker check is reused for this long. A negative one is never kept,
# so a stopped Docker Desktop is noticed on the very next call.
AVAILABLE_TTL_SECONDS = 60.0
_available_ok: tuple | None = None        # (docker path, monotonic stamp, reason)


def _reset_available_cache() -> None:
    """Forget the cached positive docker check (test seam)."""
    global _available_ok
    with _STATE_LOCK:
        _available_ok = None


def _remember_available(ok: bool, reason: str) -> None:
    """Keep a positive docker check for AVAILABLE_TTL_SECONDS; forget a negative."""
    global _available_ok
    with _STATE_LOCK:
        _available_ok = (DOCKER, time.monotonic(), reason) if ok else None


def available(timeout: float = 8.0) -> tuple[bool, str]:
    """(usable, reason). Usable only when the docker daemon actually answers --
    an installed CLI with a stopped Docker Desktop is NOT usable. A positive
    answer is cached for AVAILABLE_TTL_SECONDS; a negative one never is."""
    started_wall, started = time.time(), time.monotonic()
    cached = _available_ok
    if cached and cached[0] == DOCKER and started - cached[1] < AVAILABLE_TTL_SECONDS:
        _CHECKS.append({"at": started_wall, "ms": 0.0, "ok": True, "cached": True})
        return True, cached[2]
    ok, reason = _probe_docker(timeout)
    _remember_available(ok, reason)
    _CHECKS.append({"at": started_wall, "ms": round((time.monotonic() - started) * 1000.0, 3),
                    "ok": ok, "cached": False})
    return ok, reason


def _probe_docker(timeout: float) -> tuple[bool, str]:
    if not DOCKER:
        return False, "docker CLI not found -- install Docker Desktop"
    try:
        r = subprocess.run([DOCKER, "version", "--format", "{{.Server.Version}}"],
                           capture_output=True, text=True, timeout=timeout,
                           env=without_model_keys())
    except FileNotFoundError:
        return False, f"docker CLI not found at {DOCKER!r}"
    except subprocess.TimeoutExpired:
        return False, "docker daemon did not respond (is Docker Desktop running?)"
    except Exception as e:  # boundary: returns (False, reason): docker unavailable is reported
        return False, f"docker check failed: {e.__class__.__name__}"
    if r.returncode == 0 and (r.stdout or "").strip():
        return True, (r.stdout or "").strip()
    return False, "docker daemon not reachable -- start Docker Desktop"


def image_present(image: str, timeout: float = 10.0) -> bool:
    """True iff the image already exists locally (no pull attempted)."""
    try:
        r = subprocess.run([DOCKER, "image", "inspect", image],
                           capture_output=True, text=True, timeout=timeout,
                           env=without_model_keys())
        return r.returncode == 0
    except Exception:  # boundary: image absent: the caller pulls or reports it
        return False


# Image references pinned by content digest. `name[:tag]@sha256:<64 hex>`
# makes docker run exactly that content (a moved tag cannot swap the tool), and a
# bare `sha256:<64 hex>` is a local image ID -- the only way to pin a locally BUILT
# image such as harness/sqlmap, which has no registry RepoDigest. A reference that
# claims a digest but does not carry a well-formed one is refused before launch
# rather than handed to docker to interpret.
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class ImageReferenceError(ValueError):
    """Raised for a malformed digest, or a missing one when a digest is required."""


@dataclass(frozen=True)
class ImageRef:
    name: str              # "" for a bare image ID
    tag: str | None
    digest: str | None     # "sha256:<64 hex>" when pinned

    @property
    def pinned(self) -> bool:
        return self.digest is not None

    @property
    def is_image_id(self) -> bool:
        return self.pinned and not self.name


def parse_image_ref(ref: str) -> ImageRef:
    """Split an image reference into name/tag/digest. Pure; raises
    ImageReferenceError for an empty reference or a malformed digest."""
    ref = (ref or "").strip()
    if not ref:
        raise ImageReferenceError("empty image reference")
    if _DIGEST_RE.match(ref):
        return ImageRef(name="", tag=None, digest=ref)
    name, sep, digest = ref.partition("@")
    if sep:
        if not _DIGEST_RE.match(digest):
            raise ImageReferenceError(
                f"image reference {ref!r} has a malformed digest "
                "(expected @sha256:<64 lowercase hex>)")
        if not name:
            raise ImageReferenceError(f"image reference {ref!r} has no name")
    if ref.startswith("sha256:"):
        raise ImageReferenceError(f"image ID {ref!r} is not sha256:<64 lowercase hex>")
    # a ':' after the last '/' is a tag; one before it is a registry port
    tag = None
    slash = name.rfind("/")
    colon = name.rfind(":")
    if colon > slash:
        name, tag = name[:colon], name[colon + 1:]
        if not tag:
            raise ImageReferenceError(f"image reference {ref!r} has an empty tag")
    return ImageRef(name=name, tag=tag, digest=digest if sep else None)


def validate_image_ref(ref: str, *, require_digest: bool = False) -> ImageRef:
    """parse_image_ref, plus (when `require_digest`) refuse an unpinned reference."""
    parsed = parse_image_ref(ref)
    if require_digest and not parsed.pinned:
        raise ImageReferenceError(
            f"image reference {ref!r} is not pinned by digest "
            "(use name@sha256:<digest>, or sha256:<image id> for a local build)")
    return parsed


def local_image_digests(image: str, timeout: float = 10.0) -> tuple[str, list[str]] | None:
    """(image ID, RepoDigests) of a LOCAL image via `docker image inspect` (no pull),
    or None when it is absent or docker cannot answer."""
    try:
        r = subprocess.run([DOCKER, "image", "inspect", "--format",
                            "{{json .Id}} {{json .RepoDigests}}", image],
                           capture_output=True, text=True, timeout=timeout,
                           env=without_model_keys())
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    import json
    try:
        id_part, _, digests_part = (r.stdout or "").strip().partition(" ")
        image_id = json.loads(id_part)
        repo_digests = json.loads(digests_part) if digests_part else []
    except ValueError:
        return None
    return str(image_id or ""), [str(d) for d in (repo_digests or [])]


def verify_pinned_digest(image: str, timeout: float = 10.0) -> tuple[bool, str]:
    """(ok, reason): does the local image the pinned reference names carry that
    digest? An unpinned reference is reported, not checked. Never pulls."""
    try:
        parsed = parse_image_ref(image)
    except ImageReferenceError as exc:
        return False, str(exc)
    if not parsed.pinned:
        return False, f"{image!r} is not pinned by digest"
    found = local_image_digests(image, timeout=timeout)
    if found is None:
        return False, f"{image!r} is not present locally (no pull attempted)"
    image_id, repo_digests = found
    if parsed.is_image_id:
        ok = image_id == parsed.digest
    else:
        ok = any(d.rpartition("@")[2] == parsed.digest and d.rpartition("@")[0] == parsed.name
                 for d in repo_digests)
    return (True, "digest matches") if ok else (False, f"local image does not carry {parsed.digest}")


def localhost_url(url: str) -> str:
    """Rewrite a loopback target URL to the in-container host alias, so a tool in
    a container reaches the host's service. Non-loopback URLs are returned as-is."""
    p = urlsplit(url)
    if (p.hostname or "").lower() not in _LOOPBACK:
        return url
    netloc = _HOST_ALIAS + (f":{p.port}" if p.port else "")
    if p.username:  # preserve any userinfo (rare for these tools)
        cred = p.username + (f":{p.password}" if p.password else "")
        netloc = f"{cred}@{netloc}"
    return urlunsplit((p.scheme, netloc, p.path, p.query, p.fragment))


# Sandbox hardening applied to every container run. These constrain a
# compromised or misbehaving tool WITHOUT restricting what an HTTP-making scanner
# (sqlmap/ffuf) actually needs: drop every Linux capability and block privilege
# escalation (an HTTP client needs neither), cap the process count and CPU/memory
# so a fork bomb or runaway can't exhaust the host. Nothing from the host is
# mounted (docker_cmd refuses a mount, a device or the docker socket). A catalog
# tool also gets a read-only root, a tmpfs where it writes and a non-root uid
# (tool_runner_sandbox.PROFILES, measured per tool). Pass harden=False to opt a
# specific run out.
_HARDENING_FLAGS = [
    "--security-opt", "no-new-privileges",
    "--cap-drop", "ALL",
    "--pids-limit", "256",
    "--memory", "1g",
    "--cpus", "2",
]


# per-run egress control for a containerised tool. A scanner
# (sqlmap/ffuf) makes its OWN outbound requests; the Python-side timeout and the
# sandbox caps above bound host resources but NOT where those requests go, so a
# tool-followed redirect or an out-of-scope probe can leave the intended target.
# EgressPolicy is the seam that constrains that egress at `docker run`
# construction time and is recorded in the run receipt. With
# `security.tool_egress_proxy` on, `run` puts the container on an internal network
# whose only way out is an egress_proxy allowlist (tool_runner_sandbox.ProxyNetwork)
# and only then does the receipt say destinations_enforced. A run that must enforce
# egress but has no policy FAILS CLOSED, and every run goes through the force-clean
# wrapper below.
class EgressPolicyRequired(RuntimeError):
    """Raised when a run sets ``enforce_egress`` but supplies no EgressPolicy --
    an uncontrolled-egress tool launch is refused rather than run (fail closed)."""


class ToolRunCancelled(RuntimeError):
    """Raised when a tool run is cancelled at/ before launch."""


@dataclass(frozen=True)
class EgressPolicy:
    """Declares how a containerised tool's outbound network is constrained.

    ``network`` is the docker network the container may use; ``proxy_url`` (when
    set) forces the tool's HTTP(S) egress through a controlled proxy; and
    ``allowed_hosts`` is the set of destinations the run is meant to reach (e.g.
    the in-container host alias). ``docker_flags`` renders this to argv so a test
    can assert the seam without running docker.

    ``enforced`` is not a constructor argument: only ``through_proxy`` sets it,
    when `run` has put the container on an egress-proxy network."""
    network: str = "bridge"
    proxy_url: str | None = None
    allowed_hosts: tuple[str, ...] = ()
    enforced: bool = field(default=False, init=False)
    # An outside tool (harness/outside_tools) names its destinations itself, may ask for the
    # tunnel on the host (`chain`), and always runs behind the egress proxy, whatever
    # security.tool_egress_proxy says.
    destinations: tuple[tuple[str, int], ...] = ()
    chain: tuple[str, int] | None = None
    always_proxied: bool = False

    def through_proxy(self, network: str, proxy_url: str) -> "EgressPolicy":
        """This policy with the container on `network`, reaching out only via `proxy_url`."""
        policy = EgressPolicy(network=network, proxy_url=proxy_url,
                              allowed_hosts=self.allowed_hosts)
        object.__setattr__(policy, "enforced", True)
        return policy

    def docker_flags(self) -> list[str]:
        flags: list[str] = ["--network", self.network]
        if self.proxy_url:
            for var in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
                flags += ["-e", f"{var}={self.proxy_url}"]
            # Behind the egress proxy nothing bypasses it: no NO_PROXY.
            if self.allowed_hosts and not self.enforced:
                no_proxy = ",".join(self.allowed_hosts)
                for var in ("NO_PROXY", "no_proxy"):
                    flags += ["-e", f"{var}={no_proxy}"]
        return flags

    def describe(self) -> dict:
        return {"network": self.network, "proxy": self.proxy_url,
                "allowed_hosts": list(self.allowed_hosts), "enforced": self.enforced}

    def confinement(self) -> dict:
        """What this policy actually constrains, stated without overclaiming.

        Proxy variables are advisory: a tool may ignore HTTP(S)_PROXY or open raw
        sockets, and ``allowed_hosts`` lands in NO_PROXY -- hosts that BYPASS the
        proxy, not a firewall allowlist. Nothing here enforces a destination, and
        even ``--network none`` is docker's claim until a live proof runs against
        a real container. The exception is an ``enforced`` policy: the container
        sits on an internal network whose only member with a route out is the
        egress proxy, which allows only the run's destinations."""
        if self.enforced:
            return {"mode": "egress_proxy", "destinations_enforced": True,
                    "allowed_hosts_role": "proxy_allowlist", "proven": False}
        if self.network == "none":
            mode = "no_network"
        elif self.proxy_url:
            mode = "advisory_proxy_env"
        else:
            mode = "unconfined"
        if not self.allowed_hosts:
            hosts_role = "none"
        elif self.proxy_url and self.network != "none":
            hosts_role = "no_proxy_bypass"
        else:
            hosts_role = "declared_only"
        return {"mode": mode, "destinations_enforced": False,
                "allowed_hosts_role": hosts_role, "proven": False}


def _egress_confinement(egress: "EgressPolicy | None") -> dict:
    """The receipt's confinement record; a run without a policy is unconfined."""
    if egress is None:
        return {"mode": "unconfined", "destinations_enforced": False,
                "allowed_hosts_role": "none", "proven": False}
    return egress.confinement()


def _is_cancelled(cancel) -> bool:
    """Normalise the accepted cancel-signal shapes -- an ``asyncio.Event``, a
    run_context.CancelToken (a bool ``cancelled``), a zero-arg callable, or
    ``None`` (never cancelled). Stdlib-only."""
    if cancel is None:
        return False
    import asyncio
    if isinstance(cancel, asyncio.Event):
        return cancel.is_set()
    flag = getattr(cancel, "cancelled", None)
    if isinstance(flag, bool):
        return flag
    if callable(cancel):
        try:
            return bool(cancel())
        except Exception as e:  # boundary: a cancel probe that cannot answer stops the tool (fails safe)
            import logging
            logging.getLogger(__name__).warning("cancel probe failed (%s: %s); stopping the tool",
                                                type(e).__name__, e)
            return True
    return False


# docker options that would hand the container a host path, a device, the docker
# socket or the host's privileges. docker_cmd refuses them in any argv it builds.
_FORBIDDEN_DOCKER_OPTIONS = ("-v", "--volume", "--mount", "--device", "--privileged",
                             "--volumes-from", "--pid", "--ipc", "--userns", "--cap-add")


class ForbiddenDockerOption(ValueError):
    """A container argv asked for a host mount, a device or the docker socket."""


def _check_no_host_access(options: list[str]) -> None:
    tokens = [str(t) for t in options]
    for i, text in enumerate(tokens):
        flag, eq, value = text.partition("=")
        if "docker.sock" in text or flag in _FORBIDDEN_DOCKER_OPTIONS or (
                flag.startswith("-v") and not flag.startswith("--")):
            raise ForbiddenDockerOption(f"refusing docker option {text!r}: host access")
        if flag in ("--user", "-u"):
            user = value if eq else (tokens[i + 1] if i + 1 < len(tokens) else "")
            if user.split(":", 1)[0] in ("0", "root", ""):
                raise ForbiddenDockerOption(f"refusing docker option {text!r}: root user")


# Where a scanner of the application's source finds what it reads (harness/source_tools).
READ_ONLY_TARGETS = ("/source", "/database")
_NEVER_MOUNTED = ("/etc", "/proc", "/sys", "/dev", "/run", "/var/run", "/boot", "/root/.docker")


def read_only_flags(folders, egress: "EgressPolicy | None") -> list[str]:
    """The mounts of `folders`, (place in the container, folder of this machine) each: read-only, and only
    into a container without any network, which can carry nothing of them away. The one way a host path
    gets into a container; a home, a system folder or anything that holds one is refused."""
    flags: list[str] = []
    for target, folder in folders:
        path = Path(folder)
        if egress is None or egress.network != "none" or egress.proxy_url:
            raise ForbiddenDockerOption("refusing a folder of this machine: the container has a network")
        if target not in READ_ONLY_TARGETS:
            raise ForbiddenDockerOption(f"refusing a folder at {target!r}")
        if not path.is_absolute() or not path.is_dir() or path.resolve() != path or re.search(r'[,"\r\n]', folder):
            raise ForbiddenDockerOption("refusing a folder that is not a plain absolute path to a directory")
        system = [Path(p) for p in _NEVER_MOUNTED]
        if Path.home().resolve().is_relative_to(path) or any(path.is_relative_to(p) or p.is_relative_to(path) for p in system):
            raise ForbiddenDockerOption("refusing a home or system folder, or one that holds it")
        flags += ["--mount", f"type=bind,source={folder},target={target},readonly"]
    return flags


def docker_cmd(image: str, args: list[str], *, add_host: bool = True,
               extra: list[str] | None = None, harden: bool = True,
               egress: "EgressPolicy | None" = None, category: str = "",
               read_only_folders=()) -> list[str]:
    """The full `docker run` argv for `image` + `args`. Always ephemeral (--rm)
    and, by default, sandbox-hardened (see _HARDENING_FLAGS) with the tool's
    read-only profile when it has one (tool_runner_sandbox.profile_for). When an
    `egress` policy is given, its network/proxy flags are added before the image.
    A host mount, a device or the docker socket is refused (ForbiddenDockerOption); the
    exception are `read_only_folders` of a container without a network (read_only_flags).
    Pure/inspectable so callers (and tests) can assert on it without running it."""
    _check_no_host_access(list(extra or []))
    cmd = [DOCKER, "run", "--rm"]
    if harden:
        cmd += _HARDENING_FLAGS
        profile = tool_runner_sandbox.profile_for(image, category)
        if profile is not None:
            cmd += profile.docker_flags()
    if add_host:
        cmd += ["--add-host", f"{_HOST_ALIAS}:host-gateway"]
    if egress is not None:
        cmd += egress.docker_flags()
    cmd += read_only_flags(read_only_folders, egress)
    if extra:
        cmd += list(extra)
    cmd.append(image)
    cmd += list(args)
    return cmd


def _force_remove(name: str) -> bool:
    """Force-stop and remove a named container (#11). `docker run --rm` only cleans
    up on the container's OWN exit; if we time out and kill the docker CLI client,
    the container can keep running. `docker rm -f` verifiably terminates it.
    Returns True only when docker then reports that exact name as absent."""
    try:
        subprocess.run([DOCKER, "rm", "-f", name], capture_output=True, text=True, timeout=15,
                       env=without_model_keys())
        r = subprocess.run([DOCKER, "container", "inspect", "--format", "{{.Id}}", name],
                           capture_output=True, text=True, timeout=15,
                           env=without_model_keys())
    except Exception:  # boundary: fails closed: removal unverified returns False
        return False
    return r.returncode != 0 and "no such" in ((r.stderr or "") + (r.stdout or "")).lower()


# ---------------------------------------------------------------------------
# Owned external processes
# ---------------------------------------------------------------------------
# Every external tool runs through run_process: the whole process tree is
# contained by tool_runner_tree (a kill-on-close Job Object on Windows, a fresh session/process group
# on POSIX), stdout/stderr are drained concurrently into bounded buffers, and a
# monitor polls the cancel signal and the deadline. On cancel or timeout the tree
# is terminated and run_process returns or raises only once no member is left --
# or raises ToolCleanupFailed when that cannot be proved.

DEFAULT_MAX_OUTPUT = 256 * 1024     # bytes kept per stream (head + tail)
_POLL_SECONDS = 0.05
_KILL_WAIT_SECONDS = 5.0


class ToolCleanupFailed(RuntimeError):
    """A stopped tool could not be proved gone: a process (or its container) may
    still be running. Distinct from cancellation, so a job never reports a clean
    stop while owned work may continue. Each one is kept under its run's tag
    (tool_runner_tags.unstopped), so a cancel can say what it could not end."""

    def __init__(self, *args):
        super().__init__(*args)
        note_unstopped(str(self))


class ToolRefusedByTerms(RuntimeError):
    """The engagement terms forbid this tool run; nothing was launched."""


@dataclass
class ProcessResult:
    args: list
    returncode: int | None
    stdout: str
    stderr: str
    outcome: str            # exit | timeout | cancelled
    cleanup: str            # not_needed | terminated | cleanup_failed
    containment: str        # job | process-group
    pid: int | None = None
    stdout_dropped: int = 0
    stderr_dropped: int = 0
    elapsed: float = 0.0

    def receipt_fields(self) -> dict:
        return {"pid": self.pid, "containment": self.containment, "cleanup": self.cleanup,
                "stdout_dropped": self.stdout_dropped, "stderr_dropped": self.stderr_dropped,
                "elapsed_seconds": round(self.elapsed, 3)}


def _is_docker_cli(program: str) -> bool:
    name = os.path.basename(program).lower()
    return program == DOCKER or name in ("docker", "docker.exe")


def _uncontained_launch(argv: list[str]) -> str:
    """Why `argv` would run a tool outside an egress-proxied (or network-less)
    container, or "" when it would not. Only `docker run` starts a tool container."""
    if not _is_docker_cli(argv[0]):
        return "in unsafe mode no tool runs as a host process, only in a container"
    if len(argv) < 2 or argv[1] != "run":
        return ""
    networks = [argv[i + 1] for i, t in enumerate(argv[:-1]) if t == "--network"]
    networks += [t.split("=", 1)[1] for t in argv if t.startswith("--network=")]
    if networks and all(n == "none" or n.startswith("harness_egress_") for n in networks):
        return ""
    return "the container is not on an egress-proxy network"


@dataclass
class _ProcessRun:
    """One run_process call: what it launched and how it ended."""
    argv: list[str]
    timeout: float
    cancel: object
    run_tag: str = ""
    tool_tag: str = ""
    tree: OwnedTree | None = None
    proc: subprocess.Popen | None = None
    sinks: tuple = ()
    readers: list = field(default_factory=list)
    start: float = 0.0
    outcome: str = "exit"   # exit | timeout | cancelled
    stdin: bytes = field(default=b"", repr=False)
    stopped: bool = False
    proved: bool = True


def run_process(argv, *, timeout: float, cancel=None, env=None,
                max_output: int = DEFAULT_MAX_OUTPUT, category: str = "",
                phase: str = "scanning", target_url: str = "", stdin: bytes = b"") -> ProcessResult:
    """Run one external tool as an owned process tree.

    Returns a ProcessResult (returncode/stdout/stderr like CompletedProcess) after a
    normal exit. Raises ToolRunCancelled when `cancel` fires (before or after launch)
    and subprocess.TimeoutExpired when `timeout` elapses -- in both cases only after
    the whole tree has been terminated; the exception carries `.result`. Raises
    ToolCleanupFailed when that termination cannot be proved, and
    ToolContainmentUnavailable (the tool never ran) when its tree cannot be
    contained. FileNotFoundError from a missing executable propagates unchanged.

    `category`, `phase` and `target_url` are checked against the engagement terms first
    (ToolRefusedByTerms, nothing launched), and the tool is stopped, as at its timeout, when
    the engagement window or the day's hours close. The process carries the run tag and a fresh
    launch tag (tool_runner_tags.child_env); kill_run of its run tag stops it like a cancel.

    When unsafe mode forces the egress proxy (tool_runner_sandbox.unsafe_mode_forced), a
    host program or a `docker run` not on an egress-proxy network is refused before
    anything starts (HostToolRefused)."""
    call = _ProcessRun(argv=[str(a) for a in argv], timeout=timeout, cancel=cancel, stdin=stdin)
    _admit_process(call, category=category, phase=phase, target_url=target_url)
    left = engagement_terms.current().seconds_left()
    if left is not None:        # it does not outlive the engagement window
        call.timeout = min(call.timeout, left)
    _spawn(call, env, max_output)
    try:
        call.outcome = _watch(call)
    finally:
        _reap(call)
    return _process_result(call)


def _admit_process(call: _ProcessRun, *, category: str, phase: str, target_url: str) -> None:
    """Refuse before anything starts: a fired cancel, an uncontained launch in forced
    unsafe mode, or a tool the engagement terms forbid."""
    argv = call.argv
    if _is_cancelled(call.cancel):
        raise ToolRunCancelled(f"tool run cancelled before launch: {argv[0]!r}")
    if tool_runner_sandbox.unsafe_mode_forced():
        why = _uncontained_launch(argv)
        if why:
            raise tool_runner_sandbox.refusal(
                f"{tool_runner_sandbox.FORCED_PREFIX}{argv[0]!r} not launched: {why}",
                tool_runner_sandbox.HostToolRefused)
    refusal = engagement_terms.current().tool_denial(category=category, phase=phase,
                                                     target_url=target_url)
    if refusal:
        raise ToolRefusedByTerms(f"{argv[0]!r} not launched: {refusal}")


def _spawn(call: _ProcessRun, env, max_output: int) -> None:
    """Start the tool in its owned tree under fresh launch tags, register the tree
    under the run tag and start draining both streams."""
    call.run_tag, call.tool_tag = new_launch_tags()
    tree = call.tree = OwnedTree()
    call.start = time.monotonic()
    proc = call.proc = subprocess.Popen(
        call.argv, stdin=subprocess.PIPE if call.stdin else subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=child_env(env, run_tag=call.run_tag, tool_tag=call.tool_tag), **tree.popen_kwargs())
    try:
        tree.attach(proc)
    except BaseException:
        # Not resumed yet (Windows), so nothing of the tool has run.
        try:
            proc.kill()
            proc.wait(_KILL_WAIT_SECONDS)
        except Exception:  # boundary: cleanup
            pass
        tree.close()
        for stream in (proc.stdout, proc.stderr):
            stream.close()
        raise
    register(call.run_tag, tree)
    call.sinks = (BoundedSink(max_output), BoundedSink(max_output))
    call.readers = [threading.Thread(target=drain, args=(stream, sink), daemon=True)
                    for stream, sink in ((proc.stdout, call.sinks[0]), (proc.stderr, call.sinks[1]))]
    for reader in call.readers:
        reader.start()
    if call.stdin:
        threading.Thread(target=_feed, args=(proc.stdin, call.stdin), daemon=True).start()


def _given(stdin: bytes) -> dict:
    """The `stdin` argument of a call that has one."""
    return {"stdin": stdin} if stdin else {}


def _feed(stream, data: bytes) -> None:
    """Hand the tool its input and close it. A tool that ended already takes nothing."""
    try:
        with stream:
            stream.write(data)
    except (OSError, ValueError):
        pass


def _watch(call: _ProcessRun) -> str:
    """Wait for the tool's exit, a cancel (or kill_run) or the deadline: the outcome."""
    assert call.proc is not None and call.tree is not None
    deadline = call.start + call.timeout
    while True:
        try:
            call.proc.wait(timeout=_POLL_SECONDS)
            # kill_run marks the tree, then on Linux kills its processes by tag, so the
            # tool can be gone before the mark is seen here. That is a cancel: reported
            # as an exit, a `docker run` would leave its container running.
            return "cancelled" if call.tree.kill_requested else "exit"
        except subprocess.TimeoutExpired:
            pass
        if _is_cancelled(call.cancel) or call.tree.kill_requested:
            return "cancelled"
        if time.monotonic() >= deadline:
            return "timeout"


def _reap(call: _ProcessRun) -> None:
    """Stop whatever still runs: the tool itself after a cancel/timeout, and any
    descendant it left behind even after a normal exit; then release the tree."""
    proc, tree = call.proc, call.tree
    assert proc is not None and tree is not None
    if call.outcome != "exit" or tree.alive():
        call.stopped = True
        tree.terminate()
    try:
        proc.wait(timeout=_KILL_WAIT_SECONDS)
    except subprocess.TimeoutExpired:
        pass
    if call.stopped:
        call.proved = wait_empty(tree, _KILL_WAIT_SECONDS)
    tree.close()
    unregister(call.run_tag, tree)
    # A descendant that left the tree (Linux: a setsid grandchild) still
    # carries this launch's tag: it does not outlive the launch.
    kill_tagged(TOOL_TAG_ENV, call.tool_tag)
    for reader in call.readers:
        reader.join(_KILL_WAIT_SECONDS)


def _process_result(call: _ProcessRun) -> ProcessResult:
    """The ProcessResult of a normal exit, else raise the outcome's exception with it."""
    proc, tree, sinks, argv = call.proc, call.tree, call.sinks, call.argv
    assert proc is not None and tree is not None
    result = ProcessResult(
        args=argv, returncode=proc.returncode, stdout=sinks[0].text(), stderr=sinks[1].text(),
        outcome=call.outcome,
        cleanup=("not_needed" if not call.stopped else "terminated" if call.proved
                 else "cleanup_failed"),
        containment=tree.kind, pid=proc.pid, stdout_dropped=sinks[0].dropped,
        stderr_dropped=sinks[1].dropped, elapsed=time.monotonic() - call.start)
    exc: Exception
    if not call.proved:
        exc = ToolCleanupFailed(f"{argv[0]!r} (pid {proc.pid}) could not be proved stopped "
                                f"after {call.outcome}")
    elif call.outcome == "cancelled":
        exc = ToolRunCancelled(f"tool run cancelled after launch: {argv[0]!r}")
    elif call.outcome == "timeout":
        exc = subprocess.TimeoutExpired(argv, call.timeout, output=result.stdout,
                                        stderr=result.stderr)
    else:
        return result
    exc.result = result  # type: ignore[attr-defined]
    raise exc


async def call_cancellable(fn, *args, cancel=None, **kwargs):
    """Run the blocking `fn(*args, cancel=<poll>, **kwargs)` in a worker thread.

    `fn` must poll its `cancel` argument (run_process and run do). If the awaiting
    task is cancelled, the poll fires and this waits for `fn` to finish its own
    cleanup before re-raising -- asyncio.to_thread alone would abandon a still
    running tool. A ToolCleanupFailed from that cleanup replaces the cancellation,
    so the caller cannot report a clean stop."""
    import asyncio
    stop = threading.Event()

    def poll() -> bool:
        return stop.is_set() or _is_cancelled(cancel)

    # Keep the worker completion as a Future, not a Task: loop shutdown cancels
    # every Task, which would mark a to_thread bridge done while its thread and
    # process still run. Preserve to_thread's task-local context propagation.
    import contextvars
    import functools
    context = contextvars.copy_context()
    invoke = functools.partial(fn, *args, cancel=poll, **kwargs)
    fut = asyncio.get_running_loop().run_in_executor(None, context.run, invoke)
    try:
        await asyncio.wait({fut})   # unlike shield/wait_for, never cancels `fut`
    except asyncio.CancelledError:
        stop.set()
        while not fut.done():
            try:
                await asyncio.wait({fut})
            except asyncio.CancelledError:
                continue
        exc = None if fut.cancelled() else fut.exception()   # always retrieved
        if isinstance(exc, ToolCleanupFailed):
            raise exc
        raise
    return fut.result()


def _record_lifecycle(image: str, outcome: str, started_wall: float, started: float,
                      returncode, receipt: dict | None) -> None:
    """Stamp the receipt with start/finish/duration and append the bounded
    lifecycle record (image, outcome, duration, return code)."""
    duration_ms = round((time.monotonic() - started) * 1000.0, 3)
    finished_wall = started_wall + duration_ms / 1000.0
    if receipt is not None:
        receipt.update(started_at=started_wall, finished_at=finished_wall, duration_ms=duration_ms)
    _LIFECYCLE.append({"image": image, "outcome": outcome, "duration_ms": duration_ms,
                       "returncode": returncode, "started_at": started_wall})


def lifecycle_snapshot(since: float | None = None) -> dict:
    """Plain-data view of the tool lifecycle: the recent run records, per-image
    counts and total milliseconds, and the docker availability checks (how many
    ran, how many were served from the cache, and their total ms). `since` (a
    time.time() stamp) limits it to records from that moment on."""
    runs = [dict(r) for r in list(_LIFECYCLE) if since is None or r["started_at"] >= since]
    checks = [c for c in list(_CHECKS) if since is None or c["at"] >= since]
    by_image: dict[str, dict] = {}
    for r in runs:
        row = by_image.setdefault(r["image"], {"runs": 0, "total_ms": 0.0})
        row["runs"] += 1
        row["total_ms"] = round(row["total_ms"] + r["duration_ms"], 3)
    return {"runs": runs, "by_image": by_image,
            "total_ms": round(sum(r["duration_ms"] for r in runs), 3),
            "availability_checks": {"checks": len(checks),
                                    "cached": sum(1 for c in checks if c["cached"]),
                                    "failed": sum(1 for c in checks if not c["ok"]),
                                    "total_ms": round(sum(c["ms"] for c in checks), 3)}}


def _marker_pair() -> tuple[str, str] | None:
    """The (header, value) the egress proxy adds for the run this context launches for."""
    return traffic_marker.for_tool(None).pair()


@dataclass
class _ToolRun:
    """One run() call: the checked launch it makes (see `run`)."""
    image: str
    args: list[str]
    timeout: float
    add_host: bool
    extra: list[str] | None
    egress: "EgressPolicy | None"
    cancel: object
    receipt: dict | None
    max_output: int
    category: str
    phase: str
    target_url: str
    stdin: bytes = field(default=b"", repr=False)
    image_ref: "ImageRef | None" = None
    name: str = ""
    read_only_folders: tuple = ()
    sandbox: object = None
    forced: bool = False

    def refuse(self, outcome: str, refusal: str, **extra) -> None:
        """Record a launch refused before docker in the receipt, when there is one."""
        if self.receipt is not None:
            self.receipt.update({"tool_image": self.image, "outcome": outcome,
                                 "refusal": refusal, **extra})

    def launch(self, args: list[str], *, add_host: bool,
               egress: "EgressPolicy | None") -> tuple[int, str, str]:
        assert self.image_ref is not None
        return _launch(self.image, self.image_ref, args, self.name, timeout=self.timeout,
                       add_host=add_host, extra=self.extra, egress=egress, cancel=self.cancel,
                       receipt=self.receipt, max_output=self.max_output,
                       category=self.category, phase=self.phase, target_url=self.target_url,
                       read_only_folders=self.read_only_folders, **_given(self.stdin))


def run(image: str, args: list[str], *, timeout: float = 120.0,
        add_host: bool = True, extra: list[str] | None = None,
        egress: "EgressPolicy | None" = None, enforce_egress: bool = False,
        cancel=None, receipt: dict | None = None,
        max_output: int = DEFAULT_MAX_OUTPUT,
        require_digest: bool = False, category: str = "", phase: str = "scanning",
        target_url: str = "", stdin: bytes = b"", read_only_folders: tuple = ()) -> tuple[int, str, str]:
    """Run `image` with `args` in a throwaway container. Returns
    (returncode, stdout, stderr). Raises subprocess.TimeoutExpired on timeout so
    the caller can treat a hung tool distinctly from a clean non-zero exit.

    The container is given a unique `--name` so that on TIMEOUT (or any other
    non-clean exit) we can verifiably terminate it (#11) -- killing the CLI client
    alone does not stop the container. `docker run --rm` only cleans up on the
    container's OWN clean exit, so every path that is not a clean return removes it.

    `egress` threads a per-run egress policy into the argv; with
    `enforce_egress=True` a run that has NO policy is refused (EgressPolicyRequired,
    fail closed). `cancel` (an asyncio.Event, CancelToken or zero-arg callable)
    aborts before launch and stops a running tool: its CLI process tree is
    terminated and the exact container removed before ToolRunCancelled is raised.
    Output is bounded to `max_output` bytes per stream while it is read. When the
    container cannot be proved removed, ToolCleanupFailed is raised. `receipt`, when
    supplied, is populated with tool/image/argv/egress/outcome/cleanup fields.

    The image reference is validated before launch. A malformed
    `@sha256:` digest is refused (ImageReferenceError), as is an unpinned one when
    `require_digest`; a pinned digest is passed to docker unchanged, so docker
    runs exactly that content, and the receipt records it.

    `category`, `phase`, `target_url`: the engagement-terms check (ToolRefusedByTerms before docker).
    `stdin` is given to the tool and appears in no argument, environment, receipt or log.

    With `security.tool_egress_proxy` on (tool_runner_sandbox.configure), a run with
    an egress policy goes through an egress-proxy network: set up before launch
    (EgressProxyUnavailable, nothing launched, when it cannot be), removed after,
    its decision lines written beside the run's logs and summarised in the receipt.
    Unsafe mode forces that path whatever the setting says
    (tool_runner_sandbox.unsafe_mode_forced): a run with no egress policy is then
    refused, and the receipt's egress_proxy summary says `forced_by_unsafe_mode`."""
    call = _ToolRun(image=image, args=args, timeout=timeout, add_host=add_host and not read_only_folders,
                    extra=extra, read_only_folders=tuple(read_only_folders),
                    egress=egress, cancel=cancel, receipt=receipt, max_output=max_output,
                    category=category, phase=phase, target_url=target_url, stdin=stdin)
    _admit_run(call, require_digest=require_digest, enforce_egress=enforce_egress)
    if not _goes_through_proxy(call):
        return call.launch(call.args, add_host=call.add_host, egress=call.egress)
    return _run_proxied(call)


def _admit_run(call: _ToolRun, *, require_digest: bool, enforce_egress: bool) -> None:
    """Refuse before docker (terms, image reference, a missing egress policy that is
    required or forced) and fix the run's container name and sandbox settings."""
    refusal = engagement_terms.current().tool_denial(category=call.category, phase=call.phase,
                                                     target_url=call.target_url)
    if refusal:
        call.refuse("refused_by_terms", refusal)
        raise ToolRefusedByTerms(f"{call.image!r} not launched: {refusal}")
    call.image_ref = validate_image_ref(call.image, require_digest=require_digest)
    if enforce_egress and call.egress is None:
        raise EgressPolicyRequired(
            f"refusing to launch {call.image!r}: no egress policy configured for this run "
            "(PR-11/R02 fail-closed -- an uncontrolled-egress tool run is not allowed)")
    import uuid
    call.name = f"harness_{uuid.uuid4().hex[:12]}"
    call.sandbox = tool_runner_sandbox.settings()
    call.forced = tool_runner_sandbox.unsafe_mode_forced()
    if call.forced and call.egress is None:
        exc = tool_runner_sandbox.refusal(
            f"{tool_runner_sandbox.FORCED_PREFIX}{call.image!r} not launched: the run has no "
            "egress policy naming its destinations")
        call.refuse("egress_proxy_unavailable", str(exc), egress_proxy_forced_by_unsafe_mode=True)
        raise exc


def _goes_through_proxy(call: _ToolRun) -> bool:
    """A networked egress policy not yet on a proxy, with the proxy on or forced."""
    egress = call.egress
    return bool(egress is not None and (getattr(call.sandbox, "enabled", False) or call.forced
                                        or egress.always_proxied)
                and egress.network != "none" and not egress.enforced)


def _run_proxied(call: _ToolRun) -> tuple[int, str, str]:
    """Launch on an egress-proxy network carrying the marker; tear it down after and
    summarise its decisions in the receipt."""
    egress, sandbox = call.egress, call.sandbox
    assert egress is not None
    net = tool_runner_sandbox.ProxyNetwork(
        docker=DOCKER, image=sandbox.proxy_image,  # type: ignore[attr-defined]
        destinations=(list(egress.destinations) or
                      tool_runner_sandbox.destinations_from_args(call.args, egress.allowed_hosts)),
        run_id=current_run_tag(), tool_tag=f"{call.category or call.image}:{call.name}",
        min_interval=tool_runner_sandbox._pacing_interval(), host_alias=_HOST_ALIAS,
        marker=_marker_pair(),
        tool=({"chain": list(egress.chain)} if egress.chain else {}) if egress.always_proxied else None)
    try:
        net.up()
    except tool_runner_sandbox.EgressProxyUnavailable as exc:
        failure = (tool_runner_sandbox.refusal(f"{tool_runner_sandbox.FORCED_PREFIX}{exc}")
                   if call.forced else exc)
        call.refuse("egress_proxy_unavailable", str(failure),
                    egress_proxy_forced_by_unsafe_mode=call.forced)
        if failure is exc:
            raise
        raise failure from exc
    # The tool's own proxy option, unless another program replaces its entrypoint.
    replaced = any(str(t).startswith("--entrypoint") for t in call.extra or ())
    profile = None if replaced else tool_runner_sandbox.profile_for(call.image, call.category)
    args = profile.proxy_args(net.proxy_url) + list(call.args) if profile is not None else call.args
    try:
        return call.launch(args, add_host=False,
                           egress=egress.through_proxy(net.network, net.proxy_url))
    finally:
        net.down()
        log_path = net.write_log(sandbox.log_dir)  # type: ignore[attr-defined]
        if call.receipt is not None:
            call.receipt["egress_proxy"] = {**net.summary(),
                                            "decision_log": str(log_path) if log_path else None,
                                            "forced_by_unsafe_mode": call.forced}
            if egress.always_proxied:
                call.receipt["egress_proxy"].update(
                    counted=net.counted, foreign=tool_runner_sandbox.foreign_addresses(net.decisions))


def _launch(image: str, image_ref: "ImageRef", args: list[str], name: str, *, timeout: float,
            add_host: bool, extra, egress: "EgressPolicy | None", cancel, receipt: dict | None,
            max_output: int, category: str, phase: str, target_url: str, stdin: bytes = b"",
            read_only_folders: tuple = ()) -> tuple[int, str, str]:
    """Launch one checked container run (see `run`) and clean it up."""
    started_wall, started = time.time(), time.monotonic()
    cmd = docker_cmd(image, args, add_host=add_host,
                     extra=["--name", name, *(["-i"] if stdin else [])] + list(extra or []), egress=egress,
                     category=category, read_only_folders=read_only_folders)
    if receipt is not None:
        receipt.update({
            "tool_image": image,
            "tool_image_digest": image_ref.digest,
            "container_name": name,
            "argv": list(cmd),
            "egress_applied": egress is not None,
            "egress": (egress.describe() if egress is not None else None),
            "egress_confinement": _egress_confinement(egress),
            "outcome": "launching",
        })
    if _is_cancelled(cancel):
        _force_remove(name)   # nothing launched, but stay safe if a race left one
        if receipt is not None:
            receipt["outcome"] = "cancelled_before_launch"
            receipt["container_cleanup"] = "not_launched"
        _record_lifecycle(image, "cancelled_before_launch", started_wall, started, None, receipt)
        raise ToolRunCancelled(f"tool run cancelled before launch: {image!r}")
    try:
        result = run_process(cmd, timeout=timeout, cancel=cancel, max_output=max_output,
                             category=category, phase=phase, target_url=target_url,
                             **_given(stdin))
    except Exception as exc:
        outcome = ("timeout" if isinstance(exc, subprocess.TimeoutExpired)
                   else "cancelled" if isinstance(exc, ToolRunCancelled)
                   else "cleanup_failed" if isinstance(exc, ToolCleanupFailed)
                   else "containment_unavailable" if isinstance(exc, ToolContainmentUnavailable)
                   else "error")
        if receipt is not None:
            receipt["outcome"] = outcome
            partial = getattr(exc, "result", None)
            if partial is not None:
                receipt.update(partial.receipt_fields())
        # the hung/killed workload must not outlive its client
        removed = _force_remove(name)
        if receipt is not None:
            receipt["container_cleanup"] = "force_removed" if removed else "cleanup_failed"
        _record_lifecycle(image, outcome if removed else "cleanup_failed", started_wall, started,
                          None, receipt)
        if not removed:
            if receipt is not None:
                receipt["cleanup"] = "cleanup_failed"
            raise ToolCleanupFailed(
                f"container {name} could not be proved removed after {outcome}") from exc
        raise
    if result.returncode == 125:
        # docker itself failed (daemon gone, image missing): the cached positive
        # check is stale, so the next caller re-checks and can fall back.
        _reset_available_cache()
    if receipt is not None:
        receipt["outcome"] = f"exit={result.returncode}"
        receipt.update(result.receipt_fields())
        # the container's own exit runs `--rm`; that removal is not re-checked here
        receipt["container_cleanup"] = "rm_on_exit_unverified"
    _record_lifecycle(image, f"exit={result.returncode}", started_wall, started,
                      result.returncode, receipt)
    return result.returncode, (result.stdout or ""), (result.stderr or "")


# ---------------------------------------------------------------------------
# per-tool bounded execution broker
# ---------------------------------------------------------------------------
# A ToolBroker is one tool's execution contract, fixed before anything launches:
# a validated image reference (digest when pinned), a finite timeout, an output
# cap and a network policy. Anything the broker cannot bound -- host networking,
# a privileged or mounted container, a docker flag that would replace the owned
# container name -- is rejected at construction, so a refused tool never starts.
# Each run goes through `run` above (owned CLI tree, exact-name container removal
# on cancel/timeout/error) and its receipt names what the run owned and what the
# network policy does and does not confine.

MAX_BROKER_TIMEOUT = 6 * 3600.0
MAX_BROKER_OUTPUT = 16 * 1024 * 1024
# Extra docker flags that only narrow the hardened sandbox. Anything else that
# looks like a flag is rejected: an allowlist, because a denylist misses aliases.
_BROKER_EXTRA_FLAGS = {"--read-only": False, "--tmpfs": True, "--workdir": True,
                       "-w": True, "--user": True}


class ToolBrokerRejected(ValueError):
    """The broker cannot bound what this tool spec asks for; nothing was launched."""


def _check_broker_extra(extra) -> tuple[str, ...]:
    out: list[str] = []
    tokens = [str(t) for t in (extra or ())]
    i = 0
    while i < len(tokens):
        token = tokens[i]
        flag, eq, _ = token.partition("=")
        if flag not in _BROKER_EXTRA_FLAGS:
            raise ToolBrokerRejected(f"unsupported docker option {flag!r} for a brokered tool")
        out.append(token)
        if _BROKER_EXTRA_FLAGS[flag] and not eq:
            if i + 1 >= len(tokens):
                raise ToolBrokerRejected(f"docker option {flag!r} needs a value")
            out.append(tokens[i + 1])
            i += 1
        i += 1
    return tuple(out)


@dataclass(frozen=True)
class ToolBroker:
    """Bounded execution contract for one containerised tool.

    Construction validates every bound and raises ToolBrokerRejected (or
    ImageReferenceError for the image) before any launch. `run` returns
    (returncode, stdout, stderr) like `run` above and fills the receipt with a
    `broker` block (bounds, owned identity, network confinement); an exception
    leaves that receipt on `exc.receipt`."""
    image: str
    timeout: float
    max_output: int = DEFAULT_MAX_OUTPUT
    egress: "EgressPolicy | None" = None
    enforce_egress: bool = False
    require_digest: bool = False
    extra: tuple = ()
    category: str = ""          # engagement_terms.TOOL_CATEGORIES
    phase: str = "scanning"     # engagement_terms.PHASES
    read_only_folders: tuple = ()   # see read_only_flags

    def __post_init__(self):
        image_ref = validate_image_ref(self.image, require_digest=self.require_digest)
        object.__setattr__(self, "_image_ref", image_ref)
        if isinstance(self.timeout, bool) or not isinstance(self.timeout, (int, float)):
            raise ToolBrokerRejected(f"timeout must be a number of seconds, not {self.timeout!r}")
        if not 0 < self.timeout <= MAX_BROKER_TIMEOUT:   # also refuses nan and inf
            raise ToolBrokerRejected(
                f"timeout {self.timeout!r} is outside (0, {MAX_BROKER_TIMEOUT:g}] seconds")
        if (isinstance(self.max_output, bool) or not isinstance(self.max_output, int)
                or not 0 < self.max_output <= MAX_BROKER_OUTPUT):
            raise ToolBrokerRejected(
                f"max_output {self.max_output!r} is outside (0, {MAX_BROKER_OUTPUT}] bytes")
        if self.egress is not None:
            network = str(self.egress.network or "")
            if not network or network == "host" or network.startswith("container:"):
                raise ToolBrokerRejected(
                    f"network {network!r} shares a namespace the broker cannot bound")
        if self.enforce_egress and self.egress is None:
            raise EgressPolicyRequired(f"refusing to broker {self.image!r}: no egress policy")
        object.__setattr__(self, "extra", _check_broker_extra(self.extra))
        read_only_flags(self.read_only_folders, self.egress)
        if self.category and self.category not in engagement_terms.TOOL_CATEGORIES:
            raise ToolBrokerRejected(f"unknown tool category {self.category!r}")
        if self.phase not in engagement_terms.PHASES:
            raise ToolBrokerRejected(f"unknown tool phase {self.phase!r}")

    def describe(self) -> dict:
        return {"image": self.image, "image_digest": self._image_ref.digest,
                "pinned": self._image_ref.pinned, "timeout_seconds": float(self.timeout),
                "max_output_bytes": self.max_output,
                "network_policy": self.egress.describe() if self.egress is not None else None,
                "confinement": _egress_confinement(self.egress), "extra": list(self.extra),
                "category": self.category or None, "phase": self.phase}

    def run(self, args, *, cancel=None, receipt: dict | None = None,
            target_url: str = "", stdin: bytes = b"") -> tuple[int, str, str]:
        receipt = {} if receipt is None else receipt
        receipt["broker"] = self.describe()
        try:
            out = run(self.image, [str(a) for a in args], timeout=self.timeout,
                      extra=list(self.extra), egress=self.egress,
                      enforce_egress=self.enforce_egress, cancel=cancel, receipt=receipt,
                      max_output=self.max_output, require_digest=self.require_digest,
                      category=self.category, phase=self.phase, target_url=target_url,
                      read_only_folders=self.read_only_folders, **_given(stdin))
        except BaseException as exc:
            self._stamp_owned(receipt)
            try:
                exc.receipt = receipt
            except AttributeError:
                pass
            raise
        self._stamp_owned(receipt)
        return out

    @staticmethod
    def _stamp_owned(receipt: dict) -> None:
        """What this run owned and what became of it: the exact container name
        and the docker CLI process tree (the only things cleanup ever touches)."""
        receipt["broker"]["owned"] = {
            "container_name": receipt.get("container_name"),
            "cli_pid": receipt.get("pid"),
            "containment": receipt.get("containment"),
            "process_cleanup": receipt.get("cleanup"),
            "container_cleanup": receipt.get("container_cleanup"),
        }
        receipt["broker"]["outcome"] = receipt.get("outcome")
