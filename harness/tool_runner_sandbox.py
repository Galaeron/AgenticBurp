"""Container sandbox profiles and the egress-proxy network a tool run sits on.

Sandbox profiles. Every hardened tool container already drops every capability,
blocks privilege escalation and is capped in processes, memory and CPU
(tool_runner._HARDENING_FLAGS). A catalog tool with a profile here also runs with a
read-only root filesystem, a tmpfs only where that tool writes, and a fixed
non-root uid. The writable paths were measured with `docker diff` after a real
scan of a local target (2026-12-22, harness/sqlmap:1.10.9 and harness/ffuf:2.1.0):

  sqlmap  /home/runner/.local/share/sqlmap  (history, output/<host>/log, target.txt)
          /tmp                              (Python tempfile; sqlmap removes its temp
                                             files, so docker diff does not show it, but
                                             without it sqlmap warns "No usable temporary
                                             directory found")
  ffuf    /home/runner/.config/ffuf         (autocalibration, history, scraper)

Both write under the image user's home, so the profile mounts one tmpfs there
(owned by uid 1000, noexec). Without it sqlmap stops with "output device is
mounted as read-only". An image with no profile (a custom image, a test image)
keeps the flags it had before: read-only would break a tool whose write paths
were never measured, so it is not applied blindly. Nothing from the host is
mounted but the source folder (and Trivy's database) of a scanner of source, read-only
and into a container without a network (tool_runner.read_only_flags); the docker socket never is.

Egress proxy network (`security.tool_egress_proxy`, off by default). When on, a
tool container that would reach the target through the host alias is put on a
fresh internal docker network (no gateway, so no route out) whose only other
member is an egress_proxy container. That proxy also sits on the default bridge,
allows only the (host, port) destinations the tool's own argv names among the
policy's allowed hosts, pins each to one address, and writes one JSON decision
line per connection attempt; the lines are copied to
`<runs.output_dir>/<run id>.egress.jsonl` when the run ends. ffuf and sqlmap do
not read HTTP_PROXY (measured: ffuf's direct connects hang on the internal
network), so a profiled tool is also given its own proxy option (`-x`, `--proxy`);
a tool that ignores both only fails to connect, it never gets out. If the network or the
proxy cannot be set up the tool is not launched (EgressProxyUnavailable).

Unsafe mode forces the proxy (`unsafe_mode_forced`). In a process whose
config.local.yaml turns the unsafe-mode switch on (whether or not its
acknowledgement is valid right now), and inside an unsafe-agent scope
(`unsafe_scope`), every tool run goes through the egress proxy whatever
`security.tool_egress_proxy` says, a run with no egress policy is refused, and no
tool runs outside a container (HostToolRefused). There is no setting that turns
this off; it only tightens. Each refusal is an EgressProxyUnavailable with a named
reason, and inside an unsafe_scope it is also recorded there, so the unsafe agent
pauses (sandbox_unavailable) even when a validator turned the exception into an
error result.

The live egress proof record (`proof_problem`). tools/egress_proxy_live_proof.py
writes PROOF_RECORD (in the user's home, so it belongs to this machine) after each
run: passed or not, its checks, the machine name and the id of the proxy image it
proved. The unsafe agent's bash and browser tools run only while that record says
every check passed (the agent-shell checks included), on this machine, for the
proxy image installed now; a rebuilt proxy image needs a new proof.
"""
from __future__ import annotations

import contextlib
import contextvars
import json
import platform
import re
import subprocess
import time
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from harness import scope_lock
from harness.model_key_env import without_model_keys

PROXY_IMAGE = "harness/egress-proxy:1"
PROXY_ALIAS = "egress-proxy"
PROXY_PORT = 3128
_DOCKER_STEP_TIMEOUT = 20.0
_READY_TIMEOUT = 15.0
_URL = re.compile(r"(?i)https?://[^\s,'\"<>]+")


@dataclass(frozen=True)
class SandboxProfile:
    """Read-only root plus the tmpfs mounts and uid one catalog tool needs."""
    tool: str
    user: str
    tmpfs: tuple[str, ...]
    measured: str
    proxy_flag: str = ""     # the tool's own proxy option; it ignores HTTP_PROXY
    proxy_bare: bool = False  # that option takes host:port, without a scheme

    def proxy_args(self, proxy_url: str) -> list[str]:
        """Arguments that send this tool's requests to `proxy_url` (behind the egress proxy)."""
        shown = proxy_url.partition("://")[2] if self.proxy_bare else proxy_url
        return [self.proxy_flag, shown] if self.proxy_flag else []

    def docker_flags(self) -> list[str]:
        flags = ["--read-only", "--user", self.user]
        for mount in self.tmpfs:
            flags += ["--tmpfs", mount]
        return flags


_HOME_TMPFS = "/home/runner:rw,nosuid,nodev,noexec,size=64m,uid=1000,gid=1000,mode=0700"
_TMP_TMPFS = "/tmp:rw,nosuid,nodev,noexec,size=64m"

PROFILES: dict[str, SandboxProfile] = {
    "sqlmap": SandboxProfile("sqlmap", "1000:1000", (_HOME_TMPFS, _TMP_TMPFS),
                             "/home/runner/.local/share/sqlmap, /tmp", "--proxy"),
    "ffuf": SandboxProfile("ffuf", "1000:1000", (_HOME_TMPFS,),
                           "/home/runner/.config/ffuf", "-x"),
    # The unsafe agent's bash and browser container (docker/agent-shell.Dockerfile).
    # Not measured yet (the image is built by the owner): bash and curl write under
    # /tmp, chromium its profile under the home directory and /tmp.
    "agent-shell": SandboxProfile("agent-shell", "1000:1000", (_HOME_TMPFS, _TMP_TMPFS),
                                  "assumed: /home/runner, /tmp (measure after the first build)"),
}
# The outside tools (harness/outside_tools). Their write paths were not measured: no Docker
# daemon where they were built. Each writes its report and state under /tmp or its home.
_ASSUMED = "assumed: /home/runner, /tmp (measure after the first build)"
_OUTSIDE_TOOLS = {"nuclei": ("-proxy", False), "nikto": ("-useproxy", False),
                  "wapiti": ("--proxy", False), "testssl": ("--proxy", True),
                  "dalfox": ("--proxy", False), "commix": ("--proxy", False), "garak": ("--proxy", False)}
PROFILES.update({name: SandboxProfile(name, "1000:1000", (_HOME_TMPFS, _TMP_TMPFS), _ASSUMED, flag, bare)
                 for name, (flag, bare) in _OUTSIDE_TOOLS.items()})
# The setting audits' tools: their account reaches them on standard input and is kept in memory alone.
# They read their proxy from the environment.
PROFILES.update({name: SandboxProfile(
    name, "1000:1000", (_HOME_TMPFS, "/tmp:rw,nosuid,nodev,noexec,size=256m",
                             "/run/account:rw,nosuid,nodev,noexec,size=1m,uid=1000,gid=1000,mode=0700"), _ASSUMED)
                 for name in ("prowler", "trivy")})
# The scanners of the application's source (harness/source_tools): no network, so no proxy option. Not measured either.
PROFILES.update({name: SandboxProfile(name, "1000:1000", (_HOME_TMPFS, _TMP_TMPFS), _ASSUMED)
                 for name in ("opengrep", "bandit", "gitleaks", "trufflehog", "trivy-source")})
# Image IDs an outside tool was pinned to in this process, and the tool each one is.
_PINNED_TOOL: dict[str, str] = {}


def remember_image(image: str, tool: str) -> None:
    """`image`, a bare image ID, is the catalog tool `tool` (profile_for reads it)."""
    if tool not in PROFILES:
        raise ValueError(f"no sandbox profile for {tool!r}")
    _PINNED_TOOL[image] = tool


# A run pins ffuf (and may pin sqlmap) to a bare image ID, which carries no name;
# the tool category it runs under then says which catalog tool it is.
_CATEGORY_TOOL = {"content_discovery": "ffuf", "sql_injection": "sqlmap"}

# Images that keep today's flags, and why.
NOT_READ_ONLY = {
    "any image without a profile": "its write paths were never measured; read-only "
                                   "could break the tool silently",
}


def _repository(image: str) -> str:
    name = image.split("@", 1)[0]
    last = name.rsplit("/", 1)[-1]
    if ":" in last:
        name = name[: len(name) - len(last)] + last.split(":", 1)[0]
    return name


def profile_for(image: str, category: str = "") -> SandboxProfile | None:
    """The sandbox profile of a catalog tool image, or None to keep today's flags."""
    repo = _repository(image)
    if repo.startswith("harness/") and repo[len("harness/"):] in PROFILES:
        return PROFILES[repo[len("harness/"):]]
    if image in _PINNED_TOOL:
        return PROFILES[_PINNED_TOOL[image]]
    if image.startswith("sha256:") and category in _CATEGORY_TOOL:
        return PROFILES[_CATEGORY_TOOL[category]]
    return None


# ---------------------------------------------------------------------------
# egress proxy network
# ---------------------------------------------------------------------------

class EgressProxyUnavailable(RuntimeError):
    """The internal network or the egress proxy could not be set up; nothing launched."""


@dataclass
class EgressSettings:
    enabled: bool = False
    proxy_image: str = PROXY_IMAGE
    log_dir: Path | None = None


_SETTINGS = EgressSettings()


def configure(*, enabled: bool, log_dir: Path | str | None = None,
              proxy_image: str = PROXY_IMAGE) -> None:
    """Set the run's egress-proxy mode (orchestrator, at run start)."""
    global _SETTINGS
    _SETTINGS = EgressSettings(bool(enabled), proxy_image,
                               Path(log_dir) if log_dir else None)


def settings() -> EgressSettings:
    return _SETTINGS


# ---------------------------------------------------------------------------
# unsafe mode forces the proxy
# ---------------------------------------------------------------------------

class HostToolRefused(EgressProxyUnavailable):
    """Unsafe mode is on and a tool would run as a host process, not in a container."""


FORCED_PREFIX = "unsafe mode forces the egress proxy: "
_SCOPE: contextvars.ContextVar[list[str] | None] = contextvars.ContextVar(
    "harness_unsafe_tool_scope", default=None)
_LOCAL_CACHE: dict[tuple, bool] = {}


def _local_config_path() -> Path:
    from harness import config_model
    return Path(config_model.LOCAL_CONFIG_PATH)


def local_switch_on() -> bool:
    """Whether config.local.yaml turns the unsafe-mode switch on (acknowledgement
    not checked). A local config that exists but cannot be read or parsed counts
    as on: the process could not have loaded it as safe."""
    path = _local_config_path()
    try:
        stat = path.stat()
    except FileNotFoundError:
        return False
    except OSError:
        return True
    key = (str(path), stat.st_mtime_ns, stat.st_size)
    if key not in _LOCAL_CACHE:
        import yaml     # here, so harness.supply_chain runs with the standard library alone (CI)
        from harness import config_yaml
        try:
            data = config_yaml.load(path.read_text(encoding="utf-8")) or {}
        except (OSError, UnicodeDecodeError, yaml.YAMLError):
            return True
        section = data.get("unsafe_mode") if isinstance(data, dict) else None
        _LOCAL_CACHE.clear()
        _LOCAL_CACHE[key] = (isinstance(section, dict)
                             and section.get("enabled") not in (None, False))
    return _LOCAL_CACHE[key]


def unsafe_mode_forced() -> bool:
    """Whether tool runs here must go through the egress proxy because of unsafe mode."""
    return _SCOPE.get() is not None or local_switch_on()


@contextlib.contextmanager
def unsafe_scope() -> Iterator[list[str]]:
    """Tool runs inside this block are forced through the egress proxy; the list
    it yields collects the reason of every refusal made inside it (worker threads
    started with the copied context included)."""
    reasons: list[str] = []
    token = _SCOPE.set(reasons)
    try:
        yield reasons
    finally:
        _SCOPE.reset(token)


def refusal(reason: str, kind: type[EgressProxyUnavailable] = EgressProxyUnavailable
            ) -> EgressProxyUnavailable:
    """The exception for a forced-proxy refusal, recorded in the current unsafe_scope."""
    scope = _SCOPE.get()
    if scope is not None:
        scope.append(reason)
    return kind(reason)


def egress_state(configured: bool) -> dict:
    """The effective tool-egress state for an operator view: `configured` is
    `security.tool_egress_proxy`."""
    forced = unsafe_mode_forced()
    return {"configured": bool(configured), "forced_by_unsafe_mode": forced,
            "effective": bool(configured) or forced}


_TARGET_FLAGS = ("-u", "--url")


def _target_values(args) -> list[str]:
    """The values of the tool's target options (-u / --url / --url=...)."""
    tokens = [str(a) for a in args]
    values = []
    for i, token in enumerate(tokens):
        flag, eq, value = token.partition("=")
        if flag in _TARGET_FLAGS:
            if eq:
                values.append(value)
            elif i + 1 < len(tokens):
                values.append(tokens[i + 1])
    return values


def destinations_from_args(args, allowed_hosts) -> list[tuple[str, int]]:
    """(host, port) pairs of the tool's target URLs (-u / --url) among `allowed_hosts`.

    Only these are in the proxy's allowlist: an allowed host on a port the target
    does not name (another service on the host) stays refused, and a URL elsewhere
    in the argv (a header, POST data, a script) never becomes a destination."""
    allowed = {scope_lock.canonical_host(h) or "" for h in allowed_hosts} - {""}
    found: list[tuple[str, int]] = []
    for arg in _target_values(args):
        for url in _URL.findall(arg):
            parts = urlsplit(url)
            try:
                port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
            except ValueError:
                continue
            host = scope_lock.canonical_host(parts.hostname or "")
            if host in allowed and (host, port) not in found:
                found.append((host, port))
    return found


def _pacing_interval() -> float:
    from harness import global_throttle
    state = global_throttle.throttle.audit_state()
    rate = state.get("rate_per_second") or 0
    return 1.0 / float(rate) if state.get("enabled") and rate else 0.0


@dataclass
class ProxyNetwork:
    """One tool run's internal network and its egress proxy container.

    `commands()` is pure (tests assert on it); `up()` runs them and waits for the
    proxy's ready line; `down()` copies the decision lines out and removes both."""
    docker: str
    destinations: list[tuple[str, int]]
    run_id: str
    tool_tag: str
    image: str = PROXY_IMAGE
    min_interval: float = 0.0
    host_alias: str = "host.docker.internal"
    # The run's traffic marker (header, value) the proxy adds to plaintext requests.
    marker: tuple[str, str] | None = None
    # Agent-shell mode (egress_proxy.AgentPolicy): {"max_requests", "allow_writes",
    # "rules", "approved", "policy", "origin"}.
    agent: dict | None = None
    # Outside-tool mode (egress_proxy.ToolPolicy): {"chain": [host, port]} or {}.
    tool: dict | None = None
    # The proxy's ready line: its destinations, pinned addresses and pin refusals.
    ready: dict = field(default_factory=dict)
    ident: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    decisions: list[dict] = field(default_factory=list)
    counted: bool = True     # False when the proxy's decision lines could not be read
    leftover: str = ""       # the proxy container, when it could not be removed
    _created: list[str] = field(default_factory=list)

    @property
    def network(self) -> str:
        return f"harness_egress_{self.ident}"

    @property
    def proxy_name(self) -> str:
        return f"harness_egress_proxy_{self.ident}"

    @property
    def proxy_url(self) -> str:
        return f"http://{PROXY_ALIAS}:{PROXY_PORT}"

    def proxy_config(self) -> str:
        return json.dumps({"destinations": [list(d) for d in self.destinations],
                           "run_id": self.run_id, "tool_tag": self.tool_tag,
                           "port": PROXY_PORT, "min_interval": self.min_interval,
                           **({"marker": list(self.marker)} if self.marker else {}),
                           **({"agent": dict(self.agent)} if self.agent is not None else {}),
                           **({"tool": dict(self.tool)} if self.tool is not None else {})},
                          sort_keys=True)

    def commands(self) -> dict[str, list[str]]:
        d = self.docker
        return {
            "network": [d, "network", "create", "--internal",
                        "--label", "harness.egress=1", self.network],
            "proxy": [d, "run", "-d", "--name", self.proxy_name, "--network", "bridge",
                      "--add-host", f"{self.host_alias}:host-gateway",
                      "--read-only", "--user", "65534:65534",
                      "--security-opt", "no-new-privileges", "--cap-drop", "ALL",
                      "--pids-limit", "64", "--memory", "128m", "--cpus", "0.5",
                      "-e", f"HARNESS_EGRESS_CONFIG={self.proxy_config()}", self.image],
            "attach": [d, "network", "connect", "--alias", PROXY_ALIAS,
                       self.network, self.proxy_name],
            "logs": [d, "logs", self.proxy_name],
            "remove_proxy": [d, "rm", "-f", self.proxy_name],
            "remove_network": [d, "network", "rm", self.network],
        }

    def _step(self, argv: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run(argv, capture_output=True, text=True,
                              timeout=_DOCKER_STEP_TIMEOUT, stdin=subprocess.DEVNULL,
                              env=without_model_keys())

    def up(self) -> "ProxyNetwork":
        cmds = self.commands()
        try:
            for key, created in (("network", "network"), ("proxy", "proxy"), ("attach", "")):
                done = self._step(cmds[key])
                if done.returncode != 0:
                    raise EgressProxyUnavailable(
                        f"egress {key} step failed: {(done.stderr or '').strip()[:300]}")
                if created:
                    self._created.append(created)
            self._wait_ready()
        except (OSError, subprocess.TimeoutExpired, EgressProxyUnavailable) as exc:
            self.down()
            if isinstance(exc, EgressProxyUnavailable):
                raise
            raise EgressProxyUnavailable(f"egress proxy setup failed: {type(exc).__name__}") from exc
        return self

    def _wait_ready(self) -> None:
        deadline = time.monotonic() + _READY_TIMEOUT
        while time.monotonic() < deadline:
            out = self._step(self.commands()["logs"])
            if '"decision": "ready"' in (out.stdout or ""):
                self.ready = _ready_state(out.stdout or "")
                if self.tool is not None and self.ready.get("tool_policy") != _tool_policy():
                    raise EgressProxyUnavailable(
                        "the egress proxy image is older than this harness and does not stop an outside "
                        f"tool; build and prove it again with `{PROOF_COMMAND}`")
                return
            time.sleep(0.2)
        raise EgressProxyUnavailable("egress proxy did not report ready")

    def pin_problem(self, host: str) -> str:
        """Why the running proxy does not pin `host` to one address, or ""."""
        name = host.lower().rstrip(".")
        if name in (self.ready.get("pin_refusals") or {}):
            return f"the egress proxy refused {name}: {self.ready['pin_refusals'][name]}"
        if not (self.ready.get("pins") or {}).get(name):
            return f"the egress proxy did not pin {name} to an address"
        return ""

    def policy_problem(self) -> str:
        """Why the running proxy does not enforce this harness's agent policy, or ""."""
        from harness.egress_proxy import AGENT_POLICY
        if self.ready.get("agent_policy") == AGENT_POLICY:
            return ""
        return ("the egress proxy image is older than this harness and does not apply the "
                f"operator's rules and the engagement's limits; build and prove it again with `{PROOF_COMMAND}`")

    def collect(self) -> list[dict]:
        try:
            out = self._step(self.commands()["logs"])
        except (OSError, subprocess.TimeoutExpired):
            self.counted = False
            return self.decisions
        self.counted = out.returncode == 0
        lines = []
        for raw in (out.stdout or "").splitlines():
            try:
                line = json.loads(raw)
            except ValueError:
                continue
            if isinstance(line, dict) and line.get("method") != "START":
                lines.append(line)
        self.decisions = lines
        return lines

    def down(self) -> None:
        cmds = self.commands()
        if "proxy" in self._created:
            self.collect()
            try:
                gone = self._step(cmds["remove_proxy"])
                removed = gone.returncode == 0 or "no such" in (gone.stderr or "").lower()
            except (OSError, subprocess.TimeoutExpired):
                removed = False
            self.leftover = "" if removed else self.proxy_name
        if "network" in self._created:
            try:
                self._step(cmds["remove_network"])
            except (OSError, subprocess.TimeoutExpired):
                pass
        self._created.clear()

    def write_log(self, log_dir: Path | None) -> Path | None:
        """Append this run's decision lines to <log_dir>/<run id>.egress.jsonl."""
        if log_dir is None or not self.decisions:
            return None
        safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in self.run_id) or "run"
        path = Path(log_dir) / f"{safe}.egress.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            for line in self.decisions:
                fh.write(json.dumps(line, sort_keys=True) + "\n")
        return path

    def summary(self) -> dict:
        allowed = sum(1 for d in self.decisions if d.get("decision") == "allowed")
        refused = sum(1 for d in self.decisions if d.get("decision") == "refused")
        return {"network": self.network, "proxy": self.proxy_name,
                "destinations": [f"{h}:{p}" for h, p in self.destinations],
                "allowed": allowed, "refused": refused}


def _tool_policy() -> int:
    from harness.egress_proxy import TOOL_POLICY
    return TOOL_POLICY


def _is_host(name: str) -> bool:
    from harness.egress_proxy import is_host
    return is_host(name)


def foreign_addresses(decisions: list[dict], limit: int = 10) -> list[str]:
    """The addresses outside the allowlist a tool asked its proxy for, once each."""
    found = [f"{d.get('host')}:{d.get('port')}" for d in decisions if d.get("decision") == "refused"
             and str(d.get("reason")).startswith(("out_of_scope", "port_out_of_scope"))
             and _is_host(str(d.get("host")))]
    return list(dict.fromkeys(found))[:limit]


def _ready_state(logs: str) -> dict:
    """The allowlist the proxy described in its ready line ({} when unreadable)."""
    for raw in logs.splitlines():
        try:
            line = json.loads(raw)
            state = json.loads(line["reason"]) if line.get("decision") == "ready" else None
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
        if isinstance(state, dict):
            return state
    return {}


# ---------------------------------------------------------------------------
# the live egress proof record
# ---------------------------------------------------------------------------

PROOF_RECORD = Path.home() / ".agenticvibe" / "egress-proof.json"
PROOF_COMMAND = "python tools/egress_proxy_live_proof.py --build"
# The checks a record must hold, passed, for the agent's bash and browser tools.
AGENT_SHELL_CHECKS = ("agent_get_passes", "agent_marker_set", "agent_write_refused",
                      "agent_tunnel_refused", "agent_budget_capped",
                      "agent_out_of_scope_refused", "agent_excluded_path_refused")


def proof_record_path() -> Path:
    return PROOF_RECORD


def machine_name() -> str:
    return platform.node() or "unknown"


def proxy_image_id(docker: str, image: str = PROXY_IMAGE) -> str:
    """The local id of the proxy image ("" when Docker or the image is missing);
    `docker` is the docker CLI (tool_runner.DOCKER)."""
    try:
        done = subprocess.run([docker, "image", "inspect", "--format", "{{.Id}}", image],
                              capture_output=True, text=True, timeout=_DOCKER_STEP_TIMEOUT,
                              stdin=subprocess.DEVNULL,
                              env=without_model_keys())
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return (done.stdout or "").strip() if done.returncode == 0 else ""


def write_proof_record(checks: dict, *, image_id: str, path: Path | None = None) -> Path:
    """Record one live proof run (the proof tool calls this after every run)."""
    path = path or proof_record_path()
    passed = bool(checks) and all(v is True for v in checks.values())
    record = {"passed": passed, "checks": {k: v is True for k, v in checks.items()},
              "machine": machine_name(), "proxy_image": PROXY_IMAGE,
              "proxy_image_id": image_id,
              "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record, indent=2, sort_keys=True), encoding="utf-8")
    return path


def proof_problem(*, image_id: Callable[[], str], path: Path | None = None) -> str:
    """Why there is no usable live egress proof on this machine, or "".

    Usable: the record exists, says passed, every check (the agent-shell checks
    included) is true, it was made on this machine, and it proved the proxy image
    installed now (`image_id()`, e.g. proxy_image_id). Anything else fails closed."""
    path = path or proof_record_path()
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return f"no live egress proof is recorded on this machine ({path})"
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        return f"the live egress proof record {path} cannot be read ({type(exc).__name__})"
    if not isinstance(record, dict) or record.get("passed") is not True:
        return f"the last live egress proof ({path}) did not pass"
    raw_checks = record.get("checks")
    checks: dict = raw_checks if isinstance(raw_checks, dict) else {}
    missing = [c for c in AGENT_SHELL_CHECKS if checks.get(c) is not True]
    if missing or not all(v is True for v in checks.values()):
        return (f"the live egress proof ({path}) does not hold the agent-shell checks "
                f"({', '.join(missing) or 'a check failed'})")
    if record.get("machine") != machine_name():
        return f"the live egress proof ({path}) was made on another machine"
    current = image_id()
    if not current:
        return f"the egress proxy image {PROXY_IMAGE} is not installed"
    if record.get("proxy_image_id") != current:
        return (f"the egress proxy image changed since the live egress proof "
                f"({path}); prove the image installed now")
    return ""
