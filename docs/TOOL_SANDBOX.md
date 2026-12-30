# Tool container sandbox and egress proxy

Code: `harness/tool_runner_sandbox.py` (profiles, proxy network), `harness/egress_proxy.py`
(the proxy), `harness/tool_runner.py` (`docker_cmd`, `EgressPolicy`, `run`).

## Sandbox (always on for catalog tools)

Every hardened container: `--security-opt no-new-privileges`, `--cap-drop ALL`,
`--pids-limit 256`, `--memory 1g`, `--cpus 2`. `docker_cmd` refuses any host mount, device,
the docker socket, `--privileged`, host namespaces, `--cap-add` and a root `--user`
(`ForbiddenDockerOption`).

sqlmap and ffuf (`harness/*` images, or an image ID under the tool's category) also run
`--read-only --user 1000:1000` with a noexec tmpfs where they write, measured with
`docker diff` on a real scan:

| tool | writes | tmpfs |
|---|---|---|
| sqlmap | `~/.local/share/sqlmap` (history, output), `/tmp` (Python tempfile) | `/home/runner`, `/tmp` |
| ffuf | `~/.config/ffuf` (autocalibration, history, scraper) | `/home/runner` |

Any other image keeps the flags above without read-only: its write paths were never measured.

## Egress proxy (`security.tool_egress_proxy`, default false)

When true, a tool run with an `EgressPolicy` (other than `--network none`) gets its own
internal docker network (no gateway) and a `harness/egress-proxy:1` container on that
network and on the bridge. The tool reaches out only through the proxy, which allows
only the `(host, port)` of the tool's `-u`/`--url` target among the policy's allowed
hosts, resolves each once and pins it, and refuses special-purpose answers or literals
(`address_ranges`: metadata, link-local, CGNAT, NAT64, v4-mapped, ...). A host an agent
or tool proposes later is a coverage note (`EgressProxy.note_proposed`), never a new
destination. Connections are paced by the global throttle's rate. ffuf and sqlmap get
their own proxy option (`-x`, `--proxy`): neither reads `HTTP_PROXY`. In this mode the proxy
passes CONNECT tunnels, of which it sees the host and port only, and applies no excluded path or
window: inside a run ffuf and sqlmap reach the run's own loopback proxy (`tool_proxy.py`), which sends
each request through the run's transport, and that checks them. Without a run neither starts while an
excluded path or captured-only mode is set.

If the network or proxy cannot be set up, the tool is not launched
(`EgressProxyUnavailable`). Only this path reports `destinations_enforced: true`.

## Unsafe mode forces the proxy

When `harness/config.local.yaml` turns `unsafe_mode.enabled` on (valid acknowledgement or
not), and for every proof the unsafe agent runs, the egress proxy is on whatever
`security.tool_egress_proxy` says, and no setting turns this off
(`tool_runner_sandbox.unsafe_mode_forced`, applied in `tool_runner.run` and `run_process`,
so it holds for server, orchestrator, lead-proof and unsafe-agent CLI runs alike). A tool
run with no egress policy, a proxy that cannot be set up, a host program (sqlmap without
its container image or Docker) and a `docker run` not on an egress-proxy network are all
refused before launch with a reason starting `unsafe mode forces the egress proxy:`
(`EgressProxyUnavailable`, `HostToolRefused` for the host cases). A validator reports it as
its error result; the unsafe agent pauses (`sandbox_unavailable`) and proves nothing. The
receipt's `egress_proxy` summary carries `forced_by_unsafe_mode: true`, and GET
`/health/details` shows `unsafe_mode.tool_egress_proxy` (`configured`,
`forced_by_unsafe_mode`, `effective`). `--network none` runs stay as they are: no route at
all. Safe mode is unchanged: the proxy stays opt-in.

## The unsafe agent's bash and browser tools (`unsafe_agent.shell_tools`, default false)

`harness/unsafe_agent/shell.py`. On top of unsafe mode and its acknowledgement, a run
offers `bash {"command", "writes"?}` and `browser {"path"}` only while all of these hold,
checked at the start and before every call (else the call is refused with the reason):
the setting is true; `~/.agenticvibe/egress-proof.json` (written by every run of the live
proof below) says every check passed, the agent-shell checks included, on this machine,
for the proxy image installed now (a rebuilt image needs a new proof); the target is plain
http; Docker answers; `harness/agent-shell:1` and `harness/egress-proxy:1` are built.

Each call runs in a fresh `harness/agent-shell:1` container (docker/agent-shell.Dockerfile:
bash, curl, chromium, python3) with the tool hardening flags, a read-only root, uid 1000, tmpfs
`/home/runner` and `/tmp` (gone after the command: nothing persists between commands),
nothing from the host mounted, on an internal network behind an egress proxy in
agent-shell mode allowing the pinned host and port alone. The proxy must report that host
pinned to an address, or nothing starts. In agent-shell mode the proxy refuses CONNECT
tunnels, forwards one request per connection (its Content-Length body; chunked bodies are
refused), replaces any marker header with the run's, refuses writes (methods other than
GET/HEAD/OPTIONS) unless the operator approved writes for this command (`"writes": true`
is a confirmation through the agent's tool gate and approval rules; bash rules match on
`argv_prefix`, the command split on whitespace), and lets at most the command's reserved
sends through (the run's remaining sends, at most 50 per command); the sends it let through
are charged to the run's budget. Above all of these stands the engagement's target policy
(`transport.excluded_path_prefixes`, `captured_only`, `engagement_terms`): the launch hands it to
the proxy, which judges each request at the moment it leaves with the code of the harness's own
transport (`TargetRequestPolicy.wire_denial`), the paths that rewrite headers (`X-Original-URL` and its kin) name
and, with excluded hosts set, the `Host` header included. No rule and no approval lifts it; a proxy that
cannot read it does not start. Such a refusal has the reason `target_policy: <why>`. The browser never gets writes. Commands run one at a time,
stop after 60 s, keep 64 KiB per stream and show the model 4000 characters. Each command,
run or refused, is an `unsafe_agent.shell` audit-log entry (command, exit code, output
sizes, digests and first 200 characters, sends, writes, refused requests).

Build the image (downloads Debian packages, so the owner runs it):

    docker build -t harness/agent-shell:1 -f docker/agent-shell.Dockerfile docker

then run the live proof with `--build` (it rebuilds the proxy image with agent-shell mode),
and the live check `HARNESS_LIVE_AGENT_SHELL=1 python -m unittest
harness.test_unsafe_agent_shell.LiveAgentShellTest`.

Decision log: one JSON line per connection attempt in
`<runs.output_dir>/<run id>.egress.jsonl` (`time, run_id, tool_tag, method, host, port,
address, decision, reason`); no path, query, header or body is logged.

Build the proxy image and run the live proof (Docker must already be running; local
containers and a loopback server only):

    docker build -t harness/egress-proxy:1 -f docker/egress-proxy.Dockerfile harness
    python tools/egress_proxy_live_proof.py --out <dir>
