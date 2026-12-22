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
their own proxy option (`-x`, `--proxy`): neither reads `HTTP_PROXY`.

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

Decision log: one JSON line per connection attempt in
`<runs.output_dir>/<run id>.egress.jsonl` (`time, run_id, tool_tag, method, host, port,
address, decision, reason`); no path, query, header or body is logged.

Build the proxy image and run the live proof (Docker must already be running; local
containers and a loopback server only):

    docker build -t harness/egress-proxy:1 -f docker/egress-proxy.Dockerfile harness
    python tools/egress_proxy_live_proof.py --out <dir>
