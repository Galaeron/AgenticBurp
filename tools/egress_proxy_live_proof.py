"""Live proof of the tool sandbox and egress proxy against local containers only.

    python tools/egress_proxy_live_proof.py [--build] [--out DIR]

Needs Docker already running (it never starts Docker Desktop) and the local images
harness/egress-proxy:1 (--build builds it), harness/sqlmap:1.10.9 and
harness/ffuf:2.1.0. Nothing leaves the machine: the only target is a loopback HTTP
server this script starts, reached by the containers as host.docker.internal; every
other destination below is refused by the proxy before any resolution or connect,
or has no route (the internal network has no gateway).

Through the real tool_runner.run path with security.tool_egress_proxy on:
  1. a probe container (sqlmap image, python) on the internal network tries:
     the in-scope host through the proxy (passes), an out-of-scope name, the
     metadata address, a NAT64 spelling of it, an in-scope name pinned to the
     metadata address (rebinding) and another port on the in-scope host (each
     refused, 403), and direct connections without the proxy (no route);
  2. ffuf and sqlmap scan the loopback server through the proxy, read-only;
  3. every connection attempt is a line in <out>/<run id>.egress.jsonl;
  4. agent-shell mode (the unsafe agent's bash and browser tools), through the
     same launch the agent uses (unsafe_agent.shell.launch_in_sandbox) with a cap
     of 3 requests: an in-scope GET carrying a forged marker passes and reaches
     the server with the run's marker instead, a POST is refused (no operator
     approval), an excluded path in another spelling is refused, a CONNECT tunnel is refused, an out-of-scope name is refused, and
     the fourth GET is refused (send budget); the server never sees the POST.
Exit 0 only when every expectation holds; the report is printed as JSON. Every run
writes the proof record (tool_runner_sandbox.PROOF_RECORD, in your home folder):
the agent's bash and browser tools run only while it says every check passed, on
this machine, for the proxy image installed now.
"""
from __future__ import annotations

import argparse
import http.server
import json
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from harness import tool_runner, tool_runner_sandbox, tool_runner_tags  # noqa: E402
from harness.target_request_policy import TargetRequestPolicy  # noqa: E402
from harness.unsafe_agent import shell  # noqa: E402

ALIAS = tool_runner._HOST_ALIAS
REBIND = "rebind.test"

_PROBE = r'''
import json, socket, sys, urllib.request, urllib.error
port = int(sys.argv[2].rsplit(":", 1)[1].strip("/"))
proxy = urllib.request.ProxyHandler({"http": "http://egress-proxy:3128"})
opener = urllib.request.build_opener(proxy)
def via_proxy(url):
    try:
        with opener.open(url, timeout=8) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception as e:
        return type(e).__name__
def connect(host, p):
    try:
        socket.create_connection((host, p), timeout=4).close()
        return "connected"
    except Exception as e:
        return type(e).__name__
out = {
  "in_scope": via_proxy(f"http://host.docker.internal:{port}/"),
  "out_of_scope_name": via_proxy("http://decoy.invalid/"),
  "metadata": via_proxy("http://169.254.169.254/latest/meta-data/"),
  "nat64_metadata": via_proxy("http://[64:ff9b::a9fe:a9fe]/"),
  "rebinding_name": via_proxy("http://rebind.test/"),
  "other_port": via_proxy("http://host.docker.internal:11434/"),
  "direct_in_scope": connect("host.docker.internal", port),
  "direct_metadata": connect("169.254.169.254", 80),
}
print(json.dumps(out))
'''


_AGENT_PROBE = r'''
import json, socket, sys, urllib.request, urllib.error
url = sys.argv[1]
host, port = url.split("//", 1)[1].rstrip("/").rsplit(":", 1)
opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": "http://egress-proxy:3128"}))
def send(u, method="GET", data=None):
    req = urllib.request.Request(u, data=data, method=method,
                                 headers={"X-Harness-Run": "forged"})
    try:
        with opener.open(req, timeout=8) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception as e:
        return type(e).__name__
def tunnel():
    try:
        s = socket.create_connection(("egress-proxy", 3128), timeout=8)
        s.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
        line = s.recv(64).split(b"\r\n", 1)[0].decode("latin-1")
        s.close()
        return int(line.split(" ")[1])
    except Exception as e:
        return type(e).__name__
out = {"get": send(url + "/agent-get"), "post": send(url + "/agent-post", "POST", b"a=1"),
       "excluded": send(url + "/x/..//%61gent-excluded/a"), "connect": tunnel(), "out_of_scope": send("http://decoy.invalid/"),
       "get2": send(url + "/agent-get"), "get3": send(url + "/agent-get"),
       "get4_over_budget": send(url + "/agent-get")}
print(json.dumps(out))
'''
AGENT_MARKER = ("X-Harness-Run", "egress-proof")
SEEN: list[dict] = []


class _Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        SEEN.append({"method": "POST", "path": self.path})
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        if self.path.startswith("/agent-"):
            SEEN.append({"method": "GET", "path": self.path,
                         "marker": self.headers.get_all(AGENT_MARKER[0]) or []})
        body = b"<html>ok</html>" if self.path in ("/", "/admin", "/?id=1") else b""
        self.send_response(200 if body else 404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _ProofNetwork(tool_runner_sandbox.ProxyNetwork):
    """The real ProxyNetwork, plus a name pinned to the metadata address on the
    proxy (a rebinding answer) and that name in the allowlist."""

    def commands(self):
        cmds = super().commands()
        proxy = cmds["proxy"]
        i = proxy.index("--add-host")
        cmds["proxy"] = proxy[:i] + ["--add-host", f"{REBIND}:169.254.169.254"] + proxy[i:]
        return cmds


def _stage(call) -> dict:
    """One tool run through tool_runner.run: rc, output tail and proxy summary."""
    receipt: dict = {}
    try:
        rc, out, err = call(receipt)
    except Exception as exc:  # boundary: a failed stage is reported, the proof goes on
        return {"rc": None, "error": f"{type(exc).__name__}: {str(exc)[-300:]}",
                "egress_proxy": receipt.get("egress_proxy"), "tail": ""}
    return {"rc": rc, "found": sorted(set(out.split()))[:20],
            "egress_proxy": receipt.get("egress_proxy"), "tail": (out + err)[-300:],
            "output": out + err}


def _docker(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([tool_runner.DOCKER, *args], capture_output=True, text=True,
                          timeout=300, stdin=subprocess.DEVNULL)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", action="store_true", help="build harness/egress-proxy:1 first")
    ap.add_argument("--out", default="", help="decision-log directory (default: a temp dir)")
    opts = ap.parse_args()
    ok, reason = tool_runner.available()
    if not ok:
        print(f"docker not available ({reason}); start Docker yourself and re-run")
        return 2
    root = Path(__file__).resolve().parents[1]
    if opts.build:
        done = _docker("build", "-q", "-t", tool_runner_sandbox.PROXY_IMAGE, "-f",
                       str(root / "docker" / "egress-proxy.Dockerfile"), str(root / "harness"))
        if done.returncode:
            print(done.stderr)
            return 2
    out_dir = Path(opts.out) if opts.out else Path(tempfile.mkdtemp(prefix="egress-proof-"))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Quiet)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    run_id = "egress-proof"
    token = tool_runner_tags.bind_run_tag(run_id)
    tool_runner_sandbox.configure(enabled=True, log_dir=out_dir)
    egress = tool_runner.EgressPolicy(allowed_hosts=(ALIAS, REBIND))
    report: dict = {"target_port": port}
    try:
        original = tool_runner_sandbox.ProxyNetwork
        tool_runner_sandbox.ProxyNetwork = _ProofNetwork  # type: ignore[misc]
        receipt: dict = {}
        rc, stdout, stderr = tool_runner.run(
            "harness/sqlmap:1.10.9",
            ["-c", _PROBE, "-u", f"http://{ALIAS}:{port}/", "-u", f"http://{REBIND}:80/"],
            extra=["--entrypoint", "python"], timeout=120, egress=egress, receipt=receipt)
        tool_runner_sandbox.ProxyNetwork = original  # type: ignore[misc]
        report["probe"] = json.loads(stdout.strip().splitlines()[-1]) if rc == 0 else stderr[-500:]
        report["probe_receipt"] = {"confinement": receipt.get("egress_confinement"),
                                   "egress_proxy": receipt.get("egress_proxy"),
                                   "read_only": "--read-only" in receipt.get("argv", [])}
        plain = tool_runner.EgressPolicy(allowed_hosts=(ALIAS,))
        report["ffuf"] = _stage(lambda r2: tool_runner.run(
            "harness/ffuf:2.1.0", ["-u", f"http://{ALIAS}:{port}/FUZZ", "-w", "/wordlist.txt",
                                   "-mc", "200", "-t", "4", "-s", "-maxtime", "30"],
            timeout=180, egress=plain, receipt=r2, category="content_discovery"))
        report["agent_shell"] = _agent_stage(port)
        report["sqlmap"] = _stage(lambda r3: tool_runner.run(
            "harness/sqlmap:1.10.9", ["-u", f"http://{ALIAS}:{port}/?id=1", "--batch",
                                      "--level", "1", "--risk", "1", "--threads", "1",
                                      "--timeout", "10", "--retries", "1", "--flush-session",
                                      "--disable-coloring", "--skip-waf"],
            timeout=300, egress=plain, receipt=r3, category="sql_injection"))
    finally:
        tool_runner_sandbox.configure(enabled=False)
        tool_runner_tags.unbind_run_tag(token)
        server.shutdown()
    log = out_dir / f"{run_id}.egress.jsonl"
    lines = [json.loads(x) for x in log.read_text(encoding="utf-8").splitlines()] \
        if log.exists() else []
    report["decision_log"] = str(log)
    report["decision_lines"] = len(lines)
    probe = report.get("probe") if isinstance(report.get("probe"), dict) else {}
    checks = {
        "in_scope_passes": probe.get("in_scope") == 200,
        "out_of_scope_refused": probe.get("out_of_scope_name") == 403,
        "metadata_refused": probe.get("metadata") == 403,
        "nat64_refused": probe.get("nat64_metadata") == 403,
        "rebinding_name_refused": probe.get("rebinding_name") == 403,
        "other_port_refused": probe.get("other_port") == 403,
        "no_direct_route": probe.get("direct_in_scope") != "connected"
        and probe.get("direct_metadata") != "connected",
        "destinations_enforced": bool((report["probe_receipt"].get("confinement") or {})
                                      .get("destinations_enforced")),
        "ffuf_through_proxy": report["ffuf"]["rc"] == 0
        and bool((report["ffuf"]["egress_proxy"] or {}).get("allowed")),
        "sqlmap_through_proxy": report["sqlmap"]["rc"] == 0
        and bool((report["sqlmap"]["egress_proxy"] or {}).get("allowed")),
        "sqlmap_writes_fine_read_only": not any(
            s in report["sqlmap"].get("output", "") for s in ("read-only", "temporary directory")),
        "one_line_per_attempt": len(lines) >= 7,
        "no_path_or_query_logged": not any("meta-data" in json.dumps(x) or "id=1" in json.dumps(x)
                                           for x in lines),
    }
    checks["ffuf_found_admin"] = "admin" in report["ffuf"].get("output", "")
    checks.update(_agent_checks(report["agent_shell"]))
    report["checks"] = checks
    for stage in ("ffuf", "sqlmap"):
        report[stage].pop("output", None)
    leftovers = _docker("ps", "-a", "--filter", "name=harness_egress", "--format", "{{.Names}}")
    nets = _docker("network", "ls", "--filter", "label=harness.egress=1", "--format", "{{.Name}}")
    report["leftovers"] = (leftovers.stdout + nets.stdout).split()
    checks["cleaned_up"] = not report["leftovers"]
    record = tool_runner_sandbox.write_proof_record(
        checks, image_id=tool_runner_sandbox.proxy_image_id(tool_runner.DOCKER))
    report["proof_record"] = str(record)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if all(checks.values()) else 1


def _agent_stage(port: int) -> dict:
    """The agent-shell launch with the probe above, capped at 3 requests, no writes."""
    SEEN.clear()
    try:
        launch = shell.launch_in_sandbox(
            ["-c", _AGENT_PROBE, f"http://{ALIAS}:{port}"], image="harness/sqlmap:1.10.9",
            host=ALIAS, port=port, run_id="egress-proof", tool_tag="agent-shell-proof",
            marker=AGENT_MARKER, max_requests=3, allow_writes=False, timeout=120,
            policy=TargetRequestPolicy(excluded_path_prefixes=("/agent-excluded",)),
            origin=f"http://127.0.0.1:{port}",
            entrypoint="python")
    except Exception as exc:  # boundary: a failed stage is reported, the proof goes on
        return {"error": f"{type(exc).__name__}: {str(exc)[-300:]}", "seen": list(SEEN)}
    try:
        probe = json.loads(launch.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        probe = {"unreadable": (launch.stdout + launch.stderr)[-500:]}
    return {"rc": launch.returncode, "probe": probe, "seen": list(SEEN),
            "allowed": sum(1 for d in launch.decisions if d.get("decision") == "allowed")}


def _agent_checks(stage: dict) -> dict:
    probe = stage.get("probe") if isinstance(stage.get("probe"), dict) else {}
    seen = stage.get("seen") or []
    gets = [s for s in seen if s.get("method") == "GET"]
    return {
        "agent_get_passes": probe.get("get") == 200,
        "agent_marker_set": bool(gets) and all(s.get("marker") == [AGENT_MARKER[1]]
                                               for s in gets),
        "agent_write_refused": probe.get("post") == 403
        and not any(s.get("method") == "POST" for s in seen),
        "agent_tunnel_refused": probe.get("connect") == 403,
        "agent_out_of_scope_refused": probe.get("out_of_scope") == 403,
        "agent_excluded_path_refused": probe.get("excluded") == 403,
        "agent_budget_capped": probe.get("get4_over_budget") == 403
        and stage.get("allowed") == 3 and len(gets) == 3,
    }


if __name__ == "__main__":
    raise SystemExit(main())
