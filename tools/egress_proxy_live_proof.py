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
  3. every connection attempt is a line in <out>/<run id>.egress.jsonl.
Exit 0 only when every expectation holds; the report is printed as JSON.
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


class _Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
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
    report["checks"] = checks
    for stage in ("ffuf", "sqlmap"):
        report[stage].pop("output", None)
    leftovers = _docker("ps", "-a", "--filter", "name=harness_egress", "--format", "{{.Names}}")
    nets = _docker("network", "ls", "--filter", "label=harness.egress=1", "--format", "{{.Name}}")
    report["leftovers"] = (leftovers.stdout + nets.stdout).split()
    checks["cleaned_up"] = not report["leftovers"]
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
