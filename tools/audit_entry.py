"""Entry point of the setting-audit images (Prowler, Trivy). Reads the account from standard input, never from an
argument, keeps it in memory (/run/account is a tmpfs), runs the tool and prints its report."""
import json
import os
import subprocess
import sys

given = json.loads(sys.stdin.buffer.read() or b"{}")
os.makedirs("/tmp/out", exist_ok=True)
env = {**os.environ, **{str(k): str(v) for k, v in (given.get("environment") or {}).items()}}
if given.get("account"):
    os.umask(0o077)
    with open("/run/account/account", "w", encoding="utf-8") as handle:
        handle.write(given["account"])
command, report = os.environ["AUDIT_COMMAND"], os.environ["AUDIT_REPORT"]
code = subprocess.run([command, *sys.argv[1:]], stdin=subprocess.DEVNULL, stdout=sys.stderr, env=env, check=False).returncode
if os.path.exists(report):
    with open(report, encoding="utf-8") as handle:
        sys.stdout.write(handle.read())
sys.exit(code)
