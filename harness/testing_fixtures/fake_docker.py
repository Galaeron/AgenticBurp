"""A `docker` for tests without a daemon: a container is a folder, `exec` runs the command there on this machine.

    python fake_docker.py ROOT create|cp|start|exec|run|rm|container ...

Every call is written to ROOT/calls. Only for the tests' own applications."""
from __future__ import annotations

import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tarfile
from pathlib import Path


def value(args: list[str], option: str) -> str:
    return args[args.index(option) + 1]


def main() -> int:
    root, args = Path(sys.argv[1]), sys.argv[2:]
    with (root / "calls").open("a", encoding="utf-8") as file:
        file.write(json.dumps(args) + "\n")
    what = args[0]
    if what in ("create", "run"):
        (root / value(args, "--name")).mkdir()
        return 0
    if what == "cp":
        with tarfile.open(fileobj=io.BytesIO(sys.stdin.buffer.read())) as tar:
            tar.extractall(root / args[2].partition(":")[0], filter="data")
        return 0
    if what == "exec":
        rest = [a for a in args[1:] if a not in ("--detach", "-i")]
        folder, command = root / rest[0], rest[1:]
        if command[0] == "python":
            command[0] = sys.executable
        if "--detach" in args:
            started = subprocess.Popen(command, cwd=folder / "app", start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            (folder / "pid").write_text(str(started.pid), encoding="utf-8")
            return 0
        return subprocess.run(command, cwd=folder / "app" if (folder / "app").is_dir() else folder, check=False).returncode
    if what == "rm":
        folder = root / args[-1]
        if (folder / "pid").exists():
            pid = int((folder / "pid").read_text(encoding="utf-8"))
            if sys.platform == "win32":
                os.kill(pid, signal.SIGTERM)     # there it ends the process at once
            else:
                os.killpg(pid, signal.SIGKILL)
        shutil.rmtree(folder, ignore_errors=True)
        return 0
    if what == "container":     # container inspect --format ... NAME
        if not (root / args[-1]).exists():
            print("Error: No such container", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
