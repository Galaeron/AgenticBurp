"""The application under test in a container of its own, without any network, by the operator's own commands.

A copy of the source goes in as an archive; no folder of this machine is mounted and nothing comes back out. The image is the
operator's (`source.fix.image`) and has to hold what the commands need, for nothing can be fetched. The requests reach the
application through a second container that shares nothing but its loopback, and a port of ours on 127.0.0.1: each connection is
one `docker exec` that carries the bytes. They are sends of a run whose only host is that port.
"""
from __future__ import annotations

import asyncio
import contextlib
import io
import os
import shlex
import subprocess
import tarfile
import time
import uuid
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from pathlib import Path

from harness import tool_runner, tool_runner_sandbox
from harness.run_context import RunContext, TypedRequest
from harness.source_map.folder import MB, Clock, Limits, Reading, Spent, read_bytes, walk

from .forms import Answer, Marks, Request
from .judge import NotStarted, Tried

HOME = "/app"
_MOST_FILE = 20 * MB
_RELAY = ("import socket,sys,threading\n"
          "s=socket.create_connection(('127.0.0.1',int(sys.argv[1])),10)\n"
          "def up():\n"
          "    while (d:=sys.stdin.buffer.raw.read(65536)): s.sendall(d)\n"
          "    s.shutdown(socket.SHUT_WR)\n"
          "threading.Thread(target=up,daemon=True).start()\n"
          "while (d:=s.recv(65536)): sys.stdout.buffer.write(d);sys.stdout.buffer.flush()\n")


@dataclass(frozen=True)
class Commands:
    """What the operator gives: `source.build`, `source.test`, `source.start`, and `source.fix`."""
    start: str
    build: str = ""
    test: str = ""
    image: str = ""
    port: int = 8000
    seconds: int = 600              # for each command
    ready_seconds: int = 60


def read_copy(folder: str, limits: Limits) -> dict[str, bytes]:
    """The files of the source, in memory: no links, nothing of others' folders or of .git. ValueError past a limit."""
    root = Path(folder).expanduser().resolve()
    if not root.is_dir():
        raise ValueError("the source folder is not there")
    reading, clock, room = Reading(root.name), Clock(limits.max_seconds), limits.max_total_mb * MB
    out: dict[str, bytes] = {}
    try:
        for name, path in walk(root, reading, limits, clock):
            data = read_bytes(path, _MOST_FILE)
            if data is None or len(data) > _MOST_FILE:
                raise ValueError(f"a file of the source is larger than {_MOST_FILE // MB} MB")
            room -= len(data)
            if room < 0:
                raise ValueError("the source is larger than source.max_total_mb")
            out[name] = data
    except Spent as limit:
        raise ValueError(f"the source cannot be copied whole: {limit}") from None
    return out


def archive(files: dict[str, bytes], planted: dict[str, bytes]) -> bytes:
    """Everything below /app, owned by the user the application runs as."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        folders = {str(parent) for name in files for parent in Path(name).parents if str(parent) != "."}
        rows: list[tuple[str, bytes | None]] = [(HOME.strip("/"), None), *((f"{HOME.strip('/')}/{Path(f).as_posix()}", None) for f in sorted(folders))]
        rows += [(f"{HOME.strip('/')}/{name}", data) for name, data in files.items()] + [(name.strip("/"), data) for name, data in planted.items()]
        for name, data in rows:
            info = tarfile.TarInfo(name)
            info.uid = info.gid = 1000
            info.mode = 0o755
            info.type = tarfile.DIRTYPE if data is None else tarfile.REGTYPE
            info.size = len(data or b"")
            tar.addfile(info, io.BytesIO(data) if data is not None else None)
    return buffer.getvalue()


SENDS = 2000        # the most requests of one try


class Served(Tried):
    """An application that answers at `base`, an address of ours on this machine. Its sends are a run's, bound to that address."""

    def __init__(self, base: str, marks: Marks, run: RunContext, tests: Callable[[], bool | None]) -> None:
        self.base, self.marks, self.run, self._tests, self.count = base, marks, run, tests, 0

    async def tests(self) -> bool | None:
        return await asyncio.to_thread(self._tests)

    async def send(self, asked: Request) -> Answer:
        self.count += 1
        out = await self.run.target_transport().execute(TypedRequest(asked.method, self.base + asked.path, headers=dict(asked.headers), body=asked.body or None),
                                                        capability="fix_try", case_ref=f"fix-{self.count}", max_redirects=0)
        return Answer(out.status or 0, dict(out.headers or {}), out.body or "")

    async def ready(self, seconds: float) -> None:
        """Wait until it answers anything at all."""
        ends = time.monotonic() + seconds
        while (await self.send(Request("GET", "/"))).status == 0:
            if time.monotonic() > ends:
                raise NotStarted(f"it gave no answer in {seconds:g} seconds")
            await asyncio.sleep(0.5)


@contextlib.asynccontextmanager
async def served(base: str, marks: Marks, tests: Callable[[], bool | None], ready_seconds: float) -> AsyncIterator[Served]:
    # An attack may end in an error of the server; the run must not stop asking the route for that, or the forms after it would look defused.
    async with RunContext.create(run_id=f"fix-{uuid.uuid4().hex[:8]}", allowed_hosts=["127.0.0.1"], config={"transport": {"route_5xx_threshold": SENDS}},
                                 gate_config={"active_enabled": True, "allow_mutating_replay": True}, max_requests=SENDS) as run:
        app = Served(base, marks, run, tests)
        await app.ready(ready_seconds)
        yield app


class _Containers:
    """The two containers of one try, by name; both are removed at the end, whatever happened."""

    def __init__(self, commands: Commands) -> None:
        self.commands = commands
        tag = uuid.uuid4().hex[:12]
        self.app, self.relay = f"harness_fix_{tag}", f"harness_fix_{tag}_relay"

    def docker(self, *args: str, seconds: float = 60, given: bytes | None = None) -> subprocess.CompletedProcess:
        return subprocess.run([tool_runner.DOCKER, *args], input=given, stdin=None if given is not None else subprocess.DEVNULL, capture_output=True, timeout=seconds,
                              check=False, env=tool_runner.without_model_keys(dict(os.environ)))

    def create_args(self, image: str) -> list[str]:
        return ["create", "--pull", "never", "--name", self.app, "--network", "none", *tool_runner._HARDENING_FLAGS, "--user", "1000:1000", "--workdir", HOME, "--tmpfs", "/tmp:rw,nosuid,nodev,size=256m",
                "--entrypoint", "sleep", image, "infinity"]

    def relay_args(self) -> list[str]:
        return ["run", "--pull", "never", "--detach", "--rm", "--name", self.relay, "--network", f"container:{self.app}", *tool_runner._HARDENING_FLAGS, "--read-only", "--user", "65534:65534",
                "--entrypoint", "sleep", tool_runner_sandbox.PROXY_IMAGE, "infinity"]

    def step(self, what: str, *args: str, seconds: float = 60, given: bytes | None = None) -> None:
        try:
            done = self.docker(*args, seconds=seconds, given=given)
        except subprocess.TimeoutExpired:
            raise NotStarted(f"{what} took longer than {seconds:g} seconds") from None
        except OSError as exc:
            raise NotStarted(f"docker did not start ({type(exc).__name__})") from None
        if done.returncode:
            raise NotStarted(f"{what} ended with code {done.returncode}")

    def up(self, files: dict[str, bytes], marks: Marks) -> None:
        image = self.commands.image
        self.step("the container", *self.create_args(image))
        self.step("the copy", "cp", "-", f"{self.app}:/", given=archive(files, {marks.file: marks.content.encode()}), seconds=300)
        self.step("the container", "start", self.app)
        if self.commands.build:
            self.step("source.build", "exec", self.app, "sh", "-c", self.commands.build, seconds=self.commands.seconds)
        self.step("source.start", "exec", "--detach", self.app, "sh", "-c", self.commands.start)
        self.step("the relay (build harness/egress-proxy:1 first)", *self.relay_args())

    def tests(self) -> bool | None:
        if not self.commands.test:
            return None
        try:
            return self.docker("exec", self.app, "sh", "-c", self.commands.test, seconds=self.commands.seconds).returncode == 0
        except subprocess.TimeoutExpired:
            return False

    def down(self) -> None:
        left = [name for name in (self.relay, self.app) if not tool_runner._force_remove(name)]
        if left:
            raise tool_runner.ToolCleanupFailed(f"container {', '.join(left)} could not be proved removed")

    async def carry(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """One connection: its bytes go through the relay to the application's loopback."""
        inner = await asyncio.create_subprocess_exec(tool_runner.DOCKER, "exec", "-i", self.relay, "python", "-c", _RELAY, str(self.commands.port),
                                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                                     env=tool_runner.without_model_keys(dict(os.environ)))
        assert inner.stdin is not None and inner.stdout is not None

        async def pass_on(source: asyncio.StreamReader, sink: asyncio.StreamWriter) -> None:
            with contextlib.suppress(ConnectionError):
                while data := await source.read(65536):
                    sink.write(data)
                    await sink.drain()
                if sink.can_write_eof():
                    sink.write_eof()
        up = asyncio.create_task(pass_on(reader, inner.stdin))
        try:
            await pass_on(inner.stdout, writer)
        finally:
            up.cancel()
            writer.close()
            if inner.returncode is None:
                inner.kill()
            await inner.wait()


@contextlib.asynccontextmanager
async def in_containers(files: dict[str, bytes], commands: Commands) -> AsyncIterator[Served]:
    """judge.Starter of Docker."""
    usable, reason = tool_runner.available()
    if not usable:
        raise NotStarted(reason)
    if not commands.image or not commands.start:
        raise NotStarted("source.fix.image and source.start are needed")
    pair = _Containers(commands)
    word = uuid.uuid4().hex
    marks = Marks(file=f"/srv/{word}.txt")        # outside of the application's own folder
    try:
        await asyncio.to_thread(pair.up, files, marks)
        door = await asyncio.start_server(pair.carry, "127.0.0.1", 0)
        async with door:
            base = f"http://127.0.0.1:{door.sockets[0].getsockname()[1]}"
            async with served(base, marks, pair.tests, commands.ready_seconds) as app:
                yield app
    finally:
        await asyncio.to_thread(pair.down)


def shown_commands(commands: Commands) -> str:
    """What will be run, for the operator."""
    return "\n".join(f"  {name}: {shlex.quote(value)}" for name, value in (("image", commands.image), ("build", commands.build), ("test", commands.test), ("start", commands.start)) if value)


__all__ = ["Commands", "Served", "archive", "in_containers", "read_copy", "served", "shown_commands"]
