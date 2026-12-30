"""tool_tunnel.py -- a tool that speaks TLS itself reaches its one target through the run.

`tool_proxy.ToolProxy` replays a tool's HTTP requests through the run. A TLS checker makes
handshakes of its own, which no HTTP client can replay. It is given a loopback CONNECT
proxy instead: every tunnel is opened by `admitted_socket.open_socket`, so scope, the
engagement terms, the listed logins, the safety gate, the run's address pins and the
request budget are asked for each connection, and each waits its turn in the origin's pace.
One destination is served. Asking for another one is refused, named in `foreign`, and ends
the scan (`stop_requested`).

What passes inside a tunnel is encrypted and not read here. The bytes a connection may
carry and its time are bounded, and so is the number of connections.
"""
from __future__ import annotations

import asyncio
import logging
from urllib.parse import urlsplit

from harness import admitted_socket, global_throttle

log = logging.getLogger("harness.tool_tunnel")

_HEAD_BYTES = 8 * 1024
_HEAD_SECONDS = 10.0
_CONNECT_SECONDS = 10.0
TUNNEL_SECONDS = 30.0           # one handshake and a short answer
TUNNEL_BYTES = 1024 * 1024      # each way


class ToolTunnel:
    """Loopback CONNECT proxy for one https origin, opening its sockets as the run."""

    def __init__(self, run, target_url: str, *, capability: str, max_connections: int,
                 bind_host: str = "127.0.0.1"):
        self.run = run
        self.host, self.target_port = admitted_socket.destination(target_url)
        self.url = target_url
        parts = urlsplit(target_url)
        self._origin = f"{parts.scheme}://{parts.netloc}".lower()
        self.capability = capability
        self.max_connections = max_connections
        self.bind_host = bind_host
        self.port: int | None = None
        self.forwarded = 0
        self.refused: dict[str, int] = {}
        self.foreign: list[str] = []
        self.stop_reason = ""
        self.tunnel_seconds, self.tunnel_bytes = TUNNEL_SECONDS, TUNNEL_BYTES
        self._server: asyncio.base_events.Server | None = None
        self._tasks: set[asyncio.Task] = set()

    async def __aenter__(self) -> "ToolTunnel":
        self._server = await asyncio.start_server(self._handle, self.bind_host, 0, limit=_HEAD_BYTES)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *exc) -> None:
        server, self._server = self._server, None
        if server is not None:
            server.close()
        for task in list(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.wait(set(self._tasks), timeout=2.0)

    @property
    def stop_requested(self) -> bool:
        return bool(self.stop_reason)

    def receipt(self) -> dict:
        return {"proxy_forwarded": self.forwarded, "proxy_refused": dict(self.refused),
                "proxy_stop_reason": self.stop_reason}

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        assert task is not None
        self._tasks.add(task)
        try:
            sock = await self._admit(reader)
            if sock is None:
                writer.write(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                await writer.drain()
                return
            try:
                up_reader, up_writer = await asyncio.open_connection(sock=sock)
            except OSError:
                sock.close()
                raise
            try:
                writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
                async with asyncio.timeout(self.tunnel_seconds):
                    await asyncio.gather(_copy(reader, up_writer, self.tunnel_bytes),
                                         _copy(up_reader, writer, self.tunnel_bytes))
            finally:
                up_writer.close()
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError,
                asyncio.LimitOverrunError) as exc:
            log.debug("tool tunnel: connection ended (%s)", type(exc).__name__)
        finally:
            writer.close()
            self._tasks.discard(task)

    async def _admit(self, reader: asyncio.StreamReader):
        """The connected socket for one CONNECT request, or None when it is refused."""
        async with asyncio.timeout(_HEAD_SECONDS):
            line = await reader.readline()
            size = len(line)
            while (more := await reader.readline()).strip():
                size += len(more)
                if size > _HEAD_BYTES:
                    return self._refuse("bad_request")
        words = line.decode("latin-1").split()
        host, _, port = (words[1] if len(words) == 3 else "").rpartition(":")
        if len(words) != 3 or words[0] != "CONNECT" or not port.isdigit():
            return self._refuse("bad_request")
        name = host.strip("[]").lower().rstrip(".")
        if not self.serves(name, int(port)):
            if len(self.foreign) < 10:
                self.foreign.append(f"{host[:253]}:{port}")
            return self._refuse("out_of_scope", stop=True)
        if self.stop_reason:
            return self._refuse("stopped")
        if self.forwarded >= self.max_connections:
            return self._refuse("tool_cap", stop=True)
        self.forwarded += 1         # reserved before any await
        try:
            sock = await self.connect(name, int(port))
        except admitted_socket.SocketRefused as exc:
            self.forwarded -= 1
            log.info("tool tunnel: the run refused a connection: %s", exc)
            return self._refuse("budget_exhausted" if "budget" in str(exc) else "run_refused", stop=True)
        except OSError:
            self.forwarded -= 1
            return self._refuse("unreachable")
        sock.setblocking(False)
        return sock

    def serves(self, host: str, port: int) -> bool:
        return (host, port) == (self.host, self.target_port)

    async def connect(self, host: str, port: int):
        """The socket of one admitted connection, opened by the run in its turn."""
        await global_throttle.acquire_origin(self._origin, capability=self.capability)
        return await asyncio.to_thread(admitted_socket.open_socket, self.run, self.url,
                                       capability=self.capability, timeout=_CONNECT_SECONDS)

    def _refuse(self, reason: str, *, stop: bool = False) -> None:
        self.refused[reason] = self.refused.get(reason, 0) + 1
        if stop:
            self.stop_reason = self.stop_reason or reason


async def _copy(source: asyncio.StreamReader, sink: asyncio.StreamWriter, left: int) -> None:
    try:
        while left > 0 and (chunk := await source.read(min(65536, left))):
            left -= len(chunk)
            sink.write(chunk)
            await sink.drain()
        if sink.can_write_eof():
            sink.write_eof()
    except OSError:
        sink.close()
