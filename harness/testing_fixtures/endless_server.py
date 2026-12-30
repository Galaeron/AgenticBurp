"""A server on 127.0.0.1 whose answers do not end, for the tests of harness/answer_limits.py (HTTP/1.1, HTTP/2, WebSocket).

/drip         a byte of the body now and then, without end        /drip-head    the same with the head
/endless      a body without end, as fast as it is read           /slow         a whole answer that takes a second, byte by byte
/bomb-<coding>  a small body that unpacks to 64 MB (gzip, deflate, br, zstd, twice: gzip in gzip)
/never        takes the head of the request and reads nothing more
/ok           an answer of 5 bytes, compressed when asked (/ok-<coding>)
/events       a stream of events without end
/ws-...       a WebSocket: ws-never reads nothing after the handshake, ws-pings sends pings without end and reads nothing,
              ws-big answers with one message of 1 MB, ws-chat goes on sending messages
"""
from __future__ import annotations

import asyncio
import contextlib
import functools
import gzip
import threading
import zlib
from typing import Any

TICK = 0.05
BIG = 64 * 1024 * 1024


@functools.lru_cache
def packed(coding: str, size: int = BIG) -> tuple[str, bytes]:
    """(Content-Encoding, `size` bytes of "a" packed)."""
    if coding == "twice":
        return "gzip, gzip", gzip.compress(gzip.compress(b"a" * size, 6), 6)
    if coding == "br":
        import brotli
        return coding, brotli.compress(b"a" * size, quality=5)
    if coding == "zstd":
        import zstandard
        return coding, zstandard.ZstdCompressor().compress(b"a" * size)
    if coding == "raw-deflate":
        z = zlib.compressobj(6, zlib.DEFLATED, -zlib.MAX_WBITS)
        return "deflate", z.compress(b"a" * size) + z.flush()
    return coding, gzip.compress(b"a" * size, 6) if coding == "gzip" else zlib.compress(b"a" * size, 6)


class EndlessServer:
    def __init__(self, tls: Any = None) -> None:
        self.sent = 0           # bytes of endless bodies the sockets took
        self.asked: list[str] = []
        self._loop = asyncio.new_event_loop()
        self._loop.set_exception_handler(lambda *_: None)
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
        self._thread.start()
        self._server = asyncio.run_coroutine_threadsafe(asyncio.start_server(self._talk, "127.0.0.1", 0, ssl=tls), self._loop).result(10)
        self.base = f"http{'s' if tls else ''}://127.0.0.1:{self._server.sockets[0].getsockname()[1]}"

    def __enter__(self) -> "EndlessServer":
        return self

    def __exit__(self, *_: Any) -> None:
        async def stop() -> None:
            self._server.close()
            others = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
            for task in others:
                task.cancel()
            await asyncio.gather(*others, return_exceptions=True)
        asyncio.run_coroutine_threadsafe(stop(), self._loop).result(10)
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(10)

    async def _talk(self, reader: Any, writer: Any) -> None:
        with contextlib.suppress(OSError, asyncio.IncompleteReadError):
            try:
                head = await reader.readuntil(b"\r\n\r\n")
                if head.startswith(b"PRI "):
                    await self._h2(reader, writer, head)
                elif b" /ws-" in head:
                    await self._socket(reader, writer, head)
                else:
                    await self._h1(writer, head.split(b" ")[1].decode())
            finally:
                writer.close()

    async def _h1(self, writer: Any, path: str) -> None:
        self.asked.append(path)
        ok, chunked = b"HTTP/1.1 200 OK\r\nConnection: close\r\n", b"Transfer-Encoding: chunked\r\n\r\n"
        if path == "/never":
            await asyncio.sleep(3600)
        if path.startswith(("/ok", "/bomb")):
            coding, body = packed(path.partition("-")[2], 5 if path.startswith("/ok") else BIG) if "-" in path else ("identity", b"aaaaa")
            writer.write(ok + f"Content-Encoding: {coding}\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
        elif path == "/drip-head":
            writer.write(ok + b"X-Slow: ")
            while True:
                writer.write(b"a")
                await writer.drain()
                await asyncio.sleep(TICK)
        elif path == "/endless":
            writer.write(ok + b"\r\n")
            while True:
                writer.write(b"a" * 65_536)
                await writer.drain()
                self.sent += 65_536
        elif path == "/events":
            writer.write(ok + b"Content-Type: text/event-stream\r\n" + chunked)
            while True:
                writer.write(b"9\r\ndata: a\n\n\r\n")
                await writer.drain()
                await asyncio.sleep(TICK)
        else:
            writer.write(ok + chunked)
            for _ in range(20) if path == "/slow" else iter(int, 1):
                writer.write(b"1\r\na\r\n")
                await writer.drain()
                await asyncio.sleep(TICK)
            writer.write(b"0\r\n\r\n")
        await writer.drain()

    async def _h2(self, reader: Any, writer: Any, head: bytes) -> None:
        import h2.config
        import h2.connection
        import h2.events
        conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=False, header_encoding="utf-8"))
        conn.initiate_connection()
        writer.write(conn.data_to_send())
        open_: dict[int, str] = {}
        whole: dict[int, bytes] = {}        # what is left of an answer that ends

        async def answer() -> None:
            while True:
                for sid, path in list(open_.items()):
                    size = min(conn.local_flow_control_window(sid), 1 if path == "/drip" else conn.max_outbound_frame_size)
                    if size > 0 and sid in whole:
                        part, whole[sid] = whole[sid][:size], whole[sid][size:]
                        conn.send_data(sid, part, end_stream=not whole[sid])
                        if not whole[sid]:
                            del open_[sid]
                    elif size > 0:
                        conn.send_data(sid, b"a" * size)
                writer.write(conn.data_to_send())
                await writer.drain()
                await asyncio.sleep(0.001 if set(open_.values()) - {"/drip"} else TICK)
        talk, data = asyncio.ensure_future(answer()), head
        try:
            while data:
                for event in conn.receive_data(data):
                    if isinstance(event, h2.events.RequestReceived):
                        path = next(str(v) for k, v in event.headers if str(k) == ":path")
                        self.asked.append(path)
                        if path == "/never":
                            await asyncio.sleep(3600)
                        coding, body = packed(path.partition("-")[2]) if path.startswith("/bomb") else ("identity", b"aaaaa")
                        conn.send_headers(event.stream_id, [(":status", "200"), ("content-encoding", coding)])
                        open_[event.stream_id] = path
                        if path.startswith(("/ok", "/bomb")):
                            whole[event.stream_id] = body
                    elif isinstance(event, h2.events.DataReceived):
                        conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                writer.write(conn.data_to_send())
                data = await reader.read(65_536)
        finally:
            talk.cancel()

    async def _socket(self, reader: Any, writer: Any, head: bytes) -> None:
        from websockets.server import ServerProtocol
        ws: Any = ServerProtocol()
        ws.receive_data(head)
        [request] = ws.events_received()
        self.asked.append(request.path)
        ws.send_response(ws.accept(request))

        async def flush() -> None:
            writer.writelines([d for d in ws.data_to_send() if d])
            await writer.drain()
        await flush()
        if "never" in request.path:
            writer.transport.pause_reading()
            await asyncio.sleep(3600)
        while "pings" in request.path:
            writer.transport.pause_reading()
            for _ in range(500):
                ws.send_ping(b"a" * 100)
            await flush()
        heard = False
        while True:
            try:
                data = await asyncio.wait_for(reader.read(65_536), TICK)
                if not data:
                    return
                ws.receive_data(data)
                heard = heard or bool(ws.events_received())
            except asyncio.TimeoutError:
                pass
            if heard:
                ws.send_text(b'"' + b"a" * (1_000_000 if "big" in request.path else 5) + b'"')
            await flush()


__all__ = ["BIG", "EndlessServer", "packed"]
