"""A front server and a server behind it on 127.0.0.1, with one switch for each way they can disagree
about where a request ends. Without a switch they agree. For the checks of validators/desync_leg.py.

`flaws`, a string of words:
  h2_length, h2_chunked, h2_break   the front rewrites HTTP/2 to HTTP/1.1 and passes on the client's content-length, its
                                    transfer-encoding, or a line break in a header value
  length_only                       the front frames by Content-Length and passes Transfer-Encoding on (CL.TE)
  blind_length                      the front does not see "Content-Length : n", the server behind does
  ignores_length                    the server behind takes every POST for one without a body
  early                             the server behind answers a POST before it reads the body (no flaw by itself)
  no_http2                          the front speaks HTTP/1.1 only and answers the HTTP/2 preface with 400 (no flaw)
  counts                            the server behind says how many requests a connection still takes
`upstream`: "own" (one connection behind for each client connection), "shared" (one for all) or "fresh" (one a request).
`guard(headers)`: over HTTP/2 the front refuses the request (403) where it says so; `address(headers)`: the (host, path) it asks the
server behind for. Both get the HTTP/2 headers in order, pseudo-headers included.
`guest(n)` is another client: it reads /guest/<n> and says whether it got its own page.
"""
from __future__ import annotations

import select
import socket
import struct
import threading
import time
from typing import Callable

from harness.testing_fixtures.wire_servers import Headers, Sock, _chunked, _head, _Reader, _Server, _uses_te

PAGE = "the shop shows apples pears plums cherries grapes lemons limes figs dates and nuts for sale today"
Answer = Callable[[str, str, Headers, bytes], "tuple[int, str] | None"]


def _length(headers: Headers) -> int:
    return next((int(v) for k, v in headers if k == "content-length"), 0)


class _Back(_Server):
    def __init__(self, pair: "TwoServers") -> None:
        self.pair = pair
        super().__init__()

    def serve(self, conn: Sock) -> None:
        pair, reader, left = self.pair, _Reader(conn), 100
        try:
            while True:
                raw = reader.until(b"\r\n\r\n")
                method, path, headers = _head(raw.lstrip(b"\r\n"))
                body, early = b"", method == "POST" and "early" in pair.flaws
                if method == "POST" and "ignores_length" in pair.flaws:
                    early = False
                elif not early:
                    body = _chunked(reader) if _uses_te(headers) else reader.exactly(_length(headers))
                left -= 1
                pair.seen.append((method, path))
                status, text = pair.page(method, path, headers, body)
                close = ("connection", "close") in headers or status == 400
                extra = f"Keep-Alive: timeout=5, max={left}\r\n" if "counts" in pair.flaws else ""
                extra += "Connection: close\r\n" if close else ""
                conn.sendall(f"HTTP/1.1 {status} X\r\nContent-Length: {len(text.encode())}\r\n{extra}\r\n{text}".encode())
                if early:
                    reader.exactly(_length(headers))
                if close:
                    return
        except EOFError:
            pass


class _Upstream:
    """The front's connection to the server behind; a new one when the old one has ended."""

    def __init__(self, port: int) -> None:
        self.port = port
        self.reader: _Reader | None = None
        self.lock = threading.Lock()

    def ask(self, raw: bytes, method: str) -> bytes:
        with self.lock:
            if self.reader is not None:
                try:
                    while select.select([self.reader.sock], [], [], 0)[0]:
                        self.reader._fill()
                except (EOFError, OSError):
                    self.close()
            if self.reader is None:
                self.reader = _Reader(socket.create_connection(("127.0.0.1", self.port), timeout=3))
            self.reader.sock.sendall(raw)
            head = self.reader.until(b"\r\n\r\n")
            headers = _head(b"X " + head)[2]
            answer = head + self.reader.exactly(_length(headers))
            if ("connection", "close") in headers:      # announced: a request sent before it is seen would be lost
                self.close()
            return answer

    def close(self) -> None:
        if self.reader is not None:
            self.reader.sock.close()
        self.reader = None


class _Front(_Server):
    def __init__(self, pair: "TwoServers") -> None:
        self.pair = pair
        super().__init__()

    def serve(self, conn: Sock) -> None:
        conn.settimeout(5)
        reader = _Reader(conn)
        reader._fill()
        if "no_http2" in self.pair.flaws and reader.buf.startswith(b"PRI * HTTP/2"):
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        mine = self.pair.shared if self.pair.upstream == "shared" else _Upstream(self.pair.back.port)
        try:
            (self._h2 if reader.buf.startswith(b"PRI * HTTP/2") else self._h1)(conn, reader, mine)
        except EOFError:
            pass
        finally:
            if mine is not self.pair.shared:
                mine.close()

    def _forward(self, raw: bytes, method: str, mine: _Upstream) -> bytes:
        time.sleep(self.pair.delay)
        if self.pair.upstream != "fresh":
            return mine.ask(raw, method)
        once = _Upstream(self.pair.back.port)
        try:
            return once.ask(raw, method)
        finally:
            once.close()

    def _h1(self, conn: Sock, reader: _Reader, mine: _Upstream) -> None:
        flaws = self.pair.flaws
        while True:
            raw = reader.until(b"\r\n\r\n")
            method, _path, headers = _head(raw)
            blind = "blind_length" in flaws and b"Content-Length :" in raw
            if _uses_te(headers) and "length_only" not in flaws:
                body = _chunked(reader)
            elif "early" in flaws and not blind and len(reader.buf) < _length(headers) and not select.select([conn], [], [], 0.1)[0]:
                conn.sendall(self._forward(raw, method, mine))      # the head goes on before the body is there
                assert mine.reader is not None
                mine.reader.sock.sendall(reader.exactly(_length(headers)))
                continue
            else:
                body = b"" if blind else reader.exactly(_length(headers))
            answer = self._forward(raw + body, method, mine)
            # Connection is between two neighbours: the front ends ours when we ask, not when the server behind ends its own.
            ends = ("connection", "close") in headers or self.pair.closes(answer)
            conn.sendall(answer.replace(b"Connection: close\r\n", b"").replace(b"\r\n", b"\r\nConnection: close\r\n" if ends else b"\r\n", 1))
            if ends:
                return

    def _h2(self, conn: Sock, reader: _Reader, mine: _Upstream) -> None:
        import hpack
        decoder, encoder = hpack.Decoder(), hpack.Encoder()
        reader.exactly(24)
        conn.sendall(_frame(4, 0, 0, b""))
        heads: dict[int, list[tuple[str, str]]] = {}
        bodies: dict[int, bytes] = {}
        while True:
            top = reader.exactly(9)
            size, kind, flags, sid = int.from_bytes(top[:3], "big"), top[3], top[4], struct.unpack(">I", top[5:])[0]
            data = reader.exactly(size)
            if kind == 4 and not flags & 1:
                conn.sendall(_frame(4, 1, 0, b""))
            if kind == 1:
                heads[sid], bodies[sid] = [(str(k), str(v)) for k, v in decoder.decode(data)], b""
            if kind == 0:
                bodies[sid] += data
            if kind not in (0, 1) or not flags & 1:
                continue
            if self.pair.guard is not None and self.pair.guard(heads[sid]):
                self.pair.refused += 1
                conn.sendall(_frame(1, 4, sid, encoder.encode([(":status", "403")])) + _frame(0, 1, sid, b"you may not see this page"))
                continue
            raw = self._rewritten(heads[sid], bodies[sid])
            if raw is None:
                conn.sendall(_frame(3, 0, sid, struct.pack(">I", 1)))
                continue
            answer = self._forward(raw, dict(heads[sid])[":method"], mine)
            head, _, text = answer.partition(b"\r\n\r\n")
            status, headers = head.split(b" ")[1].decode(), _head(b"X " + head)[2]
            out = [(":status", status), *((k, v) for k, v in headers if k not in ("connection", "keep-alive"))]
            conn.sendall(_frame(1, 4, sid, encoder.encode(out)) + _frame(0, 1, sid, text))

    def _rewritten(self, head: list[tuple[str, str]], body: bytes) -> bytes | None:
        flaws, own = self.pair.flaws, dict(head)
        fields = [(k, v) for k, v in head if not k.startswith(":")]
        if any(k != k.lower() for k, _ in fields):
            return None         # RFC 9113 8.2: malformed, and real front servers reset the stream
        if any("\r" in v or "\n" in v for _, v in fields) and "h2_break" not in flaws:
            return None
        if "transfer-encoding" in own and "h2_chunked" not in flaws:
            fields = [(k, v) for k, v in fields if k != "transfer-encoding"]
        if "h2_length" not in flaws or "content-length" not in own:
            fields = [(k, v) for k, v in fields if k != "content-length"]
            if body:
                fields.append(("content-length", str(len(body))))
        host, path = self.pair.address(head) if self.pair.address else (own[":authority"], own[":path"])
        if self.pair.address:
            fields = [(k, v) for k, v in fields if k != "host"]
        lines = [f"{own[':method']} {path} HTTP/1.1", f"Host: {host}", *(f"{k}: {v}" for k, v in fields)]
        return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


def _frame(kind: int, flags: int, sid: int, data: bytes) -> bytes:
    return len(data).to_bytes(3, "big") + bytes([kind, flags]) + struct.pack(">I", sid) + data


class TwoServers:
    def __init__(self, flaws: str = "", *, upstream: str = "own", answer: Answer | None = None, delay: float = 0.0,
                 closes: Callable[[bytes], bool] | None = None, names_missing: bool = True,
                 guard: Callable[[Headers], bool] | None = None, address: Callable[[Headers], tuple[str, str]] | None = None) -> None:
        self.flaws, self.upstream, self.answer, self.delay = set(flaws.split()), upstream, answer, delay
        self.closes = closes or (lambda answer: False)
        self.names_missing, self.guard, self.address, self.refused = names_missing, guard, address, 0
        self.seen: list[tuple[str, str]] = []
        self.back = _Back(self)
        self.shared = _Upstream(self.back.port)
        self.front = _Front(self)
        self.base = self.front.base

    def page(self, method: str, path: str, headers: Headers, body: bytes) -> tuple[int, str]:
        own = self.answer(method, path, headers, body) if self.answer else None
        if own is not None:
            return own
        plain = path.split("?")[0]
        if method not in ("GET", "POST"):
            return 400, "bad request"
        if plain.startswith("/guest/"):
            return 200, f"page of guest {plain[7:]}"
        if plain != "/cart":
            return 404, f"nothing at {path}" if self.names_missing else "nothing here"
        shown = dict(headers).get("user-agent", "") if "shows_agent" in self.flaws else ""
        return 200, f"{PAGE} {shown}" if method == "GET" else "thanks"

    def guest(self, n: int) -> bool:
        with socket.create_connection(("127.0.0.1", self.front.port), timeout=5) as sock:
            sock.sendall(f"GET /guest/{n} HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n".encode())
            reader = _Reader(sock)
            head = reader.until(b"\r\n\r\n")
            return reader.exactly(_length(_head(b"X " + head)[2])) == f"page of guest {n}".encode()

    def close(self) -> None:
        self.front.close()
        self.shared.close()
        self.back.close()


__all__ = ["PAGE", "TwoServers"]
