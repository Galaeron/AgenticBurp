"""Loopback servers for the wire-level sends (harness/wire_raw.py).

- RawH1Server: records every byte each connection delivered, answers each
  request head with a fixed response (status by path), never parses framing.
- DesyncPair: a front end that frames requests by Content-Length only and
  forwards them over ONE kept-alive connection to a back end that prefers
  Transfer-Encoding (a CL.TE desync). With front_uses_te=True the front end
  frames by Transfer-Encoding too: the same pair with the desync closed (the
  negative control).
- H2Server: a cleartext HTTP/2 (prior knowledge) server built on h2 that
  answers every stream and records, per socket read, how many streams ended in
  it, so a test can see that every final frame arrived together.

All bind 127.0.0.1 on an ephemeral port and run on daemon threads.
"""
from __future__ import annotations

import socket
import threading
from typing import Any, Callable

Sock = socket.socket
Headers = list[tuple[str, str]]
Respond = Callable[[str, str, bytes], tuple[int, bytes]]


def _listen() -> Sock:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(16)
    s.settimeout(0.2)
    return s


class _Server:
    def __init__(self) -> None:
        self.sock = _listen()
        self.port = self.sock.getsockname()[1]
        self.accepted = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            self.accepted += 1
            threading.Thread(target=self._serve_guarded, args=(conn,), daemon=True).start()

    def _serve_guarded(self, conn: Sock) -> None:
        try:
            conn.settimeout(5)
            self.serve(conn)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def serve(self, conn: Sock) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2)
        self.sock.close()


def _response(status: int, body: bytes) -> bytes:
    reason = {200: "OK", 404: "Not Found", 400: "Bad Request"}.get(status, "OK")
    return (f"HTTP/1.1 {status} {reason}\r\nContent-Length: {len(body)}\r\n"
            f"Content-Type: text/plain\r\n\r\n").encode() + body


class RawH1Server(_Server):
    """Answers the first request head of each connection, then keeps reading
    until the peer closes; `received` holds every connection's bytes."""

    def __init__(self, status_for: Callable[[str], int] = lambda path: 200) -> None:
        self.received: list[bytes] = []
        self.status_for = status_for
        super().__init__()

    def serve(self, conn: Sock) -> None:
        data = b""
        answered = False
        index = len(self.received)
        self.received.append(b"")
        while True:
            try:
                chunk = conn.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
            self.received[index] = data
            if not answered and b"\r\n\r\n" in data:
                line = data.split(b"\r\n", 1)[0].decode("latin-1")
                parts = line.split(" ")
                if len(parts) < 3 or not parts[2].startswith("HTTP/1"):
                    conn.sendall(_response(400, b"bad request"))
                    break
                path = parts[1]
                status = self.status_for(path)
                conn.sendall(_response(status, f"page {path}".encode()))
                answered = True


class _Reader:
    """A buffered reader over a socket whose leftover bytes carry across
    requests (the back end's view of a kept-alive connection)."""

    def __init__(self, sock: Sock) -> None:
        self.sock = sock
        self.buf = b""

    def _fill(self) -> None:
        chunk = self.sock.recv(65536)
        if not chunk:
            raise EOFError
        self.buf += chunk

    def until(self, marker: bytes) -> bytes:
        while marker not in self.buf:
            self._fill()
        head, self.buf = self.buf.split(marker, 1)
        return head + marker

    def exactly(self, n: int) -> bytes:
        while len(self.buf) < n:
            self._fill()
        out, self.buf = self.buf[:n], self.buf[n:]
        return out


def _head(raw: bytes) -> tuple[str, str, Headers]:
    lines = raw.decode("latin-1").split("\r\n")
    method, path, _ = (lines[0].split(" ", 2) + ["", ""])[:3]
    headers = [(k.strip().lower(), v.strip()) for k, _, v in
               (line.partition(":") for line in lines[1:] if line)]
    return method, path, headers


def _chunked(reader: _Reader) -> bytes:
    body = b""
    while True:
        size_line = reader.until(b"\r\n")
        body += size_line
        size = int(size_line.strip().split(b";")[0] or b"0", 16)
        if size == 0:
            body += reader.until(b"\r\n")
            return body
        body += reader.exactly(size + 2)


def _uses_te(headers: Headers) -> bool:
    return any(k == "transfer-encoding" and v.lower() == "chunked" for k, v in headers)


class DesyncPair:
    """A CL.TE front/back pair on loopback (see the module docstring)."""

    def __init__(self, *, front_uses_te: bool = False,
                 known_paths: tuple[str, ...] = ("/", "/cart"), echo: bool = True) -> None:
        self.front_uses_te = front_uses_te
        self.echo = echo        # the 404 page names the address
        self.known_paths = set(known_paths)
        self.back_paths: list[str] = []
        self._lock = threading.Lock()
        back = _listen()
        self._back_sock = back
        self._back_port = back.getsockname()[1]
        self._back_thread = threading.Thread(target=self._back_accept, daemon=True)
        self._stop = threading.Event()
        self._back_thread.start()
        self._upstream = socket.create_connection(("127.0.0.1", self._back_port), timeout=5)
        self._up_reader = _Reader(self._upstream)
        pair = self

        class _Front(_Server):
            def serve(self, conn: Sock) -> None:
                pair._front(conn)
        self.front = _Front()

    @property
    def base(self) -> str:
        return self.front.base

    # back end: Transfer-Encoding wins over Content-Length
    def _back_accept(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._back_sock.accept()
            except (socket.timeout, OSError):
                continue
            threading.Thread(target=self._back_serve, args=(conn,), daemon=True).start()

    def _back_serve(self, conn: Sock) -> None:
        reader = _Reader(conn)
        try:
            while True:
                method, path, headers = _head(reader.until(b"\r\n\r\n"))
                if _uses_te(headers):
                    _chunked(reader)
                else:
                    n = next((int(v) for k, v in headers if k == "content-length"), 0)
                    reader.exactly(n)
                self.back_paths.append(path)
                status = 200 if path.split("?")[0] in self.known_paths else 404
                body = (b"shop page" if status == 200 else f"Cannot GET {path if self.echo else 'it'}".encode())
                conn.sendall(_response(status, body))
        except (EOFError, OSError):
            pass
        finally:
            conn.close()

    # front end: Content-Length framing (or TE when front_uses_te)
    def _front(self, conn: Sock) -> None:
        reader = _Reader(conn)
        raw_head = reader.until(b"\r\n\r\n")
        _method, _path, headers = _head(raw_head)
        if self.front_uses_te and _uses_te(headers):
            body = _chunked(reader)
        else:
            n = next((int(v) for k, v in headers if k == "content-length"), 0)
            body = reader.exactly(n)
        with self._lock:
            self._upstream.sendall(raw_head + body)
            head = self._up_reader.until(b"\r\n\r\n")
            _, _, rh = _head(b"X " + head)
            n = next((int(v) for k, v in rh if k == "content-length"), 0)
            resp = head + self._up_reader.exactly(n)
        conn.sendall(resp)

    def close(self) -> None:
        self._stop.set()
        self.front.close()
        try:
            self._upstream.close()
        except OSError:
            pass
        self._back_sock.close()


class H2Server(_Server):
    """Cleartext HTTP/2 server (prior knowledge) on h2. A connection that does not
    open with the h2 preface is served as HTTP/1.1 (keep-alive), so a run's
    ordinary httpx reads reach the same state. `respond(method, path, body)`
    gives (status, body bytes) for both; the default answers "ok <n>"."""

    _PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

    def __init__(self, respond: Respond | None = None) -> None:
        self.requests: list[dict[str, Any]] = []
        self.h1_requests: list[tuple[str, str]] = []
        self.ended_per_read: list[int] = []
        self.respond = respond or (lambda method, path, body: (200, f"ok {len(self.requests)}".encode()))
        self._state_lock = threading.Lock()
        super().__init__()

    def _answer(self, method: str, path: str, body: bytes) -> tuple[int, bytes]:
        with self._state_lock:
            return self.respond(method, path, body)

    def serve(self, conn: Sock) -> None:
        reader = _Reader(conn)
        while len(reader.buf) < len(self._PREFACE):
            try:
                reader._fill()
            except EOFError:
                return
            if not self._PREFACE.startswith(reader.buf[:len(self._PREFACE)]):
                self._serve_h1(reader)
                return
        self._serve_h2(conn, reader.buf)

    def _serve_h1(self, reader: _Reader) -> None:
        try:
            while True:
                method, path, headers = _head(reader.until(b"\r\n\r\n"))
                n = next((int(v) for k, v in headers if k == "content-length"), 0)
                body = reader.exactly(n)
                self.h1_requests.append((method, path))
                status, payload = self._answer(method, path, body)
                reader.sock.sendall(_response(status, payload))
        except (EOFError, OSError):
            pass

    def _serve_h2(self, conn: Sock, first: bytes) -> None:
        import h2.config
        import h2.connection
        import h2.events
        h2c = h2.connection.H2Connection(h2.config.H2Configuration(client_side=False,
                                                                   header_encoding="utf-8"))
        h2c.initiate_connection()
        conn.sendall(h2c.data_to_send())
        heads: dict[int, dict[str, str]] = {}
        bodies: dict[int, bytes] = {}
        data = first
        while True:
            try:
                events = h2c.receive_data(data)
            except Exception:  # boundary: a broken h2 peer; drop the connection
                break
            ended = 0
            for ev in events:
                if isinstance(ev, h2.events.RequestReceived):
                    heads[ev.stream_id] = {
                        (k.decode() if isinstance(k, bytes) else str(k)):
                        (v.decode() if isinstance(v, bytes) else str(v))
                        for k, v in ev.headers or ()}
                    bodies[ev.stream_id] = b""
                elif isinstance(ev, h2.events.DataReceived):
                    bodies[ev.stream_id] += ev.data
                    h2c.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                elif isinstance(ev, h2.events.StreamEnded):
                    ended += 1
                    sid = ev.stream_id
                    head = heads.get(sid, {})
                    self.requests.append({"stream": sid, **head, "body": bodies.get(sid, b"")})
                    status, payload = self._answer(head.get(":method", ""), head.get(":path", ""),
                                                   bodies.get(sid, b""))
                    h2c.send_headers(sid, [(":status", str(status)),
                                           ("content-length", str(len(payload)))])
                    h2c.send_data(sid, payload, end_stream=True)
            if ended:
                self.ended_per_read.append(ended)
            out = h2c.data_to_send()
            if out:
                conn.sendall(out)
            try:
                data = conn.recv(65536)
            except socket.timeout:
                break
            if not data:
                break
