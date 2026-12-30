"""A server whose event streams do not end, on 127.0.0.1, for the tests of event_streams.

/orders/1/events     the owner's stream; `open_to` says which logins may read it too
/short               three events, then the end
/halves              a whole event, then half of one
/flood               events without a pause
/page                a plain page
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class StreamServer:
    def __init__(self, open_to: tuple[str, ...] = ("Bearer owner",)) -> None:
        self.sent: list[tuple[str, str]] = []
        self.closed = threading.Event()         # a client went away from an endless stream
        self.done = threading.Event()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                login = self.headers.get("Authorization") or ""
                outer.sent.append((self.path, login))
                if self.path.startswith("/orders/1/") and login not in open_to:
                    return self._page(403 if login else 401, "forbidden")
                if self.path == "/page" or not self.path.startswith(("/orders/1/", "/short", "/halves", "/flood")):
                    return self._page(200 if self.path == "/page" else 404, "a page")
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                try:
                    self._stream()
                except OSError:
                    outer.closed.set()
                self.close_connection = True

            def _stream(self) -> None:
                if self.path == "/short":
                    for n in range(3):
                        self._piece(f"data: {n}\n\n")
                    self.wfile.write(b"0\r\n\r\n")
                    return
                self._piece('event: order\ndata: {"id": 1, "total": 10, "owner": "owner"}\n\n')
                if self.path == "/halves":
                    self._piece("data: cut o")
                while not outer.done.wait(0 if self.path == "/flood" else 0.05):
                    self._piece("data: again\n\n" if self.path == "/flood" else ":" if self.path == "/halves" else ": still here\n\n")

            def _piece(self, text: str) -> None:
                raw = text.encode()
                self.wfile.write(b"%x\r\n%s\r\n" % (len(raw), raw))
                self.wfile.flush()

            def _page(self, status: int, text: str) -> None:
                self.send_response(status)
                self.send_header("Content-Length", str(len(text)))
                self.end_headers()
                self.wfile.write(text.encode())

            def log_message(self, *args: object) -> None:
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.base = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> StreamServer:
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.done.set()
        self._server.shutdown()
        self._server.server_close()
