"""A loopback HTTP application built from one handler function, for leg tests."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class LoopbackApp:
    """`handler(method, path, headers, body) -> (status, headers, body)`; every request
    is recorded in `sent` as (method, path, body). `path` keeps its query and raw
    encoding, and `headers` are lower-cased."""

    def __init__(self, handler):
        sent = self.sent = []
        self.headers_sent = headers_sent = []

        class Handler(BaseHTTPRequestHandler):
            def _serve(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
                headers = {k.lower(): v for k, v in self.headers.items()}
                sent.append((self.command, self.path, body))
                headers_sent.append(headers)
                status, out_headers, text = handler(self.command, self.path, headers, body)
                raw = text.encode()
                self.send_response(status)
                for name, value in {"Content-Type": "text/html", **out_headers}.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_HEAD = _serve

            def log_message(self, *args):
                pass
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
