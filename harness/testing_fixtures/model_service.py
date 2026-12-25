"""A loopback stand-in for a hosted, OpenAI-compatible model service.

`ModelService` is an owned HTTP server on 127.0.0.1 that records every request and answers
a chat completion, a model list, or whatever `script` returns. `standing_in(test)` replaces
DNS and TLS at the client boundary: any request httpx is about to send, to whatever host, is
recorded under the origin it was meant for and carried to the loopback server instead, so a
test can use the service's real address and nothing leaves the machine.
"""
from __future__ import annotations

import json
import threading
import time
import unittest
from collections.abc import Callable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from unittest.mock import patch

import httpx


@dataclass
class Seen:
    """One request as the client sent it."""
    origin: str
    method: str
    path: str
    headers: dict[str, str]
    body: dict[str, Any] = field(default_factory=dict)

    @property
    def text(self) -> str:
        return json.dumps(self.body, ensure_ascii=False)


Script = Callable[[Seen], Any]


def completion(content: str = "{}", *, prompt_tokens: int = 10, completion_tokens: int = 5,
               cost: float | None = None, message: dict[str, Any] | None = None,
               finish_reason: str = "stop", **usage: Any) -> dict[str, Any]:
    """A chat completion body; `cost` is stated in usage only when given."""
    use: dict[str, Any] = {"prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens, **usage}
    if cost is not None:
        use["cost"] = cost
    return {"model": "m", "usage": use, "choices": [
        {"finish_reason": finish_reason, "message": {"content": content, **(message or {})}}]}


class ModelService:
    """`script(seen) -> dict | (status, dict) | (status, dict, headers)`; None = the default."""

    def __init__(self, script: Script | None = None, *, delay: float = 0.0):
        self.script, self.delay = script, delay
        self.seen: list[Seen] = []
        self.in_flight = self.most_in_flight = 0
        self._lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass

            def _answer(self) -> None:
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                headers = {k.lower(): v for k, v in self.headers.items()}
                seen = Seen(headers.pop("x-test-origin", ""), self.command, self.path, headers,
                            json.loads(raw) if raw else {})
                with outer._lock:
                    outer.seen.append(seen)
                    outer.in_flight += 1
                    outer.most_in_flight = max(outer.most_in_flight, outer.in_flight)
                try:
                    if outer.delay:
                        time.sleep(outer.delay)
                    answer = outer.script(seen) if outer.script else None
                finally:
                    with outer._lock:
                        outer.in_flight -= 1
                if answer is None:
                    answer = ({"data": [{"id": "vendor/model"}], "models": [{"name": "vendor/model"}]}
                              if seen.method == "GET" else completion())
                status, body, extra = (answer if isinstance(answer, tuple) and len(answer) == 3
                                       else (*answer, {}) if isinstance(answer, tuple)
                                       else (200, answer, {}))
                data = json.dumps(body).encode()
                try:
                    self.send_response(status)
                    for name, value in extra.items():
                        self.send_header(name, value)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except OSError:   # the client gave up (a timeout test)
                    pass

            do_GET = do_POST = _answer

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.port = self._server.server_address[1]
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    @property
    def chats(self) -> list[Seen]:
        return [s for s in self.seen if s.path.endswith(("/chat/completions", "/api/chat"))]

    @property
    def origins(self) -> set[str]:
        return {s.origin for s in self.seen}


def standing_in(test: unittest.TestCase, script: Script | None = None, *, delay: float = 0.0) -> ModelService:
    """A ModelService every httpx request of `test` reaches, whatever host it names."""
    service = ModelService(script, delay=delay)
    test.addCleanup(service.close)
    send = httpx.AsyncHTTPTransport.handle_async_request

    async def carried(_transport: Any, request: httpx.Request) -> httpx.Response:
        url = request.url
        port = f":{url.port}" if url.port else ""
        headers = [(k, v) for k, v in request.headers.raw if k.lower() != b"host"]
        inner = httpx.Request(request.method, url.copy_with(scheme="http", host="127.0.0.1",
                                                            port=service.port),
                              headers=[*headers, (b"X-Test-Origin",
                                                  f"{url.scheme}://{url.host}{port}".encode())],
                              content=await request.aread(), extensions=request.extensions)
        async with httpx.AsyncHTTPTransport() as plain:
            response = await send(plain, inner)
            body = await response.aread()
        return httpx.Response(response.status_code, headers=response.headers, content=body)

    patcher = patch.object(httpx.AsyncHTTPTransport, "handle_async_request", carried)
    patcher.start()
    test.addCleanup(patcher.stop)
    return service
