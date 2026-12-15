"""A fake model wire (refactor item 9): a scripted Ollama server under a real
OllamaClient, counting calls and tokens, with no network.

    model = FakeModel([{"findings": []}, "not json", {"findings": [...]}])
    client = model.client(self)                       # a real OllamaClient on the fake wire
    ... or model.attach(self, orchestrator.ollama)    # an existing client
    self.assertEqual(model.calls, 3)
    self.assertEqual(model.prompt_tokens, 30)

The client's own code runs unchanged (payload, retries, JSON parsing, metrics,
cloud refusal); only its HTTP client is pointed at the script, and its shared
rate limiter and audit log are replaced by inert ones.

Each script entry answers one /api/chat (or /v1/chat/completions) call, in order:
a dict/list (sent as the message content, JSON-encoded), a str (sent verbatim),
an httpx.Response (as is), an int (that HTTP status, empty body), an Exception (raised
by the wire: httpx.ConnectError for a transport fault) or a callable(request, body)
returning any of those. When the script runs out, `default` answers (by default an
empty findings list). Every reply carries `prompt_tokens`/`completion_tokens`.

GET /api/ps, GET /api/tags and POST /api/show answer an empty listing.
"""
from __future__ import annotations

import contextlib
import json
from typing import Iterable
from unittest import mock

import httpx

FAKE_BASE_URL = "http://fake-ollama:11434"
_REAL_ASYNC_CLIENT = httpx.AsyncClient


class _ModelHttpx:
    """httpx as harness.ollama_client sees it under a FakeModel: AsyncClient sends
    to the script, every other name is httpx's own. Other modules' httpx is untouched."""

    def __init__(self, handler):
        self._transport = httpx.MockTransport(handler)

    def AsyncClient(self, **kwargs):
        kwargs["transport"] = self._transport
        return _REAL_ASYNC_CLIENT(**kwargs)

    def __getattr__(self, name):
        return getattr(httpx, name)


class InertGate:
    """Stands in for the shared token rate limiter: admits every call at once."""

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    def record_usage(self, prompt_tokens, completion_tokens):
        pass


class FakeModel:
    """A scripted model server. `requests` holds each chat call's JSON body."""

    def __init__(self, script: Iterable = (), *, default=None, prompt_tokens: int = 10,
                 completion_tokens: int = 4):
        self.script = list(script)
        self.default = {"findings": []} if default is None else default
        self.reply_prompt_tokens = prompt_tokens
        self.reply_completion_tokens = completion_tokens
        self.requests: list[dict] = []
        self.prompt_tokens = 0
        self.completion_tokens = 0

    @property
    def calls(self) -> int:
        return len(self.requests)

    def models(self) -> list[str]:
        return [r.get("model") for r in self.requests]

    def prompts(self) -> list[str]:
        """Each call's last user message."""
        out = []
        for r in self.requests:
            users = [m.get("content", "") for m in r.get("messages", []) if m.get("role") == "user"]
            out.append(users[-1] if users else "")
        return out

    # --- the wire --------------------------------------------------------------
    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path in ("/api/ps", "/api/tags"):
            return httpx.Response(200, json={"models": []}, request=request)
        if path == "/api/show":
            return httpx.Response(200, json={"model_info": {}}, request=request)
        body = json.loads(request.content or b"{}")
        self.requests.append(body)
        entry = self.script.pop(0) if self.script else self.default
        if callable(entry) and not isinstance(entry, (httpx.Response, type)):
            entry = entry(request, body)
        if isinstance(entry, BaseException):
            raise entry
        if isinstance(entry, httpx.Response):
            return entry
        if isinstance(entry, int):
            return httpx.Response(entry, content=b"", request=request)
        content = entry if isinstance(entry, str) else json.dumps(entry)
        pt, ct = self.reply_prompt_tokens, self.reply_completion_tokens
        self.prompt_tokens += pt
        self.completion_tokens += ct
        if path.endswith("/v1/chat/completions"):
            reply = {"choices": [{"message": {"role": "assistant", "content": content},
                                  "finish_reason": "stop"}],
                     "usage": {"prompt_tokens": pt, "completion_tokens": ct}}
        else:
            reply = {"message": {"role": "assistant", "content": content}, "done": True,
                     "prompt_eval_count": pt, "eval_count": ct,
                     "prompt_eval_duration": 2_000_000, "eval_duration": 5_000_000,
                     "load_duration": 1_000_000}
        return httpx.Response(200, json=reply, request=request)

    # --- clients on the wire ---------------------------------------------------
    def wire(self, client) -> contextlib.ExitStack:
        """Point `client` (an OllamaClient) at this script. The caller closes the stack."""
        client.rate_limiter = InertGate()
        client.audit_logger = mock.Mock()
        from harness import ollama_client
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(ollama_client, "httpx", _ModelHttpx(self.handle)))
        return stack

    def attach(self, test, client):
        """wire(client) until `test` ends; returns `client`."""
        test.addCleanup(self.wire(client).close)
        return client

    def client(self, test, base_url: str = FAKE_BASE_URL, **kwargs):
        """A new OllamaClient on this script until `test` ends."""
        from harness.ollama_client import OllamaClient
        return self.attach(test, OllamaClient(base_url, **kwargs))
