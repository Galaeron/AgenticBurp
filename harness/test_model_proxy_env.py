"""Prompts for a model server on this machine never go through an environment proxy.

Real sockets: an owned loopback model server and an owned loopback "proxy", each recording
what reaches it, with HTTP_PROXY, HTTPS_PROXY and ALL_PROXY aimed at the proxy. Every
client of the model plane is driven through its public method: chat, the context-window
probes, the model list and the health check of OllamaClient on both wire protocols, and
the two remote providers pointed at a local base_url.

Control: the same calls to a server that is not on this machine are carried by the proxy.
The guard class fails when a model client is built without model_client_options.
"""
from __future__ import annotations

import ast
import asyncio
import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from harness import transport_inventory
from harness.anthropic_provider import AnthropicProvider
from harness.ollama_client import OllamaClient, model_client_options
from harness.openai_provider import OpenAiProvider

_MARK = "CAPTURED-CLIENT-CONTENT"
_REPLY = {"message": {"content": "{}"}, "done": True, "models": [], "data": [],
          "choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}],
          "content": [{"type": "text", "text": "{}"}]}


class _Recorder:
    """Owned loopback HTTP server: (request target, held the marked prompt) per request."""

    def __init__(self):
        self.seen: list[tuple[str, bool]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _answer(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                outer.seen.append((self.path, _MARK.encode() in body))
                data = json.dumps(_REPLY).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = _answer

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.port = self._server.server_address[1]
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def close(self):
        self._server.shutdown()
        self._server.server_close()


async def _use_every_client(origin: str) -> None:
    for api in ("ollama", "openai"):
        client = OllamaClient(origin, api=api, transient_retries=0,
                              access={"own_hosts": ["model.example"]})
        await client.chat_json("qwen3:8b", "Reply with JSON.", _MARK)
        await client.list_models()
        await client.health_check()
        await client._probe_context_windows()
    await client._probe_show_window("qwen3:8b")
    for provider in (OpenAiProvider(api_key="k", base_url=origin),
                     AnthropicProvider(api_key="k", base_url=origin)):
        await provider.chat_json("m", "Reply with JSON.", _MARK)


_PATHS = {"/api/chat", "/api/tags", "/api/ps", "/api/show", "/v1/chat/completions", "/v1/models",
          "/props", "/chat/completions", "/messages"}


class ModelProxyEnvTests(unittest.TestCase):
    def setUp(self):
        self.model, self.proxy = _Recorder(), _Recorder()
        self.addCleanup(self.model.close)
        self.addCleanup(self.proxy.close)
        url = f"http://127.0.0.1:{self.proxy.port}"
        env = patch.dict(os.environ, {name: url for name in (
            "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")}
            | {"NO_PROXY": "", "no_proxy": ""})
        env.start()
        self.addCleanup(env.stop)

    def test_every_client_of_a_local_server_connects_to_it_directly(self):
        for host in ("127.0.0.1", "localhost"):
            with self.subTest(host=host):
                self.model.seen.clear()
                asyncio.run(_use_every_client(f"http://{host}:{self.model.port}"))
                self.assertEqual(self.proxy.seen, [])
                self.assertEqual({path for path, _ in self.model.seen}, _PATHS)
                self.assertTrue(any(marked for _, marked in self.model.seen))

    def test_control_a_remote_server_is_still_reached_through_the_proxy(self):
        asyncio.run(_use_every_client("http://model.example:11434"))
        self.assertEqual(self.model.seen, [])
        self.assertEqual({path.removeprefix("http://model.example:11434") for path, _ in self.proxy.seen},
                         _PATHS)
        self.assertTrue(any(marked for _, marked in self.proxy.seen))

    def test_what_counts_as_this_machine(self):
        for url in ("http://localhost:11434", "http://LOCALHOST", "http://127.0.0.1:1", "http://127.9.8.7",
                    "http://[::1]:11434", "http://0.0.0.0:11434", "http://[::]:11434"):
            self.assertIs(model_client_options(url)["trust_env"], False, url)
        for url in ("http://192.168.1.5:11434", "https://api.openai.com/v1", "http://localhost.example.com",
                    "http://host.docker.internal:11434"):
            self.assertEqual(model_client_options(url), {}, url)


def _clients_without_the_helper(source: str) -> list[int]:
    """Lines of the raw httpx clients in `source` not built with **model_client_options(...)."""
    lines = {line for _, line in transport_inventory.raw_client_sites_in_source(source)}
    helped = {node.lineno for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Call)
              and any(k.arg is None and isinstance(k.value, ast.Call)
                      and getattr(k.value.func, "id", "") == "model_client_options"
                      for k in node.keywords)}
    return sorted(lines - helped)


class ModelClientGuardTests(unittest.TestCase):
    """test_transport_inventory fails on any raw client missing from RAW_CLIENT_ALLOWLIST, so
    a new model client must be listed there as RAW_LLM, which brings its module here."""

    def modules(self) -> set[str]:
        return ({site.module for site in transport_inventory.RAW_CLIENT_ALLOWLIST
                 if site.category == transport_inventory.RAW_LLM}
                | {site.module for site in transport_inventory.TRANSPORT_SITES
                   if site.scope == transport_inventory.SCOPE_LLM})

    def test_every_model_client_is_built_with_the_helper(self):
        root = Path(transport_inventory.harness_dir())
        self.assertLessEqual({"ollama_client.py", "openai_provider.py", "anthropic_provider.py"},
                             self.modules())
        for module in sorted(self.modules()):
            with self.subTest(module=module):
                self.assertEqual(_clients_without_the_helper((root / module).read_text(encoding="utf-8")), [])

    def test_control_a_client_without_it_is_caught(self):
        source = (Path(transport_inventory.harness_dir()) / "openai_provider.py").read_text(encoding="utf-8")
        added = source + "\n\ndef sneaky(url):\n    return httpx.AsyncClient(timeout=1)\n"
        self.assertEqual(_clients_without_the_helper(added), [len(added.splitlines())])


if __name__ == "__main__":
    unittest.main()
