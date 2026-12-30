"""A stand-in for a tool's container: a function that talks through the real egress proxy
(outside-tool mode) with the settings the launcher would give the real one. No Docker."""
from __future__ import annotations

import asyncio
import contextlib
import http.client
from collections.abc import Callable, Iterator
from typing import Any
from unittest import mock

from harness import egress_proxy, tool_runner, tool_runner_sandbox
from harness.outside_tools import launch

PINNED = "sha256:" + "a" * 64


def ask(proxy_port: int, target: str, method: str = "GET", headers: dict[str, str] | None = None,
        body: str | None = None) -> int:
    """One request through the egress proxy; the status."""
    conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=20)
    try:
        conn.request(method, target, body=body, headers=headers or {})
        answer = conn.getresponse()
        answer.read()
        return answer.status
    finally:
        conn.close()


@contextlib.contextmanager
def container(tool: Callable[[list[str], int], str] | None, *,
              launched: list[Any] | None = None) -> Iterator[None]:
    """`tool(args, proxy_port) -> report text` runs in a thread in the container's place."""
    async def fake(entry: Any, image: str, way: Any, url: str, run: Any, *, seconds: int, tunnel: bool,
                   receipt: dict[str, Any]) -> tuple[int, str, str]:
        assert tool is not None
        args = entry.arguments(url, seconds)
        if launched is not None:
            launched.append((entry.name, image, args))
        policy = egress_proxy.ToolPolicy(chain=("127.0.0.1", way.port) if tunnel else None)
        allowed = [(way.host, way.target_port)] if tunnel else [("127.0.0.1", way.port)]
        log = egress_proxy.DecisionLog(None)
        proxy = await egress_proxy.EgressProxy(
            egress_proxy.Allowlist.from_destinations(allowed, resolver=policy.resolver()), log,
            bind_host="127.0.0.1", port=0, tool=policy).start()
        try:
            text = await asyncio.to_thread(tool, args, proxy.port)
        finally:
            await proxy.close()
        receipt["egress_proxy"] = {"foreign": tool_runner_sandbox.foreign_addresses(log.lines)}
        return 0, text, ""
    with mock.patch.object(launch, "_launch", fake), \
            mock.patch.object(launch, "pinned_image", lambda entry, image: (PINNED, "pinned")), \
            mock.patch.object(tool_runner, "_HOST_ALIAS", "127.0.0.1"):
        yield
