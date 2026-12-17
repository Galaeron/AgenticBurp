"""A fake target transport (refactor item 9): a responder that answers every HTTP
send the code under test makes, records each one, and never touches the network.

    target = FakeTarget(lambda request: (200, "ok")).install(self)
    run = target.run(self, ["t.test"])            # a real RunContext over t.test
    ...
    self.assertEqual(target.paths(), ["/login", "/admin"])

install() replaces httpx's own connection layer (AsyncHTTPTransport) for the test's
lifetime, so every client sees the responder -- a run's clients (pinned, cookieless),
a leg's GatedAsyncClient, a plain httpx.AsyncClient -- with the client's own
behaviour (headers, cookies, redirects, timeouts) unchanged above it. A client the
test built with its own transport (httpx.MockTransport, ASGI) is not affected.

The responder takes an httpx.Request and returns an httpx.Response, or a shorthand:
an int (status, empty body), a str/bytes (200 with that body), a dict/list (200 JSON),
or a (status, body) / (status, body, headers) tuple. It may be async. It may raise
(an httpx.ConnectError, say) to simulate a transport fault; the send is still
recorded. With no responder every send gets 404.

This replaces the per-module `patch("httpx.AsyncClient.request", new=_responder(...))`
stubs, which bypassed the client (no cookies, no redirects, no request object the
run's evidence capture sees).
"""
from __future__ import annotations

import inspect
import json
from typing import Callable, Iterable
from unittest import mock

import httpx

from harness.testing_fixtures import fake_run

Responder = Callable[[httpx.Request], object]


def as_response(request: httpx.Request, reply) -> httpx.Response:
    """The httpx.Response a responder's shorthand `reply` stands for."""
    if isinstance(reply, httpx.Response):
        return reply
    headers = None
    if isinstance(reply, tuple):
        status, body, *rest = reply
        headers = rest[0] if rest else None
    elif isinstance(reply, int):
        status, body = reply, b""
    else:
        status, body = 200, reply
    if isinstance(body, (dict, list)):
        return httpx.Response(status, json=body, headers=headers, request=request)
    if isinstance(body, str):
        body = body.encode("utf-8")
    return httpx.Response(status, content=body or b"", headers=headers, request=request)


class FakeTarget:
    """A scripted target: `responder(request)` answers each send; `sends` records them."""

    def __init__(self, responder: Responder | None = None):
        self.responder = responder or (lambda request: 404)
        self.sends: list[httpx.Request] = []

    async def handle(self, request: httpx.Request) -> httpx.Response:
        await request.aread()
        self.sends.append(request)
        reply = self.responder(request)
        if inspect.isawaitable(reply):
            reply = await reply
        return as_response(request, reply)

    def install(self, test) -> "FakeTarget":
        """Answer every send through httpx's default transport until `test` ends."""
        fake = self

        async def handle_async_request(transport, request):
            return await fake.handle(request)
        patcher = mock.patch.object(httpx.AsyncHTTPTransport, "handle_async_request",
                                    handle_async_request)
        patcher.start()
        test.addCleanup(patcher.stop)
        return self

    def run(self, test, allowed_hosts: Iterable[str] = ("127.0.0.1",), **kwargs):
        """A real RunContext over `allowed_hosts` whose sends reach this target
        (installed if it is not yet); closed when `test` ends."""
        self.install(test)
        return fake_run.run_for(test, allowed_hosts, **kwargs)

    def bind(self, test, validator, allowed_hosts: Iterable[str] | None = None, **kwargs):
        """fake_run.bind_run() over this target: `validator` sends through a fresh run."""
        self.install(test)
        return fake_run.bind_run(test, validator, allowed_hosts, **kwargs)

    # --- what was sent -------------------------------------------------------
    def paths(self) -> list[str]:
        return [r.url.path for r in self.sends]

    def methods_and_paths(self) -> list[tuple[str, str]]:
        return [(r.method, r.url.path) for r in self.sends]

    def hosts(self) -> set[str]:
        return {r.url.host for r in self.sends}

    def bodies(self) -> list[str]:
        return [r.content.decode("utf-8", "replace") for r in self.sends]

    def json_bodies(self) -> list:
        return [json.loads(r.content) if r.content else None for r in self.sends]
