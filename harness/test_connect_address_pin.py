"""Connect-time address pinning (the per-run pin).

Pinning each request hop to a fresh resolution by rewriting the URL is not enough:
the next request or redirect hop resolves again, so a rebinding name could still
move later traffic. The pin is at the socket instead: every client a run builds
connects through `AddressPins`, which resolves a name ONCE per run and refuses
special-purpose addresses. These are the unit-level properties; the real-socket
and real-TLS caller tests are in test_destination_policy_callers.py.
"""
from __future__ import annotations

import asyncio
import unittest

from harness import run_context, run_context_destination
from harness.run_context import AddressPins, DestinationBlocked, RunContext


class _Resolver:
    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = 0

    def __call__(self, host):
        self.calls += 1
        if isinstance(self.answers[0], Exception):
            raise self.answers[0]
        return self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]


class AddressPinTests(unittest.TestCase):
    def test_first_answer_holds_for_the_run(self):
        resolver = _Resolver("10.0.0.5", "10.0.0.9")
        pins = AddressPins(resolver)

        async def go():
            return [await pins.address_for("App.Test") for _ in range(3)]

        self.assertEqual(asyncio.run(go()), ["10.0.0.5"] * 3)
        self.assertEqual(resolver.calls, 1)
        self.assertEqual(pins.pinned(), {"app.test": "10.0.0.5"})

    def test_ip_literal_is_not_resolved(self):
        resolver = _Resolver("10.0.0.5")
        pins = AddressPins(resolver)
        self.assertEqual(asyncio.run(pins.address_for("127.0.0.1")), "127.0.0.1")
        self.assertEqual(resolver.calls, 0)

    def test_resolver_failure_raises_and_pins_nothing(self):
        pins = AddressPins(_Resolver(OSError("no such name")))
        with self.assertRaises(OSError):
            asyncio.run(pins.address_for("nx.test"))
        self.assertEqual(pins.pinned(), {})

    def test_special_purpose_addresses_are_refused_through_a_name(self):
        for ip in ("169.254.169.254", "fe80::1", "224.0.0.1", "0.0.0.0", "::",
                   "::ffff:169.254.169.254", "240.0.0.1"):
            with self.subTest(ip=ip):
                with self.assertRaises(DestinationBlocked):
                    asyncio.run(AddressPins(_Resolver(ip)).address_for("meta.test"))
        for ip in ("127.0.0.1", "10.0.0.5", "192.168.1.20", "8.8.8.8", "::1"):
            with self.subTest(ip=ip):
                self.assertEqual(asyncio.run(AddressPins(_Resolver(ip)).address_for("lab.test")), ip)


class RunClientPinTests(unittest.TestCase):
    def _backend(self, client):
        return client._transport._pool._network_backend

    def test_run_clients_connect_through_the_pin_by_default(self):
        ctx = RunContext.create(allowed_hosts=["app.test"])
        session = ctx.sessions.register("s", "s", allowed_origins=["https://app.test"])
        default = ctx.default_client(destination="https://app.test/a")
        scoped = session.client(ctx.timeout, trust_policy=ctx.tls_policy,
                                destination="https://app.test/a", address_pins=ctx.address_pins)
        self.assertIsInstance(self._backend(default), run_context._PinnedBackend)
        self.assertIsInstance(self._backend(scoped), run_context._PinnedBackend)
        asyncio.run(ctx.aclose())

    def test_explicit_opt_out_connects_by_name(self):
        ctx = RunContext.create(allowed_hosts=["app.test"],
                                config={"security": {"pin_connect_address": False}})
        self.assertIsNone(ctx.address_pins)
        client = ctx.default_client(destination="https://app.test/a")
        self.assertNotIsInstance(self._backend(client), run_context._PinnedBackend)
        asyncio.run(ctx.aclose())

    def test_run_clients_with_the_pin_off_still_connect_cancel_safe(self):
        ctx = RunContext.create(allowed_hosts=["app.test"],
                                config={"security": {"pin_connect_address": False}})
        backend = ctx.default_client(destination="https://app.test/a")._transport._pool._network_backend
        self.assertIsInstance(backend, run_context_destination._CancelSafeBackend)
        asyncio.run(ctx.aclose())

    def test_resolver_failure_is_an_honest_error_not_a_send(self):
        ctx = RunContext.create(allowed_hosts=["nx.test"], max_requests=5)
        ctx.address_pins.resolver = _Resolver(OSError("no such name"))

        async def go():
            try:
                return await ctx.target_transport().send("GET", "http://nx.test:9/a", capability="t")
            finally:
                await ctx.aclose()

        out = asyncio.run(go())
        self.assertEqual(out.outcome, "error")
        self.assertIn("no such name", out.error)

    def test_special_purpose_answer_is_blocked_not_sent(self):
        ctx = RunContext.create(allowed_hosts=["meta.test"], max_requests=5)
        ctx.address_pins.resolver = _Resolver("169.254.169.254")

        async def go():
            try:
                return await ctx.target_transport().send("GET", "http://meta.test/latest", capability="t")
            finally:
                await ctx.aclose()

        out = asyncio.run(go())
        self.assertEqual(out.outcome, "blocked")
        self.assertFalse(out.executed)
        self.assertIn("special-purpose", out.error)


class _Stream:
    def __init__(self):
        self.closed = False

    async def aclose(self):
        self.closed = True


class _SwallowingConnect:
    """anyio's connect_tcp at its race: a cancel that lands while its task group
    cancels its own scope is taken for the scope's and swallowed, and a connected
    stream is returned (the lost cancel behind test_idle_review's CI failures)."""

    def __init__(self):
        self.entered, self.stream = asyncio.Event(), _Stream()

    async def connect_tcp(self, host, port, **options):
        self.entered.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            pass   # swallowed as anyio does it: the request stays counted (harness/cancel_guard.py)
        return self.stream


class CancelSafeConnectTests(unittest.IsolatedAsyncioTestCase):
    async def _cancel_during(self, connect_tcp, inner):
        caller = asyncio.ensure_future(connect_tcp("127.0.0.1", 80))
        await inner.entered.wait()
        caller.cancel()
        try:
            return await caller
        finally:
            for _ in range(5):
                await asyncio.sleep(0)

    async def test_control_the_bare_connect_loses_the_cancel(self):
        inner = _SwallowingConnect()
        self.assertIs(await self._cancel_during(inner.connect_tcp, inner), inner.stream,
                      "the stand-in no longer swallows the cancel -- the tests below are vacuous")

    async def test_a_swallowed_cancel_still_reaches_the_caller_and_the_stream_is_closed(self):
        for backend in (run_context_destination._CancelSafeBackend(),
                        run_context._PinnedBackend(AddressPins(_Resolver("127.0.0.1")))):
            with self.subTest(backend=type(backend).__name__):
                inner = backend._inner = _SwallowingConnect()
                with self.assertRaises(asyncio.CancelledError):
                    await self._cancel_during(backend.connect_tcp, inner)
                self.assertTrue(inner.stream.closed, "the stream nobody took is closed")

    async def test_an_uncancelled_connect_returns_its_stream_and_errors_propagate(self):
        backend = run_context_destination._CancelSafeBackend()

        class Inner:
            async def connect_tcp(self, host, port, **options):
                if port == 1:
                    raise OSError("refused")
                return (host, port, options["timeout"])

        backend._inner = Inner()
        self.assertEqual(await backend.connect_tcp("h", 80, timeout=3.0), ("h", 80, 3.0))
        with self.assertRaisesRegex(OSError, "refused"):
            await backend.connect_tcp("h", 1)


if __name__ == "__main__":
    unittest.main()
