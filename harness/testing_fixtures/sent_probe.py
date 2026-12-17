"""Shared helpers for the confirmation-leg tests (review 2026-10).

Aimed at the "green tests, dead pipeline" failure mode:

`CountingResponder` wraps the `httpx.AsyncClient.request` stand-in a leg test
patches in, counting every call that actually REACHES the responder. Because
`GatedAsyncClient.request()` calls the gate's `authorize()` and only then the
parent `request()` (the patched function), a call to the wrapped responder
means the send CLEARED THE GATE. A leg test asserts `responder.count >= 1`
(or the known burst minimum) so it can never pass by sending nothing; the
negative controls assert it too, and the out-of-scope guard asserts it stays
0. `.calls` carries (method, url) for a legible failure message.

`CountingResponder` is a non-data descriptor so that, patched onto the class as
`AsyncClient.request`, attribute access still binds the client as the first arg
exactly like the plain async function the tests replace -- see
`test_sent_probe.py` for the binding contract.
"""
from __future__ import annotations


class CountingResponder:
    def __init__(self, responder):
        self._responder = responder
        self.count = 0
        self.calls: list[tuple[str, str]] = []

    def __get__(self, client, owner=None):
        # Descriptor bind: `client.request` -> this, with `client` captured as the
        # first positional arg the real AsyncClient.request would receive.
        async def _bound(method, url, *args, **kwargs):
            self.count += 1
            self.calls.append((method, str(url)))
            return await self._responder(client, method, url, *args, **kwargs)
        return _bound

    def reset(self) -> None:
        self.count = 0
        self.calls = []

    def why(self) -> str:
        """Failure-message context: what reached the responder, so a count==0
        failure says whether the gate refused (nothing cleared) rather than just
        asserting a bare number."""
        if not self.calls:
            return "no request reached the responder (gate refused, or leg sent nothing)"
        return "sends that cleared the gate: " + ", ".join(f"{m} {u}" for m, u in self.calls)

