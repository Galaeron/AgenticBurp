"""Does a call to our listener follow what was injected, or is any address in the value called?

A page that fetches every address it finds in a text (a link preview, a scanner of posts)
calls the address in a payload without running anything. So a call is only the start: the
payload that called and a control with the same kind of address and no syntax to run go out
as often, in a secret random order (random_order.py), each with an address of its own.
Confirming needs every address of the attack called and none of the control. Pages differ in
which addresses they take (only at the end of a line, none after a comma), so there are two
kinds of control, both sent: one with the words of the payload and no signs, one with its very
signs and no program or keyword.

Each address counts for its own request, however late its call comes. So all of them are
sent first and waited for once: `timeout` for the attack, then `timeout` for a control's call
that is still on its way. This runs only for something about to be confirmed.
"""
from __future__ import annotations

import secrets
import time
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from .random_order import READ_REPEATS, random_order

__all__ = ["ANY_ADDRESS", "WRITE_CALL_REPEATS", "CallProof", "NOT_EVERY_TIME", "PROVEN", "UNSENT", "closing_calls",
           "repeats_for", "wait_for_any"]

WRITE_CALL_REPEATS = 3      # a side; a write counts against its ceiling
PROVEN = "proven"
ANY_ADDRESS = "any_address"         # a control's address was called: nothing was run
NOT_EVERY_TIME = "not_every_time"   # one address of the attack was not
UNSENT = "unsent"                   # a request was refused or not answered

_LISTED = {ANY_ADDRESS: "the server also called the same address where nothing could run: it fetches addresses it "
                        "finds in a text",
           NOT_EVERY_TIME: "a repeat of the same payload was not called",
           UNSENT: "the closing repeats could not all be sent"}


def repeats_for(method: str) -> int:
    """How often each side goes out: a page that calls half of what it sees passes three a side
    once in 64 times, eight a side once in 65,536."""
    return READ_REPEATS if method.upper() in ("GET", "HEAD") else WRITE_CALL_REPEATS


@dataclass
class CallProof:
    verdict: str
    attacks: list[Any] = field(default_factory=list)
    controls: list[Any] = field(default_factory=list)

    @property
    def why(self) -> str:
        return _LISTED.get(self.verdict, "")


async def wait_for_any(collab: Any, tokens: list[str], timeout: float) -> str | None:
    """The first of `tokens` the listener saw a callback for, after ONE wait of at
    most `timeout` seconds. A listener without `wait_for_any` is polled token by
    token against a shared deadline, each token getting an equal slice of what is
    left, so the total stays within `timeout`."""
    wait_any = getattr(collab, "wait_for_any", None)
    if wait_any is not None:
        return await wait_any(tokens, timeout=timeout)
    deadline = time.monotonic() + timeout
    for index, token in enumerate(tokens):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        if await collab.wait_for_hit(token, timeout=remaining / (len(tokens) - index)):
            return token
    return None


async def _all_called(collab: Any, tokens: Iterable[str], timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    for token in tokens:
        # A call that is already there counts, however long the ones before it took.
        if await wait_for_any(collab, [token], max(deadline - time.monotonic(), 0.05)) is None:
            return False
    return True


async def closing_calls(collab: Any, send: Callable[[str], Awaitable[Any]], attack: Callable[[str], str],
                        *controls: Callable[[str], str], timeout: float, repeats: int) -> CallProof:
    """`attack` and each of `controls` (which take turns nobody knows) put an address into a value; `send` sends that value and gives its
    answer, None when it was refused or not answered."""
    tokens: dict[bool, list[str]] = {True: [], False: []}
    proof = CallProof(UNSENT)
    turns = [controls[n % len(controls)] for n in range(repeats)]
    secrets.SystemRandom().shuffle(turns)
    for attacking in random_order(repeats):
        token = collab.token()
        answer = await send((attack if attacking else turns.pop())(collab.url(token)))
        if answer is None:
            return proof
        tokens[attacking].append(token)
        (proof.attacks if attacking else proof.controls).append(answer)
    if await wait_for_any(collab, tokens[False], 0.05) is not None:
        proof.verdict = ANY_ADDRESS
    elif not await _all_called(collab, tokens[True], timeout):
        proof.verdict = NOT_EVERY_TIME
    else:
        late = await wait_for_any(collab, tokens[False], timeout)
        proof.verdict = PROVEN if late is None else ANY_ADDRESS
    return proof
