"""Proof that an answer follows what is sent, and not chance or the order of the requests.

Two repeats in a fixed order prove little: a page that answers one of two ways by chance, or
two servers that take turns, give the wanted pattern now and then, and a check asks many
inputs. Here both sides go out as often, in a secret random order, and every answer must be
its own side's. A page that does not read the input passes at most once in
C(2 * repeats, repeats) tries: 12,870 for the READ_REPEATS of a read. It costs requests only
where something is about to be confirmed.
"""
from __future__ import annotations

import secrets
from collections.abc import Awaitable, Callable

__all__ = ["READ_REPEATS", "follows", "random_order", "shuffled"]

READ_REPEATS = 8

# One request: whether its answer is its own side's; None when it was not answered.
Side = Callable[[], Awaitable[bool | None]]


def random_order(repeats: int) -> list[bool]:
    """`repeats` times True and False, in secret random order."""
    order = [True, False] * repeats
    secrets.SystemRandom().shuffle(order)
    return order


def shuffled(count: int) -> list[int]:
    """0 .. count - 1 in secret random order: several controls share a proof's turns evenly."""
    order = list(range(count))
    secrets.SystemRandom().shuffle(order)
    return order


async def follows(attack: Side, control: Side, repeats: int = READ_REPEATS) -> bool | None:
    """True when every answer is its side's; else the first that is not (False) or is missing (None)."""
    for attacking in random_order(repeats):
        fits = await (attack() if attacking else control())
        if fits is not True:
            return fits
    return True
