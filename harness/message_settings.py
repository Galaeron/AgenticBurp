"""Which messages that are no plain request the checks may read and change (validators.messages, P25). All off by default.

The Orchestrator sets them from its config, as it sets the engagement terms; `bound` gives a test, or a run beside others,
settings of its own.
"""
from __future__ import annotations

import contextlib
import contextvars
from collections.abc import Iterator
from dataclasses import dataclass


@dataclass(frozen=True)
class MessageSettings:
    soap: bool = False              # the values of a SOAP body are inputs
    event_streams: bool = False     # a stream of events is read for a while instead of to its end
    grpc_web: bool = False          # the texts of a gRPC-web message (text form) are inputs, and its answers are read
    websocket: bool = False         # a captured message is sent again on a connection of our own
    read_messages: frozenset[str] = frozenset()     # message names the operator says only read
    max_messages: int = 2000        # a run
    connection_seconds: float = 3.0
    max_stream_bytes: int = 262_144


_DEFAULT = [MessageSettings()]
_CURRENT: contextvars.ContextVar[MessageSettings | None] = contextvars.ContextVar("message_settings", default=None)


def set_default(settings: MessageSettings) -> None:
    _DEFAULT[0] = settings


def current() -> MessageSettings:
    return _CURRENT.get() or _DEFAULT[0]


@contextlib.contextmanager
def bound(settings: MessageSettings) -> Iterator[None]:
    token = _CURRENT.set(settings)
    try:
        yield
    finally:
        _CURRENT.reset(token)


__all__ = ["MessageSettings", "bound", "current", "set_default"]
