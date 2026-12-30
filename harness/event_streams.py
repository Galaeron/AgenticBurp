"""An answer that is a stream of events (text/event-stream), read for a while (validators.messages.event_streams, P25).

Such an answer has no end: a plain send waits until its time is over and has nothing then. Here the send reads the events that
come within `connection_seconds`, at most `max_stream_bytes`, closes the connection, and gives them back as the body of a plain
answer. Every other answer is read as before. An event that was cut off by the end is left out, as a browser would leave it.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any

import httpx

from harness import message_settings
from harness.answer_limits import CUT, AnswerTooSlow

_END = re.compile(rb"\r\n\r\n|\n\n|\r\r")


def is_stream(headers: Any) -> bool:
    return str(headers.get("content-type") or "").partition(";")[0].strip().lower() == "text/event-stream"


def whole_events(raw: bytes) -> bytes:
    """`raw` up to the end of its last whole event."""
    ends = [m.end() for m in _END.finditer(raw)]
    return raw[:ends[-1]] if ends else b""


async def request(client: httpx.AsyncClient, method: str, url: str, *, headers: Any = None, content: Any = None) -> httpx.Response:
    """client.request, but an event stream is read for a while and not to its end."""
    settings = message_settings.current()
    async with client.stream(method, url, headers=headers, content=content) as answer:
        if not is_stream(answer.headers):
            await answer.aread()
            return answer
        read = bytearray()
        ended = False

        async def events() -> None:
            nonlocal ended
            async for piece in answer.aiter_bytes():
                read.extend(piece)
                if len(read) >= settings.max_stream_bytes:
                    return
            ended = True
        try:
            await asyncio.wait_for(events(), settings.connection_seconds)
        except (asyncio.TimeoutError, httpx.ReadTimeout, AnswerTooSlow):
            pass
        except httpx.RemoteProtocolError:       # the server broke off: what came is what there is
            if not read:
                raise
        raw = bytes(read[:settings.max_stream_bytes])
        kept = {k: v for k, v in answer.headers.multi_items() if k.lower() not in ("content-encoding", "content-length", "transfer-encoding")}
        return httpx.Response(answer.status_code, headers=kept, content=raw if ended else whole_events(raw),
                              request=answer.request, extensions={"stream_ended": ended, CUT: "" if ended else
                                                                     f"the stream had not ended after {len(raw)} bytes"})


__all__ = ["is_stream", "request", "whole_events"]
