"""One read of an outside service that is not the target: a key's issuer, a public index.

The caller writes the address in its code and has checked that the engagement terms name the
service. Nothing here goes through the run's target transport: the service is not in scope,
and what is sent holds no more than the caller put there. No redirect is followed, no cookie
is kept, the answer is bounded in time and size, and errors carry no address or header.
"""
from __future__ import annotations

import asyncio
from collections.abc import Mapping
from dataclasses import dataclass, field

import httpx


class LookupFailed(Exception):
    """The service gave no usable answer; the message is safe to show."""


@dataclass(frozen=True)
class Answer:
    status: int
    headers: Mapping[str, str] = field(default_factory=dict)
    text: str = field(default="", repr=False)
    raw: bytes = field(default=b"", repr=False)


async def read(url: str, *, headers: Mapping[str, str] | None = None, seconds: float = 15.0,
               max_bytes: int = 1024 * 1024) -> Answer:
    """GET `url` once."""
    try:
        async with asyncio.timeout(seconds), httpx.AsyncClient(timeout=seconds, follow_redirects=False) as client:
            async with client.stream("GET", url, headers={"User-Agent": "security-review", **(headers or {})}) as answer:
                body = b""
                async for chunk in answer.aiter_bytes():
                    body += chunk
                    if len(body) > max_bytes:
                        raise LookupFailed("the answer is over the size limit")
                return Answer(answer.status_code, {k.lower(): v for k, v in answer.headers.items()},
                              body.decode("utf-8", "replace"), body)
    except TimeoutError:
        raise LookupFailed("no answer in time") from None
    except (httpx.HTTPError, httpx.InvalidURL, UnicodeError) as exc:
        raise LookupFailed(f"not reached ({type(exc).__name__})") from None
