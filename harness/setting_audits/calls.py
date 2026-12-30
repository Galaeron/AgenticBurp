"""The one way a setting audit asks a provider's interface.

A provider is no web target, so the web scope does not name it: the hosts an audit may ask are
fixed by its code for the account the terms name. All else holds as for the target: the run's
cancel and captured-only mode, the terms' window, excluded hosts and phase, `active_enabled`,
the request budget and the pace. A request that is no read is refused here, whoever wrote it:
GET passes, and a POST only as one of the reads its provider offers that way.

A login goes into a header or body of the request and nowhere else: what is recorded is the
name of the question and the setting read.
"""
from __future__ import annotations

import asyncio
import json
import ssl
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from harness import global_throttle, scope_lock
from harness.setting_audits.contract import LEG, NotRead, Stopped
from harness.tool_artifacts import record_tool_exchange

MAX_ANSWER_BYTES = 8 * 1024 * 1024


@dataclass(frozen=True)
class Answer:
    status: int
    headers: Mapping[str, str] = field(default_factory=dict)
    text: str = field(default="", repr=False)

    def json(self) -> dict:
        try:
            value = json.loads(self.text or "{}")
        except (ValueError, RecursionError):
            raise NotRead("the answer is not JSON", self.status) from None
        if not isinstance(value, dict):
            raise NotRead("the answer is not an object", self.status)
        return value


def denial(ctx: Any, url: str) -> str:
    """Why the run may not ask `url` now, or "". The scope is not asked: see the module's text."""
    if ctx.cancel.cancelled:
        return "the run was cancelled"
    if not ctx.gate.config.active_enabled:
        return "validators.active_enabled is off"
    if scope_lock.is_protected_host(urlsplit(url).hostname or ""):
        return "a government or military name is never asked"
    return ctx.target_policy.denial_reason(url)


async def turn(ctx: Any, url: str) -> str:
    """Wait for the pace and take one request of the budget: "" or why there is none."""
    parts = urlsplit(url)
    await global_throttle.acquire_origin(f"{parts.scheme}://{parts.netloc}".lower(), capability=LEG)
    if reason := denial(ctx, url):
        return reason
    return "" if ctx.budget.reserve(1) else "the run's request budget is spent"


@dataclass
class Caller:
    """Asks the hosts `serves` allows. `reads(method, url, body)`: whether that request is one
    of the provider's reads."""
    ctx: Any
    case_ref: str
    serves: Callable[[str], bool]
    reads: Callable[[str, str, bytes], bool]
    max_requests: int
    pause_seconds: float = 0.2
    seconds: float = 30.0
    verify: ssl.SSLContext | bool = True
    socket_path: str = ""
    used: int = 0

    async def ask(self, method: str, url: str, *, headers: Mapping[str, str] | None = None, body: bytes = b"") -> Answer:
        parts = urlsplit(url)
        if parts.scheme != ("http" if self.socket_path else "https") or not self.serves(parts.netloc.lower()):
            raise Stopped(f"{parts.hostname} is not an address of this provider")
        if not self.reads(method, url, body):
            raise Stopped(f"{method} {parts.path[:80]} is no read")
        if self.used >= self.max_requests:
            raise Stopped("validators.setting_audit.max_requests is reached")
        if self.used:
            await asyncio.sleep(self.pause_seconds)
        self.used += 1
        if reason := await turn(self.ctx, url):
            raise Stopped(reason)
        return await self._send(method, url, headers or {}, body)

    async def _send(self, method: str, url: str, headers: Mapping[str, str], body: bytes) -> Answer:
        way = httpx.AsyncHTTPTransport(uds=self.socket_path) if self.socket_path else None
        try:
            async with asyncio.timeout(self.seconds), httpx.AsyncClient(
                    verify=self.verify, timeout=self.seconds, follow_redirects=False, transport=way) as client:
                async with client.stream(method, url, headers={"User-Agent": "security-review", **headers},
                                         content=body or None) as answer:
                    data = b""
                    async for chunk in answer.aiter_bytes():
                        data += chunk
                        if len(data) > MAX_ANSWER_BYTES:
                            raise NotRead("the answer is over the size limit")
                    return Answer(answer.status_code, {k.lower(): v for k, v in answer.headers.items()},
                                  data.decode("utf-8", "replace"))
        except TimeoutError:
            raise NotRead("no answer in time") from None
        except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError) as exc:
            raise NotRead(f"not reached ({type(exc).__name__})") from None

    def keep(self, url: str, question: str, shown: str) -> str:
        """Record one read: the question's name and the setting, no login and no raw answer."""
        return record_tool_exchange(self.ctx, self.case_ref, tool=LEG, url=url, request={"question": question},
                                    response={"read": shown}, complete=True)


def checked(answer: Answer) -> Answer:
    """`answer` when the provider gave the setting, else NotRead with what it said."""
    if answer.status in (401, 403):
        raise NotRead("the account may not read it", answer.status)
    if answer.status != 200:
        raise NotRead(f"the provider answered {answer.status}", answer.status)
    return answer
