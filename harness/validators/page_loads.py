"""The page loads of the checks that open one page after another in the browser
(browser_messages, client_injection, browser_isolation): how many a run and a part may take, and what a load
that failed means. The browser itself is browser_driver_probe's."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any

from harness import global_throttle
from harness.models import HttpExchange

LOADS_PER_PART = 6


class OutOfPages(Exception):
    """A limit on page loads is reached."""


class NotLoaded(Exception):
    """The page did not load, so this step shows nothing either way."""


@dataclass
class RunPages:
    """The page loads one check may make in a run, shared by every dispatch in it."""
    left: int
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    tried: set[tuple] = field(default_factory=set)
    kept: dict[tuple, Any] = field(default_factory=dict)    # what a check keeps of a page for its next part


def run_pages(run, check: str, limit: int) -> RunPages:
    """The run's loads for `check`: each check has its own."""
    name = f"_{check}_pages"
    pages = getattr(run, name, None)
    if pages is None:
        pages = RunPages(limit)
        setattr(run, name, pages)
    return pages


@dataclass
class Attempt:
    """One part on one page: the browser, the loads left, and what was seen."""
    probe: Any
    exchange: HttpExchange
    pages: RunPages
    run: Any
    origin: str
    left: int = LOADS_PER_PART
    sender: str = ""        # the address our page sends from; "" is the loopback port's
    notes: list[str] = field(default_factory=list)

    @property
    def headers(self) -> dict:
        return dict(self.exchange.request_headers or {})

    async def _take(self) -> None:
        if self.left < 1:
            raise OutOfPages(f"{LOADS_PER_PART} page loads per part")
        if self.pages.left < 1:
            raise OutOfPages("the page loads of this run")
        self.left -= 1
        self.pages.left -= 1
        await global_throttle.acquire(self.run)

    async def load(self, context, url: str, **kw):
        await self._take()
        return checked(await context.load(url, **kw))

    async def message(self, context, messages: list):
        await self._take()
        return checked(await context.message(self.exchange.url, messages, sender=self.sender))


def checked(obs):
    if not obs.loaded:
        raise NotLoaded(obs.load_error or "; ".join(obs.blocked_requests[:2]) or "the page was not requested")
    return obs


def origin_text(split) -> str:
    """The origin as a page's `self.origin` spells it: no default port."""
    port = split.port
    default = {"http": 80, "https": 443}.get(split.scheme)
    host = (split.hostname or "").lower()
    host = f"[{host}]" if ":" in host else host
    return f"{split.scheme}://{host}" + (f":{port}" if port and port != default else "")
