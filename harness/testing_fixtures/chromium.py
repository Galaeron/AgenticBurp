"""Is there a Chromium for the real-browser tests?

"Not installed" is a reason to skip: Playwright or its browser is not on this machine.
"Installed but does not start" is a fault and raises, so the test module fails: a check that
answers False to every error turns a broken browser into a silent skip.
"""
from __future__ import annotations

import asyncio
import functools

NOT_INSTALLED = "headless Chromium is not installed"


class ChromiumDoesNotStart(RuntimeError):
    """Chromium is installed, and launching it failed."""


async def _launch_once() -> None:
    from playwright.async_api import async_playwright
    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch(headless=True)
        await browser.close()


@functools.lru_cache(maxsize=None)
def chromium_available() -> bool:
    """True when headless Chromium starts, False when it (or Playwright) is not installed.
    Raises ChromiumDoesNotStart for every other failure. Launched once per process."""
    try:
        asyncio.run(_launch_once())
        return True
    except Exception as error:
        if isinstance(error, ModuleNotFoundError) and (error.name or "").split(".")[0] == "playwright":
            return False
        if "Executable doesn't exist" in str(error):   # Playwright's own wording
            return False
        raise ChromiumDoesNotStart(f"Chromium is installed but does not start: "
                                   f"{type(error).__name__}: {error}") from error
