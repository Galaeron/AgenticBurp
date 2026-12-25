"""Is there a Chromium for the real-browser tests?

"Not installed" is a reason to skip: Playwright or its browser is not on this machine.
"Installed but does not start" is a fault and raises, so the test module fails: a check that
answers False to every error turns a broken browser into a silent skip.
"""
from __future__ import annotations

import asyncio
import functools
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from harness.testing_fixtures.loopback_port import bind_browser_safe

NOT_INSTALLED = "headless Chromium is not installed"


class ChromiumDoesNotStart(RuntimeError):
    """Chromium is installed, and launching it failed."""


class _Page(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, format: str, *args: Any) -> None:
        pass


async def _launch_once() -> None:
    """Load one page of our own through the product's driver, the only place that starts a
    browser (test_browser_interception_gate). Raises what kept the page from loading."""
    import playwright.async_api  # noqa: F401  (ModuleNotFoundError: not installed)
    from harness.browser_driver import PlaywrightDriver
    from harness.run_context import ScopePolicy
    from harness.safety_gate import SafetyGate, SafetyGateConfig
    page = bind_browser_safe(lambda: ThreadingHTTPServer(("127.0.0.1", 0), _Page))
    threading.Thread(target=page.serve_forever, daemon=True).start()
    try:
        seen = await PlaywrightDriver(launch_timeout_ms=60_000).visit(
            f"http://127.0.0.1:{page.server_address[1]}/", wait_ms=0,
            scope=ScopePolicy(allowed_hosts=frozenset({"127.0.0.1"})),
            gate=SafetyGate(SafetyGateConfig(allowed_hosts=frozenset({"127.0.0.1"}))))   # not the machine's own config
    finally:
        page.shutdown()
        page.server_close()
    if seen.load_error or seen.navigation_status != 200:
        raise RuntimeError(seen.load_error or f"the page answered {seen.navigation_status}")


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
