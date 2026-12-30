"""A picture that is also a page (validators.upload_depth.two_kinds; CWE-434, shown as script in the application's own site).

An upload that is judged by its first bytes takes a valid GIF. When its name ends in .html and the application serves it under its
own address as a page, the browser runs what stands in the picture's comment, with the application's cookies in reach. The check
uploads one such file, whose script writes the product of two random numbers to the console, and the same bytes again under a .gif
name. The browser decides, not the type in an answer.

Confirmed when each of READ_REPEATS loads of the page wrote exactly that line and no load of the picture did, in a secret random
order. A file served from another origin than the upload's is no finding: the script has no part of the application there. Two uploads, two removals.
"""
from __future__ import annotations

import secrets
from typing import Any
from urllib.parse import urlsplit

from harness import browser_driver
from harness import global_throttle
from harness.run_context_scope import ScopePolicy
from . import effects as fx
from .base import ValidationResult, artifact_id_of
from .probe_leg import Stopped
from .run_visitor import reads_follow
from .upload_leg import UploadLeg, Uploads, bytes_of
from .upload_probe_files import Computed, gif_page

WAIT_MS = 300


class UploadTwoKindsValidator(UploadLeg):
    name = "upload_two_kinds"
    finding_class = "two_kind_upload"
    finding_classes = {"two_kind_upload", "two kind upload", "polyglot upload", "polyglot_upload"}
    cwe = "CWE-434"
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS, fx.BROWSER})
    mechanism_version = "1"
    least_writes = 4        # two uploads, two removals
    driver: Any = None      # a test's own

    async def _load(self, driver: Any, up: Uploads, url: str) -> Any:
        """One load in the browser, as the identity that uploaded the file."""
        run = self.run_context
        await global_throttle.acquire(run)
        try:
            seen = await driver.visit(url, wait_ms=WAIT_MS, headers=up.exchange.request_headers, scope=run.scope, gate=run.gate,
                                      budget=run.budget, cancel=run.cancel, run_context=run)
        except Exception as e:  # boundary: a browser that fails must not end the run
            raise Stopped(f"the browser failed ({e.__class__.__name__})") from e
        return seen

    async def examine(self, up: Uploads) -> ValidationResult:
        driver = self.driver or browser_driver.default_driver()
        if driver is None:
            return self._not_tested("it needs the browser (Playwright), which is not installed")
        value = Computed()
        data = gif_page(value.script())
        home = ScopePolicy.origin_of(up.exchange.url)

        def ran(seen: Any) -> bool:
            return any(str(m).strip() == value.result for m in seen.console) \
                and ScopePolicy.origin_of(seen.final_url or seen.url) == home
        page = await up.put(f"probe-{secrets.token_hex(6)}.html", data, "image/gif")
        if page is None:
            return self._nothing("the application refused a GIF whose name ends in .html")
        if not await up.find(page, lambda got: data in bytes_of(got)):
            return self._nothing("the file was not served as it was uploaded")
        if ScopePolicy.origin_of(page.url) != home:
            return self._nothing("the file is served from another origin, where a script has no part of the application")
        first = await self._load(driver, up, page.url)
        if not ran(first):
            why = f": {first.load_error}" if first.load_error else ""
            return self._nothing(f"the browser did not run what stands in the picture{why}")
        picture = await up.put(f"probe-{secrets.token_hex(6)}.gif", data, "image/gif")
        if picture is None or not await up.find(picture, lambda got: data in bytes_of(got)):
            return self._lead("the browser ran the script in the picture, but the control picture was not found again")

        async def runs() -> bool:
            return ran(await self._load(driver, up, page.url))

        async def stays() -> bool:
            seen = await self._load(driver, up, picture.url)
            return value.result not in seen.all_text()
        if not await reads_follow([runs], [stays]):
            return self._lead("the browser ran the script in the picture, but not on every load, or it ran in the .gif as well")
        at = urlsplit(up.exchange.url).path
        return self._result(
            "confirmed", f"An uploaded picture at {at} is served as a page of the application and its script runs ({self.cwe})",
            confidence=0.95, raw={"upload": at, "served": urlsplit(page.url).path},
            evidence=f"A valid GIF named .html was uploaded at {at}. Opened in the browser it wrote {value.result} to the console, "
                     f"the product of {value.a} and {value.b}, on the application's own origin, 8 of 8 times; the same bytes "
                     "named .gif wrote it 0 of 8 times (in a random order)."
        ).with_artifacts(baseline=artifact_id_of(page.out), attack=artifact_id_of(page.got), controls=(artifact_id_of(picture.got),))


__all__ = ["UploadTwoKindsValidator"]
