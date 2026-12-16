from __future__ import annotations
import asyncio
import logging
from dataclasses import dataclass
from urllib.parse import quote
from datetime import datetime, timezone

import httpx

from harness import telemetry
from harness.models import ComponentCandidate

log = logging.getLogger("harness.package_registry_checks")

# Direct npm/PyPI registry queries for package age (the Safe Chain "minimum
# package age" signal). The Aikido malware-feed check had no production caller
# and was deleted as dead code (refactor item 14, 2026-12-13).
#
# This is a FIRST-CLASS, separate step from LLM reasoning -- deterministic
# advisory-DB matching that runs AFTER agent extraction and BEFORE
# any rediscovery pass.

_NPM_REGISTRY = "https://registry.npmjs.org"
_PYPI_REGISTRY = "https://pypi.org/pypi"

_NPM_LIKE_ECOSYSTEMS = {"npm", "javascript", "node"}
_PYPI_LIKE_ECOSYSTEMS = {"pypi", "python", "pip"}

# WL-11: telemetry counter labels, one per external service this module reaches.
# Service names only (never package names or URLs); see telemetry.record_event.
EVENT_NPM = "external_lookup:npm_registry"
EVENT_PYPI = "external_lookup:pypi_registry"
# Status of a check NOT performed because privacy.external_lookups is false.
# Not "checked"/"not_found": nothing was looked up, so no claim is made.
STATUS_SKIPPED_EXTERNAL_DISABLED = "skipped_external_lookups_disabled"


@dataclass
class RegistryAgeResult:
    component: ComponentCandidate
    # "checked" | "not_found" | "unsupported_ecosystem" | "error"
    # | "skipped_external_lookups_disabled"
    status: str
    published_at: datetime | None = None
    age_days: float | None = None
    detail: str = ""


class PackageRegistryClient:
    def __init__(self, timeout_seconds: float = 15.0, minimum_age_days: float = 2.0,
                 external_lookups: bool = True):
        self.timeout_seconds = timeout_seconds
        # WL-11 (privacy.external_lookups): when not exactly True this client
        # never contacts registry.npmjs.org or pypi.org
        # (`is True` so a stray truthy string fails closed). Every method that
        # opens a connection checks it independently.
        self.external_lookups = external_lookups is True
        # Safe Chain's default is 48 hours; matched here as the default,
        # configurable the same way github_advisories' behavior is.
        self.minimum_age_days = minimum_age_days

    async def check(self, component: ComponentCandidate, *, run_id: str = "") -> RegistryAgeResult:
        """
        Check package registry age (Safe Chain concept). A lookup made is counted
        in run `run_id`'s telemetry ("" = no run named).
        
        This implements the "minimum package age" signal from Safe Chain:
        a component published to its registry only hours or days ago is
        exactly the shape of a supply-chain-attack package.
        """
        eco = component.ecosystem.lower().strip()
        if not component.name:
            return RegistryAgeResult(component=component, status="error", detail="no package name")
        if not self.external_lookups:
            return self._skipped_external_disabled(component)

        if eco in _NPM_LIKE_ECOSYSTEMS:
            return await self._check_npm(component, run_id=run_id)
        if eco in _PYPI_LIKE_ECOSYSTEMS:
            return await self._check_pypi(component, run_id=run_id)
        return RegistryAgeResult(component=component, status="unsupported_ecosystem",
                                   detail=f"registry-age check only covers npm/PyPI, got '{component.ecosystem}'")

    @staticmethod
    def _skipped_external_disabled(component: ComponentCandidate) -> RegistryAgeResult:
        return RegistryAgeResult(
            component=component, status=STATUS_SKIPPED_EXTERNAL_DISABLED,
            detail="privacy.external_lookups is false; no registry lookup was performed")

    async def _check_npm(self, component: ComponentCandidate, *, run_id: str = "") -> RegistryAgeResult:
        # Independent gate at the network site (defence in depth for direct callers).
        if not self.external_lookups:
            return self._skipped_external_disabled(component)
        url = f"{_NPM_REGISTRY}/{quote(component.name, safe='')}"
        async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
            resp = None
            for attempt in range(3):
                try:
                    telemetry.record_event(EVENT_NPM, run_id=run_id)
                    resp = await client.get(url)
                except httpx.RequestError as e:
                    if attempt == 2:
                        return RegistryAgeResult(component=component, status="error", detail=f"network error: {e}")
                    await asyncio.sleep(0.25 * (2 ** attempt))
                    continue
                if resp.status_code not in (429, 500, 502, 503, 504) or attempt == 2:
                    break
                await asyncio.sleep(0.25 * (2 ** attempt))
        if resp is None:
            return RegistryAgeResult(component=component, status="error", detail="registry request failed")

        if resp.status_code == 404:
            return RegistryAgeResult(component=component, status="not_found",
                                       detail="package not found on npm registry")
        if resp.status_code != 200:
            return RegistryAgeResult(component=component, status="error",
                                       detail=f"npm registry returned HTTP {resp.status_code}")

        data = resp.json()
        version = component.version or data.get("dist-tags", {}).get("latest")
        time_str = data.get("time", {}).get(version) if version else None
        if not time_str:
            return RegistryAgeResult(component=component, status="not_found",
                                       detail=f"version {version!r} not found in npm registry's time data")

        published = datetime.fromisoformat(time_str.replace("Z", "+00:00"))
        age_days = (datetime.now(timezone.utc) - published).total_seconds() / 86400
        return RegistryAgeResult(component=component, status="checked",
                                   published_at=published, age_days=age_days)

    async def _check_pypi(self, component: ComponentCandidate, *, run_id: str = "") -> RegistryAgeResult:
        # Independent gate at the network site (defence in depth for direct callers).
        if not self.external_lookups:
            return self._skipped_external_disabled(component)
        url = f"{_PYPI_REGISTRY}/{quote(component.name, safe='')}/json"
        async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
            resp = None
            for attempt in range(3):
                try:
                    telemetry.record_event(EVENT_PYPI, run_id=run_id)
                    resp = await client.get(url)
                except httpx.RequestError as e:
                    if attempt == 2:
                        return RegistryAgeResult(component=component, status="error", detail=f"network error: {e}")
                    await asyncio.sleep(0.25 * (2 ** attempt))
                    continue
                if resp.status_code not in (429, 500, 502, 503, 504) or attempt == 2:
                    break
                await asyncio.sleep(0.25 * (2 ** attempt))
        if resp is None:
            return RegistryAgeResult(component=component, status="error", detail="registry request failed")

        if resp.status_code == 404:
            return RegistryAgeResult(component=component, status="not_found",
                                       detail="package not found on PyPI")
        if resp.status_code != 200:
            return RegistryAgeResult(component=component, status="error",
                                       detail=f"PyPI returned HTTP {resp.status_code}")

        data = resp.json()
        version = component.version or data.get("info", {}).get("version")
        files = data.get("releases", {}).get(version, []) if version else []
        if not files:
            return RegistryAgeResult(component=component, status="not_found",
                                       detail=f"version {version!r} not found in PyPI release data")

        upload_time = files[0].get("upload_time_iso_8601")
        if not upload_time:
            return RegistryAgeResult(component=component, status="error", detail="no upload timestamp in PyPI response")

        published = datetime.fromisoformat(upload_time.replace("Z", "+00:00"))
        age_days = (datetime.now(timezone.utc) - published).total_seconds() / 86400
        return RegistryAgeResult(component=component, status="checked",
                                   published_at=published, age_days=age_days)
