"""How likely a known hole is attacked: CISA's list of exploited ones (KEV) and FIRST's estimate for each CVE (EPSS).

Both come as a whole file, of the operator or from the fixed address, so nobody learns which CVE was looked up. They change the
order of the leads and nothing else: no severity, no finding.
"""
from __future__ import annotations

import csv
import gzip
import io
import re
import zlib
from pathlib import Path

from harness import outside_lookup
from harness.kev_check import KevClient

from .contract import Lead

EPSS_ADDRESS = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
_MOST = 64 * 1024 * 1024
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}\Z")


def scores(raw: bytes) -> dict[str, float]:
    """cve,epss,percentile lines, packed with gzip or not. ValueError when it is something else."""
    if raw[:2] == b"\x1f\x8b":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as file:
                raw = file.read(_MOST + 1)
        except (OSError, EOFError, zlib.error) as exc:
            raise ValueError("the EPSS file is damaged") from exc
    if len(raw) > _MOST:
        raise ValueError("the EPSS file is over the size limit")
    out: dict[str, float] = {}
    for row in csv.reader(line for line in raw.decode("utf-8", "replace").splitlines() if not line.startswith("#")):
        if len(row) >= 2 and _CVE.match(row[0]):
            try:
                value = float(row[1])
            except ValueError:
                continue
            if 0 <= value <= 1:
                out[row[0]] = value
    if not out:
        raise ValueError("the EPSS file holds no score")
    return out


async def _epss(file: str, lookups: bool) -> dict[str, float]:
    if file:
        path = Path(file)
        if not path.is_file():
            raise ValueError("source.likelihood.epss_file is not there")
        with path.open("rb") as handle:
            return scores(handle.read(_MOST + 1))
    if not lookups:
        raise ValueError("no source.likelihood.epss_file, and privacy.external_lookups is off")
    answer = await outside_lookup.read(EPSS_ADDRESS, max_bytes=_MOST)
    if answer.status != 200:
        raise ValueError(f"the EPSS file was not given (status {answer.status})")
    return scores(answer.raw)


async def mark(leads: list[Lead], *, epss_file: str = "", kev: KevClient, lookups: bool) -> dict:
    """Put both marks on the leads that name a CVE; what was missing."""
    named = [lead for lead in leads if lead.cves]
    if not named:
        return {}
    said: dict[str, str] = {}
    try:
        known = await _epss(epss_file, lookups)
        for lead in named:
            values = [known[cve] for cve in lead.cves if cve in known]
            lead.likelihood = max(values) if values else None
    except (ValueError, OSError, outside_lookup.LookupFailed) as exc:
        said["epss"] = f"not used: {exc.strerror if isinstance(exc, OSError) else exc}"
    for lead in named:
        for cve in lead.cves:
            result = await kev.check(cve)
            if result.status not in ("listed", "not_listed"):
                return {**said, "known_exploited": f"not used: {result.detail[:200]}"}
            lead.exploited = lead.exploited or result.status == "listed"
    return said


__all__ = ["EPSS_ADDRESS", "mark", "scores"]
