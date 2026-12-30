"""The scanners, the package names and the likelihood over one source folder, as one list of leads.

Nothing here sends anything to the target, and nothing here is a finding: what a scanner says stays a lead with file and line.
Where the source map follows an input to the same place, the lead says which route reaches it.
"""
from __future__ import annotations

import asyncio
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from harness.kev_check import KevClient
from harness.source_map.build import SourceMap
from harness.source_map.folder import Clock, Limits, Reading, Spent, read_bytes, walk

from . import launch, likelihood, packages
from .contract import Lead, merge, ordered

_NEAR = 1               # a tool may name the first line of a call, the map its last


def _line_text(root: Path) -> Callable[[str, int], str]:
    """The text of one line, for telling a made-up value; it goes no further."""
    kept: dict[str, list[str]] = {}

    def line_text(path: str, line: int) -> str:
        if path not in kept:
            place = root / path
            try:
                data = read_bytes(str(place), 2_000_000) if place.resolve().is_relative_to(root) and not place.is_symlink() else None
            except (OSError, ValueError):
                data = None
            kept[path] = (data or b"").decode("utf-8", "replace").splitlines()
        return kept[path][line - 1][:2000] if 0 < line <= len(kept[path]) else ""
    return line_text


def lock_files(root: Path, limits: Limits) -> list[tuple[str, str]]:
    """(path, text) of the lock files of the project's own folders."""
    out = []
    reading, clock = Reading(root=root.name), Clock(limits.max_seconds)
    try:
        for name, path in walk(root, reading, limits, clock):
            if packages.is_lock(name.rpartition("/")[2]):
                data = read_bytes(path, 32 * 1024 * 1024)
                if data is not None and len(data) <= 32 * 1024 * 1024:
                    out.append((name, data.decode("utf-8-sig", "replace")))
    except (Spent, OSError):
        pass
    return out


def mark_reached(leads: list[Lead], found: SourceMap | None) -> None:
    """Name the routes whose input the map follows to the place of a lead, when both mean the same class."""
    if found is None:
        return
    for trace in found.open_traces:
        if trace.route < 0:
            continue
        route = found.routes[trace.route]
        said = f"{route.method} {route.path}"
        for lead in leads:
            if lead.file == trace.file and lead.kind == trace.kind and abs(lead.line - trace.line) <= _NEAR and said not in lead.reached and len(lead.reached) < 5:
                lead.reached.append(said)


async def run(settings: Any, folder: str, found: SourceMap | None = None, cancel: Any = None) -> dict:
    """The report of all that is switched on under `source`."""
    root = Path(folder).expanduser().resolve()
    if not root.is_dir():
        return {"reason": "engagement.source names no folder on this machine"}
    section = settings.source.scanners
    out: dict[str, Any] = {}
    leads: list[Lead] = []
    if section.enabled:
        chosen = [one for name, one in launch.SCANNERS.items() if getattr(section, name).enabled]
        reports = []
        for one in chosen:          # one after another: each may take the memory the sandbox gives it
            own = getattr(section, one.name)
            reports.append(await asyncio.to_thread(launch.scan, one, root, image=own.image, database=getattr(own, "database", ""), seconds=section.max_seconds,
                                                   cancel=cancel))
        leads = await asyncio.to_thread(merge, [(r.tool, claim) for r in reports for claim in r.claims], _line_text(root))
        out["scanners"] = [r.to_dict() for r in reports] or [{"reason": "no scanner is switched on (source.scanners.<name>.enabled)"}]
    if settings.source.packages.enabled:
        own = settings.source.packages
        limits = Limits(**{name: getattr(settings.source, name) for name in Limits.__dataclass_fields__})
        report, _ = await packages.check(await asyncio.to_thread(lock_files, root, limits), services=settings.engagement_terms.outside_services,
                                         lookups=settings.privacy.external_lookups is True, ask_registries=own.ask_registries, max_names=own.max_names,
                                         pause=own.pause_seconds)
        out["packages"] = report.to_dict()
    if leads:
        mark_reached(leads, found)
        lookups = settings.privacy.external_lookups is True
        kev = settings.kev_check
        missing = await likelihood.mark(leads, epss_file=settings.source.likelihood.epss_file, lookups=lookups,
                                        kev=KevClient(local_file=kev.local_file, external_lookups=lookups and kev.enabled))
        if missing:
            out["likelihood"] = missing
        leads = ordered(leads)
        out["leads"] = [lead.to_dict() for lead in leads[:section.max_leads]]
        out["leads_marked_low"] = sum(bool(lead.low) for lead in leads)
        out["leads_past_the_limit"] = len(leads[section.max_leads:])
    return out


def as_text(report: dict) -> str:
    """The report for the terminal."""
    out = [report["reason"]] if report.get("reason") else []
    for row in report.get("scanners", []):
        out.append(f"{row.get('tool', '')}: {row.get('status', '')} {row.get('reason', '')}".strip(": ") + (f"  {row['claims']} claims" if row.get("status") == "ran" else ""))
    rows = report.get("leads", [])
    if rows:
        out.append(f"\nLeads: {len(rows)}. A scanner's word is no finding.")
    for row in rows:
        what = f"{row['package']} {row['version']} {', '.join(row.get('cves', []))}" if row.get("package") else f"{row['file']}:{row['line']}"
        more = [f"reached from {', '.join(row['reached_from'])}"] if row.get("reached_from") else []
        more += ["exploited, says CISA"] if row.get("known_exploited") else []
        more += [f"EPSS {row['epss']:.2f}"] if row.get("epss") else []
        more += [f"low: {row['low_because']}"] if row.get("low_because") else []
        said = "; ".join(f"{tool} {', '.join(rules)}" for tool, rules in row["tools"].items())
        out.append(f"  {row['class']}  {what}  [{said}]" + (f"  ({'; '.join(more)})" if more else ""))
    names = report.get("packages")
    if names:
        out.append(f"\nPackages: {names['packages']} in {', '.join(names.get('files', [])) or 'no lock file'}; {names.get('held_by_a_private_registry', 0)} held by a private registry.")
        out.extend(f"  {r['name']} ({r['ecosystem']}, {r['file']}) is one letter off {r['one_letter_off']}" for r in names.get("lookalikes", []))
        out.extend(f"  {r['name']} ({r['ecosystem']}, {r['file']}): the public registry does not know this name"
                   + ("; its installer looks there too and takes the higher version" if r.get("two_sources_mixed") else "") for r in names.get("unknown_to_the_registry", []))
        if names.get("not_asked"):
            out.append(f"  Registries: {names.get('asked', 0)} names asked; {names['not_asked']}.")
    out.extend(f"{name}: {why}" for name, why in report.get("likelihood", {}).items())
    return re.sub(r"[^\x20-\x7e\n]", "_", "\n".join(out))


__all__ = ["as_text", "lock_files", "mark_reached", "run"]
