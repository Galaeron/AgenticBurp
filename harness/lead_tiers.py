"""lead_tiers.py -- the record of proven leads and their report section.

Each harness proof call's result (harness.lead_proof.prove) can be appended to
an index beside the run manifests, one JSON line per lead (`record`). A host's
report then carries one "Explored leads" section, ordered by proof tier:
confirmed (a coded validator proved it against its own control), then
unsafe-reproduced (below confirmed: replayed, never confirmed), then the leads
the harness could not prove, with their counterevidence. A host with no
recorded lead gets no section, so a safe run's report is unchanged.
"""
from __future__ import annotations

import datetime as _dt
import json
import logging
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from harness.confirmation_gate import (TIER_CONFIRMED, TIER_LEAD, TIER_UNSAFE_REPRODUCED,
                                       tier_rank)

log = logging.getLogger("harness.lead_tiers")

INDEX_NAME = "lead_outcomes.jsonl"

_HEADINGS = {
    TIER_CONFIRMED: "Confirmed by a coded validator",
    TIER_UNSAFE_REPRODUCED: "Unsafe-reproduced (below confirmed)",
    TIER_LEAD: "Still leads",
}
_INTRO = ("Only a harness proof changes a lead's tier. **Confirmed**: a coded validator "
          "proved it against its own control. **Unsafe-reproduced**: no coded validator "
          "exists; the harness replayed the stored baseline and proof and the difference "
          "reproduced. It is reported below confirmed, is reachable only in unsafe mode, "
          "and is not a confirmation. **Still leads**: the harness could not prove them.")


def _host(value: str) -> str:
    text = (value or "").strip().lower()
    return (urlsplit(text).hostname or "") if "//" in text else text.split("/")[0].split(":")[0]


def record(output_dir: Path | str, lead: Any, *, run_id: str = "") -> None:
    """Append one lead (a harness.leads.Lead after the proof call) to the index."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    line = {"run_id": run_id, "host": _host(lead.url),
            "at": _dt.datetime.now(_dt.timezone.utc).isoformat(), "lead": lead.to_dict()}
    with (out / INDEX_NAME).open("a", encoding="utf-8") as index:
        index.write(json.dumps(line, sort_keys=True, default=str) + "\n")


def outcomes_for_host(output_dir: Path | str, host: str) -> list[dict]:
    """The recorded leads for `host` (lead dicts, newest record per lead id)."""
    path = Path(output_dir) / INDEX_NAME
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    except OSError as e:
        log.warning("lead index %s unreadable (%s)", path, type(e).__name__)
        return []
    wanted = _host(host)
    latest: dict[str, dict] = {}
    for raw in text.splitlines():
        try:
            entry = json.loads(raw)
        except ValueError:
            continue
        lead = entry.get("lead") if isinstance(entry, dict) else None
        if isinstance(lead, dict) and entry.get("host") == wanted:
            latest[str(lead.get("lead_id") or len(latest))] = lead
    return list(latest.values())


def _line(lead: dict) -> str:
    param = lead.get("parameter") or {}
    where = f" ({param.get('location') or 'parameter'} `{param['name']}`)" if param.get("name") else ""
    text = (f"- `{lead.get('method') or 'GET'} {lead.get('url') or ''}` "
            f"{lead.get('vulnerability_class') or '?'}{where}")
    proof = lead.get("proof") or {}
    if proof:
        text += f": {proof.get('validator') or '?'}, proven {proof.get('proven_by') or '?'}"
        if proof.get("measured_impact"):
            text += f", measured {proof['measured_impact']}"
    counter = lead.get("counterevidence") or []
    if counter:
        text += "; against it: " + "; ".join(str(c) for c in counter[:3])
    return text


def section_text(leads: list[dict]) -> str:
    """The report section for recorded leads; "" when there are none."""
    if not leads:
        return ""
    lines = ["## Explored leads", "", _INTRO, ""]
    by_tier: dict[str, list[dict]] = {}
    for lead in leads:
        by_tier.setdefault(str(lead.get("state") or TIER_LEAD), []).append(lead)
    for tier in sorted(by_tier, key=tier_rank):
        group = by_tier[tier]
        lines += [f"### {_HEADINGS.get(tier, tier)} ({len(group)})", ""]
        lines += [_line(lead) for lead in sorted(group, key=lambda d: str(d.get("url") or ""))]
        lines.append("")
    return "\n".join(lines) + "\n"


def report_section(host: str, config: Any = None) -> str:
    """`host`'s Explored leads section from the index in runs.output_dir."""
    from harness import config_model
    output_dir = (config_model.settings_from(config).runs.output_dir
                  or Path(__file__).parent / "run-output")
    return section_text(outcomes_for_host(output_dir, host))
