"""Unsafe mode: the operator's opt-in switch, its acknowledgement and its marks.

Unsafe mode is one name everywhere the operator sees it (config, API, report). The
`unsafe_mode:` config section has one key, `enabled` (default false: config.yaml
ships no section, the typed default is off). The rules:

  - only the config.local.yaml overlay may enable it: `enabled: true` in the
    committed config.yaml is a config error (`committed_config_problems`);
  - enabling needs a valid acknowledgement in `engagement_terms`: `target`,
    `operator`, `start` and `end`, with the end not yet passed
    (`config_problems`, a config error naming each missing field);
  - an operating_profile can never set it (config_schema.resolve_operating_profile
    refuses a profile that names an `unsafe_mode` key);
  - a run asks for it per request (`unsafe_mode: true` on a run-start request);
    `run_start_refusal` refuses it unless the switch is on and the acknowledgement
    is valid at that moment (dates checked at run start, not only at load).

No unsafe behaviour exists yet: an admitted unsafe run behaves exactly like a safe
run. It is only marked: its run manifest records `unsafe_mode` and the
acknowledgement (`manifest_block`), an index beside the manifests lists it
(`record_run`), and every report for its target opens with a red UNSAFE MODE
banner (`report_banner`).
"""
from __future__ import annotations

import datetime as _dt
import json
import logging
from pathlib import Path
from typing import Any

from harness.engagement_terms import EngagementTerms, TermsError

log = logging.getLogger("harness.unsafe_mode")

# The tier below confirmed for a lead with no coded validator whose baseline/proof
# difference the harness reproduced by replay (harness.lead_proof). Only a lead
# proved while unsafe mode is on can reach it; a stored finding never carries it.
UNSAFE_REPRODUCED = "unsafe-reproduced"

# The index of unsafe runs, one JSON line per run, beside the run manifests.
INDEX_NAME = "unsafe_runs.jsonl"

# The acknowledgement fields enabling needs, as engagement_terms keys.
_ACK_FIELDS = ("target", "operator", "start", "end")


def _enabled_value(cfg: dict | None) -> Any:
    section = (cfg or {}).get("unsafe_mode")
    return section.get("enabled") if isinstance(section, dict) else None


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def committed_config_problems(committed: dict | None) -> list[str]:
    """The problems of the committed config.yaml (before the local overlay):
    it may never enable unsafe mode."""
    if _enabled_value(committed) is True:
        return ["unsafe_mode.enabled is true in config.yaml: unsafe mode can only be "
                "enabled in config.local.yaml (config.yaml must ship it off)"]
    return []


def acknowledgement_problems(terms: EngagementTerms,
                             now: _dt.datetime | None = None) -> list[str]:
    """Why `terms` is not a valid unsafe-mode acknowledgement at `now`
    (default: the current time); [] when it is."""
    problems = [f"unsafe_mode.enabled needs engagement_terms.{name} (the acknowledgement: "
                f"target, operator, start and end dates)"
                for name in _ACK_FIELDS if not getattr(terms, name)]
    now = now or _now()
    if terms.end and now >= terms.end:
        problems.append(f"unsafe_mode acknowledgement has expired: engagement_terms.end "
                        f"{terms.end.isoformat()} has passed")
    return problems


def _terms_of(cfg: dict) -> EngagementTerms | None:
    section = cfg.get("engagement_terms")
    if section is not None and not isinstance(section, dict):
        return None
    try:
        return EngagementTerms.from_mapping(
            {k: v for k, v in (section or {}).items() if v is not None})
    except TermsError:
        return None  # engagement_terms.config_problems reports the terms' own problems


def config_problems(cfg: dict) -> list[str]:
    """The problems of a merged config dict's unsafe_mode section (for
    config_schema.validate_config); [] when it is off or validly enabled."""
    section = (cfg or {}).get("unsafe_mode")
    if section is None:
        return []
    if not isinstance(section, dict):
        return [f"unsafe_mode must be a mapping, got {type(section).__name__}"]
    if section.get("enabled") is not True:
        return []
    terms = _terms_of(cfg)
    if terms is None:
        return ["unsafe_mode.enabled needs a valid engagement_terms section"]
    return acknowledgement_problems(terms)


def switch_on(settings: Any) -> bool:
    """Whether the unsafe-mode switch is on in typed settings, a LoadedConfig or a
    config dict."""
    from harness import config_model
    section = config_model.section_of(settings, "unsafe_mode")
    return bool(getattr(section, "enabled", False))


def acknowledgement(terms: EngagementTerms) -> dict:
    """The acknowledgement as plain data (no secrets): target, operator, dates."""
    return {"target": terms.target or None, "operator": terms.operator or None,
            "start": terms.start.isoformat() if terms.start else None,
            "end": terms.end.isoformat() if terms.end else None}


def status(settings: Any) -> dict:
    """The read-only operator view: whether the switch is on and, when it is,
    the acknowledgement and whether it is valid now."""
    if not switch_on(settings):
        return {"enabled": False}
    terms = EngagementTerms.from_config(settings)
    problems = acknowledgement_problems(terms)
    return {"enabled": True, "acknowledgement": acknowledgement(terms),
            "acknowledgement_valid": not problems, "problems": problems}


def run_start_refusal(settings: Any, now: _dt.datetime | None = None) -> str:
    """Why a run asking for unsafe mode may not start at `now`, or "" when it may."""
    if not switch_on(settings):
        return ("refused: unsafe mode is off. A run may ask for unsafe_mode only when "
                "unsafe_mode.enabled is true in config.local.yaml, with the engagement "
                "acknowledgement (engagement_terms target, operator, start, end).")
    terms = EngagementTerms.from_config(settings)
    now = now or _now()
    problems = acknowledgement_problems(terms, now)
    if terms.start and now < terms.start:
        problems.append(f"unsafe_mode acknowledgement is not yet valid: engagement_terms.start "
                        f"{terms.start.isoformat()} has not come")
    if problems:
        return "refused: unsafe mode acknowledgement is not valid now: " + "; ".join(problems)
    return ""


def manifest_block(ack: dict | None) -> dict:
    """The run manifest's unsafe_mode record: {"enabled": False} for a safe run."""
    if ack is None:
        return {"enabled": False}
    return {"enabled": True, "acknowledgement": dict(ack)}


def _host(value: str) -> str:
    """A target's host, lowercased, without scheme, path or port."""
    text = (value or "").strip().lower()
    if "//" in text:
        text = text.split("//", 1)[1]
    text = text.split("/", 1)[0].rsplit("@", 1)[-1]
    if text.startswith("["):
        return text.split("]", 1)[0] + "]"
    return text.split(":", 1)[0]


def record_run(output_dir: Path | str, *, run_id: str, target: str, ack: dict,
               kind: str) -> None:
    """Append an admitted unsafe run to the index beside the run manifests."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    line = {"run_id": run_id, "host": _host(target), "target": target, "kind": kind,
            "at": _dt.datetime.now(_dt.timezone.utc).isoformat(), "acknowledgement": dict(ack)}
    with (out / INDEX_NAME).open("a", encoding="utf-8") as index:
        index.write(json.dumps(line, sort_keys=True) + "\n")


def runs_for_host(output_dir: Path | str, host: str) -> list[dict]:
    """The unsafe runs the index lists for `host` (oldest first); [] when none."""
    path = Path(output_dir) / INDEX_NAME
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    except OSError as e:
        log.warning("unsafe run index %s unreadable (%s)", path, type(e).__name__)
        return []
    wanted = _host(host)
    runs = []
    for raw in text.splitlines():
        try:
            entry = json.loads(raw)
        except ValueError:
            continue
        if isinstance(entry, dict) and entry.get("host") == wanted:
            runs.append(entry)
    return runs


def report_banner(runs: list[dict]) -> str:
    """The red UNSAFE MODE banner a report opens with; "" when `runs` is empty."""
    if not runs:
        return ""
    lines = ['<div style="background:#b00020;color:#ffffff;padding:8px;font-weight:bold">',
             "UNSAFE MODE: this report covers runs made in unsafe mode. Their findings "
             "stand only where a harness proof confirmed them.", "</div>", ""]
    for entry in runs:
        ack = entry.get("acknowledgement") or {}
        lines.append(f"> **UNSAFE MODE** run `{entry.get('run_id') or '?'}` ({entry.get('kind') or 'run'}): "
                     f"target {ack.get('target') or '?'}, {ack.get('start') or '?'} to "
                     f"{ack.get('end') or '?'}, operator {ack.get('operator') or '?'}")
    return "\n".join(lines) + "\n\n"
