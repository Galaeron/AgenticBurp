"""host_wipe.py -- everything this installation holds about one host, removed together.

The caller is DELETE /engagement/{host}/evidence (server_routes_data, off unless
server.enable_wipe_endpoint is set). store.wipe_engagement clears the evidence store; this
module adds what lies beside it: the files its finished runs wrote (handoff, change log,
paused session, model-call recording, tool traffic log), the leads they indexed, their
journal rows and the cached analyses. `host` is the store's host: the name, with the port
when the URLs carried one. Another port is another host.

A run still going keeps its files: it writes to them. The run manifests, the unsafe-run
index and the audit log stay on purpose: they record that a run took place and who
allowed it, not what the target answered.
"""
from __future__ import annotations

import json
import logging
import os
import sqlite3
from collections.abc import Iterable
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

log = logging.getLogger("harness.host_wipe")

KEPT = ("run manifests, the unsafe-run index and the audit log: they record that a run took place, not what "
        "the target answered")
_RUN_FILE_SUFFIXES = (".handoff.json", ".changes.json", ".unsafe_pause.json", ".egress.jsonl")


def _netloc(url: str) -> str:
    try:
        return urlsplit(url or "").netloc.lower()
    except ValueError:
        return ""


def finished_run_ids(host: str, output_dir: Path, *, live: Iterable[str] = (), jobs: Iterable[dict] = ()) -> set[str]:
    """The ids of the finished runs that targeted `host`, from their handoffs and `jobs`."""
    from harness import run_handoff
    wanted, live = (host or "").lower(), set(live)
    if not wanted:
        return set()
    found = {str(doc.get("run_id") or "") for doc in run_handoff.handoffs_for_host(host, output_dir)
             if (doc.get("netloc") or doc.get("host") or "").lower() == wanted}
    for job in jobs:
        if (_netloc(job.get("base_url") or "") or str(job.get("host") or "").lower()) == wanted:
            found |= {str(job.get("job_id") or ""), *map(str, job.get("attempt_run_ids") or ())}
    return {run_id for run_id in found if run_id and run_id not in live}


def _unlink(path: Path, removed: list[str], failed: list[str]) -> None:
    try:
        path.unlink()
        removed.append(path.name)
    except FileNotFoundError:
        pass
    except OSError as exc:
        log.warning("host wipe: %s could not be removed (%s)", path, type(exc).__name__)
        failed.append(path.name)


def _drop_leads(path: Path, host: str) -> int:
    """Rewrite the lead index without the leads on `host`; how many went."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return 0
    kept = []
    for line in lines:
        try:
            lead = json.loads(line).get("lead") or {}
        except (ValueError, AttributeError):
            lead = {}
        if _netloc(str(lead.get("url") or "")) != host.lower():
            kept.append(line)
    if len(kept) < len(lines):
        temporary = path.with_name(path.name + ".wipe.tmp")
        temporary.write_text("".join(line + "\n" for line in kept), encoding="utf-8")
        os.replace(temporary, path)
    return len(lines) - len(kept)


def _drop_journal(path: Path, run_ids: set[str]) -> int:
    if not run_ids or not path.is_file():
        return 0
    with closing(sqlite3.connect(path, timeout=10)) as conn, conn:
        try:
            return sum(conn.execute("DELETE FROM run_units WHERE root_job_id = ?", (run_id,)).rowcount
                       for run_id in sorted(run_ids))
        except sqlite3.OperationalError:      # no journal was ever written
            return 0


def _recording_dirs(config) -> list[Path]:
    """Where model-call recordings of the current store lie, whether recording is on now or not."""
    from harness import llm_recorder
    section = ((config or {}).get("ollama") or {}).get("record") or {}
    dirs = [llm_recorder.resolve_directory(str(section.get("directory") or llm_recorder.DEFAULTS["directory"]))]
    engagement_dir = llm_recorder.current_engagement_dir()
    if engagement_dir is not None:
        dirs.append(Path(engagement_dir) / "llm-recordings")
    return dirs


def wipe_files(host: str, run_ids: set[str], *, output_dir: Path, journal_path: Path, config=None) -> dict:
    """Remove what the finished runs `run_ids` on `host` left beside the store:
    {"files": names, "failed": names, "indexed_leads", "journal_units", "cache_entries"}."""
    from harness import cache, lead_tiers
    removed: list[str] = []
    failed: list[str] = []
    folders = [(output_dir, _RUN_FILE_SUFFIXES), *((d, (".jsonl",)) for d in _recording_dirs(config))]
    for run_id in sorted(run_ids):
        if Path(run_id).name != run_id:
            continue                          # never a path out of the folder
        for folder, suffixes in folders:
            for suffix in suffixes:
                _unlink(folder / f"{run_id}{suffix}", removed, failed)
    return {"files": removed, "failed": failed, "indexed_leads": _drop_leads(output_dir / lead_tiers.INDEX_NAME, host),
            "journal_units": _drop_journal(journal_path, run_ids), "cache_entries": cache.get_cache().delete_host(host)}
