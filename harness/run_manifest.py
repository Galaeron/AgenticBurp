"""Versioned, append-only metadata for engagement investigation runs."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import time
from copy import deepcopy
from pathlib import Path
from typing import Any

from harness import model_access
from harness.model_key_env import without_model_keys

SCHEMA_VERSION = 1
_SECRET_PARTS = ("authorization", "cookie", "password", "passwd", "secret", "token", "api_key", "apikey")


def _is_secret_key(key: object) -> bool:
    normalized = str(key).lower().replace("-", "_")
    return any(part in normalized for part in _SECRET_PARTS)


def redact(value: Any) -> Any:
    """Return a JSON-safe copy with credential-bearing values removed."""
    if isinstance(value, dict):
        return {str(k): "[REDACTED]" if _is_secret_key(k) else redact(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, str) and "://" in value[:20]:
        return model_access.shown_url(value)    # an address, without user:password@
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return repr(value)


def _counters(value: Any) -> Any:
    """JSON-safe copy of a counters block (E9 model_metrics / phase_timings).
    Unlike redact(), a number is kept under a key such as `prompt_tokens`: it is a
    count, not a credential. A non-numeric value under a secret-looking key is
    still withheld."""
    if isinstance(value, dict):
        return {str(k): ("[REDACTED]" if _is_secret_key(k) and not (v is None or isinstance(v, (int, float, bool)))
                         else _counters(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_counters(v) for v in value]
    if value is None or isinstance(value, (int, float, bool)):
        return value
    return redact(value)


def config_fingerprint(config: dict) -> str:
    encoded = json.dumps(redact(config), sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def _git_state(repo_root: Path) -> tuple[str | None, bool | None]:
    # An exported package nested under another checkout is not that checkout.
    if not (repo_root / ".git").exists():
        return None, None
    try:
        revision = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo_root, check=True,
                                  capture_output=True, text=True, timeout=5,
                                  env=without_model_keys()).stdout.strip()
        dirty = bool(subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"],
                                    cwd=repo_root, check=True, capture_output=True,
                                    text=True, timeout=5,
                                    env=without_model_keys()).stdout.strip())
        return revision or None, dirty
    except (OSError, subprocess.SubprocessError):
        return None, None


def source_fingerprint(root: Path) -> dict:
    """Attest the source bytes, including dirty/untracked Python modules.

    Local configuration and runtime artifacts are intentionally excluded.
    The separately redacted config fingerprint identifies configuration.
    """
    digest = hashlib.sha256()
    count = 0
    for path in sorted((root / "harness").rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        relative = path.relative_to(root).as_posix().encode()
        content = path.read_bytes()
        digest.update(relative + b"\0" + hashlib.sha256(content).digest())
        count += 1
    return {"sha256": digest.hexdigest() if count else None, "files": count,
            "scope": "harness/**/*.py"}


class RunManifest:
    """Persist lifecycle snapshots for one run without storing live credentials."""

    def __init__(self, data: dict, output_dir: Path):
        self.data = data
        self.output_dir = output_dir
        self.path = output_dir / f"{data['run_id']}.json"
        self.ledger_path = output_dir / "ledger.jsonl"

    @classmethod
    def start(cls, *, run_id: str, target_identifier: str, config: dict,
              cache_namespace: str | None = None, output_dir: Path | str | None = None,
              repo_root: Path | str | None = None, model_versions: dict | None = None,
              tool_versions: dict | None = None, unsafe_mode: dict | None = None,
              target_url: str = "") -> "RunManifest":
        """Start the run's manifest. `unsafe_mode` is the acknowledgement of an
        admitted unsafe-mode run (server_admission.admit_unsafe_mode), None for a
        safe run; an unsafe run is also listed in the unsafe-run index beside the
        manifests, by `target_url` (else `target_identifier`), for the report banner."""
        out = Path(output_dir or Path(__file__).parent / "run-output")
        root = Path(repo_root or Path(__file__).parent.parent)
        revision, dirty = _git_state(root)
        # Which slots send prompts off-host (cloud models) and whether
        # ollama.allow_cloud_models opted in, from the config and the models the
        # agents resolved. A run that would be refused records refused: true.
        from harness.model_egress import egress_state
        egress = egress_state(config, (model_versions or {}).get("agents"))
        data = {
            "schema_version": SCHEMA_VERSION, "run_id": run_id,
            "git": {"revision": revision, "dirty": dirty},
            "source": source_fingerprint(root),
            "config": redact(deepcopy(config)), "config_fingerprint": config_fingerprint(config),
            "cache_namespace": cache_namespace, "target_identifier": target_identifier,
            "model_versions": redact(model_versions or {}),
            "model_egress": redact(egress),
            "tool_versions": redact(tool_versions or {"python": platform.python_version(),
                                                        "platform": platform.platform()}),
            "started_at": time.time(), "finished_at": None, "request_count": None,
            "confirmed_issues": None, "operational_errors": [],
            "completion_status": "running", "degraded": False, "model_metrics": None,
            "phase_timings": None, "sqlmap_targeting": None,
            "measurement": {"fixture_kind": "unscored", "precision": None, "recall": None,
                            "scoring_limitation": "No independent expected-case mapping supplied"},
        }
        # The outbound throttle the run started under (and who set it).
        from harness import global_throttle
        data["throttle"] = {"at_start": global_throttle.throttle.audit_state()}
        # validators.active_enabled at the start (and who set it last).
        from harness import safety_gate
        data["active_enabled"] = {"at_start": safety_gate.active_enabled_state()}
        # O11: the model-call pacer's values in force (ollama.rate_limit, read off
        # the live shared limiter) and its process-lifetime counters.
        from harness import rate_limiter
        data["model_rate_limit"] = {"at_start": rate_limiter.pacer_state()}
        # Whether the run is an unsafe-mode run, and the acknowledgement it ran under.
        from harness import unsafe_mode as _unsafe_mode
        data["unsafe_mode"] = _unsafe_mode.manifest_block(redact(unsafe_mode) if unsafe_mode else None)
        # The traffic marker header this run's requests carry (or that it is off).
        from harness import traffic_marker
        data["traffic_marker"] = traffic_marker.manifest_block(config, run_id)
        manifest = cls(data, out)
        manifest._persist(append_ledger=True)
        if unsafe_mode is not None:
            _unsafe_mode.record_run(out, run_id=run_id, target=target_url or target_identifier,
                                    ack=data["unsafe_mode"]["acknowledgement"], kind="investigate")
        return manifest

    def finish(self, status: str, *, result: dict | None = None, error: str | None = None,
               request_ceiling: dict | None = None, cancel: dict | None = None) -> None:
        result = result or {}
        # Why the run was cancelled ({cancelled, reason, at}; RunContext.cancel.state()).
        if cancel is not None:
            self.data["cancel"] = dict(cancel)
        # Every throttle change made while the run was live (Burp /settings,
        # config), the setting it ended under, and its request-ceiling outcome.
        from harness import global_throttle
        self.data["throttle"] = {**(self.data.get("throttle") or {}),
                                 "at_finish": global_throttle.throttle.audit_state(),
                                 "changes": global_throttle.throttle.changes(
                                     since=self.data.get("started_at"))}
        # Every active_enabled toggle made while the run was live.
        from harness import safety_gate
        self.data["active_enabled"] = {**(self.data.get("active_enabled") or {}),
                                       "at_finish": safety_gate.active_enabled_state(),
                                       "changes": safety_gate.active_enabled_changes(
                                           since=self.data.get("started_at"))}
        # O11: the pacer at the finish, and the run's share of its counters (the
        # difference; a run overlapping another shares the one process-wide pacer).
        from harness import rate_limiter
        pacer = dict(self.data.get("model_rate_limit") or {})
        pacer["at_finish"] = rate_limiter.pacer_state()
        if isinstance(pacer.get("at_start"), dict):
            pacer["during_run"] = {
                key: round(pacer["at_finish"][key] - pacer["at_start"].get(key, 0), 3)
                for key in rate_limiter.PACER_COUNTERS}
        self.data["model_rate_limit"] = pacer
        if request_ceiling is not None:
            self.data["request_ceiling"] = _counters(request_ceiling)
            if request_ceiling.get("exhausted"):
                self.data["stop_reason"] = "budget_exhausted"
        errors = list(result.get("errors") or [])
        instrumentation = result.get("instrumentation") or {}
        if error:
            errors.append({"phase": "job", "error": error})
        from harness.assessment_health import assessment_health, headline_counts
        health = assessment_health(result.get("coverage"), errors,
                                   stopped_on_confirmation=result.get("stopped_on_confirmation", False))
        self.data.update({"finished_at": time.time(), "completion_status": status,
                          "request_count": result.get("request_count"),
                          "confirmed_issues": result.get("confirmed_issues"),
                          "operational_errors": redact(errors),
                          "degraded": bool(result.get("degraded") or errors or health["status"] == "incomplete"),
                          "assessment": health,
                          # Which exchanges the model reviewed, and why not the rest.
                          "model_review": redact(result.get("model_review")),
                          "finding_summary": redact(result.get("finding_summary")),
                          "confirmed_issue_refs": redact(result.get("confirmed_issue_refs", [])),
                          "confirmed_issues_unit": "proof_bound_cases",
                          "issue_accounting": redact(result.get("issue_accounting")),
                          # The per-case groups and their root causes, each beside its unit.
                          **headline_counts(result.get("issue_accounting")),
                          "worklist_summary": redact(result.get("worklist_summary")),
                          # Candidates folded into an exact duplicate before validation
                          # (arrival_dedupe.state; None when the run reported none).
                          "arrival_dedupe": _counters(result.get("arrival_dedupe")),
                          # The auditable executed-vs-inferred coverage
                          # breakdown (coverage_summary.summarize_coverage's
                          # output, already additive on CoverageTracker.report()),
                          # persisted here so a LATER reader (e.g. the MCP
                          # coverage resource) can see it without needing the
                          # live in-memory job result.
                          "coverage_audited": (result.get("coverage") or {}).get("audited"),
                          # E9: per-stage model usage and phase walls, read from the
                          # run's own instrumentation block (None when it has none).
                          "model_metrics": _counters(instrumentation.get("model_metrics")),
                          # What the run's model calls cost, and why they stopped
                          # (model_cost.RunSpend; None: not tracked).
                          "model_cost": redact(result.get("model_cost")),
                          "phase_timings": _counters(instrumentation.get("phase_timings")),
                          # sqlmap's held targets per endpoint family and the
                          # transport endpoints it skipped (None: sqlmap never asked).
                          "sqlmap_targeting": redact(instrumentation.get("sqlmap_targeting")),
                          # Whether each local model's context window held the
                          # largest prompt at run start (OllamaClient.context_preflight).
                          "context_preflight": _counters(instrumentation.get("context_preflight")),
                          # Routing calls, fail-opens and the fail-open rate.
                          "coordinator_routing": _counters(instrumentation.get("coordinator_routing"))})
        self._persist(append_ledger=True)

    def _persist(self, *, append_ledger: bool) -> None:
        # The manifest stream goes through the one emitter (harness.events);
        # the snapshot file and ledger.jsonl stay its sink, byte for byte.
        from harness import events
        events.emit("run_manifest", "manifest.snapshot",
                    {"run_id": self.data.get("run_id"),
                     "completion_status": self.data.get("completion_status"),
                     "ledger": append_ledger},
                    run_id=self.data.get("run_id") or "",
                    sink=lambda _ev: self._write_snapshot(append_ledger=append_ledger))

    def _write_snapshot(self, *, append_ledger: bool) -> None:
        self.output_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self.data, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, self.path)
        if append_ledger:
            with self.ledger_path.open("a", encoding="utf-8") as ledger:
                ledger.write(json.dumps(self.data, sort_keys=True) + "\n")

