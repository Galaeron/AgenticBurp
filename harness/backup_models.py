"""Backup models: the operator's ranked list for a role, used when its model does not answer.

`model_backups.<role>` lists, best first, the models that may stand in for the role's own
(coordinator, agents, iterative, helpers). An entry is a model name on the same
server, or `{model, base_url, api_key_env}` for another (backup_settings.py). Without a list nothing here runs.

There is no silent change:

- every call asks the role's own model first. A backup is asked only for a named reason:
  `not_reachable` (no connection, timeout, 5xx, no such model, the breaker open) or `limit`
  (429, or an account without credit). A reply that cannot be read, a prompt that does not
  fit, a spent `ollama.max_cost_usd`, a refused key and a full local pacer are none;
- each use is recorded with time, role, both models and the reason: in the run's events,
  in its handoff, and in the `model` of every finding the call had a part in (`label`),
  which the report shows beside the finding;
- a prompt never goes further out than the role's own model takes it (this machine, a server of
  the operator's, any other; a cloud model counts as the last) unless that backup is named in
  `model_backups.off_machine_allowed`. `ollama.allow_cloud_models` is asked as well: this
  list adds a condition and lifts none;
- the run's `ollama.max_cost_usd` holds: with it set, a backup off this machine whose server
  states no cost needs a `price_per_million` of its own, or the start is refused.

When no backup answers, the caller gets the error of the role's own model, as without a list.
"""
from __future__ import annotations

import contextlib
import logging
import threading
import time
import weakref
from collections import OrderedDict
from collections.abc import Iterator
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Any

from harness import circuit_breaker, model_access
from harness.backup_settings import MARK, Backup, of_settings
from harness.ollama_client_errors import (OllamaError, OllamaModelNotFoundError, OllamaRateLimitedError,
                                          OllamaTransientError, ModelServiceRefusedError)

log = logging.getLogger("harness.backup_models")

__all__ = ["BackupModels", "MARK", "answered_by", "attach", "for_run", "label", "last_label", "report_lines",
           "reason_of", "role_of", "watch"]

NOT_REACHABLE, LIMIT = "not_reachable", "limit"
# The label of a call (ollama_client.staged) -> its role; every other label is an agent's name.
_ROLE_OF = {"routing": "coordinator", "respin": "coordinator", "rediscovery": "coordinator",
            "objective_completion": "coordinator", "iterative": "iterative", "planner": "helpers",
            "escalation": "helpers", "allocation": "helpers", "self_ownership": "helpers",
            "surface_priority": "helpers"}
_RUNS_KEPT, _ROWS_KEPT = 64, 500


def role_of(stage: str) -> str | None:
    from harness.ollama_client import UNLABELLED
    return None if not stage or stage == UNLABELLED else _ROLE_OF.get(stage, "agents")


def reason_of(error: BaseException) -> str:
    """The named reason `error` gives for asking a backup, or "" when it gives none."""
    if isinstance(error, OllamaRateLimitedError):
        return LIMIT
    if isinstance(error, ModelServiceRefusedError):
        return LIMIT if error.kind == "out_of_credit" else ""
    if isinstance(error, (OllamaTransientError, OllamaModelNotFoundError, circuit_breaker.CircuitOpenError)):
        return NOT_REACHABLE
    return ""


# -- what was switched -----------------------------------------------------------

_WATCHING: ContextVar[tuple[list[dict], ...]] = ContextVar("backup_models_watching", default=())
# This task's last call: the model it was for, and the switch that answered it (None: none did).
_LAST: ContextVar[tuple[str, dict | None]] = ContextVar("backup_models_last", default=("", None))
_runs: "OrderedDict[str, dict]" = OrderedDict()
_lock = threading.Lock()


@contextlib.contextmanager
def watch() -> Iterator[list[dict]]:
    """The switches made inside the block, in this task and the ones it starts."""
    seen: list[dict] = []
    token = _WATCHING.set((*_WATCHING.get(), seen))
    try:
        yield seen
    finally:
        _WATCHING.reset(token)


def label(model: str, switches: list[dict]) -> str:
    """`model` as a finding records it: with the backups that answered in its place."""
    groups: "OrderedDict[tuple[str, str, str], list[dict]]" = OrderedDict()
    for s in switches:
        if s["answered"]:
            groups.setdefault((s["from"], s["to"], s["reason"]), []).append(s)
    notes = [f"{MARK}{to} answered {len(g)} call(s) for {own} ({why}, first at {g[0]['at']})"
             for (own, to, why), g in groups.items()]
    return "; ".join([model, *notes])


def answered_by(model: str) -> str:
    """The model that answered this task's last call for `model` (the effort ledger's rows)."""
    own, row = _LAST.get()
    return row["to"] if row and own == model else model


def last_label(model: str) -> str:
    """`label` for the findings of one call: this task's last for `model`."""
    own, row = _LAST.get()
    return label(model, [row]) if row and own == model else model


def for_run(run_id: str) -> dict | None:
    """{"count", "switches"} of a run, or None when it made no switch."""
    with _lock:
        kept = _runs.get(run_id or "")
        return {"count": kept["count"], "switches": [dict(r) for r in kept["switches"]]} if kept else None


def report_lines(switches: dict | None, *, limit: int = 25) -> list[str]:
    """The handoff's lines on a run's switches."""
    if not switches:
        return []
    lines = [f"**Backup models asked: {switches['count']} time(s).**"]
    lines += [f"- {r['at']} {r['role']}: `{r['to']}` for `{r['from']}` ({r['reason']})"
              + ("" if r["answered"] else ", which did not answer either") for r in switches["switches"][:limit]]
    return [*lines, ""]


def _record(row: dict) -> None:
    for seen in _WATCHING.get():
        seen.append(row)
    with _lock:
        kept = _runs.setdefault(row["run_id"], {"count": 0, "switches": []})
        kept["count"] += 1
        if len(kept["switches"]) < _ROWS_KEPT:
            kept["switches"].append(row)
        while len(_runs) > _RUNS_KEPT:
            _runs.popitem(last=False)


# -- asking ----------------------------------------------------------------------

class BackupModels:
    """The backups of one model client."""

    def __init__(self, ranked: dict[str, tuple[Backup, ...]], allowed: frozenset[str], make_client: Any):
        self.ranked, self.allowed = ranked, allowed
        # Made and checked at the start, so that a wrong setting refuses the run there.
        self._clients: dict[Backup, Any] = {b: make_client(b) for entries in ranked.values() for b in entries
                                            if b.base_url or b.price}
        # Each backup has a breaker of its own beside the run's: a model that does not answer
        # must not close the way to the next.
        self._breakers: "weakref.WeakKeyDictionary[Any, dict]" = weakref.WeakKeyDictionary()

    def _client(self, own: Any, backup: Backup) -> Any:
        return self._clients.get(backup, own)

    def _breaker(self, run_breaker: Any, backup: Backup) -> Any:
        holder = run_breaker if run_breaker is not None else circuit_breaker.ollama_breaker_for(None)
        mine = self._breakers.setdefault(holder, {})
        if backup not in mine:
            mine[backup] = circuit_breaker.OllamaCircuitBreaker(
                f"backup:{backup.model}", run_id=getattr(run_breaker, "run_id", "") or "")
        return mine[backup]

    def _kept_here(self, own: Any, model: str, client: Any, backup: Backup) -> bool:
        """Whether this backup would take the prompts further out without the operator's word."""
        return (_how_far(client, backup.model) > _how_far(own, model)
                and backup.model not in self.allowed)

    async def ask(self, own: Any, model: str, system_prompt: str, user_prompt: str, temperature: float,
                  *, stage: str, breaker: Any = None, **options: Any) -> Any:
        _LAST.set((model, None))
        role = role_of(stage)
        try:
            return await own._chat(model, system_prompt, user_prompt, temperature, stage=stage,
                                   breaker=breaker, **options)
        except (OllamaError, circuit_breaker.CircuitOpenError) as error:
            reason = reason_of(error)
            if not reason or role not in self.ranked:
                raise
            first = error
        run_id = getattr(breaker, "run_id", "") or ""
        for backup in self.ranked[role]:
            client = self._client(own, backup)
            if (client is own and backup.model == model) or self._kept_here(own, model, client, backup):
                if backup.model != model:
                    log.warning("backup model %s for %s not used: it is further out than the own model and "
                                "model_backups.off_machine_allowed does not name it", backup.model, role)
                continue
            row = {"at": datetime.fromtimestamp(time.time(), timezone.utc).isoformat(timespec="seconds"),
                   "run_id": run_id, "role": role, "stage": stage, "from": model, "to": backup.model,
                   "reason": reason, "answered": False}
            log.warning("model %s for %s: %s; asking backup model %s", model, role, reason, backup.model)
            own.audit_logger.log_security_event(
                event_type="model_switched", severity="warning", run_id=run_id,
                message=f"{role}: {model} -> {backup.model} ({reason})")
            try:
                reply = await client._chat(backup.model, system_prompt, user_prompt, temperature, stage=stage,
                                           breaker=self._breaker(breaker, backup), **options)
            except (OllamaError, circuit_breaker.CircuitOpenError) as error:
                failed = reason_of(error)
                # A reply that cannot be read is an answer; so its caller counts it, as ever.
                row["answered"] = getattr(error, "inference_usage", {}).get("completed") is True
                _record(row)
                if row["answered"]:
                    _LAST.set((model, row))
                    raise
                log.warning("backup model %s did not answer (%s)", backup.model, failed or type(error).__name__)
                continue
            except Exception as error:  # boundary: a backup's own fault never replaces the own model's error
                _record(row)
                log.warning("backup model %s failed (%s)", backup.model, type(error).__name__)
                continue
            row["answered"] = True
            _record(row)
            _LAST.set((model, row))
            return reply
        raise first


def _how_far(client: Any, model: str) -> int:
    """0 on this machine, 1 on a server of the operator's, 2 anywhere else."""
    from harness.ollama_client import is_cloud_model
    if is_cloud_model(model):
        return 2
    return {model_access.THIS_MACHINE: 0, model_access.OWN_HOST: 1}.get(client.access.destination, 2)


def attach(client: Any, settings: Any) -> Any:
    """`client` with the backups of the typed settings; the client as it is without any."""
    ranked = of_settings(settings)
    if ranked:
        from harness.ollama_client import OllamaClient, is_cloud_model
        from harness.ollama_client_wire import backend_options
        cfg = settings.ollama

        def make(backup: Backup) -> OllamaClient:
            url = backup.base_url or cfg.base_url
            there = cfg.model_copy(update={"api_key_env": backup.api_key_env if backup.base_url else cfg.api_key_env})
            options = backend_options(cfg)
            options["access"] = model_access.access_settings(there)
            here = model_access.serves_locally(url) and not cfg.forwards_remote
            price = backup.price or ((0.0, 0.0) if here else None)
            options["cost"] = {"max_cost_usd": cfg.max_cost_usd,
                               "price_per_million": {"input": price[0], "output": price[1]} if price else None}
            refused = model_access.model_endpoint_refusal(url)
            if refused:
                raise ValueError(refused)
            return OllamaClient(base_url=url, timeout_seconds=cfg.timeout_seconds,
                                num_ctx=cfg.num_ctx, seed=cfg.seed, transient_retries=cfg.transient_retries,
                                think=cfg.think, **options)
        for role, entries in ranked.items() if cfg.max_cost_usd is not None else ():
            for b in entries:
                url = b.base_url or cfg.base_url
                if b.price is None and not model_access.is_openrouter(url) and (
                        is_cloud_model(b.model) or cfg.forwards_remote or not model_access.serves_locally(url)):
                    raise ValueError(f"model_backups.{role}: {b.model} runs off this machine and its server states no "
                                     "cost, so ollama.max_cost_usd cannot hold it: give the entry a price_per_million")
        client.backups = BackupModels(ranked, frozenset(settings.model_backups.off_machine_allowed), make)
    return client
