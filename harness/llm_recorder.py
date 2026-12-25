"""Opt-in recording of model calls (`ollama.record`), off by default.

When enabled, every model call is appended as one JSON line to a per-run file
`<directory>/<run_id>.jsonl`: the run id, the model_stage label, the provider,
the model, the messages exactly as sent (after the provider boundary's
`security.sanitize_for_inference` and the prompt validator), the reply text
(a reasoning trace is never kept, as everywhere else), token counts, latency,
the outcome, the error class and the truncation flags.

Where the calls pass:
- every local call (Ollama or an OpenAI-compatible server) goes through
  `OllamaClient._chat`, which opens a call slot (`call_slot`) and submits it;
  `_send_with_retries` notes the messages and `_send_once` the reply text.
- a remote coordinator/critique provider (`provider: openai|anthropic`) does
  not touch OllamaClient; `llm_provider.build_provider` wraps it in
  `RecordingProvider`, and the provider notes its messages and reply the same way.

Safety properties:
- Nothing on the call path waits for the disk. `submit` builds a dict and puts it
  on a bounded queue (`put_nowait`); a full queue drops the record and counts it.
  A background thread scrubs, caps, serialises and writes. Every recorder error is
  caught and counted; none reaches the model call.
- What is written never includes request headers (no API key, cookie or
  Authorization header is ever part of a record). The texts were already
  redacted at the provider boundary; the writer redacts them again with
  `security.sanitize_data` (plus a remote provider's API key as a known value),
  so a caller that bypassed the boundary still cannot put a secret-named value
  on disk. The redaction is by name (docs/USER_MANUAL.md section 5): a secret
  under an unlisted name, or in prose, is recorded as the model saw it.
- Bounded: each record is cut to `max_call_bytes` (the longest texts are cut
  first, each cut marked in the text and listed under `truncated`); each run file
  stops at `max_run_bytes` with one `run_cap_reached` marker line.
- Files are created 0600 in a 0700 directory (POSIX); the default directory
  `harness/llm-recordings/` is git-ignored.

Where the files go (owner decision 2026-11-30): when the process stores into an
engagement ( `HARNESS_ENGAGEMENT_ID` or store.select_engagement_store),
a call is written to `harness/engagements/<key>/llm-recordings/<run_id>.jsonl`,
inside that engagement's own store directory, so close-engagement exports and
removes it with the engagement's other data. This wins over `directory`, which
is used only when no engagement is bound: an operator-set path outside the
engagement would survive the close and break the per-engagement data handling.
The engagement is read when the call starts (on the call path, no disk access);
a call whose engagement directory is gone by the time the writer runs (closed
meanwhile) is dropped and counted, never written elsewhere or re-created.
"""
from __future__ import annotations

import atexit
import contextlib
import contextvars
import datetime as _dt
import importlib
import json
import logging
import os
import queue
import re
import sys
import threading
import time
from pathlib import Path
from typing import Any

from harness.model_key_env import without_model_keys

log = logging.getLogger("harness.llm_recorder")


def _is_windows() -> bool:
    return os.name == "nt"


def restrict_windows_acl(path, *, directory: bool) -> bool:
    """O7: owner-only permissions on Windows, where chmod is skipped: inheritance removed
    and full control granted to the current user only (`icacls <path> /inheritance:r
    /grant:r "<user>:(OI)(CI)F"`; a file takes `<user>:F`). Best effort: a failure is
    logged and returns False, and never blocks the recording or the run."""
    import getpass
    import subprocess
    try:
        user = os.environ.get("USERNAME") or getpass.getuser()
        domain = os.environ.get("USERDOMAIN")
        principal = f"{domain}\\{user}" if domain else user
        grant = f"{principal}:(OI)(CI)F" if directory else f"{principal}:F"
        done = subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", grant],
                              capture_output=True, text=True, timeout=15, check=False,
                              env=without_model_keys())
        if done.returncode != 0:
            log.warning("llm_recorder: owner-only ACL not set on %s (icacls exit %s: %s)", path,
                        done.returncode, (done.stderr or done.stdout or "").strip()[:200])
            return False
        return True
    except Exception as exc:  # boundary: icacls missing, timeout, no user name; warned, never fatal
        log.warning("llm_recorder: owner-only ACL not set on %s (%s)", path, type(exc).__name__)
        return False

RECORD_VERSION = 1
DEFAULTS = {
    "enabled": False,
    "directory": "harness/llm-recordings",
    "bodies": True,
    "max_call_bytes": 262_144,
    "max_run_bytes": 67_108_864,
}
_MIN_CALL_BYTES = 4_096
_QUEUE_SIZE = 1_000
_OPEN_FILES = 16
_RUN_CAP_RESERVE = 512   # room for the run_cap_reached marker
_REPO_ROOT = Path(__file__).resolve().parent.parent
_TRUNC_MARK = "...[recorder truncated {n} bytes]"
_SAFE_RUN_ID = re.compile(r"[^A-Za-z0-9_.-]")
_PROCESS_RUN_ID = f"no-run-{os.getpid()}-{time.strftime('%Y%m%dT%H%M%S')}"

ENGAGEMENT_SUBDIR = "llm-recordings"   # data_maintenance._RECORDINGS_DIRNAME

_SLOT: contextvars.ContextVar["dict | None"] = contextvars.ContextVar(
    "harness_llm_record_slot", default=None)


def parse_record_settings(section) -> dict | None:
    """`ollama.record`, strictly: None when absent or `enabled: false` (no recorder).
    An unknown key or a wrong type raises at startup, like the other ollama keys."""
    if section is None:
        return None
    if not isinstance(section, dict):
        raise ValueError("invalid ollama config: ollama.record must be a mapping, "
                         f"got {type(section).__name__}")
    unknown = sorted(set(section) - set(DEFAULTS))
    if unknown:
        raise ValueError(f"invalid ollama config: unknown ollama.record key(s) {unknown}; "
                         f"expected {sorted(DEFAULTS)}")
    settings = {**DEFAULTS, **section}
    for key in ("enabled", "bodies"):
        if type(settings[key]) is not bool:
            raise ValueError(f"invalid ollama config: ollama.record.{key} must be an unquoted "
                             f"true or false, got {settings[key]!r}")
    if not isinstance(settings["directory"], str) or not settings["directory"].strip():
        raise ValueError("invalid ollama config: ollama.record.directory must be a non-empty path")
    for key in ("max_call_bytes", "max_run_bytes"):
        value = settings[key]
        if type(value) is not int or value < _MIN_CALL_BYTES:
            raise ValueError(f"invalid ollama config: ollama.record.{key} must be an integer "
                             f">= {_MIN_CALL_BYTES}, got {value!r}")
    if settings["max_run_bytes"] < settings["max_call_bytes"]:
        raise ValueError("invalid ollama config: ollama.record.max_run_bytes must be at least "
                         "max_call_bytes")
    return settings if settings["enabled"] else None


def resolve_directory(directory: str) -> Path:
    """A relative directory is taken from the repository root, not the cwd."""
    path = Path(directory).expanduser()
    return path if path.is_absolute() else _REPO_ROOT / path


_RECORDERS: dict[tuple, "Recorder"] = {}
_RECORDERS_LOCK = threading.Lock()


def from_config(section) -> "Recorder | None":
    """The process's recorder for these settings (one per directory and caps, so
    several clients writing the same run share one writer and one run budget),
    or None when recording is off."""
    settings = parse_record_settings(section)
    if settings is None:
        return None
    key = (str(resolve_directory(settings["directory"])), settings["bodies"],
           settings["max_call_bytes"], settings["max_run_bytes"])
    with _RECORDERS_LOCK:
        recorder = _RECORDERS.get(key)
        if recorder is None:
            recorder = _RECORDERS[key] = Recorder(
                directory=Path(key[0]), bodies=settings["bodies"],
                max_call_bytes=settings["max_call_bytes"], max_run_bytes=settings["max_run_bytes"])
        return recorder


def current_engagement_dir() -> Path | None:
    """The bound engagement's store directory (one database per engagement), or None for the legacy
    single store, read from harness.store when it is loaded (path arithmetic
    only, no disk access, never raises). When the store is not loaded yet, see
    _pending_engagement_id."""
    module = sys.modules.get("harness.store")
    try:
        if module is not None:
            engagement_id = module.active_engagement()
            return module.engagement_store_dir(engagement_id) if engagement_id else None
    except Exception:  # boundary: recording never fails the call; no engagement directory
        return None
    return None


def _pending_engagement_id() -> str | None:
    """HARNESS_ENGAGEMENT_ID while harness.store is not loaded yet: the store
    selects that engagement when first imported, so the writer thread imports it
    and writes into that engagement (the call path never imports the store)."""
    if "harness.store" in sys.modules:
        return None
    value = os.environ.get("HARNESS_ENGAGEMENT_ID")
    return value or None


@contextlib.contextmanager
def call_slot(recorder: "Recorder | None", **fields):
    """Open the slot one model call notes its messages and reply into, and submit
    it when the call ends. With no recorder this is a no-op. The caller sets
    slot["outcome"]/["error"]/["measurement"]; the exception, if any, propagates.
    `run_id` is the run the call is made for (None: outside any run)."""
    if recorder is None:
        yield None
        return
    slot = {"started": time.monotonic(), "ts": time.time(), "run_id": None, **fields}
    token = _SLOT.set(slot)
    try:
        yield slot
    except BaseException as exc:
        slot.setdefault("error", exc)
        raise
    finally:
        _SLOT.reset(token)
        recorder.submit(slot)


def note(**fields) -> None:
    """Called at the seams: add the messages as sent / the reply text to the open
    slot. A no-op (one ContextVar read) when no call is being recorded."""
    slot = _SLOT.get()
    if slot is not None:
        slot.update(fields)


def _utf8_len(text: str) -> int:
    return len(text.encode("utf-8", "surrogatepass"))


def _cut(text: str, limit: int) -> str:
    """`text` cut to at most `limit` UTF-8 bytes, marker included."""
    size = _utf8_len(text)
    if size <= limit:
        return text
    mark = _TRUNC_MARK.format(n=size)
    keep = max(0, limit - _utf8_len(mark))
    head = text.encode("utf-8", "surrogatepass")[:keep].decode("utf-8", "ignore")
    return head + _TRUNC_MARK.format(n=size - _utf8_len(head))


def _fit_texts(texts: list[str], budget: int) -> tuple[list[str], list[int]]:
    """Share `budget` bytes among texts: short ones keep everything, the longest
    are cut to an equal share. Returns the texts and the indexes that were cut."""
    sizes = [_utf8_len(t) for t in texts]
    if sum(sizes) <= budget:
        return texts, []
    order = sorted(range(len(texts)), key=lambda i: sizes[i])
    remaining, allowance = budget, {}
    for position, index in enumerate(order):
        share = remaining // (len(order) - position)
        allowance[index] = min(sizes[index], max(0, share))
        remaining -= allowance[index]
    cut = [i for i in range(len(texts)) if allowance[i] < sizes[i]]
    return [_cut(t, allowance[i]) if i in cut else t for i, t in enumerate(texts)], cut


class Recorder:
    def __init__(self, *, directory: Path, bodies: bool = True,
                 max_call_bytes: int = 262_144,
                 max_run_bytes: int = 67_108_864):
        self.directory = Path(directory)
        self.bodies = bodies
        self.max_call_bytes = max_call_bytes
        self.max_run_bytes = max_run_bytes
        self._queue: "queue.Queue[dict | None]" = queue.Queue(maxsize=_QUEUE_SIZE)
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._start_lock = threading.Lock()
        self._run_bytes: dict[str, int] = {}
        self._run_capped: set[str] = set()
        self._seq: dict[str, int] = {}
        self._files: dict[str, Any] = {}
        self._warned = False
        self.counts = {"submitted": 0, "written": 0, "dropped_queue_full": 0,
                       "dropped_run_cap": 0, "dropped_engagement_gone": 0, "truncated": 0,
                       "write_errors": 0}

    # -- call path (must never raise, never block) ---------------------------------
    def submit(self, slot: dict) -> None:
        try:
            item = self._snapshot(slot)
            self._ensure_thread()
            self._queue.put_nowait(item)
            self.counts["submitted"] += 1
        except queue.Full:
            self.counts["dropped_queue_full"] += 1
        except Exception:  # boundary: recording never fails the call; counted
            self.counts["write_errors"] += 1
            self._warn("could not queue a record")

    def _snapshot(self, slot: dict) -> dict:
        """Plain values only, read now; the writer thread does everything costly."""
        error = slot.get("error")
        measurement = slot.get("measurement") or getattr(error, "inference_usage", None) or {}
        outcome = measurement.get("outcome") or ("ok" if error is None else "error")
        if error is not None and type(error).__name__ == "CancelledError":
            outcome = "cancelled"
        messages = slot.get("messages") or []
        engagement_dir = current_engagement_dir()
        return {
            "engagement_dir": str(engagement_dir) if engagement_dir is not None else None,
            "engagement_env": None if engagement_dir is not None else _pending_engagement_id(),
            "run_id": slot.get("run_id"),
            "ts": slot.get("ts"),
            "stage": slot.get("stage"),
            "provider": slot.get("provider"),
            "api": slot.get("api"),
            "model": slot.get("model"),
            "messages": [{"role": str(m.get("role", "")), "content": m.get("content", "")}
                         for m in messages if isinstance(m, dict)],
            "reply": slot.get("reply"),
            "known_values": tuple(v for v in slot.get("known_values", ()) if v),
            "prompt_tokens": measurement.get("prompt_tokens"),
            "completion_tokens": measurement.get("completion_tokens"),
            "latency_ms": round((time.monotonic() - slot["started"]) * 1000.0, 1),
            "queue_ms": measurement.get("queue_ms"),
            "generation_ms": measurement.get("generation_ms"),
            "outcome": outcome,
            "error_class": None if error is None else type(error).__name__,
            "context_truncated": measurement.get("context_truncated"),
            "done_reason": slot.get("done_reason"),
            "thinking_chars": measurement.get("thinking_chars"),
        }

    def _ensure_thread(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        # Its own lock: self._lock is held by the writer during disk I/O, and the
        # call path must never wait for that.
        with self._start_lock:
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._drain, name="llm-recorder",
                                                daemon=True)
                self._thread.start()

    # -- writer thread -------------------------------------------------------------
    def _drain(self) -> None:
        while True:
            item = self._queue.get()
            try:
                if item is not None:
                    self._write(item)
            except Exception:  # boundary: the writer thread outlives one bad record; counted
                self.counts["write_errors"] += 1
                self._warn("could not write a record")
            finally:
                self._queue.task_done()

    def flush(self, timeout: float = 5.0) -> bool:
        """Wait until every queued record is written (tests, shutdown). True when drained."""
        deadline = time.monotonic() + timeout
        while self._queue.unfinished_tasks:
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.01)
        with self._lock:
            for handle in self._files.values():
                with contextlib.suppress(Exception):
                    handle.flush()
        return True

    def build_line(self, item: dict, seq: int) -> str:
        """The JSON line for one record: scrubbed, then cut to max_call_bytes."""
        from harness import security
        known = item.pop("known_values", ())
        record = {"v": RECORD_VERSION, "type": "model_call", "seq": seq,
                  "ts": _dt.datetime.fromtimestamp(item.pop("ts") or time.time(),
                                                   _dt.timezone.utc).isoformat(), **item}
        texts = [m["content"] if isinstance(m["content"], str) else json.dumps(m["content"])
                 for m in record["messages"]]
        reply = record["reply"]
        texts.append(reply if isinstance(reply, str) else "" if reply is None else str(reply))
        original_bytes = [_utf8_len(t) for t in texts]
        texts = [security.sanitize_data(t, known_values=known) for t in texts]
        record["message_bytes"] = original_bytes[:-1]
        record["reply_bytes"] = original_bytes[-1] if reply is not None else None
        record["bodies"] = self.bodies
        record["truncated"] = False
        if not self.bodies:
            texts = [""] * len(texts)
        skeleton = dict(record, messages=[dict(m, content="") for m in record["messages"]],
                        reply="", truncated={"fields": ["reply"] * len(texts),
                                             "max_call_bytes": self.max_call_bytes})
        budget = self.max_call_bytes - _utf8_len(json.dumps(skeleton, ensure_ascii=False)) - 64
        line = ""
        for _attempt in range(4):
            fitted, cut = _fit_texts(texts, max(0, budget))
            for message, text in zip(record["messages"], fitted[:-1]):
                message["content"] = text
            record["reply"] = fitted[-1] if reply is not None else None
            record["truncated"] = False
            if cut:
                names = [f"messages[{i}]" for i in cut if i < len(texts) - 1]
                if len(texts) - 1 in cut:
                    names.append("reply")
                record["truncated"] = {"fields": names, "max_call_bytes": self.max_call_bytes}
            line = json.dumps(record, ensure_ascii=False)
            over = _utf8_len(line) - self.max_call_bytes
            if over <= 0:
                break
            budget -= over + 256    # JSON escaping made the texts longer than counted
        if _utf8_len(line) > self.max_call_bytes:   # metadata alone too large: drop texts
            for message in record["messages"]:
                message["content"] = ""
            record["reply"] = None
            record["truncated"] = {"fields": ["all"], "max_call_bytes": self.max_call_bytes}
            line = json.dumps(record, ensure_ascii=False)
        if record["truncated"]:
            self.counts["truncated"] += 1
        return line

    def _target_directory(self, item: dict) -> tuple[Path, Path | None]:
        """(directory to write into, the engagement store directory or None)."""
        engagement_dir = item.pop("engagement_dir", None)
        pending = item.pop("engagement_env", None)
        if engagement_dir is None and pending:
            # Loading the store selects HARNESS_ENGAGEMENT_ID, as any store use would. By name:
            # the recorder sits below the store, which this module only ever looks up.
            importlib.import_module("harness.store")
            engagement_dir = current_engagement_dir()
        if engagement_dir is None:
            return self.directory, None
        return Path(engagement_dir) / ENGAGEMENT_SUBDIR, Path(engagement_dir)

    def _write(self, item: dict) -> None:
        directory, engagement_dir = self._target_directory(item)
        if engagement_dir is not None and (engagement_dir.is_symlink() or not engagement_dir.is_dir()):
            self.counts["dropped_engagement_gone"] += 1
            return
        run_key = _SAFE_RUN_ID.sub("_", item.get("run_id") or _PROCESS_RUN_ID)[:120]
        path = directory / f"{run_key}.jsonl"
        file_key = os.path.abspath(path)
        with self._lock:
            if file_key in self._run_capped:
                self.counts["dropped_run_cap"] += 1
                return
            seq = self._seq.get(file_key, 0) + 1
            line = self.build_line(item, seq) + "\n"
            used = self._run_bytes.get(file_key)
            if used is None:
                used = path.stat().st_size if path.exists() else 0
            size = _utf8_len(line)
            if used + size > self.max_run_bytes - _RUN_CAP_RESERVE:
                self._run_capped.add(file_key)
                self.counts["dropped_run_cap"] += 1
                line = json.dumps({"v": RECORD_VERSION, "type": "run_cap_reached", "seq": seq,
                                   "run_id": item.get("run_id"),
                                   "max_run_bytes": self.max_run_bytes,
                                   "note": "later calls of this run were not recorded"}) + "\n"
                size = _utf8_len(line)
            handle = self._handle(file_key, path, engagement_dir is not None)
            handle.write(line)
            handle.flush()
            self._seq[file_key] = seq
            self._run_bytes[file_key] = used + size
            if file_key not in self._run_capped:
                self.counts["written"] += 1

    def _handle(self, file_key: str, path: Path, in_engagement: bool = False):
        handle = self._files.get(file_key)
        if handle is not None:
            return handle
        while len(self._files) >= _OPEN_FILES:
            _, old = self._files.popitem()
            with contextlib.suppress(Exception):
                old.close()
        new_dir = not path.parent.is_dir()
        if in_engagement:
            # Only the llm-recordings/ folder is created: the engagement directory
            # itself (claimed by the store, with its manifest) must already exist.
            path.parent.mkdir(exist_ok=True, mode=0o700)
            if os.name != "nt":
                path.parent.chmod(0o700)
        else:
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        new_file = not path.exists()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        handle = self._files[file_key] = os.fdopen(fd, "a", encoding="utf-8")
        if _is_windows():
            # O7 (owner question 51): chmod is no boundary on Windows; owner-only ACLs.
            if new_dir or in_engagement:
                restrict_windows_acl(path.parent, directory=True)
            if new_file:
                restrict_windows_acl(path, directory=False)
        return handle

    def release_directory(self, directory: Path) -> None:
        """Write out what is queued, then close every file under `directory` and
        forget its run budgets (store.close_engagement calls this before it moves
        an engagement's store aside). Never raises."""
        try:
            self.flush(timeout=2.0)
            root = os.path.abspath(directory) + os.sep
            with self._lock:
                for key in [k for k in self._files if k.startswith(root)]:
                    with contextlib.suppress(Exception):
                        self._files.pop(key).close()
                for state in (self._run_bytes, self._seq):
                    for key in [k for k in state if k.startswith(root)]:
                        state.pop(key, None)
                self._run_capped = {k for k in self._run_capped if not k.startswith(root)}
        except Exception:  # boundary: recording never fails the call; warned
            self._warn("could not release an engagement's recordings")

    def _warn(self, what: str) -> None:
        level = logging.DEBUG if self._warned else logging.WARNING
        self._warned = True
        log.log(level, "llm recorder: %s; the model call is unaffected (counts: %s)",
                what, self.counts)

    def stats(self) -> dict:
        return {"directory": str(self.directory), "engagement_subdir": ENGAGEMENT_SUBDIR,
                "bodies": self.bodies,
                "max_call_bytes": self.max_call_bytes, "max_run_bytes": self.max_run_bytes,
                **self.counts}


class RecordingProvider:
    """Wraps a remote Provider (openai/anthropic) so its calls are recorded the
    same way OllamaClient's are. The provider notes its messages and reply; this
    opens the slot, reads the stage label and settles the measurement."""

    def __init__(self, inner, recorder: Recorder, label: str = "unlabelled", breaker=None):
        self._inner = inner
        self._recorder = recorder
        self._staged_label, self._staged_breaker = label, breaker
        self.name = getattr(inner, "name", "remote")

    def with_stage(self, label: str, breaker=None) -> "RecordingProvider":
        """This provider with its records labelled `label` and filed under the run whose
        breaker is given (ollama_client.staged / on_run, as for a local client)."""
        return RecordingProvider(self._inner, self._recorder, label,
                                 breaker or self._staged_breaker)

    @property
    def cost(self):
        return getattr(self._inner, "cost", None)

    def with_spend(self, spend) -> "RecordingProvider":
        """This provider with its calls charged to a run's ledger (model_cost.with_run)."""
        return RecordingProvider(self._inner.with_spend(spend), self._recorder,
                                 self._staged_label, self._staged_breaker)

    async def chat_json(self, model, system_prompt, user_prompt, temperature=0.1, **kw):
        with call_slot(self._recorder, provider=self.name, api=self.name, model=model,
                       stage=self._staged_label,
                       run_id=getattr(self._staged_breaker, "run_id", "") or None,
                       known_values=(getattr(self._inner, "_api_key", ""),)) as slot:
            result = await self._inner.chat_json(model, system_prompt, user_prompt,
                                                 temperature=temperature, **kw)
            slot["measurement"] = getattr(result, "measurement", None)
            return result

    chat_json_metered = chat_json


def release_engagement_directory(directory) -> None:
    """Every recorder in this process lets go of files under `directory`."""
    for recorder in list(_RECORDERS.values()):
        recorder.release_directory(Path(directory))


def _flush_all_at_exit() -> None:
    for recorder in list(_RECORDERS.values()):
        with contextlib.suppress(Exception):
            recorder.flush(timeout=2.0)


atexit.register(_flush_all_at_exit)
