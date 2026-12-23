"""The audit log's file: hash-chained across rotation, archived not deleted, and verifiable.

The audit log used to claim to be tamper-evident while a RotatingFileHandler deleted its
oldest file on every rotation, and each line's `previous_hash` was the hash of the previous
event's content alone, so a deleted, truncated or reordered file left no trace. Now:

- Every line carries `previous_hash` and `chain_hash`, where
  chain_hash = sha256(previous_hash + "\\n" + the line's JSON without chain_hash).
  The first line of a chain has previous_hash GENESIS.
- A new file starts from the previous file's final chain hash, so the chain runs across
  every file.
- Rotation moves the full file into `<log dir>/audit-archive/<name>.<seq>` and appends an
  entry to the manifest `<log>.manifest.jsonl`: seq, file, first previous hash, final
  hash, line count and the file's sha256. Nothing is deleted by rotation.
- Retention (`max_archives`, None = keep all) may delete the oldest archives; each
  deletion is appended to the manifest AND written into the chain as an
  `audit.retention_deleted` event carrying a checkpoint over EVERY deletion so far
  (`deleted_through_seq` and a digest of the deleted files' seq, final hash and sha256).
  The newest such event always lives in a surviving file, so the deletions verify even
  after the files that recorded earlier ones are gone.
- A log written before chaining (lines without chain_hash, or the old `<log>.1`..`<log>.N`
  backups) is moved into the archive at first open and listed in the manifest as
  `pre_chain`, with its sha256; the verifier reports it as pre-chain, not as verified.

Every write takes an OS lock on `<log>.lock`, reads the chain head from the file's last
line, appends, and closes: several processes may share one audit log without forking the
chain. `verify(log_file)` checks it all and returns a report; `python -m
harness.events_audit_chain <log>` prints it.

Limit: removing lines from the END of the current (not yet rotated) file cannot be told
from a log that simply stopped there; every rotated file is pinned by the manifest and by
the next file's first previous_hash.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import sys
import time
from contextlib import contextmanager
from pathlib import Path

GENESIS = "0" * 64
ARCHIVE_DIR = "audit-archive"
RETENTION_EVENT = "audit.retention_deleted"


def chain_hash(previous_hash: str, record: dict) -> str:
    body = {k: v for k, v in record.items() if k != "chain_hash"}
    body["previous_hash"] = previous_hash
    text = previous_hash + "\n" + json.dumps(body, sort_keys=True)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def format_line(record: dict) -> str:
    """The audit line format: `[timestamp] [event_type] [level] {json}`."""
    return (f"[{record.get('timestamp')}] [{record.get('event_type')}] [{record.get('level')}] "
            f"{json.dumps(record, sort_keys=True)}")


def parse_line(line: str) -> dict | None:
    """The JSON record of one audit line, or None when the line is not one."""
    start = line.find("{")
    if start < 0:
        return None
    try:
        record = json.loads(line[start:])
    except ValueError:
        return None
    return record if isinstance(record, dict) else None


def deleted_digest(entries: list[dict]) -> str:
    """Digest of the deleted archives (collapsed manifest entries), in seq order."""
    rows = [[e.get("seq"), e.get("final_hash"), e.get("sha256")]
            for e in entries if e.get("status") == "deleted"]
    return hashlib.sha256(json.dumps(rows).encode("utf-8")).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _last_line(path: Path) -> str | None:
    """The last non-empty line of `path`, read backwards in chunks."""
    try:
        size = path.stat().st_size
    except OSError:
        return None
    if size == 0:
        return None
    with open(path, "rb") as fh:
        block, data, pos = 1 << 16, b"", size
        while pos > 0:
            step = min(block, pos)
            pos -= step
            fh.seek(pos)
            data = fh.read(step) + data
            stripped = data.rstrip(b"\r\n")
            if b"\n" in stripped:
                return stripped.rsplit(b"\n", 1)[1].decode("utf-8", errors="replace")
        stripped = data.rstrip(b"\r\n")
        return stripped.decode("utf-8", errors="replace") if stripped else None


def _read_lines(path: Path) -> list[str]:
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as fh:
        return [line.rstrip("\r\n") for line in fh if line.strip()]


@contextmanager
def _locked(lock_path: Path):
    """An exclusive OS lock on `lock_path` (across processes), released on exit."""
    fh = open(lock_path, "a+b")
    try:
        if os.name == "nt":
            import msvcrt
            fh.seek(0)
            while True:
                try:
                    msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
                    break
                except OSError:   # LK_LOCK gives up after ~10 s; keep waiting
                    continue
        else:
            import fcntl
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        try:
            if os.name == "nt":
                import msvcrt
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        finally:
            fh.close()


class ChainedAuditFile:
    """Append-only, hash-chained, archiving audit file (see the module docstring)."""

    def __init__(self, log_file, *, max_bytes: int = 10 * 1024 * 1024,
                 max_archives: int | None = None):
        self.path = Path(log_file)
        self.max_bytes = max_bytes
        self.max_archives = max_archives
        self.archive_dir = self.path.parent / ARCHIVE_DIR
        self.manifest_path = Path(str(self.path) + ".manifest.jsonl")
        self.lock_path = Path(str(self.path) + ".lock")
        self.last_hash: str | None = None
        # Opening must fail here (not on the first write) when the path is unusable.
        with open(self.path, "a", encoding="utf-8"):
            pass
        with _locked(self.lock_path):
            self._adopt_pre_chain()

    # -- manifest ---------------------------------------------------------
    def _manifest(self) -> list[dict]:
        return read_manifest(self.manifest_path)

    def _append_manifest(self, entry: dict) -> None:
        with open(self.manifest_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")

    def _next_seq(self) -> int:
        seqs = [int(e.get("seq", 0)) for e in self._manifest()]
        return (max(seqs) + 1) if seqs else 1

    def _archive(self, source: Path, entry: dict) -> dict:
        self.archive_dir.mkdir(parents=True, exist_ok=True)
        seq = self._next_seq()
        target = self.archive_dir / f"{self.path.name}.{seq:06d}"
        os.replace(source, target)
        entry = {**entry, "seq": seq, "file": f"{ARCHIVE_DIR}/{target.name}",
                 "sha256": _sha256_file(target), "archived_at": time.time()}
        self._append_manifest(entry)
        return entry

    def _adopt_pre_chain(self) -> None:
        """Move a pre-chain log (old backups, unchained lines) into the archive."""
        legacy = sorted((p for p in self.path.parent.glob(self.path.name + ".*")
                         if p.suffix[1:].isdigit()), key=lambda p: -int(p.suffix[1:]))
        for old in legacy:   # .N is the oldest backup
            self._archive(old, {"status": "pre_chain", "lines": len(_read_lines(old))})
        if self.path.exists() and self.path.stat().st_size:
            lines = _read_lines(self.path)
            # Only a wholly unchained file is pre-chain: one damaged line in a chained
            # file must stay where the verifier reports it, not be filed away.
            if lines and not any("chain_hash" in (parse_line(line) or {}) for line in lines):
                self._archive(self.path, {"status": "pre_chain", "lines": len(lines)})
                self.path.touch()

    # -- chain head -------------------------------------------------------
    def _head(self) -> str:
        line = _last_line(self.path)
        if line is not None:
            record = parse_line(line) or {}
            if record.get("chain_hash"):
                return record["chain_hash"]
        for entry in reversed(self._manifest()):
            if entry.get("status") == "archived" and entry.get("final_hash"):
                return entry["final_hash"]
        return GENESIS

    def _write(self, record: dict) -> str:
        previous = self._head()
        record = dict(record)
        record["previous_hash"] = previous
        record["chain_hash"] = chain_hash(previous, record)
        with open(self.path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(format_line(record) + "\n")
        self.last_hash = record["chain_hash"]
        return record["chain_hash"]

    def _rotate(self) -> None:
        lines = _read_lines(self.path)
        first = (parse_line(lines[0]) or {}).get("previous_hash") if lines else None
        final = (parse_line(lines[-1]) or {}).get("chain_hash") if lines else None
        self._archive(self.path, {"status": "archived", "lines": len(lines),
                                  "first_previous_hash": first, "final_hash": final})
        self.path.touch()
        self._apply_retention(final)

    def _apply_retention(self, head: str | None) -> None:
        if self.max_archives is None:
            return
        live = [e for e in collapse_manifest(self._manifest())
                if e.get("status") == "archived"]
        doomed = live[:max(0, len(live) - self.max_archives)]
        if not doomed:
            return
        for entry in doomed:
            target = self.path.parent / entry["file"]
            try:
                target.unlink()
            except FileNotFoundError:
                pass
            self._append_manifest({"seq": entry["seq"], "status": "deleted",
                                   "deleted_at": time.time(), "reason": "retention"})
        collapsed = collapse_manifest(self._manifest())
        self._write({"timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                     "event_type": RETENTION_EVENT, "level": "WARNING",
                     "event_id": f"{int(time.time() * 1000000):016x}",
                     "service": "audit", "success": True,
                     "data": {"deleted": [{"seq": e["seq"], "file": e["file"],
                                           "final_hash": e.get("final_hash"),
                                           "sha256": e.get("sha256"), "lines": e.get("lines")}
                                          for e in doomed],
                              "deleted_through_seq": max(e["seq"] for e in doomed),
                              "deleted_digest": deleted_digest(collapsed)}})

    def append(self, record: dict) -> str:
        """Chain and append one audit record; returns its chain hash."""
        with _locked(self.lock_path):
            line_bytes = len(format_line(record)) + 200
            try:
                size = self.path.stat().st_size
            except FileNotFoundError:
                size = 0
            if size and size + line_bytes > self.max_bytes:
                self._rotate()
            return self._write(record)


class ChainedAuditFileHandler(logging.Handler):
    """logging handler that writes a record's `audit_record` dict to a ChainedAuditFile."""

    def __init__(self, log_file, *, max_bytes: int = 10 * 1024 * 1024,
                 max_archives: int | None = None):
        super().__init__()
        self.chain = ChainedAuditFile(log_file, max_bytes=max_bytes, max_archives=max_archives)

    def emit(self, record: logging.LogRecord) -> None:
        audit_record = getattr(record, "audit_record", None)
        if not isinstance(audit_record, dict):
            return
        try:
            self.chain.append(audit_record)
        except Exception:  # boundary: error recorded
            self.handleError(record)


# -- verification -----------------------------------------------------------

def read_manifest(path) -> list[dict]:
    path = Path(path)
    if not path.exists():
        return []
    entries = []
    for line in _read_lines(path):
        try:
            entry = json.loads(line)
        except ValueError:
            entries.append({"status": "unreadable", "raw": line[:120]})
            continue
        if isinstance(entry, dict):
            entries.append(entry)
    return entries


def collapse_manifest(entries: list[dict]) -> list[dict]:
    """One entry per seq, in seq order; a later `deleted` line marks its archive deleted."""
    by_seq: dict[int, dict] = {}
    for entry in entries:
        try:
            seq = int(entry.get("seq"))
        except (TypeError, ValueError):
            continue
        if entry.get("status") == "deleted" and seq in by_seq:
            by_seq[seq] = {**by_seq[seq], "status": "deleted",
                           "deleted_at": entry.get("deleted_at")}
        else:
            by_seq[seq] = dict(entry)
    return [by_seq[s] for s in sorted(by_seq)]


def _check_lines(lines: list[str], expected_prev: str, label: str, errors: list,
                 retention: list) -> str:
    prev = expected_prev
    for number, line in enumerate(lines, 1):
        record = parse_line(line)
        if record is None or "chain_hash" not in record:
            errors.append(f"{label}:{number}: not a chained audit line")
            continue
        if record.get("previous_hash") != prev:
            errors.append(f"{label}:{number}: previous_hash breaks the chain")
        if chain_hash(record.get("previous_hash") or "", record) != record["chain_hash"]:
            errors.append(f"{label}:{number}: chain_hash does not match the line (edited)")
        if record.get("event_type") == RETENTION_EVENT:
            retention.append(record.get("data") or {})
        prev = record["chain_hash"]
    return prev


def verify(log_file) -> dict:
    """Verify an audit log, its archives and manifest. `ok` is False on any error."""
    path = Path(log_file)
    manifest_path = Path(str(path) + ".manifest.jsonl")
    raw = read_manifest(manifest_path)
    errors: list[str] = [f"manifest: unreadable line {e['raw']!r}" for e in raw
                         if e.get("status") == "unreadable"]
    entries = collapse_manifest(raw)
    report = {"log_file": str(path), "files_verified": 0, "lines_verified": 0,
              "pre_chain_files": [], "deleted_files": [], "errors": errors}
    retention: list[dict] = []
    deleted: list[dict] = []
    prev = GENESIS
    if not entries and not manifest_path.exists():
        legacy = [p.name for p in path.parent.glob(path.name + ".*") if p.suffix[1:].isdigit()]
        lines = _read_lines(path) if path.exists() else []
        if legacy or (lines and not any("chain_hash" in (parse_line(line) or {}) for line in lines)):
            report["pre_chain_files"] = sorted(legacy) + ([path.name] if lines else [])
            report["pre_chain"] = True
            report["ok"] = not errors
            return report
    for entry in entries:
        status, label = entry.get("status"), entry.get("file", f"seq {entry.get('seq')}")
        target = path.parent / entry.get("file", "")
        if status == "pre_chain":
            report["pre_chain_files"].append(label)
            if not target.is_file():
                errors.append(f"{label}: pre-chain archive is missing")
            elif _sha256_file(target) != entry.get("sha256"):
                errors.append(f"{label}: pre-chain archive changed (sha256)")
            continue
        if status == "deleted":
            if report["files_verified"]:
                errors.append(f"{label}: deleted after a newer archive was kept (not oldest-first)")
            if entry.get("first_previous_hash") != prev:
                errors.append(f"{label}: chain does not continue into this (deleted) file")
            deleted.append(entry)
            report["deleted_files"].append(label)
            prev = entry.get("final_hash") or prev
            continue
        if status != "archived":
            errors.append(f"{label}: unknown manifest status {status!r}")
            continue
        if not target.is_file():
            errors.append(f"{label}: archived file is missing")
            prev = entry.get("final_hash") or prev
            continue
        if _sha256_file(target) != entry.get("sha256"):
            errors.append(f"{label}: archived file changed since rotation (sha256)")
        lines = _read_lines(target)
        if len(lines) != entry.get("lines"):
            errors.append(f"{label}: has {len(lines)} lines, manifest says {entry.get('lines')}")
        if entry.get("first_previous_hash") != prev:
            errors.append(f"{label}: does not start from the previous file's final hash")
        end = _check_lines(lines, prev, label, errors, retention)
        if end != entry.get("final_hash"):
            errors.append(f"{label}: final hash differs from the manifest")
        report["files_verified"] += 1
        report["lines_verified"] += len(lines)
        prev = entry.get("final_hash") or end
    if path.exists():
        lines = _read_lines(path)
        _check_lines(lines, prev, path.name, errors, retention)
        report["files_verified"] += 1
        report["lines_verified"] += len(lines)
    if deleted:
        latest = retention[-1] if retention else {}
        if not latest:
            errors.append("archives deleted without a chained retention event")
        elif (latest.get("deleted_through_seq") != max(e.get("seq") for e in deleted)
              or latest.get("deleted_digest") != deleted_digest(entries)):
            errors.append("deleted archives differ from the last chained retention record")
    report["ok"] = not errors
    return report


if __name__ == "__main__":   # python -m harness.events_audit_chain <audit.log>
    result = verify(sys.argv[1])
    print(json.dumps(result, indent=2))
    sys.exit(0 if result["ok"] else 1)
