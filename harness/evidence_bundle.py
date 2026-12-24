"""evidence_bundle.py -- an exported evidence bundle, its offline check, and the
evidence digest a report is written against.

A bundle is a directory:

    manifest.json     {"format", "created_at", "ledger_digest", "entries": [...]}
                      each entry {"path", "sha256", "length"}; paths are relative
    MANIFEST.sha256   the sha256 hex of manifest.json's bytes (the bundle digest)
    blobs/<sha256>    one file per evidence blob, named by its own hash
    ledger.json       the ledger verification summary (rows, chained, digest)

`verify_bundle` needs nothing but the directory: no store, no network, standard
library only. It checks, in order, and reports the FIRST problem it meets:
the sidecar digest against manifest.json (a changed manifest), the optional
digest the caller recorded (`expect_digest`), the format, each entry's path, its
presence, its length and its hash, then that no file is present that the
manifest does not list. An untouched bundle passes.

`current_evidence_digest` is the ledger chain digest (evidence_ledger.verify_ledger):
a report records it, and `check_evidence_unchanged` refuses (EvidenceChangedError)
when the evidence no longer matches the digest a report was written against.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

BUNDLE_FORMAT = "agenticburp-evidence-bundle-v1"
MANIFEST = "manifest.json"
MANIFEST_DIGEST = "MANIFEST.sha256"
BLOB_DIR = "blobs"
LEDGER_SUMMARY = "ledger.json"


class EvidenceChangedError(RuntimeError):
    """The evidence changed since the digest a report was written against."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_bundle(out_dir, blobs, *, ledger_summary: dict | None = None) -> dict:
    """Write `(sha256, bytes)` pairs and the ledger summary as a bundle into
    `out_dir` (created; must be empty). Returns {"digest", "entries", "path"}.
    A blob whose bytes do not hash to its key is refused: a bundle never
    re-certifies corrupted evidence."""
    root = Path(out_dir)
    root.mkdir(parents=True, exist_ok=True)
    if any(root.iterdir()):
        raise FileExistsError(f"bundle directory is not empty: {root}")
    (root / BLOB_DIR).mkdir()
    entries = []
    for digest, data in blobs:
        data = bytes(data)
        if _sha256(data) != digest:
            raise ValueError(f"evidence blob {digest} does not hash to its key; not exported")
        rel = f"{BLOB_DIR}/{digest}"
        (root / rel).write_bytes(data)
        entries.append({"path": rel, "sha256": digest, "length": len(data)})
    summary = dict(ledger_summary or {})
    summary_bytes = json.dumps(summary, sort_keys=True, indent=1).encode("utf-8")
    (root / LEDGER_SUMMARY).write_bytes(summary_bytes)
    entries.append({"path": LEDGER_SUMMARY, "sha256": _sha256(summary_bytes),
                    "length": len(summary_bytes)})
    manifest = {"format": BUNDLE_FORMAT, "created_at": time.time(),
                "ledger_digest": summary.get("digest", ""),
                "entries": sorted(entries, key=lambda e: e["path"])}
    manifest_bytes = json.dumps(manifest, sort_keys=True, indent=1).encode("utf-8")
    (root / MANIFEST).write_bytes(manifest_bytes)
    digest = _sha256(manifest_bytes)
    (root / MANIFEST_DIGEST).write_text(digest + "\n", encoding="ascii")
    return {"digest": digest, "entries": len(entries), "path": str(root)}


def export_bundle(out_dir, *, db_path=None) -> dict:
    """Export the store's evidence blobs and ledger summary as a bundle."""
    from harness import evidence_ledger, store
    report = evidence_ledger.verify_ledger(db_path)
    summary = {key: report.get(key) for key in
               ("rows", "chained", "legacy_unchained", "findings", "digest", "ok")}
    return write_bundle(out_dir, store.iter_evidence_blobs(db_path), ledger_summary=summary)


def _safe_rel(rel: object) -> bool:
    if not isinstance(rel, str) or not rel or "\\" in rel:
        return False
    parts = rel.split("/")
    return not rel.startswith("/") and ":" not in parts[0] and all(p not in ("", ".", "..") for p in parts)


def _fail(problem: str, checked: int, digest: str = "") -> dict:
    return {"ok": False, "first_problem": problem, "checked": checked, "digest": digest}


def _check_entries(root: Path, entries: list, digest: str) -> dict:
    listed = set()
    for checked, entry in enumerate(entries):
        rel = entry.get("path") if isinstance(entry, dict) else None
        if not _safe_rel(rel):
            return _fail(f"manifest entry {checked} has an unsafe or missing path: {rel!r}", checked, digest)
        listed.add(rel)
        path = root / str(rel)
        if not path.is_file():
            return _fail(f"{rel}: listed in the manifest but missing", checked, digest)
        data = path.read_bytes()
        if len(data) != entry.get("length"):
            return _fail(f"{rel}: length {len(data)} != manifest length {entry.get('length')}",
                         checked, digest)
        if _sha256(data) != entry.get("sha256"):
            return _fail(f"{rel}: sha256 does not match the manifest", checked, digest)
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if path.is_file() and rel not in listed and rel not in (MANIFEST, MANIFEST_DIGEST):
            return _fail(f"{rel}: present but not listed in the manifest", len(entries), digest)
    return {"ok": True, "first_problem": None, "checked": len(entries), "digest": digest}


def verify_bundle(bundle_dir, *, expect_digest: str | None = None) -> dict:
    """Verify an exported bundle offline. Returns {"ok", "first_problem",
    "checked", "digest"}; `first_problem` is None when it passes."""
    root = Path(bundle_dir)
    manifest_path, sidecar = root / MANIFEST, root / MANIFEST_DIGEST
    if not manifest_path.is_file():
        return _fail(f"{MANIFEST} is missing", 0)
    if not sidecar.is_file():
        return _fail(f"{MANIFEST_DIGEST} is missing", 0)
    manifest_bytes = manifest_path.read_bytes()
    digest = _sha256(manifest_bytes)
    if sidecar.read_text(encoding="ascii", errors="replace").strip() != digest:
        return _fail(f"{MANIFEST} changed: its sha256 does not match {MANIFEST_DIGEST}", 0, digest)
    if expect_digest is not None and expect_digest.strip().lower() != digest:
        return _fail(f"bundle digest {digest} does not match the expected {expect_digest.strip()}",
                     0, digest)
    try:
        manifest = json.loads(manifest_bytes)
    except ValueError as exc:
        return _fail(f"{MANIFEST} is not valid JSON: {exc}", 0, digest)
    if not isinstance(manifest, dict) or manifest.get("format") != BUNDLE_FORMAT:
        return _fail(f"{MANIFEST} is not a {BUNDLE_FORMAT} manifest", 0, digest)
    entries = manifest.get("entries")
    if not isinstance(entries, list):
        return _fail(f"{MANIFEST} has no entry list", 0, digest)
    return _check_entries(root, entries, digest)


# --------------------------------------------------------------------------- #
# The digest a report is written against.
# --------------------------------------------------------------------------- #

def current_evidence_digest(db_path=None) -> str:
    """The ledger chain digest of the store now ("" when it cannot be read)."""
    from harness import evidence_ledger
    try:
        return str(evidence_ledger.verify_ledger(db_path).get("digest") or "")
    except Exception:  # boundary: an unreadable store has no digest to record
        return ""


def check_evidence_unchanged(expect_digest: str, db_path=None) -> str:
    """Raise EvidenceChangedError unless the ledger still matches `expect_digest`
    (evidence_ledger.verify_ledger expect_digest); returns the digest."""
    from harness import evidence_ledger
    try:
        report = evidence_ledger.verify_ledger(db_path, expect_digest=expect_digest)
    except Exception as exc:  # boundary: an unreadable store cannot prove it is unchanged
        raise EvidenceChangedError(f"the evidence could not be read to check it: {exc}") from exc
    if not report.get("digest_matches"):
        raise EvidenceChangedError(
            f"the evidence changed since this report was written: expected digest "
            f"{expect_digest}, the ledger now has {report.get('digest')}; regenerate the report")
    return str(report.get("digest") or "")


DIGEST_MARKER = "<!-- evidence-digest: "


def report_status(report_text: str, db_path=None) -> dict:
    """Whether a saved report is out of date: the evidence it recorded against the store now.
    `out_of_date` is True (evidence was added or changed since), False (nothing did), or None
    when it cannot be told (no recorded digest, or an unreadable store). The digest covers the
    whole store, so work on another host also makes a report out of date."""
    recorded, current = recorded_digest(report_text), current_evidence_digest(db_path)
    known = bool(recorded and current)
    return {"out_of_date": (recorded != current) if known else None,
            "message": ("This report is out of date: evidence was added or changed since it was written. "
                        "Generate it again." if known and recorded != current else
                        "This report is up to date." if known else
                        "Cannot tell: the report records no evidence digest, or the store could not be read."),
            "recorded_digest": recorded or "", "current_digest": current}


def main(argv=None) -> int:
    """`python -m harness.evidence_bundle REPORT.md`: exit 0 up to date, 1 out of date, 2 unknown."""
    import argparse
    parser = argparse.ArgumentParser(description="Say whether a saved report is out of date.")
    parser.add_argument("report")
    status = report_status(Path(parser.parse_args(argv).report).read_text(encoding="utf-8"))
    print(status["message"])
    return {False: 0, True: 1}.get(status["out_of_date"], 2)


def digest_footer(digest: str) -> str:
    """The line a report records its evidence digest in (invisible when rendered)."""
    return f"\n\n{DIGEST_MARKER}{digest or 'unavailable'} -->\n"


def recorded_digest(report_text: str) -> str | None:
    """The evidence digest a report recorded, or None if it recorded none."""
    at = (report_text or "").rfind(DIGEST_MARKER)
    if at < 0:
        return None
    value = report_text[at + len(DIGEST_MARKER):].split("-->", 1)[0].strip()
    return None if value in ("", "unavailable") else value


if __name__ == "__main__":
    raise SystemExit(main())
