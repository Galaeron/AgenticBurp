"""One scanner in its container: no network at all, the source mounted read-only, the sandbox profile of its image.

There is nothing to send, so there is no egress proxy either: `--network none` is the whole policy, and tool_runner mounts a
folder only into such a container. A setting file or a mark ("nosec") in the source must not silence a scanner, so each
command line names its own settings and tells the tool to look past those marks.
"""
from __future__ import annotations

import subprocess
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from harness import tool_runner, tool_runner_sandbox
from harness.outside_tools.contract import ReportUnreadable

from . import readers
from .contract import Claim

CATEGORY = "source_scan"
SOURCE, DATABASE = "/source", "/database"
_FOLDER = SOURCE + "/"


@dataclass(frozen=True)
class Scanner:
    name: str
    image: str
    arguments: Callable[[int], list[str]]
    reader: Callable[[str], Iterable[Claim]]
    needs_database: bool = False
    empty_is_clean: bool = False        # it writes nothing when it found nothing
    image_name: str = ""                # of its Dockerfile and sandbox profile, when another tool of the harness has its own name there

    @property
    def profile(self) -> str:
        return self.image_name or self.name


def _opengrep(seconds: int) -> list[str]:
    return ["scan", "--json", "--quiet", "--disable-version-check", "--disable-nosem", "--no-git-ignore", "--x-ignore-semgrepignore-files", "--config", "/rules",
            "--timeout", "20", "--timeout-threshold", "3", "--max-target-bytes", "1000000", "--jobs", "2", _FOLDER]


def _bandit(seconds: int) -> list[str]:
    return ["-r", _FOLDER, "-f", "json", "-q", "--exit-zero", "--ignore-nosec", "--ini", "/etc/bandit.ini"]


def _gitleaks(seconds: int) -> list[str]:
    return ["dir", _FOLDER, "--config", "/etc/gitleaks.toml", "--gitleaks-ignore-path", "/etc", "--ignore-gitleaks-allow", "--report-format", "json",
            "--report-path", "-", "--redact=100", "--no-banner", "--exit-code", "0", "--log-level", "error", "--max-target-megabytes", "5"]


def _trufflehog(seconds: int) -> list[str]:
    # A key is never tried here: only validators.leaked_key asks an issuer, and only one the terms name.
    return ["filesystem", _FOLDER, "--json", "--no-verification", "--no-update", "--concurrency", "2"]


def _trivy(seconds: int) -> list[str]:
    return ["fs", "--format", "json", "--quiet", "--cache-dir", DATABASE, "--cache-backend", "memory", "--offline-scan", "--skip-db-update", "--skip-java-db-update",
            "--skip-check-update", "--skip-version-check", "--disable-telemetry", "--ignorefile", "/etc/trivyignore", "--config", "/etc/trivy.yaml", "--scanners", "vuln,misconfig",
            "--timeout", f"{max(30, seconds - 10)}s", _FOLDER]


SCANNERS: dict[str, Scanner] = {one.name: one for one in (
    Scanner("opengrep", "harness/opengrep:1.12.1", _opengrep, readers.opengrep),
    Scanner("bandit", "harness/bandit:1.9.4", _bandit, readers.bandit),
    Scanner("gitleaks", "harness/gitleaks:8.28.0", _gitleaks, readers.gitleaks),
    Scanner("trufflehog", "harness/trufflehog:3.90.8", _trufflehog, readers.trufflehog, empty_is_clean=True),
    Scanner("trivy", "harness/trivy-source:0.77.0", _trivy, readers.trivy, needs_database=True, image_name="trivy-source"),
)}


@dataclass
class ScanReport:
    """`status`: ran | not_run | stopped | unreadable."""
    tool: str
    status: str = "not_run"
    reason: str = ""
    image: str = ""
    claims: list[Claim] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"tool": self.tool, "status": self.status, "reason": self.reason, "image": self.image, "claims": len(self.claims)}


def _start(scanner: Scanner, image: str, mounts: dict[str, str], seconds: int, cancel, receipt: dict) -> tuple[int, str, str]:
    """Start the container and wait for it; the seam a test replaces."""
    broker = tool_runner.ToolBroker(image=image, timeout=float(seconds), max_output=16 * 1024 * 1024, egress=tool_runner.EgressPolicy(network="none"),
                                    enforce_egress=True, require_digest=True, category=CATEGORY, phase="recon", read_only_folders=tuple(mounts.items()))
    return broker.run(scanner.arguments(seconds), cancel=cancel, receipt=receipt)


def scan(scanner: Scanner, folder: Path, *, image: str = "", database: str = "", seconds: int = 600, cancel=None) -> ScanReport:
    from harness import ffuf_runner
    report = ScanReport(scanner.name, image=image or scanner.image)
    mounts = {SOURCE: str(folder)}
    if scanner.needs_database:
        if not database or not Path(database).is_dir():
            report.reason = f"source.scanners.{scanner.name}.database names no folder; fetch it first (docs/USER_MANUAL.md)"
            return report
        mounts[DATABASE] = str(Path(database).resolve())
    usable, reason = tool_runner.available()
    pinned, reason = ffuf_runner.pin_image(report.image) if usable else (None, reason)
    if pinned is None:
        report.reason = reason
        return report
    tool_runner_sandbox.remember_image(pinned, scanner.profile)
    receipt: dict = {}
    try:
        code, text, _err = _start(scanner, pinned, mounts, seconds, cancel, receipt)
    except tool_runner.ToolCleanupFailed:
        raise           # a container that may still run is no ordinary failure
    except subprocess.TimeoutExpired:
        report.status, report.reason = "stopped", f"its {seconds} seconds were over; no lead was taken from it"
        return report
    except tool_runner.ToolRunCancelled:
        report.status, report.reason = "stopped", "the run stopped it"
        return report
    except Exception as exc:  # boundary: the scanner did not run; its report says why
        report.reason = f"not launched ({type(exc).__name__}): {str(exc)[:200]}"
        return report
    if receipt.get("stdout_dropped"):
        report.status, report.reason = "unreadable", "the report is over the size limit; no lead was taken from it"
    elif not text.strip() and not (scanner.empty_is_clean and code == 0):
        report.reason = f"it reported nothing at all (exit code {code})"
    else:
        try:
            report.claims, report.status = list(scanner.reader(text)) if text.strip() else [], "ran"
        except ReportUnreadable as exc:
            report.status, report.reason, report.claims = "unreadable", str(exc), []
    return report


__all__ = ["CATEGORY", "SCANNERS", "ScanReport", "Scanner", "scan"]
