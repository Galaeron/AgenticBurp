"""The reports of the scanners. A report repeats what stands in the source, so no free text and no secret of it is kept."""
from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from harness.outside_tools.contract import MAX_REPORT_ROWS, ReportUnreadable, json_lines, json_report, text_of

from .contract import OTHER, PACKAGE, SECRET, Claim

ROOT = "/source/"
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}\Z")
_CWE = re.compile(r"(?i)CWE-?(\d{1,5})")
_CLASSES = {78: "command_injection", 77: "command_injection", 88: "argument_injection", 89: "sqli", 564: "sqli", 943: "nosql", 79: "xss", 80: "xss",
            116: "xss", 22: "path_traversal", 23: "path_traversal", 73: "path_traversal", 98: "path_traversal", 918: "ssrf", 502: "deserialization",
            601: "open_redirect", 94: "code_eval", 95: "code_eval", 1336: "ssti", 611: "xxe", 798: SECRET, 259: SECRET, 321: SECRET, 352: "csrf",
            327: "crypto", 328: "crypto", 326: "crypto", 330: "crypto", 338: "crypto", 295: "insecure_transport", 319: "insecure_transport",
            90: "ldap_injection", 643: "xpath_injection", 915: "api_security", 1321: "prototype_pollution", 434: "file_upload"}


def below(path: str) -> str:
    """The path below the mounted folder; ReportUnreadable for one that is not in it."""
    text = path.replace("\\", "/")
    text = text.removeprefix(ROOT).removeprefix("./")
    if not text or text.startswith("/") or ".." in text.split("/"):
        raise ReportUnreadable("the report names a file outside the source")
    return text


def _number(value: Any) -> int:
    return value if isinstance(value, int) and 0 < value < 10 ** 7 else 0


def _rows(data: Any, key: str = "") -> Iterator[dict]:
    rows = data.get(key) if key and isinstance(data, dict) else data
    if rows is None:
        rows = []
    if not isinstance(rows, list):
        raise ReportUnreadable("the report is not a list")
    return (row for row in rows[:MAX_REPORT_ROWS] if isinstance(row, dict))


def _kind(numbers: list[int], otherwise: str = OTHER) -> str:
    return next((_CLASSES[n] for n in numbers if n in _CLASSES), otherwise)


def opengrep(text: str) -> Iterator[Claim]:
    for row in _rows(json_report(text), "results"):
        extra = row.get("extra") if isinstance(row.get("extra"), dict) else {}
        about = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}    # type: ignore[union-attr]
        named = about.get("cwe") if isinstance(about, dict) else None
        numbers = [int(m[1]) for word in (named if isinstance(named, list) else [named]) if isinstance(word, str) and (m := _CWE.search(word))]
        start = row.get("start") if isinstance(row.get("start"), dict) else {}
        severity = {"ERROR": "high", "WARNING": "medium"}.get(text_of(extra, "severity"), "low")
        yield Claim(text_of(row, "check_id").removeprefix("rules."), _kind(numbers), below(text_of(row, "path")), _number(start.get("line")), severity)    # type: ignore[union-attr]


def bandit(text: str) -> Iterator[Claim]:
    for row in _rows(json_report(text), "results"):
        cwe = row.get("issue_cwe") if isinstance(row.get("issue_cwe"), dict) else {}
        yield Claim(text_of(row, "test_id"), _kind([_number(cwe.get("id"))]), below(text_of(row, "filename")), _number(row.get("line_number")),     # type: ignore[union-attr]
                    text_of(row, "issue_severity").lower())


def gitleaks(text: str) -> Iterator[Claim]:
    for row in _rows(json_report(text)):
        yield Claim(text_of(row, "RuleID"), SECRET, below(text_of(row, "File")), _number(row.get("StartLine")), "high")


def trufflehog(text: str) -> Iterator[Claim]:
    for row in json_lines(text):
        place: Any = row.get("SourceMetadata")
        for name in ("Data", "Filesystem"):
            place = place.get(name) if isinstance(place, dict) else None
        if not isinstance(place, dict):
            continue            # a line of its log
        yield Claim(text_of(row, "DetectorName"), SECRET, below(text_of(place, "file")), _number(place.get("line")), "high")


def trivy(text: str) -> Iterator[Claim]:
    data = json_report(text)
    if not isinstance(data, dict):
        raise ReportUnreadable("the report is no object")
    for part in _rows(data, "Results"):
        path = below(text_of(part, "Target")) if text_of(part, "Target") else ""
        for row in _rows(part, "Vulnerabilities"):
            cve = text_of(row, "VulnerabilityID")
            yield Claim(cve, PACKAGE, path, 0, text_of(row, "Severity").lower(), text_of(row, "PkgName")[:200], text_of(row, "InstalledVersion")[:60],
                        cve if _CVE.match(cve) else "")
        for row in _rows(part, "Misconfigurations"):
            cause = row.get("CauseMetadata") if isinstance(row.get("CauseMetadata"), dict) else {}
            yield Claim(text_of(row, "ID"), OTHER, path, _number(cause.get("StartLine")), text_of(row, "Severity").lower())     # type: ignore[union-attr]


__all__ = ["ROOT", "bandit", "below", "gitleaks", "opengrep", "trivy", "trufflehog"]
