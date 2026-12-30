"""OpenVAS and Metasploit run in an installation of the operator's; the harness reads what
they wrote. It starts neither, and nothing of theirs is sent through it.

OpenVAS: the XML report of a scan. Metasploit: the output of `check`, and only of the
modules in METASPLOIT_CHECKS, whose `check` was read to do one GET and compare a version.
`python -m harness.outside_tools.operator_reports https://app.example.com/ > checks.rc`
writes the commands for them (`msfconsole -q -r checks.rc -o checks.txt`): `check`, never
`run` or `exploit`. A line about a module that is not on the list is not read.
"""
from __future__ import annotations

import re
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from urllib.parse import urlsplit
from xml.etree import ElementTree

from harness.outside_tools.contract import MAX_REPORT_ROWS, Reported, ReportUnreadable

MAX_FILE_BYTES = 32 * 1024 * 1024
METASPLOIT_CHECKS = (
    "exploit/linux/http/apache_hugegraph_gremlin_rce",
    "exploit/linux/http/appsmith_rce_cve_2024_55964",
    "exploit/linux/http/changedetection_rce_cve_2024_32651",
    "exploit/multi/http/langflow_unauth_rce_cve_2026_33017",
    "exploit/multi/http/monsta_ftp_downloadfile_rce",
    "exploit/unix/http/maltrail_rce")
_COLOUR = re.compile(r"\x1b\[[0-9;]*m")
_USE = re.compile(r"(?:^|> ?)use (\S+)\s*\Z")
_VERDICT = re.compile(r"\[[+*]\] (\[?[0-9A-Za-z.:-]+\]?):(\d{1,5}) - The target (is|appears to be) vulnerable")
_PORT = re.compile(r"(\d{1,5})/tcp\Z")
_HOST = re.compile(r"[0-9A-Za-z.:-]{1,253}\Z")


def read_file(path: str) -> str:
    """The operator's report file; ReportUnreadable when it is missing, special or too large."""
    file = Path(path)
    try:
        if not path or not file.is_file():
            raise ReportUnreadable("the report file is not there")
        with file.open("rb") as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise ReportUnreadable(f"the report file cannot be read ({type(exc).__name__})") from exc
    if len(data) > MAX_FILE_BYTES:
        raise ReportUnreadable("the report is over the size limit; no lead was taken from it")
    return data.decode("utf-8", errors="replace")


def _severity(score: str) -> str:
    try:
        value = float(score)
    except ValueError:
        return "info"
    return next((name for floor, name in ((9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low"))
                 if value >= floor), "info")


def _address(host: str, port: str) -> str:
    return f"//[{host}]:{port}/" if ":" in host else f"//{host}:{port}/"


def openvas(text: str) -> Iterator[Reported]:
    if re.search(r"<!(?:DOCTYPE|ENTITY)", text, re.I):
        raise ReportUnreadable("the report declares a document type; it was not read")
    try:
        root = ElementTree.fromstring(text)
    except (ElementTree.ParseError, ValueError, RecursionError) as exc:
        raise ReportUnreadable(f"the report is not XML ({type(exc).__name__})") from exc
    for number, result in enumerate(root.iter("result")):
        if number >= MAX_REPORT_ROWS:
            return
        test = result.find("nvt")
        host, port = (result.findtext("host") or "").strip(), _PORT.match((result.findtext("port") or "").strip())
        severity = _severity((result.findtext("severity") or "").strip())
        if test is None or severity == "info" or not _HOST.match(host):
            continue
        family = (test.findtext("family") or "").lower()
        known = any(ref.get("type", "").lower() in ("cve", "cve_id") for ref in test.iter("ref"))
        cls = "crypto" if "ssl" in family else "supply_chain" if known else "misconfig"
        yield Reported(test.get("oid", ""), cls, _address(host, port.group(1) if port else "0"), severity=severity)


def metasploit(text: str) -> Iterator[Reported]:
    module = ""
    for line in _COLOUR.sub("", text).splitlines():
        if used := _USE.search(line):
            module = used.group(1)
            module = f"exploit/{module.partition('/')[2]}" if module.startswith("exploits/") else module
        elif (said := _VERDICT.search(line)) and module in METASPLOIT_CHECKS:
            yield Reported(module, "supply_chain", _address(said.group(1).strip("[]"), said.group(2)),
                           severity="high" if said.group(3) == "is" else "medium")


REPORTS: dict[str, Callable[[str], Iterator[Reported]]] = {"openvas": openvas, "metasploit": metasploit}


def metasploit_commands(base_url: str) -> str:
    """The console commands that check one target with the listed modules."""
    from harness import scope_lock
    parsed = scope_lock.parse_scope_url(base_url)
    if parsed is None or not _HOST.match(parsed.host):
        raise ValueError("not an http(s) address")
    secure = urlsplit(base_url).scheme.lower() == "https"
    lines = []
    for module in METASPLOIT_CHECKS:
        lines += [f"use {module}", f"set RHOSTS {parsed.host}", f"set RPORT {parsed.port}",
                  f"set SSL {'true' if secure else 'false'}", f"set VHOST {parsed.host}", "check"]
    return "\n".join([*lines, "exit"]) + "\n"


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python -m harness.outside_tools.operator_reports <address of the target>")
    sys.stdout.write(metasploit_commands(sys.argv[1]))
