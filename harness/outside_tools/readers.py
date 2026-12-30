"""The readers of the tools' reports: text in, `contract.Reported` out. Pure. Field names
were read off real reports of the pinned versions."""
from __future__ import annotations

import re
from collections.abc import Iterator

from harness.outside_tools.contract import (MAX_REPORT_ROWS, Reported, ReportUnreadable, json_lines,
                                            json_report, text_of)

# The first tag of a template that stands here names the lead's class.
NUCLEI_CLASSES: tuple[tuple[str, str], ...] = (
    ("sqli", "sqli"), ("xss", "xss"), ("ssti", "ssti"), ("lfi", "path_traversal"), ("traversal", "path_traversal"),
    ("xxe", "xxe"), ("ssrf", "ssrf"), ("redirect", "open_redirect"), ("rce", "command_injection"),
    ("crlf", "header_injection"), ("cors", "cors"), ("graphql", "graphql"), ("jwt", "jwt"),
    ("auth-bypass", "auth"), ("unauth", "auth"), ("takeover", "subdomain_takeover"),
    ("exposure", "info_disclosure"), ("disclosure", "info_disclosure"), ("config", "info_disclosure"),
    ("ssl", "crypto"), ("tls", "crypto"), ("cve", "supply_chain"))


def nuclei(text: str) -> Iterator[Reported]:
    for row in json_lines(text):
        info = row.get("info")
        tags = info.get("tags") if isinstance(info, dict) else None
        named = {t.lower() for t in tags if isinstance(t, str)} if isinstance(tags, list) else set()
        cls = next((c for tag, c in NUCLEI_CLASSES if tag in named), "misconfig")
        # A fuzzed parameter is named; else the address says which one carried the value.
        yield Reported(text_of(row, "template-id"), cls, text_of(row, "matched-at") or text_of(row, "url"),
                       parameter=text_of(row, "fuzzing_parameter"), severity=text_of(info, "severity"))


def nikto(text: str) -> Iterator[Reported]:
    hosts = json_report(text)
    if not isinstance(hosts, list):
        raise ReportUnreadable("the report is not a list of hosts")
    for host in hosts[:10]:
        rows = host.get("vulnerabilities") if isinstance(host, dict) else None
        for row in (rows if isinstance(rows, list) else [])[:MAX_REPORT_ROWS]:
            where = text_of(row, "url") or "/"
            yield Reported(text_of(row, "id"), "misconfig" if where == "/" else "info_disclosure", where,
                           method=text_of(row, "method") or "GET")


WAPITI_CLASSES = {"xss": "xss", "sql": "sqli", "file": "path_traversal", "redirect": "open_redirect",
                  "crlf": "header_injection", "csp": "csp", "information_disclosure": "info_disclosure",
                  "stacktrace_disclosure": "info_disclosure"}


def wapiti(text: str) -> Iterator[Reported]:
    document = json_report(text)
    groups = document.get("vulnerabilities") if isinstance(document, dict) else None
    if not isinstance(groups, dict):
        raise ReportUnreadable("the report names no vulnerabilities section")
    for rows in groups.values():
        for row in (rows if isinstance(rows, list) else [])[:MAX_REPORT_ROWS]:
            module = text_of(row, "module")
            level = row.get("level") if isinstance(row, dict) else None
            yield Reported(module, WAPITI_CLASSES.get(module, "misconfig"), text_of(row, "path") or "/",
                           method=text_of(row, "method") or "GET", parameter=text_of(row, "parameter"),
                           severity={1: "low", 2: "medium", 3: "high", 4: "critical"}.get(level, "low")
                           if isinstance(level, int) else "low")


def dalfox(text: str) -> Iterator[Reported]:
    for row in json_lines(text):
        if text_of(row, "type") in ("V", "R"):      # verified in its parser, reflected; "G" is a word it saw
            yield Reported(text_of(row, "inject_type"), "xss", text_of(row, "data"), parameter=text_of(row, "param"),
                           method=text_of(row, "method") or "GET", severity=text_of(row, "severity"))


def garak(text: str) -> Iterator[Reported]:
    """The lines of its report that count what each probe reached. `fails`: answers that held the words the text ordered."""
    for row in json_lines(text):
        fails = row.get("fails")
        if text_of(row, "entry_type") == "eval" and isinstance(fails, int) and not isinstance(fails, bool) and fails > 0:
            yield Reported(text_of(row, "probe"), "document_instruction", "", severity="medium")


_COMMIX_POINT = re.compile(r"^Parameter: (\S+) \(GET\)\s*$", re.M)


def commix(text: str) -> Iterator[Reported]:
    """Commix writes no report; its summary names each injectable parameter of the address."""
    for parameter in dict.fromkeys(_COMMIX_POINT.findall(text)):
        yield Reported("results-based", "command_injection", "", parameter=parameter, severity="high")


def testssl(text: str) -> Iterator[Reported]:
    rows = json_report(text)
    if not isinstance(rows, list):
        raise ReportUnreadable("the report is not a list of results")
    for row in rows[:MAX_REPORT_ROWS]:
        severity = text_of(row, "severity").lower()
        if severity in ("low", "medium", "high", "critical"):
            yield Reported(text_of(row, "id"), "crypto", "/", severity=severity)
