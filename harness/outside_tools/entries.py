"""The outside tools the harness can run. An entry without a use has no place here."""
from __future__ import annotations

import re
from urllib.parse import unquote_plus, urlsplit

from harness.outside_tools import readers
from harness.outside_tools.contract import TLS, ToolEntry

# The tool's own clock runs out before the container's, so that it still writes its report.
_REPORT_SECONDS = 20
# A request may wait for its turn in the run's pace, so no tool gives up on one early.
_ANSWER_SECONDS = "60"


def _own_time(seconds: int) -> str:
    return str(max(10, seconds - _REPORT_SECONDS))


def _nuclei(url: str, seconds: int) -> list[str]:
    # The image holds only templates tools/nuclei_templates.py let through: read-only http
    # ones. The options repeat it. -ni: no callback service of others.
    return ["-u", url, "-t", "/templates", "-pt", "http",
            "-etags", "dos,intrusive,fuzz,fuzzing,bruteforce,brute-force,default-login,oast,code",
            "-severity", "low,medium,high,critical", "-jsonl", "-silent", "-ni", "-duc", "-dr", "-nh",
            "-no-stdin", "-omit-raw", "-omit-template", "-retries", "0", "-nmhe",
            "-c", "4", "-rl", "50", "-timeout", _ANSWER_SECONDS]


def _nikto(url: str, seconds: int) -> list[str]:
    # Tuning: files, default files, disclosure, software. Not: injection, denial of service,
    # command execution, upload. The plug-ins that write or try passwords are not named.
    return ["-host", url, "-ask", "no", "-nointeractive", "-nolookup", "-Tuning", "123b",
            "-Plugins", "tests;headers;cookies;robots;sitefiles;content_search;paths;outdated;report_json",
            "-maxtime", f"{_own_time(seconds)}s", "-timeout", _ANSWER_SECONDS]


def _wapiti(url: str, seconds: int) -> list[str]:
    # Every attacking module is held to GET; those that upload, store, log in, wait or call
    # wapiti's own endpoint are not named.
    return ["-u", url, "--scope", "folder", "-m",
            "file:get,redirect:get,xss:get,sql:get,crlf:get,csp,http_headers,cookieflags,"
            "information_disclosure,stacktrace_disclosure",
            "--flush-session", "--no-bugreport", "--tasks", "4", "-v", "0",
            "--max-scan-time", _own_time(seconds), "-t", _ANSWER_SECONDS]


def _testssl(url: str, seconds: int) -> list[str]:
    # --ip=proxy: the name is resolved by the run, not in the container. The rating and the
    # look-ups at other hosts (--phone-out) stay off.
    return ["--quiet", "--warnings", "off", "--color", "0", "--ip=proxy", "--ids-friendly",
            "--severity", "LOW", "--connect-timeout", "20", "--openssl-timeout", "20", url]


def _dalfox(url: str, seconds: int) -> list[str]:
    # No -b: its own blind callback stays off; the harness's checks bring our listener. No
    # browser, no search for further parameters, no other kinds of weakness.
    return ["url", url, "--format", "jsonl", "--silence", "--no-color", "--no-spinner", "--skip-bav",
            "--skip-headless", "--skip-mining-all", "--worker", "4", "--timeout", _ANSWER_SECONDS]


def _commix(url: str, seconds: int) -> list[str]:
    # Finding only: the technique that prints a marker; no command, shell, file or waiting.
    return ["-u", url, "--batch", "--technique=c", "--level=1", "--disable-coloring", "--flush-session",
            "--output-dir=/tmp/commix", "--timeout", _ANSWER_SECONDS]


# One piece of what a marker payload is made of: a random word, a sum, `echo` of them, `:`.
_COMMIX_PIECE = re.compile(r"\s*(?:echo(?:\s+[A-Z0-9$]*)?|[A-Z]{6}\$?|[\d\s+*-]*|\$|:)\s*\Z")
_DISGUISED = re.compile(r"[$\\'\"]|/etc/")
_SHELL_MARKS = re.compile(r"[;&|`\n\r()<>{}]+")


def only_markers(url: str) -> str:
    """Commix also tries to read /etc/passwd (to see whether a filter stands before the
    target) and to ask a shell it found for its system. Nothing passes but the `echo` of a
    marker: every other command is refused here."""
    for part in urlsplit(url).query.split("&"):
        first, *pieces = _SHELL_MARKS.split(unquote_plus(part.partition("=")[2]))
        if _DISGUISED.search(first) or not all(_COMMIX_PIECE.match(piece) for piece in pieces):
            return "command_not_a_marker"
    return ""


ENTRIES: dict[str, ToolEntry] = {entry.name: entry for entry in (
    ToolEntry("nuclei", "harness/nuclei:3.11.1", "vulnerability_scan", _nuclei, readers.nuclei),
    ToolEntry("nikto", "harness/nikto:2.5.0", "vulnerability_scan", _nikto, readers.nikto),
    ToolEntry("wapiti", "harness/wapiti:3.3.8", "vulnerability_scan", _wapiti, readers.wapiti),
    ToolEntry("testssl", "harness/testssl:3.2.4", "tls_scan", _testssl, readers.testssl, route=TLS),
    ToolEntry("dalfox", "harness/dalfox:2.13.2", "xss_scan", _dalfox, readers.dalfox, per_input=True),
    ToolEntry("commix", "harness/commix:4.2", "command_injection_scan", _commix, readers.commix, per_input=True,
              request_rule=only_markers),
)}
