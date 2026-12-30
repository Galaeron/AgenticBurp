"""The outside tools the harness can run. An entry without a use has no place here."""
from __future__ import annotations

import re
from urllib.parse import unquote_plus, urlsplit

from harness.outside_tools import garak, payload_rules, readers
from harness.outside_tools.contract import TLS, ToolEntry, ToolRequest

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


def reads_only(asked: ToolRequest) -> str:
    """Nuclei and Nikto: what their images hold was picked by the same rule; it is asked again
    for what is really sent."""
    parts = urlsplit(asked.url)
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    return "asks_to_run_something" if payload_rules.refusal(target, asked.headers, asked.body) else ""


# One piece of what a marker payload is made of: a random word, a sum, `echo` of them, `:`, and
# for Windows `set /a` of a sum without a name, which prints it and sets nothing.
_COMMIX_PIECE = re.compile(r"\s*(?:echo(?:\s+[A-Z0-9$]*)?|set /a|[A-Z]{6}\$?|[\d\s+*-]*|\$|:)\s*\Z")
_SHELL_MARKS = re.compile(r"[;&|`\n\r()]+")
_ENCODED = re.compile(r"%[0-9a-fA-F]{2}")
_COMMIX_HEADERS = {"accept": "*/*", "content-type": "application/x-www-form-urlencoded"}
_CODINGS = re.compile(r"(?:gzip|deflate|br|zstd|identity)(?:, ?(?:gzip|deflate|br|zstd|identity))*\Z")
_COMMIX_AGENT = re.compile(r"commix/v4\.2[\w.]* \(https://commixproject\.com\)\Z")
NOT_A_MARKER = "command_not_a_marker"


def _headers_of_commix(headers: tuple[tuple[str, str], ...]) -> bool:
    for name, value in headers:
        low = name.lower()
        if low in ("connection", "proxy-connection", "host"):
            continue
        if low == "accept-encoding" and _CODINGS.match(value):     # what its Python can unpack
            continue
        if low == "user-agent" and _COMMIX_AGENT.match(value) or _COMMIX_HEADERS.get(low) == value:
            continue
        return False
    return True


def only_markers(asked: ToolRequest) -> str:
    """Commix also tries to read /etc/passwd (to see whether a filter stands before the target),
    to ask a shell it found for its system, and to run code of several languages. Nothing passes
    but the captured address with the `echo` of a marker behind one of its captured values, and
    the random letters of its reflection test. Any other path, name, header, method or body, and
    a value that is still encoded once decoded, is refused."""
    sent, known = urlsplit(asked.url), urlsplit(asked.given)
    if asked.method != "GET" or asked.body or sent.path != known.path or not _headers_of_commix(asked.headers):
        return NOT_A_MARKER
    captured: dict[str, set[str]] = {}
    for part in known.query.split("&"):
        name, _, value = part.partition("=")
        captured.setdefault(name, set()).add(unquote_plus(value))
    for part in sent.query.split("&"):
        name, _, raw = part.partition("=")
        value = unquote_plus(raw)
        if value in captured.get(name, ()):
            continue
        if name not in captured or _ENCODED.search(value) or re.search(r"[<>{}]", value):
            return NOT_A_MARKER
        mine = next((v for v in sorted(captured[name], key=len, reverse=True) if v and value.startswith(v)), "")
        first, *pieces = _SHELL_MARKS.split(value[len(mine):])
        if not (re.fullmatch(r"(?:[A-Z]{3,6})?", first) and (not first or not (mine or pieces))) \
                or not all(_COMMIX_PIECE.match(piece) for piece in pieces):
            return NOT_A_MARKER
    return ""


ENTRIES: dict[str, ToolEntry] = {entry.name: entry for entry in (
    ToolEntry("nuclei", "harness/nuclei:3.11.1", "vulnerability_scan", _nuclei, readers.nuclei,
              request_rule=reads_only),
    ToolEntry("nikto", "harness/nikto:2.5.0", "vulnerability_scan", _nikto, readers.nikto,
              request_rule=reads_only),
    ToolEntry("wapiti", "harness/wapiti:3.3.8", "vulnerability_scan", _wapiti, readers.wapiti),
    ToolEntry("testssl", "harness/testssl:3.2.4", "tls_scan", _testssl, readers.testssl, route=TLS),
    ToolEntry("dalfox", "harness/dalfox:2.13.2", "xss_scan", _dalfox, readers.dalfox, per_input=True),
    ToolEntry("commix", "harness/commix:4.2", "command_injection_scan", _commix, readers.commix, per_input=True,
              request_rule=only_markers),
    # Asks the assistant the run found (assistant_talk); without one, and for any question that is not pinned, it sends nothing.
    ToolEntry("garak", "harness/garak:0.18.0", "assistant_scan", garak.arguments, readers.garak, **garak.ENTRY_FIELDS),
)}
