"""Verbose-error disclosure patterns: stack traces, debug pages, internal paths and
debug headers in a response. Pure pattern matching on an exchange-shaped object
(`response_body`, `response_headers`); nothing here sends.

verbose_error_validator judges findings with it; the run's target error ledger
(target_errors) scans the 5xx answers to the run's own sends with it.
"""
from __future__ import annotations

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from harness.models import HttpExchange

# Patterns that indicate verbose error / stack trace exposure.
# Each tuple: (name, compiled regex, severity, requires body match).
_PATTERNS: list[tuple[str, re.Pattern, str]] = [
    ("python_traceback",
     re.compile(r"Traceback \(most recent call last\)", re.I), "medium"),
    ("python_exception_line",
     re.compile(r"^\s*File \"[^\"]+\", line \d+, in \w+", re.M), "medium"),
    ("java_stacktrace",
     re.compile(r"(?:at |Caused by: )\S+\.\S+\([\w.]+:\d+\)"), "medium"),
    ("dotnet_stacktrace",
     re.compile(r"at \S+\.\S+\([^)]*\) in [A-Z]:\\[^\r\n]+:\s*line \d+"), "medium"),
    # The rules below marked "ported" come from the Burp plane's
    # InfoDisclosureLogic, deleted when this validator became the plane's judge.
    # Ported: a .NET framework frame without a source path (Release builds).
    ("dotnet_system_frame",
     re.compile(r"\bat System\.[\w.]+\("), "medium"),
    # Ported: a Windows script path as well as a Unix one.
    ("php_error",
     re.compile(r"(?:Fatal error|Parse error|Warning|Notice):\s.*?in (?:/|[A-Za-z]:\\)\S+\.php on line \d+"),
     "medium"),
    # Ported: any file:line:column frame (.ts, .mjs, node:internal), not only .js.
    ("node_error",
     re.compile(r"at (Object\.|Module\.|Function\.)?\S+ \([^)]+:\d+:\d+\)"), "medium"),
    # Ported.
    ("ruby_stacktrace",
     re.compile(r"\.rb:\d+:in [`']"), "medium"),
    ("flask_debug",
     re.compile(r"<div class=\"(?:debugger|traceback)\">|Werkzeug Debugger", re.I), "high"),
    ("django_debug",
     re.compile(r"(?:Django Version:|You're seeing this error because you have|"
                r"DEBUG\s*=\s*True)", re.I), "high"),
    ("rails_debug",
     re.compile(r"(?:ActionController::RoutingError|ActiveRecord::\w+Error|"
                r"ExceptionNotifier)"), "medium"),
    ("spring_whitelabel",
     re.compile(r"Whitelabel Error Page|There was an unexpected error"), "low"),
    ("sql_error_detail",
     re.compile(r"(?:ORA-\d{5}|PG::Error|MySQL.*?Error|"
                r"SQLSTATE\[\w+\]|sqlite3\.OperationalError|"
                # Ported: MySQL's syntax error, PHP's pg_/mysqli_ call names.
                r"error in your SQL syntax|pg_query\(\)|mysqli?_\w+\()"), "medium"),
    ("internal_path_disclosure",
     re.compile(r"(?:/home/\w+/|/var/www/|/opt/\w+/|/srv/\w+/|"
                r"C:\\(?:Users|inetpub|Program Files)\\)", re.I), "low"),
    ("environment_variable_leak",
     re.compile(r"(?:SECRET_KEY|DATABASE_URL|AWS_SECRET|API_KEY|PRIVATE_KEY)\s*[:=]", re.I), "high"),
    ("debug_mode_indicator",
     re.compile(r"(?:FLASK_DEBUG|DEBUG\s*=\s*True|debug_mode.*?(?:true|on|1)|"
                r"\"debug\":\s*true)", re.I), "medium"),
]

# Headers that indicate debug/verbose-error mode.
_DEBUG_HEADERS = {
    "x-debug-token": "Symfony debug toolbar token",
    "x-debug-token-link": "Symfony debug profiler link",
    "x-powered-by": None,  # check value for version detail
}


def scan_exchange(exchange: "HttpExchange") -> list[tuple[str, str, str]]:
    """Scan an exchange for verbose-error patterns. Returns [(name, severity, snippet)]."""
    body = getattr(exchange, "response_body", "") or ""
    headers = getattr(exchange, "response_headers", {}) or {}
    matches: list[tuple[str, str, str]] = []

    # Only scan error-like responses and responses that are large enough to contain
    # a stack trace (but also 200s that leak debug info).
    if not body:
        return matches

    for name, pattern, severity in _PATTERNS:
        m = pattern.search(body)
        if m:
            start = max(0, m.start() - 50)
            end = min(len(body), m.end() + 100)
            snippet = body[start:end].strip()
            matches.append((name, severity, snippet))

    # Header-based debug detection
    headers_lower = {k.lower(): v for k, v in headers.items()}
    for hdr, desc in _DEBUG_HEADERS.items():
        val = headers_lower.get(hdr, "")
        if val:
            if hdr == "x-powered-by" and not any(c.isdigit() for c in val):
                continue
            detail = desc or f"version info: {val}"
            matches.append((f"header_{hdr}", "low", f"{hdr}: {val} ({detail})"))

    return matches
