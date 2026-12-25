"""Verbose-error disclosure patterns: stack traces, debug pages, internal paths and
debug headers in a response. Pure pattern matching on an exchange-shaped object
(`response_body`, `response_headers`); nothing here sends.

verbose_error_validator judges findings with it; the run's target error ledger
(target_errors) scans the 5xx answers to the run's own sends with it.

`scan_exchange` lists hints: strings that error output contains and ordinary pages
may contain too (a variable name, a path, an engine's name). `scan_proof` lists only
output a failing application itself produces, and only proof may confirm a finding.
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

_QUOTE = r"(?:\\?\"|&quot;|&#34;)"
_EOL = r"(?:\r|\n|\\r|\\n|<|$)"   # a line end, raw, JSON-escaped or HTML
# Proof-grade shapes: (name, compiled regex, severity, only in an error response).
# The last field marks text that documentation prints as readily as a failing
# application does, so a successful page carrying it proves nothing.
_PROOF: list[tuple[str, re.Pattern, str, bool]] = [
    # The header with the indented block it introduces, not a mention of it.
    ("python_traceback",
     re.compile(r"Traceback \(most recent call last\):[ \t]*(?:\r?\n|(?:\\r)?\\n)(?:[ \t]|\\t)+\S"),
     "medium", False),
    ("python_exception_line",
     re.compile(rf"\bFile {_QUOTE}[^\"&\r\n]{{1,300}}{_QUOTE}, line \d+, in \S"), "medium", False),
    ("java_stacktrace",
     re.compile(r"\bat [^\s()]{1,300}\([\w$]+\.(?:java|kt|scala|groovy):\d+\)"), "medium", False),
    ("dotnet_stacktrace",
     re.compile(r"\bat [^\s()]{1,300}\([^)\r\n]*\) in [^\r\n]{1,300}?:\s*line \d+"), "medium", False),
    ("dotnet_system_frame",
     re.compile(rf"(?:^|\\n|>)[ \t]*at System\.[\w.`]+\([^)\r\n]*\)[ \t]*{_EOL}", re.M), "medium", True),
    ("php_error",
     re.compile(r"(?:Fatal error|Parse error|Warning|Notice):\s.{0,400}? in (?:/|[A-Za-z]:\\)\S+\.php on line \d+"),
     "medium", False),
    ("node_error",
     re.compile(r"\bat [^\r\n()]{1,200} \((?:node:[\w/]+|[^()\r\n]{1,300}\.(?:js|mjs|cjs|jsx|ts|tsx)):\d+:\d+\)"),
     "medium", False),
    ("ruby_stacktrace", re.compile(r"\.rb:\d+:in [`']"), "medium", False),
    ("flask_debug", re.compile(r"<div class=\"(?:debugger|traceback)\">", re.I), "high", False),
    ("django_debug",
     re.compile(r"Django Version:\s*</th>|You(?:'|&#39;|&#x27;)re seeing this error because you have"),
     "high", True),
    ("rails_debug",
     re.compile(r"#(?:<|&lt;|\\u003c)(?:ActionController|ActiveRecord)::\w+: |"
                r"ActionController::RoutingError[^\w\r\n]{1,4}No route matches"), "medium", True),
    ("spring_whitelabel",
     re.compile(r"<h1>\s*Whitelabel Error Page\s*</h1>|There was an unexpected error \(type="), "low", True),
    # MySQL's full message quotes the failing statement; the other engines' texts
    # are also the titles of help pages.
    ("sql_error_detail",
     re.compile(r"error in your SQL syntax; check the manual that corresponds to your .{1,60} server "
                r"version for the right syntax to use near "), "medium", False),
    ("sql_error_detail",
     re.compile(r"ORA-\d{5}: \S|PG::\w*Error: |SQLSTATE\[\w+\]|sqlite3\.OperationalError: |"
                r"error in your SQL syntax; check the manual"), "medium", True),
]
# Media types that carry code or documentation source, never an application's error.
_SOURCE_TYPES = ("javascript", "ecmascript", "css", "markdown")
_QUOTING_TAG = re.compile(r"<(/?)(?:pre|code|samp|blockquote|textarea)\b[^<>]{0,500}>", re.I)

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


def _without_quoted_blocks(body: str) -> str:
    """`body` without its <pre>/<code> blocks: how a page quotes example output."""
    kept, depth, pos = [], 0, 0
    for tag in _QUOTING_TAG.finditer(body):
        if depth == 0:
            kept.append(body[pos:tag.start()])
        depth = max(0, depth - 1) if tag.group(1) else depth + 1
        pos = tag.end()
    if depth == 0:
        kept.append(body[pos:])
    return " ".join(kept)


def scan_proof(exchange: "HttpExchange") -> list[tuple[str, str, str]]:
    """The proof-grade matches of an exchange, shaped as scan_exchange's.

    An error response (status >= 400) is read whole. A successful one may be a page
    about errors, so its quoted blocks are left out, script, style and markdown
    sources are not read, and the shapes marked error-only do not count. A Symfony
    profiler header is proof at any status: page content cannot set it."""
    body = getattr(exchange, "response_body", "") or ""
    status = getattr(exchange, "response_status", None)
    headers = {str(k).lower(): str(v) for k, v in (getattr(exchange, "response_headers", None) or {}).items()}
    is_error = isinstance(status, int) and status >= 400
    if not is_error:
        source = any(kind in headers.get("content-type", "").lower() for kind in _SOURCE_TYPES)
        body = "" if source else _without_quoted_blocks(body)
    matches: list[tuple[str, str, str]] = []
    for name, pattern, severity, error_only in _PROOF:
        if (error_only and not is_error) or any(name == found for found, _, _ in matches):
            continue
        m = pattern.search(body)
        if m:
            matches.append((name, severity, body[max(0, m.start() - 50):m.end() + 100].strip()))
    matches.extend((f"header_{name}", "low", f"{name}: {headers[name]} ({_DEBUG_HEADERS[name]})")
                   for name in ("x-debug-token", "x-debug-token-link") if headers.get(name))
    return matches
