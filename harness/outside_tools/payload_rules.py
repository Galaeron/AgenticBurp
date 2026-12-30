"""Does a request ask the target to run something? One rule, read in two places.

When the images are built it picks what Nuclei and Nikto may ask at all (tools/ holds a copy
of this file, which a test keeps equal), and while they run the harness's proxy asks it again
for every request. Refused are shell commands, code of a server language, expression
languages, serialised objects and delays, in the path, a parameter, a cookie or any other
header, as written and decoded once and twice. It errs on the side of refusing: a lost
request costs a lead, a command that passes runs on somebody's server. Reading a known file
by its path is not a command. Standard library only.
"""
from __future__ import annotations

import base64
import binascii
import html
import re
from collections.abc import Iterable, Iterator
from urllib.parse import unquote_plus

_COMMANDS = (
    r"(?:id|cat|ls|dir|echo|expr|printf|whoami|uname|ifconfig|ipconfig|ip|ping|curl|wget|nslookup|dig|host|sleep|timeout|type|"
    r"net|netstat|set|ver|env|pwd|ps|sh|bash|zsh|ksh|cmd|cmd\.exe|powershell|pwsh|touch|rm|cp|mv|chmod|chown|tee|nc|ncat|"
    r"python[23]?|perl|php|ruby|node|certutil|bitsadmin|hostname|route|sudo|su|busybox|telnetd?|ftp|tftp|kill|reboot|"
    r"shutdown|systeminfo|tasklist|find|awk|sed|head|tail|more|less|which|w|who|date|export|exit|test|md5sum|base64|xxd|"
    r"write-host|start-sleep|invoke-\w+)")
# After a mark that ends one shell word and starts a command. "&" counts inside a value only.
_SHELL = re.compile(rf"(?:[;|`\r\n&]|\$\(|\$\{{IFS\}}|\|\|)\s*[\"'\\]*(?:/\S*/)?{_COMMANDS}(?![\w=.-])", re.I)
_SHELL_FORM = re.compile(rf"/bin/{_COMMANDS}(?![\w.-])|" r"\$\(|`[^`]+`|\$\{?IFS|\$@|\|\s*\Z|cmd\.exe|powershell|/c(?:\+|\s)(?:dir|ver|type)|xp_cmdshell", re.I)
_ALONE = re.compile(rf"[\"'\s]*(?:/\S*/)?{_COMMANDS}(?:\s+\S.*)?[\"'\s]*\Z", re.I | re.S)
_CODE = re.compile(
    r"\b(?:phpinfo|system|passthru|shell_exec|exec|popen|proc_open|eval|assert|md5|sha1|crc32|print|print_r|printf|echo|var_dump|"
    r"die|base64_decode|call_user_func\w*|array_map|create_function|file_put_contents|include|require|preg_replace|unserialize|"
    r"getruntime|processbuilder|newinstance|forname|getclass|invokefunction|response\.write|out\.print(?:ln)?|"
    r"constructor|execsync|spawn(?:sync)?|import_module|loadlibrary|script|dbms_\w+|java_method|reflect|query_to_xml|"
    r"load_extension)\s*\(|\bphpinfo\b(?!\.php)|runphp|invokefunction|call_user_func|<\?|<%|%>|<!--\s*#|java\.(?:lang|util|io)|javax\.|"
    r"__(?:import|class|globals|builtins|mro)__|os\.(?:popen|system)|child_process|process\.(?:version|env|mainmodule)|"
    r"ruby_description|psversiontable|groovy|class\.module|classloader|ognl|@java|#_memberaccess|\bnew\s+java|"
    r"allow_url_include|auto_prepend_file", re.I)
_EXPRESSION = re.compile(r"[$#%*@~]\{|\{\{|\{%|\[\[\$|\bjndi:|\$\w+\.\w+\(|\{\s*\d+\s*[-+*/]\s*[\d']+\s*\}|\(\s*\d+\s*\*\s*\d+\s*\)", re.I)
_DELAY = re.compile(r"sleep|waitfor|benchmark\s*\(|\bdelay\b|pg_sleep|receive_message|generate_series\s*\(|randomblob|heavy", re.I)
_WRITES = re.compile(r"into\s+(?:out|dump)file|;\s*(?:insert|update|delete|drop|create|alter|exec|declare|truncate|copy)\b|"
                     r"rO0AB|aced0005|\bO:\d+:\"", re.I)
_ACT = re.compile(r"(?:run|exec|execute|install|uninstall|import|upload|write|save|store|create|add|set|update|delete|remove|reset|"
                  r"restore|restart|reboot|register|change|edit|move|copy|rename|clear|kill|do)(?=[A-Z_.-]|\Z)|\w*(?:cmd|command|shell)\w*\Z")
_COMMAND_NAMES = re.compile(r"\A(?:\w*[_-])?(?:cmd|command|exec|execute|shell|run|code|eval|php_?code|syscmd|do_?cmd|cmdline)\d?\Z", re.I)
_ACTION_NAMES = re.compile(r"\A(?:action|act|method|do|op|operation|task|func|function|fn|event|mode|type|command|m|a|s)\Z", re.I)
_RUNNER_PATH = re.compile(r"/(?:exec|cmd|command|shell|runscript|ping|syscmd|webshell)(?:\.\w+)?/|/exec/+", re.I)
_WRITING_PATH = re.compile(r"/(?:create|insert|delete|remove|update)[_-]\w+|/(?:delete|remove|destroy)\w*|/upload/?\Z", re.I)
_SWITCHES = re.compile(r"\A(?:send|delete|remove|confirm|submit|save)=(?:1|true|yes|on)\Z", re.I)
_BASE64 = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")


def readings(text: str) -> list[str]:
    """`text` as written, decoded once and twice, and with its HTML entities read."""
    out = [text]
    for _ in range(2):
        out.append(unquote_plus(out[-1], errors="replace"))
    out.append(html.unescape(out[-1]))
    return list(dict.fromkeys(out))


def _unwrapped(text: str) -> Iterator[str]:
    """The texts that stand in base64 inside `text`."""
    for blob in _BASE64.findall(text)[:20]:
        plain = blob.replace("-", "+").replace("_", "/").rstrip("=")
        try:
            said = base64.b64decode(plain + "=" * (-len(plain) % 4), validate=True).decode("ascii")
        except (binascii.Error, ValueError):
            continue
        if said.isprintable() and re.search(r"[\s(;|$]", said):
            yield said


def _text_refusal(text: str) -> str:
    for said in readings(text):
        for reason, pattern in (("a delay", _DELAY), ("code", _CODE), ("an expression", _EXPRESSION),
                                ("a shell command", _SHELL_FORM), ("a write", _WRITES)):
            if pattern.search(said):
                return reason
    return ""


def value_refusal(value: str, name: str = "") -> str:
    """Why the value of a parameter, cookie or header may not be sent, or ""."""
    if reason := _text_refusal(value):
        return reason
    for said in readings(value):
        if _SHELL.search(said) or (name.lower() not in _HARMLESS and _ALONE.match(said)):
            return "a shell command"
        if _ACTION_NAMES.match(name) and _ACT.match(said):
            return "an action"
    if value and _COMMAND_NAMES.match(name):
        return "a shell command"
    return next(("an encoded command" for said in _unwrapped(value) if _text_refusal(said) or _SHELL.search(said)
                 or _ALONE.match(said)), "")


# A page's own words that are also commands, in parameters that name a kind or an order.
_HARMLESS = frozenset({"type", "sort", "order", "orderby", "dir", "sortby", "date", "host", "format"})
_PLAIN_HEADERS = frozenset({"accept", "accept-encoding", "accept-language", "connection", "content-length", "host"})


def refusal(target: str, headers: Iterable[tuple[str, str]] = (), body: str = "") -> str:
    """Why a request with this target (path and query), headers and body may not be sent, or ""."""
    path, _, query = target.partition("?")
    if reason := _text_refusal(path):
        return reason
    for said in readings(path):
        if _SHELL.search(said) or _RUNNER_PATH.search(said):
            return "a shell command"
        if _WRITING_PATH.search(said) and query:
            return "a write"
    for part in [*query.split("&"), *body.split("&")]:
        name, _, value = part.partition("=")
        if _SWITCHES.match(part):
            return "a write"
        if reason := _text_refusal(name) or ("a shell command" if any(map(_SHELL.search, readings(name))) else "") \
                or value_refusal(value, name):
            return reason
    for header, value in headers:
        low = header.lower()
        if low in _PLAIN_HEADERS:
            continue
        pieces = value.split(";") if low == "cookie" else [value]
        for piece in pieces:
            name, equals, inner = piece.strip().partition("=")
            if reason := value_refusal(inner if low == "cookie" and equals else piece.strip(), name if equals else low):
                return reason
    return ""
