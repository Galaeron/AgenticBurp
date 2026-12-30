"""Programs built with Electron: what their own code switches off, hands to the page and lets the page start.

Read from the program's scripts as text, comments left out. A setting that is written down is shown by the file; whether a page of
somebody else ever runs in that window is for a person or the server to show, and stays a lead.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from .report import LEAD, SHOWN, Note, Part, Report
from .texts import of_library, without_comments

_ABOUT = re.compile(r"\belectron\b|BrowserWindow|contextBridge|ipcRenderer|webPreferences")
_ON, _OFF = r"(?:true|!0)", r"(?:false|!1)"
# (name, value that is unsafe, severity, what it means)
_SETTINGS: tuple[tuple[str, str, str, str], ...] = (
    ("nodeIntegration", _ON, "medium", "every script can use Node.js, so script injection there runs programs"),
    ("nodeIntegrationInSubFrames", _ON, "medium", "frames inside the page can use Node.js"),
    ("contextIsolation", _OFF, "medium", "the page shares its objects with the preload script and can change them"),
    ("sandbox", _OFF, "low", "the process of the page is not locked in"),
    ("webSecurity", _OFF, "medium", "the rule that keeps websites apart is off"),
    ("allowRunningInsecureContent", _ON, "medium", "an https page may load scripts over http"),
    ("enableRemoteModule", _ON, "medium", "the page can reach the objects of the main process"),
    ("webviewTag", _ON, "low", "the page may open webviews with settings of its own"),
    ("experimentalFeatures", _ON, "low", "features of the browser that are not finished are on"))
_SETTING = re.compile(rf"\b({'|'.join(s[0] for s in _SETTINGS)})[\"']?\s{{0,8}}:\s{{0,8}}([\w!]{{2,5}})")
_SWITCH = re.compile(r"""appendSwitch\(\s{0,8}["'](ignore-certificate-errors|disable-web-security|no-sandbox|allow-running-insecure-content|remote-debugging-port)["']""")
_CERTIFICATE = re.compile(r"""["']certificate-error["']""")
_PROTOCOL = re.compile(r"""(setAsDefaultProtocolClient|registerFileProtocol|registerHttpProtocol|registerStringProtocol|protocol\.handle|registerBufferProtocol)"""
                       r"""\(\s{0,8}["'`]([\w+.\-]{1,40})["'`]""")
_FEED = re.compile(r"""(setFeedURL|autoUpdater|loadURL)\b[^;\n]{0,200}?["'`](http://[^"'`\s]{3,300})["'`]""")
_OPEN = re.compile(r"\bshell\s{0,4}\.\s{0,4}openExternal\(\s{0,8}")
_EXPOSE = re.compile(r"\bexposeInMainWorld\(")
_GIVES = ((re.compile(r"\bipcRenderer\s{0,4}(?=[,})]|$)|\.\.\.\s{0,4}\w{0,20}\.?ipcRenderer\b"), "the whole ipcRenderer", "medium"),
          (re.compile(r"\bipcRenderer\s{0,4}\.\s{0,4}(?:send|invoke|sendSync|on)\s{0,4}(?=[,})])"), "a function of ipcRenderer as it is", "medium"),
          (re.compile(r"\b(?:child_process|exec|execSync|spawn)\b"), "a way to start programs", "high"),
          (re.compile(r"\brequire\s{0,4}(?=[,})])"), "require", "high"),
          (re.compile(r"\b(?:readFile|readFileSync|writeFile|writeFileSync)\b"), "a way to read or write files", "medium"))
_ANY_CHANNEL = re.compile(r"(?:\(\s{0,4}(\w{1,40})[^()]{0,80}\)|\b(\w{1,40}))\s{0,4}=>\s{0,4}\{?[^{};]{0,80}?\.(?:send|invoke|sendSync)\(\s{0,4}(\w{1,40})\s{0,4}[,)]")
_ANY_CHANNEL_OLD = re.compile(r"\bfunction\s{0,4}\w{0,40}\(\s{0,4}(\w{1,40})[^()]{0,80}\)\s{0,4}\{[^{}]{0,200}?\.(?:send|invoke|sendSync)\(\s{0,4}(\w{1,40})\s{0,4}[,)]")
_LITERAL = re.compile(r"""["'][^"'\n]{0,300}["']\s{0,8}[,)]|`[^`$]{0,300}`\s{0,8}[,)]""")
_CHECKED = re.compile(r"""\.protocol\b|startsWith\(\s{0,4}["'`]https?:|https\?|allow(?:ed)?(?:list|hosts|urls|origins)|isSafe|isAllowed|isValidUrl|whitelist""", re.I)


def code(path: str, text: str) -> str:
    """The script without its comments; HTML and what belongs to a library as it is."""
    return text if path.endswith(".html") or of_library(path) else without_comments(text)


def _braced(text: str, at: int, most: int = 20_000) -> str:
    """From the bracket at or behind `at` to the one that closes it."""
    depth = 0
    for m in re.compile(r"[({\[]|[)}\]]").finditer(text, at, at + most):
        depth += 1 if m[0] in "({[" else -1
        if depth <= 0:
            return text[at:m.end()]
    return text[at:at + most]


def _line(text: str, at: int) -> str:
    return f"line {text.count(chr(10), 0, at) + 1}"


def _first(found: Iterator[re.Match[str]], most: int = 50) -> Iterator[re.Match[str]]:
    for number, m in enumerate(found):
        if number >= most:
            return
        yield m


def script(path: str, text: str, report: Report) -> None:
    """`text` is the script without comments."""
    if of_library(path) or not _ABOUT.search(text):
        return
    if "BrowserWindow" in text or "contextBridge" in text:
        report.kind = "Electron program"
    unsafe = {name: (bad, severity, words) for name, bad, severity, words in _SETTINGS}
    for m in _first(_SETTING.finditer(text), 500):
        bad, severity, words = unsafe[m[1]]
        if re.fullmatch(bad, m[2]):
            report.note(Note("misconfig", "CWE-653", severity, SHOWN,
                             f"Electron window with {m[1]}: {'true' if bad == _ON else 'false'}", path, _line(text, m.start()),
                             f"In it {words}.", "Leave the setting at Electron's default."))
    for m in _first(_SWITCH.finditer(text)):
        report.note(Note("misconfig", "CWE-295" if "certificate" in m[1] else "CWE-653", "high" if "certificate" in m[1] else "medium", SHOWN,
                         f"The program starts its browser with --{m[1]}", path, _line(text, m.start())))
    for m in _first(_CERTIFICATE.finditer(text)):
        handler = text[m.end():m.end() + 1500]
        if "preventDefault" in handler and re.search(rf"\w\(\s{{0,4}}{_ON}\s{{0,4}}\)", handler):
            report.note(Note("insecure_transport", "CWE-295", "high", LEAD, "The program may accept a certificate that is not valid", path,
                             _line(text, m.start()), "Its handler for certificate errors calls back with true; whether it looks at the certificate first has to be read."))
    for m in _first(_PROTOCOL.finditer(text)):
        report.fact(f"{path}: {'registers the address scheme' if m[1].startswith('set') else 'serves the scheme'} {m[2]}:// ({_line(text, m.start())})")
    _over_http(path, text, report)
    _handed_out(path, text, report)
    for m in _first(_OPEN.finditer(text)):
        if not _LITERAL.match(text, m.end()):
            near = text[max(0, m.start() - 600):m.end() + 200]
            checked = _CHECKED.search(near)
            report.note(Note("misconfig", "CWE-939", "info" if checked else "medium", LEAD, "shell.openExternal gets a value that is not fixed", path,
                             _line(text, m.start()), "Near it the address seems to be checked." if checked else
                             "No check of the address is near it: a file: or program address from a page would be opened."))


def _over_http(path: str, text: str, report: Report) -> None:
    for m in _first(_FEED.finditer(text)):
        if re.match(r"http://(?:localhost|127\.0\.0\.1|\[::1\])", m[2]):
            continue
        page = m[1] == "loadURL"
        report.note(Note("insecure_transport", "CWE-319" if page else "CWE-494", "high", SHOWN,
                         "The program loads its page over http" if page else "The program asks for updates over http", path, _line(text, m.start()),
                         m[2].partition("?")[0]))


def _handed_out(path: str, text: str, report: Report) -> None:
    """What a preload script gives to the page with contextBridge."""
    for m in _first(_EXPOSE.finditer(text)):
        given = _braced(text, m.end() - 1)
        for rx, words, severity in _GIVES:
            if rx.search(given):
                report.note(Note("misconfig", "CWE-749", severity, SHOWN, f"The preload script gives the page {words}", path, _line(text, m.start()),
                                 "Any script of the page can use it.", "Give the page one function for each task, with a fixed channel."))
        any_channel = any((a or b) == c for a, b, c in _ANY_CHANNEL.findall(given)) or any(a == b for a, b in _ANY_CHANNEL_OLD.findall(given))
        if any_channel:
            report.note(Note("misconfig", "CWE-749", "medium", SHOWN, "The preload script lets the page name the channel", path, _line(text, m.start()),
                             "Every handler of the main process can be called from the page.", "Name the channel in the preload script."))


def package(path: str, data: Any, report: Report) -> None:
    """A package.json: what the package is, and the Electron it is built with."""
    if not isinstance(data, dict):
        return
    name, version = data.get("name"), data.get("version")
    if of_library(path) and isinstance(name, str) and isinstance(version, str) and re.fullmatch(r"\d[\w.+\-]{0,60}", version):
        report.part(Part(name, version, "npm", path))
        return
    for group in ("dependencies", "devDependencies"):
        wanted = data.get(group)
        found = wanted.get("electron") if isinstance(wanted, dict) else None
        if isinstance(found, str) and re.fullmatch(r"\d+\.\d+\.\d+", found):
            report.part(Part("electron", found, "npm", path))
        elif isinstance(found, str):
            report.fact(f"{path}: asks for Electron {found}; the version it was built with is in the program itself")
    build = data.get("build")
    publish = build.get("publish") if isinstance(build, dict) else None
    for one in publish if isinstance(publish, list) else [publish]:
        if isinstance(one, dict) and isinstance(one.get("url"), str):
            _update_address(path, one["url"], report)


def update_settings(path: str, text: str, report: Report) -> None:
    """app-update.yml of electron-updater. One line is looked for; the file is not loaded as YAML."""
    for found in re.findall(r"(?m)^\s{0,20}(?:-\s{0,4})?url:\s{0,4}[\"']?([^\s\"']{4,300})", text)[:20]:
        _update_address(path, found, report)


def _update_address(path: str, address: str, report: Report) -> None:
    if address.lower().startswith("http://"):
        report.note(Note("insecure_transport", "CWE-494", "high", SHOWN, "The program asks for updates over http", path, "",
                         address.partition("?")[0].rpartition("@")[2]))


__all__ = ["code", "package", "script", "update_settings"]
