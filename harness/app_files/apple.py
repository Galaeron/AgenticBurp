"""Programs for iPhone, iPad and Mac: the property list, the entitlements and the addresses in them."""
from __future__ import annotations

import plistlib
import re
import struct
from collections.abc import Iterator
from typing import Any

from .box import BROKEN, MB
from .report import LEAD, SHOWN, Note, Report, Route
from .texts import route_of

MACH = (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")
_MOST = 8 * MB
_PLIST = re.compile(rb"<plist\b")
_WEAK_TLS = ("TLSv1.0", "TLSv1.1")


def _load(data: bytes) -> dict[str, Any]:
    """A property list, binary or XML. plistlib builds plain values only and refuses entities."""
    if len(data) > _MOST:
        raise ValueError("a property list this large is not read")
    found = plistlib.loads(data)
    return found if isinstance(found, dict) else {}


def _dicts(value: Any) -> list[dict[str, Any]]:
    return [v for v in value[:500] if isinstance(v, dict)] if isinstance(value, list) else []


def _texts(value: Any) -> list[str]:
    return [v for v in value[:500] if isinstance(v, str)] if isinstance(value, list) else []


def property_list(path: str, data: bytes, report: Report) -> None:
    info = _load(data)
    if "CFBundleIdentifier" not in info or "/Frameworks/" in path or ".bundle/" in path:
        return
    if path.startswith("Payload/"):
        report.kind = "iOS app"
    report.fact(f"{path}: {info.get('CFBundleIdentifier')} {info.get('CFBundleShortVersionString', '')}, needs {info.get('MinimumOSVersion', '?')}")
    transport = info.get("NSAppTransportSecurity")
    if isinstance(transport, dict):
        _transport(path, transport, report)
    for kind in _dicts(info.get("CFBundleURLTypes")):
        for scheme in _texts(kind.get("CFBundleURLSchemes")):
            report.fact(f"{path}: opens addresses {scheme}://, which any app or page can send")
    if info.get("UIFileSharingEnabled") is True:
        report.note(Note("misconfig", "CWE-552", "low", SHOWN, "The app's documents folder is open to a connected computer", path, "UIFileSharingEnabled"))


def _transport(path: str, rules: dict[str, Any], report: Report) -> None:
    """App Transport Security, and what is taken out of it."""
    domains = rules.get("NSExceptionDomains")
    narrowed = any(key in rules for key in ("NSAllowsArbitraryLoadsInWebContent", "NSAllowsArbitraryLoadsForMedia", "NSAllowsLocalNetworking"))
    if rules.get("NSAllowsArbitraryLoads") is True:
        report.note(Note("insecure_transport", "CWE-319", "low" if narrowed else "medium", SHOWN, "The app may talk to every host without encryption", path,
                         "NSAllowsArbitraryLoads", "A narrower key beside it takes its place from iOS 10 on." if narrowed else
                         "App Transport Security is off for all hosts it does not name."))
    for key in ("NSAllowsArbitraryLoadsInWebContent", "NSAllowsArbitraryLoadsForMedia"):
        if rules.get(key) is True:
            report.note(Note("insecure_transport", "CWE-319", "low", SHOWN, "The app may load web pages or media without encryption", path, key))
    for host, rule in list(domains.items())[:500] if isinstance(domains, dict) else ():
        if not isinstance(rule, dict):
            continue
        address = route_of(f"https://{host}", report)
        if address:
            report.route(Route(address, "GET", path, "NSExceptionDomains"))
        for front in ("NS", "NSThirdParty", "NSTemporary"):
            if rule.get(f"{front}ExceptionAllowsInsecureHTTPLoads") is True and host not in ("localhost", "127.0.0.1"):
                report.note(Note("insecure_transport", "CWE-319", "medium", SHOWN, f"The app may talk to {host} without encryption", path, "NSExceptionDomains"))
            if rule.get(f"{front}ExceptionMinimumTLSVersion") in _WEAK_TLS:
                report.note(Note("insecure_transport", "CWE-326", "low", SHOWN, f"The app takes an old TLS version from {host}", path, "NSExceptionDomains",
                                 str(rule[f"{front}ExceptionMinimumTLSVersion"])))


def _entitlements(path: str, rights: dict[str, Any], report: Report) -> None:
    inside = path.find(".app/")
    program = path[:inside + 4] if inside >= 0 else path
    if rights.get("get-task-allow") is True or rights.get("com.apple.security.get-task-allow") is True:
        report.note_together(program, Note("misconfig", "CWE-489", "medium", SHOWN, "A debugger may attach to the app", path, "get-task-allow",
                         "It is signed for development."))
    for right, words in (("com.apple.security.cs.disable-library-validation", "loads libraries of other makers"),
                         ("com.apple.security.cs.allow-dyld-environment-variables", "lets the environment add libraries")):
        if rights.get(right) is True:
            report.note_together(program, Note("misconfig", "CWE-426", "low", LEAD, f"The program {words}", path, right))
    for domain in _texts(rights.get("com.apple.developer.associated-domains")):
        host = domain.partition(":")[2].partition("?")[0].removeprefix("*.")
        if (address := route_of(f"https://{host}", report)):
            report.route(Route(address, "GET", path, "associated-domains"))


def _lists_in(data: bytes) -> Iterator[dict[str, Any]]:
    """The XML property lists inside other data (a signature, a profile), a few at most."""
    for number, m in enumerate(_PLIST.finditer(data)):
        end = data.find(b"</plist>", m.start(), m.start() + _MOST)
        if number >= 20:
            return
        if end > 0:
            try:
                yield _load(data[m.start():end + 8])
            except BROKEN:
                continue


def profile(path: str, data: bytes, report: Report) -> None:
    """embedded.mobileprovision: a signed message around a property list. The signature is not checked."""
    for found in _lists_in(data):
        rights = found.get("Entitlements")
        if isinstance(rights, dict):
            _entitlements(path, rights, report)
        devices = found.get("ProvisionedDevices")
        if isinstance(devices, list):
            report.fact(f"{path}: made for {len(devices)} named devices, not for the store")


def program(path: str, data: bytes, report: Report) -> None:
    """The entitlements in the signature of a Mach-O program, and whether the store has encrypted it."""
    at = data.find(b"\xfa\xde\x71\x71")
    while at >= 0:
        size = struct.unpack_from(">I", data, at + 4)[0] if len(data) >= at + 8 else 0
        if 8 < size <= _MOST:
            for rights in _lists_in(data[at + 8:at + size]):
                _entitlements(path, rights, report)
            break
        at = data.find(b"\xfa\xde\x71\x71", at + 4)


__all__ = ["MACH", "profile", "program", "property_list"]
