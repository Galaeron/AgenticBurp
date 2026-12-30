"""Android programs: the manifest and the network rules from their packed forms, the texts of the code and of the resources.

Three packed forms are read by code of our own: the XML of an APK, the XML of an app bundle (protocol buffers) and the tables of
resources.arsc and classes.dex. A value that another file holds (a reference) is said to be so, never guessed.
"""
from __future__ import annotations

import re
import struct
from collections.abc import Iterator
from dataclasses import dataclass, field

from .box import BROKEN, Box
from .report import LEAD, SHOWN, Note, Report, Route
from .texts import Text, route_of, scan

_MOST_NODES = 100_000
_MOST_STRINGS = 3_000_000
# Attributes by their number, for programs whose names were taken out.
_NAMES = {0x01010003: "name", 0x01010006: "permission", 0x01010007: "readPermission", 0x01010008: "writePermission", 0x01010009: "protectionLevel",
          0x0101000E: "enabled", 0x0101000F: "debuggable", 0x01010010: "exported", 0x01010018: "authorities", 0x0101001B: "grantUriPermissions",
          0x01010024: "value", 0x01010025: "resource", 0x01010027: "scheme", 0x01010028: "host", 0x01010029: "port", 0x0101002A: "path",
          0x0101002B: "pathPrefix", 0x0101002C: "pathPattern", 0x0101020C: "minSdkVersion", 0x01010270: "targetSdkVersion",
          0x0101021C: "versionName", 0x01010280: "allowBackup", 0x010104EC: "usesCleartextTraffic", 0x01010527: "networkSecurityConfig"}


@dataclass
class Node:
    name: str
    values: dict[str, str] = field(default_factory=dict)
    children: list[Node] = field(default_factory=list)
    text: str = ""

    def all(self, *names: str) -> Iterator[Node]:
        """The elements of these names below this one, in order."""
        waiting = list(reversed(self.children))
        while waiting:
            node = waiting.pop()
            if node.name in names:
                yield node
            waiting.extend(reversed(node.children))

    def is_(self, name: str, wanted: str) -> bool:
        return self.values.get(name, "").lower() == wanted


# -- the packed forms

def _pool(data: bytes, at: int) -> list[str]:
    """The table of strings that starts at `at`."""
    _, head, size, count, _, flags, start, _ = struct.unpack_from("<HHIIIIII", data, at)
    end = min(at + size, len(data))
    count = min(count, (end - at) // 4, _MOST_STRINGS)
    found: list[str] = []
    room = 4 * (end - at) + 1024        # many entries may point at one long text
    for offset in struct.unpack_from(f"<{count}I", data, at + head):
        place = at + start + offset
        text = "" if place >= end or room < 0 else _pool_text(data, place, end, bool(flags & 0x100))
        room -= len(text)
        found.append(text)
    return found


def _pool_text(data: bytes, at: int, end: int, eight: bool) -> str:
    if eight:
        at += 2 if data[at] & 0x80 else 1
        size, at = ((data[at] & 0x7F) << 8 | data[at + 1], at + 2) if data[at] & 0x80 else (data[at], at + 1)
        return data[at:min(at + size, end)].decode("utf-8", "replace")
    size = struct.unpack_from("<H", data, at)[0]
    at += 2
    if size & 0x8000:
        size, at = (size & 0x7FFF) << 16 | struct.unpack_from("<H", data, at)[0], at + 2
    return data[at:min(at + size * 2, end)].decode("utf-16-le", "replace")


def binary_xml(data: bytes) -> Node:
    """The packed XML of an APK."""
    strings: list[str] = []
    numbers: tuple[int, ...] = ()
    root = Node("")
    stack, nodes, at = [root], 0, 8
    while at + 8 <= len(data):
        kind, head, size = struct.unpack_from("<HHI", data, at)
        if size < 8 or head > size:
            raise ValueError("a part of the packed XML has no size")
        if kind == 0x0001 and not strings:
            strings = _pool(data, at)
        elif kind == 0x0180:
            numbers = struct.unpack_from(f"<{(min(size, len(data) - at) - head) // 4}I", data, at + head)
        elif kind == 0x0102:
            nodes += 1
            if nodes > _MOST_NODES:
                raise ValueError("too many elements")
            node = _element(data, at + head, strings, numbers)
            stack[-1].children.append(node)
            stack.append(node)
        elif kind == 0x0103 and len(stack) > 1:
            stack.pop()
        elif kind == 0x0104:
            index = struct.unpack_from("<I", data, at + head)[0]
            stack[-1].text += strings[index] if index < len(strings) else ""
        at += size
    if not root.children:
        raise ValueError("no element")
    return root.children[0]


def _element(data: bytes, at: int, strings: list[str], numbers: tuple[int, ...]) -> Node:
    def text(index: int) -> str:
        return strings[index] if index < len(strings) else ""
    _, name, start, step, count = struct.unpack_from("<IIHHH", data, at)
    node = Node(text(name))
    for number in range(count if step >= 20 else 0):
        _, key, raw, _, _, kind, value = struct.unpack_from("<IIIHBBI", data, at + start + number * step)
        label = _NAMES.get(numbers[key] if key < len(numbers) else 0) or text(key).rpartition(":")[2]
        node.values[label] = (text(value) if kind == 3 else ("true" if value else "false") if kind == 0x12 else
                              f"@{value:#010x}" if kind in (1, 2, 7) else text(raw) if raw != 0xFFFFFFFF else str(value))
    return node


def _fields(data: bytes) -> Iterator[tuple[int, int | bytes]]:
    """The fields of one protocol buffers message."""
    at = 0

    def number() -> int:
        nonlocal at
        value = shift = 0
        while True:
            byte = data[at]
            at += 1
            value |= (byte & 0x7F) << shift
            shift += 7
            if byte < 0x80:
                return value
            if shift > 63:
                raise ValueError("a number is too long")
    while at < len(data):
        key = number()
        if key & 7 == 0:
            yield key >> 3, number()
        elif key & 7 == 2:
            size = number()
            if at + size > len(data):
                raise ValueError("a field is cut off")
            yield key >> 3, data[at:at + size]
            at += size
        elif key & 7 in (1, 5):
            at += 8 if key & 7 == 1 else 4
        else:
            raise ValueError("no such kind of field")


def _made(item: bytes) -> str:
    """The value of an attribute that has no text beside it (aapt.pb.Item): a number, true or false, or a reference."""
    for key, value in _fields(item):
        if not isinstance(value, bytes):
            continue
        if key == 1:
            return "@" + next((f"{v:#010x}" for k, v in _fields(value) if k == 2 and isinstance(v, int)), "?")
        if key == 7:
            for kind, plain in _fields(value):
                if isinstance(plain, int):
                    return ("true" if plain else "false") if kind == 8 else str(plain)
    return ""


def packed_xml(data: bytes) -> Node | None:
    """The XML of an app bundle (aapt.pb.XmlNode); None when it is something else."""
    count = 0

    def element(raw: bytes, depth: int) -> Node:
        nonlocal count
        count += 1
        if depth > 100 or count > _MOST_NODES:
            raise ValueError("too many elements")
        node = Node("")
        for key, value in _fields(raw):
            if not isinstance(value, bytes):
                continue
            if key == 3:
                node.name = value.decode("utf-8")
            elif key == 4:
                name, text, number = "", "", 0
                for part, content in _fields(value):
                    if part == 2 and isinstance(content, bytes):
                        name = content.decode("utf-8")
                    elif part == 3 and isinstance(content, bytes):
                        text = content.decode("utf-8", "replace")
                    elif part == 5 and isinstance(content, int):
                        number = content
                    elif part == 6 and isinstance(content, bytes) and not text:
                        text = _made(content)
                node.values[_NAMES.get(number) or name] = text
            elif key == 5:
                for part, content in _fields(value):
                    if part == 1 and isinstance(content, bytes):
                        node.children.append(element(content, depth + 1))
                    elif part == 2 and isinstance(content, bytes):
                        node.text += content.decode("utf-8", "replace")
        return node
    try:
        top = next((v for k, v in _fields(data) if k == 1 and isinstance(v, bytes)), None)
        root = element(top, 0) if top is not None else None
    except BROKEN:
        return None
    return root if root is not None and re.fullmatch(r"[A-Za-z][\w.\-]{0,200}", root.name) else None


def plain_xml(path: str, text: str, report: Report) -> None:
    """A manifest or network rules as people write them. A document with a DTD is not read."""
    from xml.etree import ElementTree
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)", text, re.I):
        return
    try:
        top = ElementTree.fromstring(text)
    except (ElementTree.ParseError, ValueError):
        return
    if top.tag not in ("manifest", "network-security-config", "paths"):
        return

    def node(e: ElementTree.Element, depth: int = 0) -> Node:
        if depth > 100:
            raise ValueError("too deep")
        return Node(e.tag, {k.rpartition("}")[2]: v for k, v in e.attrib.items()}, [node(c, depth + 1) for c in e], (e.text or "").strip())
    document(node(top), path, report)


# -- what they say

def document(root: Node, path: str, report: Report) -> None:
    if root.name == "manifest":
        _manifest(root, path, report)
    elif root.name == "network-security-config":
        _network(root, path, report)
    elif root.name == "paths":
        for given in root.all("root-path", "external-path", "files-path"):
            wide = given.name == "root-path" or given.values.get("path", "") in ("", ".", "/")
            if wide and given.name != "files-path":
                report.note(Note("misconfig", "CWE-552", "medium" if given.name == "root-path" else "low", SHOWN,
                                 f"A file provider may hand out {'every file the app can read' if given.name == 'root-path' else 'the whole shared storage'}",
                                 path, given.name, f"path={given.values.get('path', '')!r}"))


def _level(node: Node, name: str) -> int:
    value = node.values.get(name, "")
    return int(value) if re.fullmatch(r"\d{1,3}", value) else 0


def _manifest(root: Node, path: str, report: Report) -> None:
    uses = next(root.all("uses-sdk"), Node(""))
    lowest, target = _level(uses, "minSdkVersion"), _level(uses, "targetSdkVersion") or _level(uses, "minSdkVersion")
    report.kind = "Android app"
    report.fact(f"{path}: {root.values.get('package', '?')} {root.values.get('versionName', '')}, Android {lowest or '?'} and up, made for {target or '?'}")
    app = next(root.all("application"), None)
    if app is None:
        return
    if app.is_("debuggable", "true"):
        report.note(Note("misconfig", "CWE-489", "high", SHOWN, "The app can be debugged", path, "application", "android:debuggable is true: anyone "
                         "with the device in hand runs code as the app and reads its files.", "Leave the attribute to the build."))
    if app.is_("allowBackup", "true"):
        report.note(Note("misconfig", "CWE-530", "low", SHOWN, "The app's data goes into backups", path, "application", "android:allowBackup is true"))
    elif "allowBackup" not in app.values and target < 31:
        report.note(Note("misconfig", "CWE-530", "info", LEAD, "The app's data may go into backups", path, "application",
                         "android:allowBackup is not set, and is true then"))
    if app.is_("usesCleartextTraffic", "true"):
        report.note(Note("insecure_transport", "CWE-319", "medium", SHOWN, "The app may talk without encryption", path, "application",
                         "android:usesCleartextTraffic is true" + ("; network rules of its own take its place from Android 7 on"
                                                                   if "networkSecurityConfig" in app.values else "")))
    elif target and target < 28 and "usesCleartextTraffic" not in app.values and "networkSecurityConfig" not in app.values:
        report.note(Note("insecure_transport", "CWE-319", "low", LEAD, "The app may talk without encryption", path, "application",
                         f"It is made for Android {target}, where that is allowed unless the app forbids it"))
    for name in ("debuggable", "allowBackup", "usesCleartextTraffic"):
        if app.values.get(name, "").startswith("@"):
            report.fact(f"{path}: android:{name} comes from a resource ({app.values[name]}), which was not looked up")
    # What a permission of the app's own keeps out: only one bound to the signature keeps other apps out.
    levels = {p.values.get("name", ""): p.values.get("protectionLevel", "0") for p in root.all("permission")}
    for part in app.all("activity", "activity-alias", "service", "receiver", "provider"):
        _component(part, app, levels, target, path, report)


def _open_to(guard: str, levels: dict[str, str]) -> str:
    """Whom a permission lets in: "" nobody else, or words for the finding."""
    if not guard:
        return "without a permission"
    level = levels.get(guard)
    if level is None or not re.fullmatch(r"0x[0-9a-fA-F]+|\d+|[a-zA-Z|]+", level):
        return ""       # a permission of the system or another app
    weak = level.split("|")[0] in ("normal", "dangerous") if level[0].isalpha() else int(level, 0) & 0xF in (0, 1)
    return f"with the permission {guard}, which any app gets that asks for it" if weak else ""


def _component(part: Node, app: Node, levels: dict[str, str], target: int, path: str, report: Report) -> None:
    filters = list(part.all("intent-filter"))
    _links(part, filters, path, report)
    exported = part.values.get("exported", "")
    if part.is_("enabled", "false") or exported not in ("true", "") or exported == "" and (not filters or target >= 31 or part.name == "provider"):
        return
    if any(a.is_("name", "android.intent.action.main") for f in filters for a in f.all("action")):
        return          # the app's icon opens it
    name, guard = part.values.get("name", "?"), part.values.get("permission") or app.values.get("permission", "")
    if part.name == "provider":
        sides = [(words, side) for side in ("readPermission", "writePermission") if (words := _open_to(part.values.get(side) or guard, levels))]
        if sides:
            report.note(Note("misconfig", "CWE-926", "medium", LEAD, f"Other apps can ask the provider {name}", path, "provider",
                             f"exported {sides[0][0]} ({', '.join(s for _, s in sides)}); authority {part.values.get('authorities', '?')}"))
    elif (words := _open_to(guard, levels)):
        implied = "" if exported else ", because it has an intent filter"
        report.note(Note("misconfig", "CWE-926", "low", LEAD, f"Other apps can start the {part.name} {name}", path, part.name, f"exported {words}{implied}",
                         "Whether it does anything for a stranger has to be tried on a device."))


def _links(part: Node, filters: list[Node], path: str, report: Report) -> None:
    for one in filters:
        if not any(c.is_("name", "android.intent.category.browsable") for c in one.all("category")):
            continue
        data = list(one.all("data"))
        schemes = {d.values["scheme"] for d in data if d.values.get("scheme")}
        hosts = {d.values["host"].removeprefix("*.") for d in data if d.values.get("host")}
        steps = {d.values.get(k, "") for d in data for k in ("path", "pathPrefix")} - {""}
        for scheme in sorted(schemes - {"http", "https"}):
            report.fact(f"{path}: any page can open {scheme}://{sorted(hosts)[0] if hosts else ''} in {part.values.get('name', '?')}")
        if schemes & {"http", "https"}:
            for host in sorted(hosts)[:50]:
                for step in sorted(steps)[:50] or [""]:
                    if (address := route_of(f"{'https' if 'https' in schemes else 'http'}://{host}{step}", report)):
                        report.route(Route(address, "GET", path, "a link the app opens"))


def _network(root: Node, path: str, report: Report) -> None:
    for rules in root.children:
        if rules.name not in ("base-config", "domain-config"):
            continue        # debug-overrides count in a debuggable app only
        for one in (rules, *rules.all("domain-config")):
            hosts = [d.text.strip() for d in one.children if d.name == "domain" and d.text.strip()]
            for host in hosts[:200]:
                if (address := route_of(f"https://{host}", report)):
                    report.route(Route(address, "GET", path, "network rules"))
            whom = ", ".join(hosts[:10]) or "every host"
            if one.is_("cleartextTrafficPermitted", "true") and not all(h in ("localhost", "127.0.0.1", "10.0.2.2") for h in hosts or ["*"]):
                report.note(Note("insecure_transport", "CWE-319", "medium", SHOWN, f"The app may talk to {whom} without encryption", path, one.name))
            anchors = [c for t in one.children if t.name == "trust-anchors" for c in t.children]
            if any(c.is_("src", "user") for c in anchors):
                report.note(Note("insecure_transport", "CWE-295", "medium", SHOWN, f"The app trusts certificates the user adds, for {whom}", path, one.name))


# -- texts of the code and the resources

def dex(path: str, data: bytes, report: Report, box: Box) -> None:
    """The strings of a classes.dex, each a text of its own."""
    count, start = struct.unpack_from("<II", data, 0x38)
    count = min(count, max(len(data) - start, 0) // 4)
    found: list[str] = []
    room = 4 * len(data)
    for number, at in enumerate(struct.unpack_from(f"<{count}I", data, start)):
        if number % 50_000 == 0:
            box.tick()
        while at < len(data) and data[at] & 0x80:
            at += 1
        end = data.find(b"\0", at + 1)
        if end - at > 5 and room > 0:
            found.append(data[at + 1:end].decode("utf-8", "replace").replace("\n", " "))
            room -= end - at
    # The quotes make each one a text of its own for the searches.
    scan(Text(path, "\n".join(found), by_line=False, each_line=True), report, box)


def resources(path: str, data: bytes, report: Report, box: Box) -> None:
    """The texts of resources.arsc, with the name of each: `name = "text"`."""
    head = struct.unpack_from("<H", data, 2)[0]
    strings = _pool(data, head)
    used: set[int] = set()
    lines: list[str] = []
    at = head + struct.unpack_from("<I", data, head + 4)[0]
    while at + 12 <= len(data):
        kind, head, size = struct.unpack_from("<HHI", data, at)
        if size < 8:
            break
        if kind == 0x0200:
            keys = _pool(data, at + struct.unpack_from("<I", data, at + 276)[0])
            _simple(data, at + head, min(at + size, len(data)), keys, strings, used, lines, box)
        at += size
    lines.extend(f'"{s}"' for i, s in enumerate(strings) if i not in used and s)
    scan(Text(path, "\n".join(line.replace("\n", " ") for line in lines), by_line=False, each_line=True), report, box)


def _simple(data: bytes, at: int, end: int, keys: list[str], strings: list[str], used: set[int], lines: list[str], box: Box) -> None:
    """The entries of one package that are a plain text."""
    while at + 8 <= end:
        kind, head, size = struct.unpack_from("<HHI", data, at)
        if size < 8:
            return
        if kind == 0x0201 and not data[at + 9] & 1:
            box.tick()
            count, start = struct.unpack_from("<II", data, at + 12)
            for offset in struct.unpack_from(f"<{min(count, (end - at) // 4)}I", data, at + head) if at + head + 4 * count <= end else ():
                place = at + start + offset
                if offset == 0xFFFFFFFF or place + 16 > end:
                    continue
                _, flags, key, _, _, sort, value = struct.unpack_from("<HHIHBBI", data, place)
                if not flags & 3 and sort == 3 and value < len(strings) and value not in used:
                    used.add(value)
                    lines.append(f'{keys[key] if key < len(keys) else "?"} = "{strings[value]}"')
        at += size


__all__ = ["Node", "binary_xml", "dex", "document", "packed_xml", "plain_xml", "resources"]
