"""Recorded network traffic (pcap, pcapng): protocols, hosts, logins in clear text, and what was asked of industrial devices.

Read only: nothing of it is sent again. A login is named by its protocol, server and packet; neither the user nor the password is kept.
A connection's bytes are put in order as far as they arrived, up to a limit each.
"""
from __future__ import annotations

import re
import struct
from collections import Counter, OrderedDict
from collections.abc import Iterator
from dataclasses import dataclass, field

from .box import BROKEN, Box
from .report import LEAD, SHOWN, Note, Report, Route
from .texts import route_of

_KEPT = 200_000             # bytes of one side of a connection
_MOST_FLOWS = 20_000
_LATE = 64                  # packets of one side that wait for an earlier one
_LINKS = {0: "null", 1: "ethernet", 12: "ip", 14: "ip", 101: "ip", 108: "null", 113: "cooked", 228: "ip", 229: "ip", 276: "cooked2"}


def is_capture(data: bytes) -> bool:
    return data[:4] in (b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1") or (
        data[:4] == b"\x0a\x0d\x0d\x0a" and data[8:12] in (b"\x1a\x2b\x3c\x4d", b"\x4d\x3c\x2b\x1a"))


def packets(data: bytes) -> Iterator[tuple[int, bytes]]:
    """(link type, frame), in the order of the file. A record that does not fit ends the reading with an error."""
    if data[:4] != b"\x0a\x0d\x0d\x0a":
        order = ">" if data[:2] == b"\xa1\xb2" else "<"
        link, at = struct.unpack_from(order + "I", data, 20)[0] & 0xFFFF, 24
        while at < len(data):
            size = struct.unpack_from(order + "I", data, at + 8)[0]
            if at + 16 + size > len(data):
                raise ValueError("a packet is cut off")
            yield link, data[at + 16:at + 16 + size]
            at += 16 + size
        return
    at, order = 0, "<"
    links: list[int] = []
    while at + 12 <= len(data):
        kind = data[at:at + 4]
        if kind == b"\x0a\x0d\x0d\x0a":
            order, links = "<" if data[at + 8:at + 12] == b"\x4d\x3c\x2b\x1a" else ">", []
        size = struct.unpack_from(order + "I", data, at + 4)[0]
        if size < 12 or size % 4 or at + size > len(data):
            raise ValueError("a block is cut off")
        sort = struct.unpack(order + "I", kind)[0]
        if sort == 1:
            links.append(struct.unpack_from(order + "H", data, at + 8)[0])
        elif sort == 6:
            number, _, _, length = struct.unpack_from(order + "IIII", data, at + 8)
            yield links[number] if number < len(links) else -1, data[at + 28:min(at + 28 + length, at + size)]
        elif sort == 3 and links:
            yield links[0], data[at + 12:at + size - 4]
        at += size


def _network(link: int, frame: bytes) -> tuple[int, bytes] | None:
    """(4 or 6, the packet)."""
    kind = _LINKS.get(link)
    at, sort = 0, 0
    if kind == "ethernet":
        at, sort = 14, struct.unpack_from(">H", frame, 12)[0]
        while sort in (0x8100, 0x88A8, 0x9100):
            sort, at = struct.unpack_from(">H", frame, at + 2)[0], at + 4
    elif kind == "cooked":
        at, sort = 16, struct.unpack_from(">H", frame, 14)[0]
    elif kind == "cooked2":
        at, sort = 20, struct.unpack_from(">H", frame, 0)[0]
    elif kind == "null":
        at = 4
    elif kind is None:
        return None
    if kind in ("ip", "null"):
        sort = {4: 0x800, 6: 0x86DD}.get(frame[at] >> 4, 0)
    return (4, frame[at:]) if sort == 0x800 else (6, frame[at:]) if sort == 0x86DD else None


@dataclass
class _Segment:
    source: str
    target: str
    sport: int
    dport: int
    tcp: bool
    body: bytes
    sequence: int = 0
    starts: bool = False


def _address(raw: bytes) -> str:
    if len(raw) == 4:
        return ".".join(map(str, raw))
    return "[" + ":".join(f"{n:x}" for n in struct.unpack(">8H", raw)) + "]"


def _segment(version: int, packet: bytes) -> _Segment | None:
    if version == 4:
        head, total, part = (packet[0] & 15) * 4, struct.unpack_from(">H", packet, 2)[0], struct.unpack_from(">H", packet, 6)[0]
        if head < 20 or part & 0x1FFF:
            return None         # a later piece of a packet has no ports
        kind, source, target = packet[9], packet[12:16], packet[16:20]
        body = packet[head:total] if total >= head else packet[head:]
    else:
        size, kind = struct.unpack_from(">HB", packet, 4)
        source, target, body = packet[8:24], packet[24:40], packet[40:40 + size] if size else packet[40:]
        for _ in range(8):
            if kind not in (0, 43, 60):
                break
            kind, length = body[0], (body[1] + 1) * 8
            body = body[length:]
    if kind not in (6, 17) or len(body) < 8:
        return None
    sport, dport = struct.unpack_from(">HH", body)
    if kind == 17:
        return _Segment(_address(source), _address(target), sport, dport, False, body[8:])
    sequence, _, offset, flags = struct.unpack_from(">IIBB", body, 4)
    return _Segment(_address(source), _address(target), sport, dport, True, body[(offset >> 4) * 4:], sequence, bool(flags & 2))


@dataclass
class _Side:
    """What one end of a connection sent, in order."""
    source: str
    target: str
    sport: int
    dport: int
    first: int                      # number of its first packet
    body: bytearray = field(default_factory=bytearray)
    next: int = -1
    late: dict[int, bytes] = field(default_factory=dict)
    whole: bool = True

    def add(self, piece: _Segment) -> None:
        if self.next < 0 or piece.starts:
            self.next = (piece.sequence + piece.starts) & 0xFFFFFFFF
        self.late.setdefault(piece.sequence + piece.starts & 0xFFFFFFFF, piece.body)
        while self.late:
            fits = [(s, (self.next - s) & 0xFFFFFFFF) for s in self.late]
            sequence, back = min(fits, key=lambda row: row[1])
            if back > 1 << 20:              # every packet lies ahead: one before them is missing
                if len(self.late) < _LATE:
                    return
                sequence, back, self.whole = min(self.late, key=lambda s: (s - self.next) & 0xFFFFFFFF), 0, False
                self.next = sequence
            data = self.late.pop(sequence)[back:]
            self.next = (self.next + len(data)) & 0xFFFFFFFF
            self.body += data[:max(_KEPT - len(self.body), 0)]


class _Reader:
    def __init__(self, path: str, report: Report, box: Box) -> None:
        self.path, self.report, self.box = path, report, box
        self.sides: OrderedDict[tuple, _Side] = OrderedDict()
        self.protocols: Counter[str] = Counter()
        self.names: dict[str, None] = {}
        self.asked: Counter[tuple[str, str, str]] = Counter()       # (protocol, function, server)
        self.logins: set[tuple[str, str]] = set()
        self.unknown: Counter[int] = Counter()
        self.dropped = 0

    def read(self, data: bytes) -> None:
        count = 0
        try:
            for count, (link, frame) in enumerate(packets(data), 1):
                if count % 5000 == 0:
                    self.box.tick()
                try:
                    found = _network(link, frame)
                    if found is None:
                        self.unknown[link] += link not in _LINKS
                        continue
                    piece = _segment(*found)
                except BROKEN:
                    self.dropped += 1
                    continue
                if piece is not None:
                    self._take(piece, count)
        except BROKEN as exc:
            self.report.trouble(self.path, f"damaged after packet {count}: {str(exc)[:80] or type(exc).__name__}")
        for key in list(self.sides):
            self._finish(key)
        self._say(count)

    def _take(self, piece: _Segment, number: int) -> None:
        if not piece.tcp:
            try:
                self._datagram(piece, number)
            except BROKEN:
                self.dropped += 1
            return
        key = (piece.source, piece.sport, piece.target, piece.dport)
        if piece.starts and key in self.sides and self.sides[key].body:
            self._finish(key)           # the same ports again: another connection
        if key not in self.sides:
            if len(self.sides) >= _MOST_FLOWS:
                self._finish(next(iter(self.sides)))
            self.sides[key] = _Side(piece.source, piece.target, piece.sport, piece.dport, number)
        if piece.body or piece.starts:
            self.sides[key].add(piece)

    def _finish(self, key: tuple) -> None:
        side = self.sides.pop(key)
        self.box.tick()
        if side.body:
            try:
                self._stream(side, bytes(side.body))
            except BROKEN:
                self.dropped += 1

    # -- what a side says

    def _login(self, protocol: str, server: str, number: int) -> None:
        if (protocol, server) in self.logins:
            return
        self.logins.add((protocol, server))
        self.report.note(Note("insecure_transport", "CWE-319", "high", SHOWN, f"A login over {protocol} in clear text", self.path,
                              f"packet {number} and after", f"to {server}; neither the name nor the password is kept here"))

    def _stream(self, side: _Side, body: bytes) -> None:
        server = f"{side.target}:{side.dport}"
        for name, read in (("HTTP", self._http), ("TLS", self._tls), ("Modbus", self._modbus), ("S7", self._s7), ("DNP3", self._dnp3), ("OPC UA", self._opcua),
                           ("MQTT", self._mqtt), ("mail or FTP", self._lines), ("LDAP", self._ldap), ("Redis", self._redis)):
            if (said := read(side, body, server)):
                self.protocols[said if isinstance(said, str) else name] += 1
                return
        if side.dport == 23:
            self.protocols["Telnet"] += 1
            if len(re.sub(rb"\xff[\xfb-\xfe].|\xff\xfa.*?\xff\xf0", b"", body, flags=re.S)) > 2:
                self.report.note(Note("insecure_transport", "CWE-319", "high", SHOWN, "A telnet session in clear text", self.path, f"packet {side.first} and after",
                                      f"to {server}: whatever was typed can be read in the capture"))

    _REQUEST = re.compile(rb"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) (\S{1,2000}) HTTP/1\.[01]\r\n((?:[^\r\n]{1,8000}\r\n){0,100})\r\n")

    def _http(self, side: _Side, body: bytes, server: str) -> bool:
        if not self._REQUEST.match(body):
            return False
        for m in self._REQUEST.finditer(body):
            heads = {k.strip().lower(): v.strip() for k, _, v in (line.partition(b":") for line in m[3].split(b"\r\n"))}
            host = heads.get(b"host", b"").decode("latin-1") or server
            path = m[2].decode("latin-1")
            address = route_of(path if "://" in path else f"http://{host}{path}", self.report)
            if address:
                self.report.route(Route(address, m[1].decode(), self.path, f"packet {side.first} and after"))
            if heads.get(b"authorization", b"")[:6].lower() == b"basic ":
                self._login("HTTP (Basic)", server, side.first)
            sent = body[m.end():m.end() + 20_000] if m[1] in (b"POST", b"PUT") else b""
            if re.search(rb"(?i)(?:^|[&{,\"\s])[\w\-.\[\]]{0,30}(?:passw(?:or)?d|pwd|passphrase)[\]\"]{0,3}\s?[=:]", sent.partition(b"HTTP/1.")[0]):
                self._login("HTTP (a form)", server, side.first)
        return True

    def _tls(self, side: _Side, body: bytes, server: str) -> str:
        if body[:2] != b"\x16\x03" or body[5:6] not in (b"\x01", b"\x02"):
            return ""
        if body[5:6] == b"\x01" and (name := _server_name(body[5:])):
            self.names[name] = None
        elif body[5:6] == b"\x02":
            version = struct.unpack_from(">H", body, 9)[0]
            if version in (0x300, 0x301, 0x302):
                self.report.note(Note("insecure_transport", "CWE-326", "medium", SHOWN, "A server agreed to an old TLS version", self.path, f"packet {side.first} and after",
                                      f"{side.source}:{side.sport}, {({0x300: 'SSL 3.0', 0x301: 'TLS 1.0', 0x302: 'TLS 1.1'})[version]}"))
        return "TLS"

    def _lines(self, side: _Side, body: bytes, server: str) -> str:
        """FTP, POP3, IMAP and SMTP: lines of text, up to the change to TLS."""
        kind = {21: "FTP", 110: "POP3", 143: "IMAP", 25: "SMTP", 587: "SMTP", 2525: "SMTP"}.get(side.dport, "")
        if not kind and not re.match(rb"USER [^\r\n]{1,200}\r\n(?:[^\r\n]{0,200}\r\n)?PASS |(?:EHLO|HELO) \S", body):
            return ""
        kind = kind or ("SMTP" if body[2:4] == b"LO" or body[1:4] == b"HLO" else "FTP or POP3")
        plain = re.split(rb"(?im)^(?:\w{1,20} )?(?:STARTTLS|STLS|AUTH TLS|AUTH SSL)\r?$", body)[0]
        if re.search(rb"(?im)^PASS [^\r\n]+|^AUTH (?:PLAIN|LOGIN)\b|^\w{1,20} (?:LOGIN \S+ \S+|AUTHENTICATE (?:PLAIN|LOGIN))", plain) \
                and not re.search(rb"(?i)^USER (?:anonymous|ftp)\r?$", plain, re.M):
            self._login(kind, server, side.first)
        return kind

    def _ldap(self, side: _Side, body: bytes, server: str) -> bool:
        """A simple bind: the password stands behind the name, tagged 0x80."""
        m = re.match(rb"\x30(?:[\x00-\x7f]|\x84.{4})\x02(?:\x01.|\x02..)\x60(?:[\x00-\x7f]|\x84.{4})\x02\x01[\x02\x03]\x04", body, re.S)
        if m is None:
            return False
        at = m.end() + 1 + body[m.end()]
        if body[at] == 0x80 and body[at + 1] > 0:
            self._login("LDAP", server, side.first)
        return True

    def _redis(self, side: _Side, body: bytes, server: str) -> bool:
        if side.dport != 6379 or body[:1] != b"*":
            return False
        if re.search(rb"(?i)\*[23]\r\n\$4\r\nAUTH\r\n", body[:_KEPT]):
            self._login("Redis", server, side.first)
        return True

    def _mqtt(self, side: _Side, body: bytes, server: str) -> bool:
        m = re.match(rb"\x10[\x80-\xff]{0,3}[\x00-\x7f]\x00(?:\x04MQTT|\x06MQIsdp)[\x03-\x05](.)", body, re.S)
        if m is None:
            return False
        if m[1][0] & 0x40:
            self._login("MQTT", server, side.first)
        return True

    # -- industrial devices

    def _ask(self, protocol: str, function: str, server: str) -> None:
        if len(self.asked) < 5000 or (protocol, function, server) in self.asked:
            self.asked[protocol, function, server] += 1

    def _modbus(self, side: _Side, body: bytes, server: str) -> bool:
        if side.dport != 502 and side.sport != 502:
            return False
        at = 0
        while at + 8 <= len(body):
            zero, size, _, function = struct.unpack_from(">HHBB", body, at + 2)
            if zero or not 2 <= size <= 254:
                return at > 0
            if side.dport == 502:
                self._ask("Modbus", _MODBUS.get(function, f"function {function}"), server)
            at += 6 + size
        return at > 0

    def _s7(self, side: _Side, body: bytes, server: str) -> bool:
        if side.dport != 102 and side.sport != 102 or body[:2] != b"\x03\0":
            return False
        at = 0
        while at + 7 <= len(body) and body[at:at + 2] == b"\x03\0":
            size = struct.unpack_from(">H", body, at + 2)[0]
            if size < 7:
                break
            inside = body[at + 5 + body[at + 4]:at + size]
            if side.dport == 102 and inside[:1] == b"\x32" and len(inside) > 10 and inside[1] == 1:
                self._ask("S7", _S7.get(inside[10], f"function {inside[10]:#x}"), server)
            elif side.dport == 102 and inside[:1] == b"\x72":
                self._ask("S7", "the newer form (S7comm-plus), not read", server)
            at += size
        return True

    def _dnp3(self, side: _Side, body: bytes, server: str) -> bool:
        if body[:2] != b"\x05\x64":
            return False
        at = 0
        while body[at:at + 2] == b"\x05\x64" and at + 10 <= len(body):
            size = body[at + 2]
            if size >= 8 and body[at + 10] & 0x40 and side.dport == 20000:      # the first piece of a message
                function = _DNP3.get(body[at + 12], f"function {body[at + 12]}")
                if body[at + 12] == 2 and body[at + 13:at + 14] in (b"\x50", b"\x32"):     # what every master does at its start
                    function = "set the clock or clear the restart mark"
                self._ask("DNP3", function, server)
            data = max(size - 5, 0)
            at += 10 + data + (data + 15) // 16 * 2
        return True

    def _opcua(self, side: _Side, body: bytes, server: str) -> bool:
        if body[:4] not in (b"HELF", b"ACKF", b"RHEF"):
            return False
        at, open_ = 0, False
        while at + 8 <= len(body):
            kind, size = body[at:at + 3], struct.unpack_from("<I", body, at + 4)[0]
            if size < 8:
                break
            if kind == b"OPN":
                open_ = b"SecurityPolicy#None" in body[at:at + min(size, 300)]
                if side.dport == 4840 or open_ and body[:3] == b"HEL":
                    self._ask("OPC UA", "a channel without protection" if open_ else "a protected channel", server)
            elif kind == b"MSG" and open_ and body[:3] == b"HEL" and body[at + 24:at + 26] == b"\x01\0":
                service = struct.unpack_from("<H", body, at + 26)[0]
                self._ask("OPC UA", _OPCUA.get(service, f"service {service}"), server)
                if service == 467 and b"\x01\0\x44\x01" in body[at:at + size]:
                    self._login("OPC UA", server, side.first)
            at += size
        return True

    # -- single packets

    def _datagram(self, piece: _Segment, number: int) -> None:
        server, body = f"{piece.target}:{piece.dport}", piece.body
        if piece.dport in (53, 5353):
            self.protocols["DNS"] += 1
            if (name := _question(body)) and len(self.names) < 5000:
                self.names[name] = None
        elif piece.dport == 161 and body[:1] == b"\x30" and (m := re.match(rb"\x30(?:[\x00-\x7f]|\x81.|\x82..)\x02\x01([\x00\x01])\x04", body, re.S)):
            self.protocols["SNMP"] += 1
            self._login("SNMP " + ("version 1" if m[1] == b"\0" else "version 2c"), server, number)
            at = m.end() + 1 + body[m.end()]
            if body[at] == 0xA3:
                self._ask("SNMP", _WRITE + "set a value", server)
        elif body[:1] == b"\x81" and piece.dport == 47808:
            self.protocols["BACnet"] += 1
            if (function := _bacnet(body)):
                self._ask("BACnet", function, server)

    # -- the summary

    def _say(self, count: int) -> None:
        report, path = self.report, self.path
        report.kind = "network capture"
        report.fact(f"{path}: {count} packets; " + (", ".join(f"{n} {name}" for name, n in self.protocols.most_common(20)) or "no protocol that is known here"))
        if self.names:
            shown = list(self.names)
            report.fact(f"{path}: names that were asked for or called: {', '.join(shown[:30])}" + (f" and {len(shown) - 30} more" if len(shown) > 30 else ""))
        known = {server for _, server in self.logins} | {server for _, function, server in self.asked if function == "log in"}
        by_function: dict[tuple[str, str], tuple[int, list[str]]] = {}
        for (protocol, function, server), number in self.asked.items():
            total, servers = by_function.get((protocol, function), (0, []))
            by_function[protocol, function] = (total + number, [*servers, server])
        for (protocol, function), (number, servers) in sorted(by_function.items()):
            to = ", ".join(servers[:5]) + (f" and {len(servers) - 5} more" if len(servers) > 5 else "")
            if function.startswith(_WRITE) and not known.issuperset(servers):
                report.note(Note("auth", "CWE-306", "medium", LEAD, f"{protocol}: {function[1:]}, and no login is seen", path, "", f"{number} times, to {to}",
                                 "An observation: whether the device takes it from everybody has to be asked of its owner. Nothing was sent again."))
            else:
                report.fact(f"{path}: {protocol}, {function.lstrip(_WRITE)}: {number} times, to {to}")
        for link, number in self.unknown.items():
            if number:
                report.trouble(path, f"{number} packets of link type {link}, which is not read here")
        if self.dropped:
            report.trouble(path, f"{self.dropped} packets or connections were damaged or cut short")


_WRITE = "!"          # in front of what changes something
_MODBUS = {1: "read coils", 2: "read inputs", 3: "read registers", 4: "read input registers", 5: _WRITE + "write one coil", 6: _WRITE + "write one register", 7: "read status",
           8: "diagnostics", 15: _WRITE + "write several coils", 16: _WRITE + "write several registers", 17: "ask who it is", 20: "read a file", 21: _WRITE + "write a file",
           22: _WRITE + "write a masked register", 23: _WRITE + "write and read registers", 43: "ask who it is", 90: _WRITE + "use a maker's function that can program or stop the device"}
_S7 = {0x04: "read variables", 0x05: _WRITE + "write variables", 0xF0: "set up the connection", 0x1A: _WRITE + "begin to load a program", 0x1B: _WRITE + "load a program block",
       0x1C: _WRITE + "end loading a program", 0x1D: "read a program (starts)", 0x1E: "read a program", 0x1F: "read a program (ends)",
       0x28: _WRITE + "start, or another control command", 0x29: _WRITE + "stop the device"}
_DNP3 = {0: "confirm", 1: "read", 2: _WRITE + "write values", 3: _WRITE + "select an output", 4: _WRITE + "operate an output", 5: _WRITE + "operate an output at once",
         6: _WRITE + "operate an output at once, no answer", 13: _WRITE + "cold restart", 14: _WRITE + "warm restart", 18: _WRITE + "stop a program",
         20: "switch reports on", 21: "switch reports off", 23: "measure the delay", 32: "log in"}
_OPCUA = {422: "find servers", 428: "ask for the entrances", 461: "open a session", 467: "log in to the session", 473: "close the session", 527: "browse", 631: "read",
          673: _WRITE + "write values", 712: _WRITE + "call a method", 787: "subscribe", 826: "wait for reports"}
_BACNET = {6: "read a file", 7: _WRITE + "write a file", 12: "read a property", 14: "read properties", 15: _WRITE + "write a property", 16: _WRITE + "write properties",
           17: _WRITE + "switch its communication", 20: _WRITE + "restart the device", 26: "read a range", 5: "subscribe"}


def _bacnet(body: bytes) -> str:
    at = 10 if body[1] == 4 else 4          # a message passed on names its sender first
    if body[at] != 1:
        return ""
    marks, at = body[at + 1], at + 2
    if marks & 0x80:
        return ""           # for the network itself
    for bit in (0x20, 0x08):
        if marks & bit:
            at += 3 + body[at + 2]
    at += bool(marks & 0x20)
    if body[at] >> 4 == 0:
        service = body[at + (5 if body[at] & 8 else 3)]
        return _BACNET.get(service, f"service {service}")
    return {8: "who is there", 0: "I am"}.get(body[at + 1], "a message without an answer") if body[at] >> 4 == 1 else ""


def _question(body: bytes) -> str:
    """The name a DNS question asks for."""
    if len(body) < 13 or body[2] & 0x80 or struct.unpack_from(">H", body, 4)[0] < 1:
        return ""
    parts: list[str] = []
    at = 12
    while body[at] and body[at] < 64 and len(parts) < 40:
        parts.append(body[at + 1:at + 1 + body[at]].decode("latin-1"))
        at += 1 + body[at]
    name = ".".join(parts).lower()
    return name if re.fullmatch(r"[\w.\-]{1,253}", name) and "." in name and not name.endswith(".arpa") else ""


def _server_name(hello: bytes) -> str:
    """The name in a TLS ClientHello."""
    at = 38
    at += 1 + hello[at]
    at += 2 + struct.unpack_from(">H", hello, at)[0]
    at += 1 + hello[at]
    end = at + 2 + struct.unpack_from(">H", hello, at)[0]
    at += 2
    while at + 4 <= min(end, len(hello)):
        kind, size = struct.unpack_from(">HH", hello, at)
        if kind == 0:
            name = hello[at + 9:at + 9 + struct.unpack_from(">H", hello, at + 7)[0]].decode("latin-1")
            return name if re.fullmatch(r"[\w.\-]{1,253}", name) else ""
        at += 4 + size
    return ""


def capture(path: str, data: bytes, report: Report, box: Box) -> None:
    _Reader(path, report, box).read(data)


__all__ = ["capture", "is_capture", "packets"]
