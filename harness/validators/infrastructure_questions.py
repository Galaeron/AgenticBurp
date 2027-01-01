"""What service_exposure asks the services of an infrastructure (P44; its `infrastructure` switch,
off as shipped): does a mail server pass mail for strangers, does a name server give its whole
zone, do file, directory and management services answer a visitor without a login, and does a
login page of an administration surface show itself.

Every question is asked twice, with a wrong one between: a finding needs both answers and a
plain refusal of the wrong one. A service that accepts everything proves nothing, and one that
greets as another product is not asked. No mail is sent (the question ends before its text), no
file or entry of the client's is listed, and of an answer only what is written here is kept.
"""
from __future__ import annotations

import re
import secrets
import socket
import struct
from collections.abc import Callable
from dataclasses import dataclass, field

_CAP = 256 * 1024


class Line:
    """One conversation: a connected socket with a time limit for each answer and a size limit."""

    def __init__(self, sock: socket.socket, host: str, port: int):
        self.sock, self.host, self.port, self.left = sock, host, port, _CAP
        self.rest = b""

    def send(self, data: bytes) -> None:
        self.sock.sendall(data)

    def some(self) -> bytes:
        """What comes next, b"" when nothing does."""
        if self.rest:
            data, self.rest = self.rest, b""
            return data
        try:
            data = self.sock.recv(min(65536, self.left))
        except OSError:
            return b""
        self.left -= len(data)
        return data

    def exactly(self, size: int) -> bytes:
        data = b""
        while len(data) < size and (more := self.some()):
            data += more
        self.rest = data[size:] + self.rest
        return data[:size]

    def text_line(self) -> bytes:
        data = b""
        while b"\n" not in data and len(data) < 4096 and (more := self.some()):
            data += more
        first, mark, self.rest = data.partition(b"\n")
        return (first + mark).rstrip(b"\r\n")

    def reply(self) -> int:
        """The number of one answer of FTP or SMTP, its further lines read; 0 without one."""
        for _ in range(100):
            line = self.text_line()
            if re.match(rb"\d{3}(?: |\Z)", line):
                return int(line[:3])
            if not re.match(rb"\d{3}-|\s", line):
                return 0
        return 0

    def command(self, text: str) -> int:
        self.send(text.encode("ascii") + b"\r\n")
        return self.reply()


@dataclass(frozen=True)
class Said:
    """`yes`: it did what was asked; `no`: it plainly refused; neither: it proves nothing."""
    yes: bool = False
    no: bool = False
    shown: str = ""


@dataclass(frozen=True)
class Question:
    service: str
    port: int
    title: str
    asked: str
    wrong_asked: str
    severity: str
    fix: str
    read: Callable[[Line], Said]
    wrong: Callable[[Line], Said]
    greeting: str = ""                   # the service its greeting must name; "": it must say nothing by itself
    udp: bool = False
    remark: str = ""                     # what the answers do not show
    inside: str = ""                     # why it is an observation at a private address


# -- mail and files -----------------------------------------------------------------

def _mail(line: Line, recipient: str) -> Said:
    if line.reply() != 220 or line.command("EHLO security-review.example.com") != 250 \
            or line.command("MAIL FROM:<security-review@example.com>") != 250:
        return Said(shown="it does not take a sender")
    code = line.command(f"RCPT TO:<{recipient}>")
    line.command("RSET")                 # the mail is given up before its text: nothing is sent
    line.command("QUIT")
    return Said(code in (250, 251), 500 <= code < 600, f"RCPT answered {code}")


def _ftp(line: Line, user: str) -> Said:
    if line.reply() != 220:
        return Said()
    code = line.command(f"USER {user}")
    if code == 331:
        code = line.command("PASS security-review@example.com")
    inside = code == 230 and line.command("PWD") == 257
    line.command("QUIT")
    return Said(inside, code == 530, f"login answered {code}")


def _no_such_area(line: Line) -> Said:
    if not line.text_line().startswith(b"@RSYNCD: "):
        return Said()
    line.send(f"@RSYNCD: 31.0\nharness-{secrets.token_hex(6)}\n".encode())
    for _ in range(100):                 # a message of the day may come first
        row = line.text_line()
        if row.startswith(b"@") or not row and not line.rest:
            return Said(row.startswith(b"@RSYNCD: OK"), row.startswith(b"@ERROR"), "an area that does not exist")
    return Said()


# -- names -----------------------------------------------------------------------------

def zone_question(domain: str) -> Callable[[Line], Said]:
    def ask(line: Line) -> Said:
        import dns.exception
        import dns.message
        import dns.rcode
        import dns.rdatatype
        query = dns.message.make_query(domain, dns.rdatatype.AXFR)
        wire = query.to_wire()
        line.send(struct.pack("!H", len(wire)) + wire)
        records = marks = 0
        for _ in range(200):
            head = line.exactly(2)
            if len(head) < 2:
                break
            try:
                answer = dns.message.from_wire(line.exactly(struct.unpack("!H", head)[0]), xfr=True, one_rr_per_rrset=True)
            except (dns.exception.DNSException, ValueError):
                return Said()
            if answer.id != query.id:
                return Said()
            if answer.rcode() != dns.rcode.NOERROR:
                return Said(no=answer.rcode() in (dns.rcode.REFUSED, dns.rcode.NOTAUTH, dns.rcode.SERVFAIL, dns.rcode.NXDOMAIN),
                            shown=dns.rcode.to_text(answer.rcode()))
            if not answer.answer:
                return Said(no=not records, shown="no record")
            marks += sum(r.rdtype == dns.rdatatype.SOA for r in answer.answer)
            records += len(answer.answer)
            if marks >= 2:
                return Said(records > 2, shown=f"the whole zone, {records} records (not kept)")
        return Said(no=not records, shown="closed without a record")
    return ask


# -- directory, exports, management ----------------------------------------------------

def _ber(tag: int, body: bytes) -> bytes:
    size = len(body)
    head = bytes([size]) if size < 128 else bytes([0x82]) + struct.pack("!H", size)
    return bytes([tag]) + head + body


def _ber_read(data: bytes) -> tuple[int, bytes, bytes]:
    """(tag, body, what follows) of the first element; ValueError when it is cut short."""
    if len(data) < 2:
        raise ValueError("cut short")
    size, at = data[1], 2
    if size & 0x80:
        count = size & 0x7F
        if not 1 <= count <= 4 or len(data) < 2 + count:
            raise ValueError("a length that is not read")
        size, at = int.from_bytes(data[2:2 + count], "big"), 2 + count
    if len(data) < at + size:
        raise ValueError("cut short")
    return data[0], data[at:at + size], data[at + size:]


def _ldap(line: Line, number: int, operation: bytes) -> list[tuple[int, bytes]]:
    """The answers to one operation, up to its last."""
    line.send(_ber(0x30, _ber(0x02, bytes([number])) + operation))
    out: list[tuple[int, bytes]] = []
    data = b""
    while len(out) < 50:
        try:
            _, message, data = _ber_read(data)
            _, _, rest = _ber_read(message)
            tag, body, _ = _ber_read(rest)
        except ValueError:
            more = line.some()
            if not more:
                return out
            data += more
            continue
        out.append((tag, body))
        if tag in (0x61, 0x65):          # the end of a bind or a search
            return out
    return out


def _search(base: bytes, scope: int, attribute: bytes) -> bytes:
    present = _ber(0x87, b"objectClass")
    return _ber(0x63, _ber(0x04, base) + _ber(0x0A, bytes([scope])) + _ber(0x0A, b"\x00") + _ber(0x02, b"\x01") + _ber(0x02, b"\x05")
                + _ber(0x01, b"\x00") + present + _ber(0x30, _ber(0x04, attribute)))


def _code(answers: list[tuple[int, bytes]]) -> int:
    try:
        return _ber_read(answers[-1][1])[1][0] if answers and answers[-1][0] in (0x61, 0x65) else -1
    except (ValueError, IndexError):
        return -1


def _directory(line: Line, made_up: bool) -> Said:
    """Bind without a name, ask the server for the root of its tree (which it tells everybody), then
    for one entry below it without any attribute."""
    if _code(_ldap(line, 1, _ber(0x60, _ber(0x02, b"\x03") + _ber(0x04, b"") + _ber(0x80, b"")))) != 0:
        return Said(no=True, shown="no bind without a name")
    root = b"dc=harness-" + secrets.token_hex(6).encode()
    if not made_up:
        found = _ldap(line, 2, _search(b"", 0, b"namingContexts"))
        try:
            _, _, rest = _ber_read(found[0][1])
            row = _ber_read(_ber_read(rest)[1])[1]
            _, _, values = _ber_read(row)
            root = _ber_read(_ber_read(values)[1])[1]
        except (ValueError, IndexError):
            return Said(shown="it names no tree")
    answers = _ldap(line, 3, _search(root, 1, b"1.1"))
    code, entries = _code(answers), sum(tag == 0x64 for tag, _ in answers)
    # 4: more entries than the one asked for.
    return Said(entries > 0 and code in (0, 4), entries == 0 and code in (1, 32, 49, 50, 53) or (code == 0 and not entries),
                f"{'one entry' if entries else 'no entry'}, result {code} (its name not kept)")


def _rpc(line: Line, program: int, version: int, procedure: int, body: bytes = b"") -> tuple[int, bytes]:
    """(accept state or -1, result) of one call of a remote procedure over TCP."""
    number = secrets.randbits(31)
    call = struct.pack("!IIIIII", number, 0, 2, program, version, procedure) + bytes(16) + body
    line.send(struct.pack("!I", 0x80000000 | len(call)) + call)
    data = b""
    while len(head := line.exactly(4)) == 4:
        mark = struct.unpack("!I", head)[0]
        data += line.exactly(mark & 0x7FFFFFFF)
        if mark & 0x80000000:
            break
    if len(data) < 24 or struct.unpack("!III", data[:12]) != (number, 1, 0):
        return -1, b""
    skip = 20 + struct.unpack("!I", data[16:20])[0]
    return (struct.unpack("!I", data[skip:skip + 4])[0], data[skip + 4:]) if len(data) >= skip + 4 else (-1, b"")


def mount_port(line: Line) -> int:
    """The TCP port of the mount service, by the port mapper's answer; 0 without one."""
    state, said = _rpc(line, 100000, 2, 3, struct.pack("!IIII", 100005, 3, 6, 0))
    return struct.unpack("!I", said[:4])[0] if state == 0 and len(said) >= 4 else 0


def open_exports(said: bytes) -> tuple[int, int]:
    """(exports, those given to every machine) of a mount service's list."""
    total = everybody = at = 0

    def number() -> int:
        nonlocal at
        at += 4
        return int(struct.unpack("!I", said[at - 4:at])[0])

    def text() -> bytes:
        nonlocal at
        size = number()
        value = said[at:at + size]
        at += (size + 3) // 4 * 4
        return value
    try:
        while number() == 1 and total < 1000:
            text()
            groups = []
            while number() == 1:
                groups.append(text())
            total += 1
            everybody += not groups or b"*" in groups
    except struct.error:
        return 0, 0
    return total, everybody


def _exports(line: Line) -> Said:
    state, said = _rpc(line, 100005, 3, 5)
    total, everybody = open_exports(said) if state == 0 else (0, 0)
    return Said(everybody > 0, state == 0 and not everybody, f"{everybody} of {total} folders given to every machine (names not kept)")


def _no_such_procedure(line: Line) -> Said:
    state, _ = _rpc(line, 100005, 3, 99)
    return Said(state == 0, state == 3, f"a procedure that does not exist: state {state}")


def snmp_question(community: str) -> bytes:
    """GET of the time since its start (sysUpTime.0), version 2c."""
    row = _ber(0x30, bytes([6, 8, 0x2B, 6, 1, 2, 1, 1, 3, 0]) + b"\x05\x00")
    ask = _ber(0x02, struct.pack("!i", secrets.randbits(30) | 1 << 29)) + b"\x02\x01\x00\x02\x01\x00" + _ber(0x30, row)
    return _ber(0x30, b"\x02\x01\x01" + _ber(0x04, community.encode()) + _ber(0xA0, ask))


def _snmp(line: Line, community: str) -> Said:
    sent = snmp_question(community)
    line.send(sent)
    data = line.some()
    try:
        _, body, _ = _ber_read(data)
        _, _, rest = _ber_read(body)
        _, name, rest = _ber_read(rest)
        tag, answer, _ = _ber_read(rest)
        _, number, rest = _ber_read(answer)
        _, error, _ = _ber_read(rest)
    except ValueError:
        return Said(no=not data, shown="no answer")
    fits = tag == 0xA2 and name == community.encode() and number in sent and error == b"\x00" and b"\x2b\x06\x01\x02\x01\x01\x03\x00\x43" in data
    return Said(fits, shown="it told the time since its start" if fits else "an answer of another form")


def _smb_message(command: int, number: int, session: int, body: bytes) -> bytes:
    head = b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ", 64, 1, 0, command, 1, 0, 0, number, 0, 0, session) + bytes(16)
    return struct.pack("!I", len(head) + len(body)) + head + body


def _smb_answer(line: Line) -> tuple[int, int, bytes]:
    """(state, session, body) of the next message; state -1 when it is none."""
    head = line.exactly(4)
    data = line.exactly(struct.unpack("!I", head)[0] & 0xFFFFFF) if len(head) == 4 else b""
    if len(data) < 66 or data[:4] != b"\xfeSMB":
        return -1, 0, b""
    return struct.unpack("<I", data[8:12])[0], struct.unpack("<Q", data[40:48])[0], data[64:]


def _smb_login(token: bytes) -> bytes:
    return struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 88, len(token), 0) + token


_NTLM_FLAGS = 0x00000201 | 0x00080000 | 0x20000000      # unicode, NTLM, extended session security, 128 bit


def smb_guest(line: Line, broken: bool) -> Said:
    """Sign in to a file server with a name nobody has. One that takes it does so as a guest."""
    line.send(_smb_message(0, 0, 0, struct.pack("<HHHHI", 36, 2, 1, 0, 0) + bytes(16) + bytes(8) + struct.pack("<HH", 0x0202, 0x0210)))
    if _smb_answer(line)[0] != 0:
        return Said()
    line.send(_smb_message(1, 1, 0, _smb_login(b"NTLMSSP\x00" + struct.pack("<II", 1, _NTLM_FLAGS) + bytes(16))))
    state, session, _ = _smb_answer(line)
    if state != 0xC0000016:              # it asks for the second half of the login
        return Said(no=state > 0, shown=f"state {state & 0xFFFFFFFF:#010x}")
    user, proof = _made_up().encode("utf-16-le"), secrets.token_bytes(24)
    at, fields, data = 64, b"", b""
    for part in (proof, proof, b"", user, b"", b""):
        fields += struct.pack("<HHI", len(part), len(part), at + len(data))
        data += part
    token = b"NTLMSSP\x00" + struct.pack("<I", 3) + fields + struct.pack("<I", _NTLM_FLAGS) + data
    line.send(_smb_message(1, 2, session, _smb_login(token[:20] if broken else token)))
    state, _, body = _smb_answer(line)
    guest = state == 0 and len(body) >= 4 and struct.unpack("<H", body[2:4])[0] & 1 == 1
    return Said(guest, state > 0, "signed in as a guest" if guest else f"state {state & 0xFFFFFFFF:#010x}")


def _made_up() -> str:
    return f"harness{secrets.token_hex(5)}"


_LIMIT = "Let only the machines that need it reach the port, and require a login."
QUESTIONS: tuple[Question, ...] = (
    Question("SMTP", 25, "takes mail between two strange domains", "a mail between two domains that are not the server's, up to the recipient",
             "a recipient at a domain that cannot exist", "medium",
             "Send a mail from outside through the server to an address of your own at another provider: if it arrives, let the server "
             "pass mail on only for its own domains and for senders who signed in.",
             lambda line: _mail(line, f"security-review-{secrets.token_hex(4)}@example.net"), lambda line: _mail(line, f"security-review@{_made_up()}.invalid"), greeting="SMTP",
             remark="Whether it would pass the mail on was not tried.",
             inside="a mail server inside may pass mail for the machines of its own network"),
    Question("FTP", 21, "lets a visitor sign in as anonymous", "USER anonymous, then PWD", "a user that does not exist", "medium",
             "Switch the anonymous login off, or make sure that all it shows is meant for everybody.",
             lambda line: _ftp(line, "anonymous"), lambda line: _ftp(line, _made_up()), greeting="FTP"),
    Question("LDAP", 389, "shows its entries without a login", "one entry below the root of its tree, without its attributes",
             "a tree that does not exist", "medium", "Refuse searches without a bind, but for the root entry.",
             lambda line: _directory(line, False), lambda line: _directory(line, True)),
    Question("SMB", 445, "signs anybody in as a guest", "a login with a name that nobody has", "a login that is cut short", "medium",
             "Switch the guest account off (Samba: map to guest = never).",
             lambda line: smb_guest(line, False), lambda line: smb_guest(line, True)),
    Question("SNMP", 161, "answers to the community \"public\"", "the time since its start, with the community \"public\"",
             "a made-up community", "medium", "Use version 3 with a login, or at least another community and known managers. " + _LIMIT,
             lambda line: _snmp(line, "public"), lambda line: _snmp(line, _made_up()), udp=True))
ZONE = Question("DNS", 53, "gives its whole zone to everybody", "a transfer of the zone", "a transfer of a zone that does not exist", "medium",
                "Allow transfers to the zone's other name servers alone.", lambda line: Said(), lambda line: Said())
EXPORTS = Question("NFS", 111, "gives folders to every machine", "the list of its exports", "a procedure that does not exist", "high",
                   "Name the machines that may mount each folder.", _exports, _no_such_procedure)
RSYNC = Question("rsync", 873, "opens an area without a login", "the areas it has, and whether one opens", "an area that does not exist", "medium",
                 "Set users and a secrets file for the area, or close the port to the outside.", lambda line: Said(), _no_such_area)
PORTS = tuple(sorted({21, 25, 53, 80, 111, 389, 443, 445, 873, 4443, 8006, 8080, 8443, 9443, 10443}))


def area_names(line: Line) -> list[bytes]:
    if not line.text_line().startswith(b"@RSYNCD: "):
        return []
    line.send(b"@RSYNCD: 31.0\n#list\n")
    names: list[bytes] = []
    while (row := line.text_line()) and not row.startswith(b"@RSYNCD: EXIT") and len(names) < 5:
        names.append(row.split(b"\t")[0].strip())
    return names


def area_opens(name: bytes) -> Callable[[Line], Said]:
    def ask(line: Line) -> Said:
        if not line.text_line().startswith(b"@RSYNCD: "):
            return Said()
        line.send(b"@RSYNCD: 31.0\n" + name + b"\n")
        for _ in range(100):             # a message of the day may come first
            row = line.text_line()
            if row.startswith(b"@RSYNCD: OK"):
                return Said(yes=True, shown="an area opened (its name not kept)")
            if row.startswith((b"@RSYNCD: AUTHREQD", b"@ERROR")) or not row and not line.rest:
                return Said(no=True, shown="it asks for a login")
        return Said()
    return ask


# -- login pages of administration surfaces ------------------------------------------------

@dataclass(frozen=True)
class Surface:
    """A product's own login page. `for_users`: it is made to be reached by users from outside."""
    product: str
    path: str
    marks: tuple[re.Pattern[str], ...]   # all of them stand in the page
    version: re.Pattern[str] | None = None
    for_users: bool = False


def _marks(*texts: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(text, re.I) for text in texts)


SURFACES: tuple[Surface, ...] = (
    Surface("Proxmox VE", "/", _marks(r"<title>[^<]*Proxmox Virtual Environment</title>", r"/pve2/"), re.compile(r"/pve2/[^\"']*\?ver=(\d+(?:\.\d+)+)")),
    Surface("VMware ESXi", "/ui/", _marks(r"VMware ESXi|esx-ui", r"<title")),
    Surface("VMware vCenter", "/", _marks(r"ID_VC_Welcome|vSphere Client", r"VMware")),
    Surface("pfSense", "/", _marks(r"<title>[^<]*pfSense[^<]*</title>", r"usernamefld")),
    Surface("OPNsense", "/", _marks(r"<title>[^<]*OPNsense[^<]*</title>", r"usernamefld")),
    Surface("FortiGate", "/login", _marks(r"ftnt-fortinet-grid|fgt_lang|logincheck", r"<title>|<html")),
    Surface("phpMyAdmin", "/phpmyadmin/", _marks(r"<title>\s*phpMyAdmin", r"pma_username"), re.compile(r"[?&]v=(\d+\.\d+\.\d+)")),
    Surface("Webmin", "/", _marks(r"<title>Login to Webmin</title>", r"session_login\.cgi")),
    Surface("Cisco ASA VPN", "/+CSCOE+/logon.html", _marks(r"/\+CSCOE\+/", r"webvpn|SSL VPN Service"), for_users=True),
    Surface("GlobalProtect", "/global-protect/login.esp", _marks(r"GlobalProtect Portal", r"<form"), for_users=True),
    Surface("Outlook on the web", "/owa/auth/logon.aspx", _marks(r"/owa/auth", r"passwordText|Outlook"), re.compile(r"/owa/(?:auth/)?(\d+\.\d+\.\d+)"), for_users=True),
    Surface("Roundcube", "/", _marks(r"<title>[^<]*Roundcube[^<]*</title>|rcmloginuser", r"_task"), for_users=True))


def shows(surface: Surface, status: int | None, body: str | None) -> bool:
    return status == 200 and all(mark.search(body or "") for mark in surface.marks)


# -- versions ------------------------------------------------------------------------------------

_VERSIONS = (("vsftpd", re.compile(r"vsFTPd (\d+(?:\.\d+)+)")), ("proftpd", re.compile(r"ProFTPD (\d+(?:\.\d+)+)")),
             ("exim", re.compile(r"ESMTP Exim (\d+(?:\.\d+)+)")), ("openssh", re.compile(r"SSH-2\.0-OpenSSH_(\d+(?:\.\d+)+)")),
             ("mysql", re.compile(r"\x0a(\d+\.\d+\.\d+)\x00")))
_NUMBER = re.compile(r"\d{1,6}(?:\.\d{1,6}){0,4}\Z")


def version_in(greeting: bytes) -> tuple[str, str]:
    """(product, version) a greeting gives of itself, or ("", "")."""
    text = greeting.decode("latin-1")
    return next(((name, hit.group(1)) for name, pattern in _VERSIONS if (hit := pattern.search(text))), ("", ""))


def _tuple(version: str) -> tuple[int, ...]:
    parts = [int(p) for p in version.split(".")]
    while parts and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


@dataclass(frozen=True)
class Advisory:
    """One line of the operator's file: `product` below `fixed` (and from `since`) has `name`."""
    product: str
    fixed: str
    name: str
    since: str = "0"


@dataclass(frozen=True)
class Advisories:
    rows: tuple[Advisory, ...] = ()
    problem: str = ""

    @classmethod
    def read(cls, path: str) -> "Advisories":
        if not path:
            return cls()
        import json
        from pathlib import Path
        try:
            with Path(path).open("rb") as handle:
                data = handle.read(4 * 1024 * 1024 + 1)
            value = json.loads(data) if len(data) <= 4 * 1024 * 1024 else None
            rows = tuple(Advisory(str(r["product"]).lower(), str(r["fixed"]), str(r["name"])[:60], str(r.get("since", "0"))) for r in value or ())
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            return cls(problem=f"the advisory file cannot be read ({type(exc).__name__})")
        if not rows or not all(_NUMBER.match(r.fixed) and _NUMBER.match(r.since) for r in rows):
            return cls(problem="the advisory file holds no list of {product, fixed, name} with plain versions")
        return cls(rows)

    def of(self, product: str, version: str) -> list[str]:
        if not _NUMBER.match(version):
            return []
        return [r.name for r in self.rows if r.product == product.lower() and _tuple(r.since) <= _tuple(version) < _tuple(r.fixed)]


@dataclass(frozen=True)
class Options:
    enabled: bool = False
    max_requests: int = 200
    advisories: Advisories = field(default_factory=Advisories)
