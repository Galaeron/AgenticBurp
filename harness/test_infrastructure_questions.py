"""Services of an infrastructure asked without a login (P44). Every server here is on 127.0.0.1; the forms of their
answers were read off vsftpd, Postfix, BIND, OpenLDAP, Samba, net-snmp and rsync."""
from __future__ import annotations

import asyncio
import contextlib
import json
import re
import socket
import struct
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from harness import config_model
from harness.run_context import RunContext
from harness.validators import infrastructure_questions as q
from harness.validators import infrastructure_scan as infra
from harness.validators import service_exposure_validator as services
from harness.testing_fixtures.fake_store import module_temp_store

setUpModule, tearDownModule = module_temp_store()


@contextlib.contextmanager
def serving(talk):
    """A TCP server; `talk(line)` holds one conversation. A connection that says nothing just ends."""
    listener = socket.create_server(("127.0.0.1", 0))

    def one(conn):
        with conn, contextlib.suppress(OSError, struct.error):
            conn.settimeout(3)
            talk(q.Line(conn, "", 0))

    def serve():
        with contextlib.suppress(OSError):
            while True:
                threading.Thread(target=one, args=(listener.accept()[0],), daemon=True).start()
    threading.Thread(target=serve, daemon=True).start()
    try:
        yield listener.getsockname()[1]
    finally:
        listener.close()


@contextlib.contextmanager
def snmp(answers):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))

    def serve():
        with contextlib.suppress(OSError):
            while True:
                data, who = sock.recvfrom(4096)
                community = data[7:7 + data[6]].decode()
                if answers(community):
                    sock.sendto(data.replace(b"\xa0", b"\xa2", 1).replace(b"\x01\x03\x00\x05\x00", b"\x01\x03\x00\x43\x00"), who)
    threading.Thread(target=serve, daemon=True).start()
    try:
        yield sock.getsockname()[1]
    finally:
        sock.close()


NO_ADVISORIES = q.Advisories()


def scan(port, *questions, inside=False, domains=(), budget=None, advisories=NO_ADVISORIES, zone=0, exports=0, rsync=0, on=True, limit=60, more=()):
    async def go():
        async with RunContext.create(run_id="iq", allowed_hosts=["127.0.0.1"], gate_config={"active_enabled": True},
                                     max_requests=budget) as ctx:
            return await services.scan(ctx, ["127.0.0.1"], services.Limits(
                ports=(port,) if port else (), pause_seconds=0, wait_seconds=0.4, infrastructure=q.Options(on, limit, advisories)),
                lambda x: "case-1", tuple(domains))
    named = {one.service: one for one in q.QUESTIONS}
    with mock.patch.object(q, "QUESTIONS", tuple(replace(named[s], port=p) for s, p in questions)), mock.patch.object(q, "PORTS", more), \
            mock.patch.object(q, "ZONE", replace(q.ZONE, port=zone)), mock.patch.object(q, "EXPORTS", replace(q.EXPORTS, port=exports)), \
            mock.patch.object(q, "RSYNC", replace(q.RSYNC, port=rsync)), mock.patch.object(infra, "is_inside", lambda ctx, host: inside):
        (report,) = asyncio.run(go())
    return report, list(services.finding_records([report]))


def ask(service, talk, **more):
    with serving(talk) as port:
        return scan(port, (service, port), **more)


def titles(records):
    return [f["summary"].split("127.0.0.1 ")[-1] for f, result, _ in records if result is not None]


def mail(passes, heard=None, greeting=b"220 mx.client.example ESMTP Postfix\r\n"):
    def talk(line):
        line.send(greeting)
        while text := line.text_line().decode():
            if heard is not None:
                heard.append(text)
            said = (b"250-mx\r\n250 SIZE\r\n" if text.startswith("EHLO") else passes(text) if text.startswith("RCPT") else b"250 ok\r\n")
            line.send(said)
    return talk


def ftp(allowed):
    def talk(line):
        line.send(b"220 (vsFTPd 3.0.5)\r\n")
        user = ""
        while text := line.text_line().decode():
            word, _, rest = text.partition(" ")
            user = rest if word == "USER" else user
            line.send(b"331 password\r\n" if word == "USER" else (b"230 ok\r\n" if allowed(user) else b"530 no\r\n") if word == "PASS"
                      else b'257 "/"\r\n' if word == "PWD" else b"221 bye\r\n")
    return talk


class MailAndFiles(unittest.TestCase):
    def test_a_mail_server_that_passes_everything_real(self):
        heard = []
        _, records = ask("SMTP", mail(lambda t: b"250 ok\r\n" if "example.net" in t else b"501 bad address\r\n", heard))
        self.assertEqual(titles(records), ["takes mail between two strange domains"])
        self.assertTrue(records[0][1].confirmed and records[0][1].control_artifact_ids)
        self.assertIn("was not tried", records[0][0]["evidence"])
        self.assertEqual(records[0][0]["severity"], "medium")
        self.assertIn(".invalid>", next(t for t in heard if t.startswith("RCPT") and "example.net" not in t))
        self.assertFalse([t for t in heard if t.startswith("DATA")])
        self.assertEqual(sum(t == "RSET" for t in heard), 3)

    def test_mail_look_alikes(self):
        for name, passes in (("refuses", lambda t: b"554 relay denied\r\n"), ("takes anything", lambda t: b"250 ok\r\n"),
                             ("waits", lambda t: b"450 later\r\n")):
            with self.subTest(name):
                report, records = ask("SMTP", mail(passes))
                self.assertEqual((titles(records), len(report.observed)), ([], 1 if name == "takes anything" else 0))
        good = lambda t: b"250 ok\r\n" if "example.net" in t else b"501 no\r\n"      # noqa: E731
        report, records = ask("SMTP", mail(good), inside=True)
        self.assertEqual((titles(records), len(report.observed)), ([], 1))
        self.assertEqual(titles(ask("SMTP", mail(good, greeting=b"220 FTP server\r\n"))[1]), [])

    def test_ftp(self):
        self.assertEqual(titles(ask("FTP", ftp(lambda u: u == "anonymous"))[1]), ["lets a visitor sign in as anonymous"])
        self.assertEqual(titles(ask("FTP", ftp(lambda u: False))[1]), [])
        report, records = ask("FTP", ftp(lambda u: True))
        self.assertEqual((titles(records), report.observed[0]["summary"]), ([], "FTP answered, but nothing is concluded"))

    def test_rsync(self):
        def daemon(opens):
            def talk(line):
                line.send(b"@RSYNCD: 31.0\n")
                line.text_line()
                name = line.text_line()
                line.send(b"secret-area\tclient's\nother\t\n@RSYNCD: EXIT\n" if name == b"#list" else
                          b"motd\n" + opens if name in (b"secret-area", b"other") else b"@ERROR: Unknown module\n")
            return talk
        for opens, expected in ((b"@RSYNCD: OK\n", ["opens an area without a login"]), (b"@RSYNCD: AUTHREQD abc\n", [])):
            with serving(daemon(opens)) as port:
                report, records = scan(port, rsync=port)
            self.assertEqual(titles(records), expected)
            self.assertNotIn("secret-area", json.dumps([report.to_dict(), [f for f, _, _ in records]]))


def ldap(entries, bind=0):
    def talk(line):
        data = b""
        while more := line.some():
            data += more
            _, message, data = q._ber_read(data)
            _, number, rest = q._ber_read(message)
            tag, body, _ = q._ber_read(rest)

            def say(kind, code, inner=b""):
                line.send(q._ber(0x30, q._ber(2, number) + q._ber(kind, inner or bytes([0x0A, 1, code, 4, 0, 4, 0]))))
            if tag == 0x60:
                say(0x61, bind)
                continue
            _, base, _ = q._ber_read(body)
            if base == b"":
                value = q._ber(0x30, q._ber(4, b"namingContexts") + q._ber(0x31, q._ber(4, b"dc=client")))
                say(0x64, 0, q._ber(4, b"") + q._ber(0x30, value))
                say(0x65, 0)
            elif base == b"dc=client" and entries:
                say(0x64, 0, q._ber(4, b"cn=the-client,dc=client") + q._ber(0x30, b""))
                say(0x65, 4)
            else:
                say(0x65, 0 if base == b"dc=client" else 32)
    return talk


def smb(state, guest):
    def talk(line):
        def answer(number, state, session=0, body=bytes(9)):
            head = b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ", 64, 1, state, 0, 1, 1, 0, number, 0, 0, session) + bytes(16)
            line.send(struct.pack("!I", len(head) + len(body)) + head + body)

        def take():
            return line.exactly(struct.unpack("!I", line.exactly(4))[0])
        take()
        answer(0, 0)
        take()
        answer(1, 0xC0000016, 7)
        token = take()[64 + 24:]
        broken = len(token) < 64
        answer(2, 0xC000000D if broken else state, 7, struct.pack("<HHHH", 9, guest, 0, 0) + b"\0")
    return talk


class DirectoryAndManagement(unittest.TestCase):
    def test_ldap(self):
        report, records = ask("LDAP", ldap(True))
        self.assertEqual(titles(records), ["shows its entries without a login"])
        self.assertNotIn("the-client", json.dumps([report.to_dict(), [f for f, _, _ in records]]))
        self.assertEqual(titles(ask("LDAP", ldap(False))[1]), [])
        self.assertEqual(titles(ask("LDAP", ldap(True, bind=48))[1]), [])

    def test_smb(self):
        self.assertEqual(titles(ask("SMB", smb(0, 1))[1]), ["signs anybody in as a guest"])
        self.assertEqual(titles(ask("SMB", smb(0xC000006D, 0))[1]), [])
        self.assertEqual(titles(ask("SMB", smb(0, 0))[1]), [])       # signed in, but as no guest: not what is said

    def test_snmp(self):
        for answers, expected in ((lambda c: c == "public", ['answers to the community "public"']), (lambda c: True, []), (lambda c: False, [])):
            with snmp(answers) as port:
                self.assertEqual(titles(scan(0, ("SNMP", port))[1]), expected)

    def test_a_silent_datagram_is_only_a_refusal_between_two_answers(self):
        turns = iter([True, False, False])
        with snmp(lambda c: next(turns)) as port:
            self.assertEqual(titles(scan(0, ("SNMP", port))[1]), [])

    def test_exports(self):
        def rpc(groups):
            def text(value):
                return struct.pack("!I", len(value)) + value + bytes(-len(value) % 4)

            def talk(line):
                size = struct.unpack("!I", line.exactly(4))[0] & 0x7FFFFFFF
                call = line.exactly(size)
                program, _, procedure = struct.unpack("!III", call[12:24])
                if program == 100000:
                    state, body = 0, struct.pack("!I", port)
                else:
                    state = 0 if procedure == 5 else 3
                    body = b"".join(struct.pack("!I", 1) + text(b"/client") + b"".join(struct.pack("!I", 1) + text(g) for g in each) + bytes(4)
                                    for each in groups) + bytes(4) if state == 0 else b""
                said = call[:4] + struct.pack("!IIIII", 1, 0, 0, 0, state) + body
                line.send(struct.pack("!I", 0x80000000 | len(said)) + said)
            return talk
        for groups, expected in (([[b"*"]], ["gives folders to every machine"]), ([[]], ["gives folders to every machine"]),
                                 ([[b"10.0.0.1"], [b"@staff"]], []), ([], [])):
            with serving(rpc(groups)) as port:
                report, records = scan(port, exports=port)
            self.assertEqual(titles(records), expected, groups)
            self.assertNotIn("/client", json.dumps([f for f, _, _ in records]))


class Zones(unittest.TestCase):
    def zone(self, given):
        import dns.message
        import dns.rcode
        import dns.rrset

        def talk(line):
            asked = dns.message.from_wire(line.exactly(struct.unpack("!H", line.exactly(2))[0]))
            name = asked.question[0].name.to_text()
            answer = dns.message.make_response(asked)
            if given(name):
                soa = dns.rrset.from_text(name, 60, "IN", "SOA", f"ns.{name} a.{name} 1 60 60 60 60")
                answer.answer = [soa, dns.rrset.from_text(f"inner-host.{name}", 60, "IN", "A", "10.0.0.1"), soa]
            else:
                answer.set_rcode(dns.rcode.REFUSED)
            wire = answer.to_wire()
            line.send(struct.pack("!H", len(wire)) + wire)
        with serving(talk) as port:
            return scan(port, zone=port, domains=("client.example",))

    def test_transfer(self):
        report, records = self.zone(lambda n: n == "client.example.")
        self.assertEqual(titles(records), ["gives its whole zone to everybody (client.example)"])
        self.assertNotIn("inner-host", json.dumps([report.to_dict(), [f for f, _, _ in records]]))
        self.assertEqual(titles(self.zone(lambda n: False)[1]), [])
        self.assertEqual(titles(self.zone(lambda n: True)[1]), [])


PROXMOX = '<title>pve - Proxmox Virtual Environment</title><script src="/pve2/js/x.js?ver=8.1.3"></script>'


class Surfaces(unittest.TestCase):
    def pages(self, page, **more):
        def talk(line):
            path = (line.text_line().split(b" ") + [b"", b""])[1].decode()
            while line.text_line():
                pass
            body = page(path)
            status = b"200 OK" if body else b"404 Not Found"
            line.send(b"HTTP/1.1 " + status + b"\r\nConnection: close\r\nContent-Length: %d\r\n\r\n" % len(body or "") + (body or "").encode())
        with serving(talk) as port, mock.patch.object(infra, "_PLAIN", (port,)):
            return scan(port, **more)

    def test_an_administration_login(self):
        _, records = self.pages(lambda p: PROXMOX if p == "/" else "")
        self.assertEqual(titles(records), ["shows its administrators' login to the outside"])
        self.assertEqual(records[0][0]["severity"], "medium")

    def test_look_alikes(self):
        report, records = self.pages(lambda p: PROXMOX if p == "/" else "", inside=True)
        self.assertEqual((titles(records), len(report.observed)), ([], 1))
        self.assertEqual(titles(self.pages(lambda p: PROXMOX)[1]), [])                      # every address shows it
        self.assertEqual(titles(self.pages(lambda p: "<title>How we moved to Proxmox Virtual Environment</title>" if p == "/" else "")[1]), [])
        portal = "<title>GlobalProtect Portal</title><form>"
        report, records = self.pages(lambda p: portal if p.startswith("/global-protect") else "<html>")
        self.assertEqual(titles(records), [])
        self.assertIn("users who come from outside", report.observed[0]["evidence"])

    def test_a_version_against_the_advisory_file(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder, "a.json")
            file.write_text(json.dumps([{"product": "Proxmox VE", "fixed": "8.2", "name": "CVE-1-1"}, {"product": "proxmox ve", "fixed": "8.1.3", "name": "CVE-1-2"},
                                        {"product": "Proxmox VE", "fixed": "9", "since": "8.2", "name": "CVE-1-3"}, {"product": "exim", "fixed": "99", "name": "CVE-1-4"}]))
            advisories = q.Advisories.read(str(file))
            file.write_text("[1]")
            self.assertIn("cannot be read", q.Advisories.read(str(file)).problem)
        self.assertEqual(q.Advisories.read("/nonexistent").rows, ())
        _, records = self.pages(lambda p: PROXMOX if p == "/" else "", advisories=advisories)
        leads = [f for f, result, _ in records if f["summary"].startswith("Lead: ")]
        self.assertEqual([(re.findall(r"CVE-1-\d", f["summary"]), f["vulnerability_class"], f["severity"]) for f in leads], [(["CVE-1-1"], "supply_chain", "info")])
        self.assertEqual(advisories.of("exim", "4.97-rc1"), [])
        self.assertEqual(q.version_in(b"220 (vsFTPd 3.0.5)\r\n"), ("vsftpd", "3.0.5"))


class Limits(unittest.TestCase):
    def test_off_sends_what_it_sent_before(self):
        heard = []
        with serving(mail(lambda t: b"250 ok\r\n", heard)) as port:
            report, records = scan(port, ("SMTP", port), on=False, more=(1, 2, 3))
        self.assertEqual((report.connections, heard, titles(records)), (3, [], []))
        self.assertNotIn("observed", report.to_dict())

    def test_budget_and_own_limit(self):
        talk = ftp(lambda u: u == "anonymous")
        self.assertIn("limit of the infrastructure questions", ask("FTP", talk, limit=2)[0].status)
        self.assertIn("budget", ask("FTP", talk, budget=4)[0].status)

    def test_as_shipped(self):
        section = config_model.build_config({}).typed.validators.service_exposure
        self.assertFalse(section.infrastructure.enabled)

    def test_an_endless_answer(self):
        def endless(line):
            with contextlib.suppress(OSError):
                while True:
                    line.send(b"220-" + b"x" * 60000 + b"\r\n")
        report, records = ask("FTP", endless)
        self.assertEqual(titles(records), [])
        ours, theirs = socket.socketpair()
        with ours, theirs:
            threading.Thread(target=lambda: theirs.sendall(b"x" * q._CAP + b"y" * 1000), daemon=True).start()
            ours.settimeout(5)
            self.assertEqual(len(q.Line(ours, "", 0).exactly(2 * q._CAP)), q._CAP)


if __name__ == "__main__":
    unittest.main()
