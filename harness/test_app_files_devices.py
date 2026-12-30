"""app_files: images of devices, network captures and programs, read offline (P45). Every file is built here."""
import gzip
import json
import lzma
import random
import struct
import time
import unittest
from unittest import mock

from harness.app_files import reading
from harness.app_files.box import Box, Limits
from harness.app_files.report import LEAD, LOOKS_LIKE, SHOWN, as_text
from harness.testing_fixtures import app_files as make, device_files as device
from harness.testing_fixtures.machine_speed import allowance

HASH = "$1$k3Jx9QwZ$" + "Ab3dEf6hIj9kLm2nOp5qR."
PASSWORD = "Tr4vel!ing-Salesman"
SHADOW = f"root:{HASH}:0:0:99999:7:::\ndaemon:*:0:0:::\nguest::0:0:::\nlocked:!{HASH}:0:::\n".encode()
TELNET = b"#!/bin/sh /etc/rc.common\nstart() {\n  telnetd -l /bin/sh &\n}\n"


def read(data, name="image.bin", **kw):
    return reading.read(data, name, **{"allowed_hosts": ["shop.test"], **kw})


def said(report, state=None):
    return {n.title for n in report.notes if state in (None, n.state)}


class FirmwareTests(unittest.TestCase):
    FILES = {"etc/shadow": SHADOW, "etc/init.d/telnet": TELNET, "etc/server.pem": make.PEM.encode(), "www/a/b/index.js": b"fetch('/api/status')",
             "big.bin": bytes(random.Random(5).randbytes(30_000)), "empty": b""}

    def wrapped(self):
        """The same files in every form that is read."""
        links = {"bin/sh": "busybox", "www/out": "../../../etc/passwd"}
        plain, start = device.squashfs(self.FILES, links=links), device.cpio(self.FILES, links=links)
        yield "squashfs", plain
        yield "without shared pieces", device.squashfs(self.FILES, links=links, pieces=False)
        yield "not packed", device.squashfs(self.FILES, links=links, pack=False)
        yield "cpio", start
        yield "cpio in gzip", gzip.compress(start)
        yield "cpio in xz", lzma.compress(start)
        yield "tar", make.tar(self.FILES, links=links)
        yield "a U-Boot image", device.boot_image(gzip.compress(start), packing=1)
        yield "inside other bytes", b"\xff\0" * 3000 + device.boot_image(b"\0kernel" * 90) + bytes(500) + plain + b"\xff" * 700
        yield "lzma inside other bytes", b"\xff\0" * 3000 + lzma.compress(start, lzma.FORMAT_ALONE) + bytes(400)

    def test_what_an_image_gives_away_in_every_form(self):
        for name, data in self.wrapped():
            with self.subTest(name):
                report = read(data)
                self.assertEqual(said(report, SHOWN), {"A start script opens telnet with a shell and no login", "The account guest has no password"})
                self.assertEqual({s.kind: s.state for s in report.secrets}, {"Password hash of the account root, MD5-crypt": SHOWN, "Private key": SHOWN})
                self.assertEqual({r.address for r in report.routes}, {"/api/status"})
                self.assertEqual(len([t for t in report.incomplete if "link that points out" in t]), 1, report.incomplete)
                self.assertNotIn(HASH, json.dumps(report.rows()) + as_text(report.rows()))
                self.assertNotIn(HASH[13:25], as_text(report.rows()))

    def test_look_alikes(self):
        for path, text in (("etc/shadow", "root:*:0:0:::\nbin:!:0:::\nx:x:0:::\n"), ("etc/passwd", "root:x:0:0:root:/root:/bin/sh\nftp::9:9::/:/sbin/nologin\n"),
                           ("etc/init.d/a", "#!/bin/sh\n# telnetd -l /bin/sh\necho telnetd is off\nkillall telnetd\nTELNET=/usr/sbin/telnetd\n"),
                           ("etc/hash.txt", "password = 'd41d8cd98f00b204e9800998ecf8427e'\npassword=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
                           ("LICENSE", "This holds BusyBox v1.19.4 and Boa/0.94.13 and OpenSSL 1.0.1e 11 Feb 2013"),
                           ("a.js", "x.tokenHooks = parser9.token-Hooks!a,\napi_token = this.x9$Y"),
                           ("lib/keys.c", '"-----BEGIN RSA PRIVATE ' + 'KEY-----"')):
            with self.subTest(path, text=text[:20]):
                report = read(make.archive({path: text}))
                self.assertEqual((said(report), report.secrets, report.parts), (set(), [], []))
        sample = read(make.archive({"usr/share/doc/shadow": SHADOW}))
        self.assertEqual({s.state for s in sample.secrets}, {LOOKS_LIKE})

    def test_a_script_that_decides_is_a_lead(self):
        for text in ("#!/bin/sh\nif [ -f /debug ]; then\n telnetd\nfi\n", "#!/bin/sh\n[ -f /debug ] && telnetd\n", "#!/bin/sh\ncase $1 in\n on) telnetd;;\nesac\n"):
            with self.subTest(text):
                self.assertEqual((said(read(make.archive({"etc/rc.local": text})), SHOWN), said(read(make.archive({"etc/rc.local": text})), LEAD)),
                                 (set(), {"A start script opens telnet"}))
        after = "#!/bin/sh\nif [ -f /x ]; then\n true\nfi\ntelnetd\n"
        self.assertEqual(said(read(make.archive({"etc/rc.local": after})), SHOWN), {"A start script opens telnet"})

    def test_passwords_of_scripts_and_settings(self):
        report = read(make.archive({"etc/first.sh": f"#!/bin/sh\necho 'root:{PASSWORD}' | chpasswd\n", "etc/web.conf": f"web_password={PASSWORD}2\nother_password=changeme\n",
                                    "root/.ssh/authorized_keys": "ssh-rsa AAAAB3Nza maker\n"}))
        self.assertEqual({s.kind: s.state for s in report.secrets}, {"Password a script sets for root": SHOWN, "Value named web_password": LEAD})
        self.assertEqual(said(report), {"A key that may log in is built into the image"})
        self.assertNotIn(PASSWORD, as_text(report.rows()))

    def test_versions_of_programs(self):
        program = device.elf(more=b"\0BusyBox v1.19.4 (2013-01-01)\0OpenSSL 1.0.1e 11 Feb 2013\0SSH-2.0-dropbear_2012.55\0")
        self.assertEqual({(p.name, p.version) for p in read(program).parts}, {("busybox", "1.19.4"), ("openssl", "1.0.1e"), ("dropbear", "2012.55")})

    def test_what_is_not_read_is_named(self):
        image = bytearray(device.squashfs({"a": b"x"}))
        for number, name in ((3, "lzo"), (5, "lz4")):
            image[20] = number
            self.assertTrue(any(f"packed with {name}" in t for t in read(bytes(image)).incomplete))
        self.assertTrue(any("holds UBI" in t for t in read(b"UBI#" + bytes(2000)).incomplete))

    def test_a_folder_that_holds_itself(self):
        image = device.squashfs({"a/b": b"x"}, pack=False)
        at = image.index(struct.pack("<HhHH", 0, 0, 2, 0) + b"b")       # the entry b of the folder a, a file: its inode is the first
        folder = 32                                                         # and that of a follows it
        looped = image[:at] + struct.pack("<HhHH", folder, 0, 1, 0) + image[at + 8:]
        used = Box(Limits())
        read(looped, box=used)
        self.assertLess(used.entries, 8)


class ProgramTests(unittest.TestCase):
    NX, PIE, RELRO, CANARY = ("a stack that cannot run code (NX)", "a changing address (PIE)", "read-only tables (RELRO)", "a stack canary, or no function that would get one")
    FULL = "full RELRO: a part of its tables stays writable"

    def test_programs_for_linux(self):
        for form in ({}, {"wide": False}, {"big": True}, {"wide": False, "big": True}):
            for off, lack in (({}, []), ({"stack": False}, [self.NX]), ({"pie": False}, [self.PIE]), ({"relro": False}, [self.RELRO]), ({"now": False}, [self.FULL]),
                              ({"canary": False}, [self.CANARY])):
                with self.subTest(**form, **off):
                    report = read(device.elf(**form, **off))
                    self.assertEqual((report.programs, list(report.lacks)), (1, lack))
                    self.assertEqual([n.title for n in report.notes], [f"1 of 1 without {name}" for name in lack])
        self.assertEqual(read(device.elf(kind=1, pie=False)).programs, 0)       # a module

    def test_programs_for_windows(self):
        for off, lack in (({}, []), ({"switches": 0x4060}, [self.NX]), ({"switches": 0x4120}, ["a changing address (ASLR)"]),
                          ({"switches": 0x4140}, ["the full range of addresses (high entropy ASLR)"]), ({"switches": 0x0160}, ["Control Flow Guard"]),
                          ({"cookie": False}, [self.CANARY]), ({"signed": False}, ["a signature inside the file"])):
            with self.subTest(**off):
                self.assertEqual(list(read(device.windows(**off)).lacks), lack)

    def test_programs_for_mac(self):
        for fat in (False, True):
            for off, lack in (({}, []), ({"pie": False}, [self.PIE]), ({"signed": False}, ["a signature inside the file"]), ({"canary": False}, [self.CANARY]),
                              ({"locked": True}, ["readable code: the App Store has encrypted it, so its texts say little"])):
                with self.subTest(fat=fat, **off):
                    self.assertEqual(list(read(device.mach(fat=fat, **off)).lacks), lack)
        self.assertEqual(read(b"\xca\xfe\xba\xbe\0\0\0\x34" + bytes(200)).programs, 0)      # a class of Java

    def test_many_programs_are_one_finding(self):
        report = read(make.archive({f"bin/{i}": device.elf(pie=i % 2 == 0) for i in range(6)}))
        self.assertEqual([n.title for n in report.notes], [f"3 of 6 without {self.PIE}"])

    def test_texts_and_shrouded_programs(self):
        wide = f"https://shop.test/api/update\0{make.TOKEN}\0/api/v1/devices\0/LOCALE/calendar/eras\0".encode("utf-16-le")
        report = read(device.windows(more=b"\0https://else.test/x\0" + wide))
        self.assertEqual({r.address for r in report.routes}, {"https://shop.test/api/update", "https://else.test/x", "/api/v1/devices"})
        self.assertEqual([s.kind for s in report.secrets], ["GitHub token"])
        report = read(device.elf(stack=False, more=b"UPX!"))
        self.assertEqual((said(report), report.programs), (set(), 0))
        self.assertTrue(any("UPX" in t for t in report.incomplete))


class CaptureTests(unittest.TestCase):
    def shown(self, frames, **kw):
        report = read(device.pcap(frames, **kw), "net.pcap")
        self.assertNotIn(PASSWORD, json.dumps(report.rows()))
        return report

    def test_logins_in_clear_text(self):
        from base64 import b64encode
        word, server = PASSWORD.encode(), "10.0.0.1"
        basic = b64encode(b"ann:" + word)
        cases = (("HTTP (Basic)", 80, [b"GET /a HTTP/1.1\r\nHost: shop.test\r\nAuthorization: Basic " + basic + b"\r\n\r\n"]),
                 ("HTTP (a form)", 80, [b"POST /login HTTP/1.1\r\nHost: shop.test\r\n\r\n", b"user=ann&password=" + word]),
                 ("FTP", 21, [b"USER ann\r\n", b"PASS " + word + b"\r\n"]), ("POP3", 110, [b"USER ann\r\nPASS " + word + b"\r\n"]),
                 ("IMAP", 143, [b"a1 LOGIN ann " + word + b"\r\n"]), ("SMTP", 587, [b"EHLO x\r\n", b"AUTH PLAIN " + basic + b"\r\n"]),
                 ("LDAP", 389, [b"\x30\x23\x02\x01\x01\x60\x1e\x02\x01\x03\x04\x04cn=a\x80\x13" + word]),
                 ("MQTT", 1883, [b"\x10\x30\0\x04MQTT\x04\xc2\0\x3c\0\x01a\0\x03ann\0\x13" + word]), ("Redis", 6379, [b"*2\r\n$4\r\nAUTH\r\n$19\r\n" + word + b"\r\n"]))
        for name, port, sent in cases:
            with self.subTest(name):
                self.assertEqual(said(self.shown(device.connection(server, port, sent)), SHOWN), {f"A login over {name} in clear text"})
        report = self.shown([device.udp("10.0.0.9", 1, server, 161, b"\x30\x29\x02\x01\x01\x04\x13" + word + b"\xa0\x0f")])
        self.assertEqual(said(report), {"A login over SNMP version 2c in clear text"})
        self.assertEqual(said(self.shown(device.connection(server, 23, [b"\xff\xfb\x18", b"ann\r\n" + word]))), {"A telnet session in clear text"})

    def test_look_alikes(self):
        server = "10.0.0.1"
        for port, sent in ((80, [b"GET /a?page=password HTTP/1.1\r\nHost: shop.test\r\n\r\n"]), (21, [b"USER anonymous\r\nPASS a@b.test\r\n"]),
                           (587, [b"EHLO x\r\nSTARTTLS\r\n", b"\x16\x03\x01\r\nAUTH PLAIN x\r\n"]), (1883, [b"\x10\x0d\0\x04MQTT\x04\x02\0\x3c\0\x01a"]),
                           (389, [b"\x30\x0c\x02\x01\x01\x60\x07\x02\x01\x03\x04\x00\x80\x00"]), (23, [b"\xff\xfb\x18\xff\xfd\x01"])):
            with self.subTest(port):
                self.assertEqual(self.shown(device.connection(server, port, sent)).notes, [])

    def test_hosts_and_routes(self):
        hello = bytes(38) + b"\0" + b"\0\x02\x13\x01" + b"\x01\0" + struct.pack(">H", 4 + 5 + 10) + struct.pack(">HHHBH", 0, 15, 13, 0, 10) + b"shop.test\0"[:10]
        question = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x04shop\x04test\0\0\x01\0\x01"
        request = b"GET /api/orders?id=7&key=" + PASSWORD.encode() + b" HTTP/1.1\r\nHost: shop.test\r\n\r\n"
        frames = [*device.connection("10.0.0.1", 80, [request[:20], request[20:]]), device.udp("10.0.0.9", 9, "10.0.0.1", 53, question),
                  *device.connection("10.0.0.1", 443, [b"\x16\x03\x01" + struct.pack(">H", len(hello)) + b"\x01" + hello[1:]], sport=41_000,
                                     back=b"\x16\x03\x01\0\x30\x02\0\0\x2c\x03\x01" + bytes(40))]
        for data in (device.pcap(frames), device.pcap(frames, big=True), device.pcapng(frames), device.pcap(map(device.ethernet, frames), link=1),
                     device.pcapng([device.ethernet(f, vlan=True) for f in frames], link=1)):
            report = read(data)
            self.assertEqual([(r.address, r.method, r.standing) for r in report.routes], [("http://shop.test/api/orders?id=&key=", "GET", "in scope")])
            self.assertEqual(said(report), {"A server agreed to an old TLS version"})
            self.assertTrue(any("names that were asked for or called: shop.test" in f for f in report.facts), report.facts)
            self.assertTrue(any("1 HTTP" in f and "TLS" in f and "1 DNS" in f for f in report.facts))

    INDUSTRY = (
        ("Modbus", 502, b"\0\x01\0\0\0\x06\x01\x03\0\0\0\x02", b"\0\x02\0\0\0\x06\x01\x06\0\x01\0\x07", "write one register"),
        ("S7", 102, b"\x03\0\0\x13\x02\xf0\x80\x32\x01\0\0\0\x01\0\x0e\0\0\x04\x01", b"\x03\0\0\x13\x02\xf0\x80\x32\x01\0\0\0\x01\0\x0e\0\0\x05\x01", "write variables"),
        ("DNP3", 20000, b"\x05\x64\x08\xc4\x01\0\x02\0\0\0\xc0\xc0\x01\0\0", b"\x05\x64\x08\xc4\x01\0\x02\0\0\0\xc1\xc1\x05\0\0", "operate an output at once"))

    def test_industrial_devices(self):
        for name, port, reads, writes, words in self.INDUSTRY:
            with self.subTest(name):
                self.assertEqual(self.shown(device.connection("10.0.0.1", port, [reads])).notes, [])
                report = self.shown(device.connection("10.0.0.1", port, [reads + writes[:5], writes[5:]]))
                self.assertEqual(said(report, LEAD), {f"{name}: {words}, and no login is seen"})
                self.assertIn("1 times, to 10.0.0.1:", report.notes[0].evidence)
        bacnet = lambda service: device.udp("10.0.0.9", 47808, "10.0.0.1", 47808, b"\x81\x0a\0\x11\x01\x04\0\x05\x01" + bytes([service]) + b"\x0c\0\x80\0\x01\x19\x55")  # noqa: E731
        self.assertEqual(self.shown([bacnet(12)]).notes, [])
        self.assertEqual(said(self.shown([bacnet(12), bacnet(15)]), LEAD), {"BACnet: write a property, and no login is seen"})

    @staticmethod
    def opcua(*services, policy=b"None", user=False):
        def message(kind, body):
            return kind + struct.pack("<I", 8 + len(body)) + body
        out = message(b"HELF", bytes(24)) + message(b"OPNF", bytes(4) + b"\x2f\0\0\0http://opcfoundation.org/UA/SecurityPolicy#" + policy + bytes(20))
        for service in services:
            token = b"\x01\0\x44\x01\x01" + PASSWORD.encode() if user and service == 467 else b"\x01\0\x41\x01\x01"
            out += message(b"MSGF", bytes(16) + b"\x01\0" + struct.pack("<H", service) + bytes(30) + token)
        return device.connection("10.0.0.1", 4840, [out])

    def test_opc_ua(self):
        title = "OPC UA: write values, and no login is seen"
        self.assertEqual(said(self.shown(self.opcua(467, 631, 673))), {title})
        self.assertEqual(said(self.shown(self.opcua(467, 631))), set())
        self.assertEqual(said(self.shown(self.opcua(467, 673, user=True))), {"A login over OPC UA in clear text"})
        self.assertEqual(said(self.shown(self.opcua(467, 673, policy=b"Basic256Sha256"))), set())

    def test_packets_out_of_order_twice_and_missing(self):
        first, *sent = device.connection("10.0.0.1", 21, [b"USER ann\r\n", b"PASS ", PASSWORD.encode(), b"\r\n", b"SYST\r\n"])
        login = {"A login over FTP in clear text"}
        self.assertEqual(said(self.shown([first, sent[2], sent[1], sent[0], sent[0], sent[4], sent[3]])), login)
        self.assertEqual(said(self.shown([first, sent[0], *sent[2:]])), set())      # the packet with the word PASS is not there

    def test_a_capture_cut_in_the_middle(self):
        whole = device.pcap(device.connection("10.0.0.1", 21, [b"USER ann\r\nPASS " + PASSWORD.encode() + b"\r\n", b"SYST\r\n" * 100]))
        report = read(whole[:-300])
        self.assertEqual(said(report), {"A login over FTP in clear text"})
        self.assertTrue(any("damaged after packet 2" in t for t in report.incomplete))
        self.assertTrue(any("link type 105" in t for t in read(device.pcap([b"x" * 60], link=105)).incomplete))


class DamagedAndLargeTests(unittest.TestCase):
    def samples(self):
        frames = [f for _, port, a, b, _ in CaptureTests.INDUSTRY for f in device.connection("10.0.0.1", port, [a, b], sport=port + 1000)]
        frames += CaptureTests.opcua(467, 673) + device.connection("10.0.0.1", 80, [b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n"])
        frames += [device.udp("10.0.0.9", 9, "10.0.0.1", p, b) for p, b in ((53, b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x04shop\x04test\0\0\x01\0\x01"),
                                                                            (47808, b"\x81\x0a\0\x11\x01\x04\0\x05\x01\x0f\x0c\0"))]
        files = {"etc/shadow": SHADOW, "etc/init.d/t": TELNET, "a/b": b"x" * 9000}
        return {"squashfs": device.squashfs(files), "squashfs not packed": device.squashfs(files, pack=False), "cpio": device.cpio(files),
                "boot": device.boot_image(gzip.compress(device.cpio(files)), packing=1), "raw": b"\xff\0" * 300 + device.squashfs(files) + bytes(60),
                "elf": device.elf(), "narrow elf": device.elf(wide=False, big=True), "windows": device.windows(), "mach": device.mach(fat=True),
                "pcap": device.pcap(frames), "pcapng": device.pcapng(map(device.ethernet, frames), link=1)}

    def test_a_thousand_damaged_files_of_each_kind(self):
        dice = random.Random(45)
        with mock.patch("builtins.open", side_effect=AssertionError("a file was opened")):
            for name, whole in self.samples().items():
                started = time.process_time()
                for _ in range(1000):
                    data = bytearray(whole)
                    for _ in range(dice.choice((1, 1, 2, 5, 20))):
                        at, how = dice.randrange(len(data)), dice.randrange(4)
                        if how == 0:
                            data[at] = dice.randrange(256)
                        elif how == 1:
                            data[at:at + 4] = dice.choice((b"\xff\xff\xff\xff", b"\0\0\0\0", b"\xff\xff\xff\x7f", b"\0\0\0\x80"))
                        elif how == 2:
                            del data[at:at + dice.randrange(1, 40)]
                        else:
                            data[at:at] = data[:dice.randrange(1, 40)]
                        if not data:
                            break
                    read(bytes(data), name, limits=Limits(max_unpacked_mb=8, max_seconds=5)).rows()
                self.assertLess(time.process_time() - started, allowance(60), name)

    def test_ten_megabytes_of_the_worst(self):
        most = 10_000_000
        cases = [b"\x1f\x8b\x08\0", b"hsqs" + bytes(24) + b"\x04\0", b"070701" + b"0" * 104, b"\x5d\0\0\x01\0" + b"\xff" * 8, b"BusyBox v1", b"\x27\x05\x19\x56"]
        for piece in cases:
            with self.subTest(piece[:8]):
                data = b"\x01\0" + (piece * (most // len(piece)))
                started = time.process_time()
                read(data)
                self.assertLess(time.process_time() - started, allowance(25))

    def test_long_scripts_and_captures(self):
        most = 10_000_000
        frames = [device.tcp("10.0.0.9", 4, "10.0.0.1", 80, b"x" * 100, 5 + 200 * i) for i in range(most // 160)]      # each leaves a gap
        for name, data in (("etc/rc.local", b"#!/bin/sh\n" + b"if telnetd\n" * (most // 11)), ("etc/shadow", b"a:b:1:c\n" * (most // 8)), ("x.pcap", device.pcap(frames))):
            with self.subTest(name):
                started = time.process_time()
                read(data, name)
                self.assertLess(time.process_time() - started, allowance(40))


if __name__ == "__main__":
    unittest.main()
