"""The mail sink: which mail it takes, what it refuses, and what of a mail a check may read."""
from __future__ import annotations

import asyncio
import http.server
import json
import logging
import os
import pathlib
import smtplib
import socket
import tempfile
import threading
import time
import unittest
from email.message import EmailMessage
from unittest.mock import patch

from harness import mail_sink
from harness.config_schema import resolve_operating_profile

ALICE, BOB = "alice@shop.example", "bob@shop.example"


def settings(**kw) -> mail_sink.Settings:
    return mail_sink.Settings(**{"enabled": True, "addresses": (("alice", ALICE), ("bob", BOB)), "listen_port": 0,
                                 "connection_seconds": 5.0, **kw})


def letter(to=ALICE, text="hello", html="", subject="Reset") -> EmailMessage:
    message = EmailMessage()
    message["From"], message["To"], message["Subject"] = "shop@shop.example", to, subject
    message.set_content(text)
    if html:
        message.add_alternative(html, subtype="html")
    return message


def got(source, address=ALICE, since=0.0):
    return asyncio.run(source.mails(address, since))


class ReceiverTests(unittest.TestCase):
    def sink(self, **kw) -> mail_sink.SmtpSink:
        sink = mail_sink.SmtpSink(settings(**kw))
        sink.start()
        self.addCleanup(sink.stop)
        return sink

    def client(self, sink) -> smtplib.SMTP:
        client = smtplib.SMTP("127.0.0.1", sink.port, timeout=5)
        self.addCleanup(client.close)
        return client

    def raw(self, sink) -> socket.socket:
        sock = socket.create_connection(("127.0.0.1", sink.port), timeout=5)
        self.addCleanup(sock.close)
        sock.recv(200)
        return sock

    def test_a_mail_for_a_declared_address_is_kept(self):
        sink = self.sink()
        before = time.time()
        self.client(sink).send_message(letter(text="see https://shop.example/reset?token=abc"))
        mail, = got(sink)
        self.assertEqual([link.url for link in mail.links], ["https://shop.example/reset?token=abc"])
        self.assertGreaterEqual(mail.received_at, before)
        self.assertEqual(got(sink, BOB), [])
        self.assertEqual(got(sink, since=time.time() + 60), [])

    def test_every_other_recipient_is_refused_and_nothing_is_relayed(self):
        sink = self.sink()
        client = self.client(sink)
        for other in ("ceo@shop.example", "alice@shop.example.org", "alice", "\"alice@shop.example\"@evil.example"):
            with self.assertRaises(smtplib.SMTPRecipientsRefused, msg=other):
                client.sendmail("shop@shop.example", [other], "Subject: x\r\n\r\nx")
        refused = client.sendmail("shop@shop.example", [ALICE, "ceo@shop.example"], "Subject: both\r\n\r\nx")
        self.assertEqual(list(refused), ["ceo@shop.example"])
        self.assertEqual(sink.refused, 5)
        self.assertEqual(len(got(sink)), 1)

    def test_a_mail_that_is_too_large_is_refused(self):
        sink = self.sink(max_message_bytes=2000)
        with self.assertRaises(smtplib.SMTPResponseException) as told:
            self.client(sink).send_message(letter(text="x" * 5000))      # by the size it announces
        self.assertEqual(told.exception.smtp_code, 552)
        sock = self.raw(sink)
        sock.sendall(b"HELO a\r\nMAIL FROM:<a@b>\r\nRCPT TO:<" + ALICE.encode() + b">\r\nDATA\r\n" + b"x" * 60 + b"\r\n")
        sock.sendall((b"y" * 70 + b"\r\n") * 40 + b".\r\n")             # and by what comes
        answer = b""
        try:
            while chunk := sock.recv(500):
                answer += chunk
        except ConnectionError:
            pass
        self.assertIn(b"552", answer)
        self.assertEqual(got(sink), [])

    def test_a_slow_sender_is_cut_off_and_the_rest_goes_on(self):
        sink = self.sink(connection_seconds=0.4, max_connections=2)
        sock = self.raw(sink)
        started = time.monotonic()
        sock.sendall(b"HE")
        for _ in range(3):                      # one byte at a time does not extend the time
            time.sleep(0.12)
            sock.sendall(b"L")
        try:
            self.assertEqual(sock.recv(100), b"")
        except ConnectionError:
            pass
        self.assertLess(time.monotonic() - started, 3)
        self.client(sink).send_message(letter())
        self.assertEqual(len(got(sink)), 1)

    def test_a_line_without_an_end_is_not_read_for_ever(self):
        sink = self.sink()
        sock = self.raw(sink)
        try:
            sock.sendall(b"A" * (3 * mail_sink._LINE))
            self.assertEqual(sock.recv(100), b"")
        except ConnectionError:
            pass

    def test_two_mails_at_once(self):
        sink = self.sink()

        def send(number):
            with smtplib.SMTP("127.0.0.1", sink.port, timeout=5) as client:
                client.send_message(letter(text=f"number {number}", to=ALICE if number % 2 else BOB))
        threads = [threading.Thread(target=send, args=(n,)) for n in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual((len(got(sink)), len(got(sink, BOB))), (3, 3))
        self.assertEqual(len({m.key for m in got(sink) + got(sink, BOB)}), 6)

    def test_connections_and_messages_are_limited(self):
        sink = self.sink(max_connections=1, max_messages=1)
        client = self.client(sink)
        with socket.create_connection(("127.0.0.1", sink.port), timeout=5) as second:
            self.assertTrue(second.recv(100).startswith(b"421"))
        client.send_message(letter())
        with self.assertRaises(smtplib.SMTPDataError):
            client.send_message(letter())
        self.assertEqual(len(got(sink)), 1)

    def test_commands_out_of_order_and_unknown_ones(self):
        client = self.client(self.sink())
        self.assertEqual(client.docmd("RCPT", f"TO:<{ALICE}>")[0], 503)
        self.assertEqual(client.docmd("DATA")[0], 503)
        for command in ("VRFY alice", "EXPN all", "STARTTLS", "AUTH PLAIN x"):
            self.assertEqual(client.docmd(command)[0], 502, command)
        self.assertEqual(client.docmd("NOOP")[0], 250)

    def test_a_port_in_use_is_said(self):
        sink = self.sink()
        with self.assertRaisesRegex(mail_sink.MailSinkError, "could not listen"):
            other = mail_sink.SmtpSink(settings(listen_port=sink.port))
            with patch.object(mail_sink._Server, "allow_reuse_address", False):
                other.start()


class ReadingTests(unittest.TestCase):
    """What is read out of the source text of a mail."""

    def mail(self, raw: bytes) -> mail_sink.Mail:
        mail = mail_sink.parse(raw, ALICE, 1.0, "k")
        assert mail is not None
        return mail

    def test_a_link_split_over_lines_by_quoted_printable(self):
        long = "https://shop.example/reset?token=" + "a1" * 50
        for part in (letter(text=long), letter(text="see below", html=f'<p><a href="{long}&amp;u=1">here</a></p>')):
            message = part.get_body(("html",)) or part
            for body in part.walk():
                if not body.is_multipart():
                    content = body.get_content()
                    body.set_content(content, subtype=body.get_content_subtype(), cte="quoted-printable")
            raw = part.as_bytes()
            self.assertIn(b"=\n", raw)
            urls = [link.url for link in self.mail(raw).links]
            self.assertIn(long + ("&u=1" if message is not part else ""), urls)

    def test_a_link_broken_inside_the_markup(self):
        links = self.mail(b"Content-Type: text/html\r\n\r\n<a href=\"https://shop.example/re\r\n\tset?token=abc\">x</a>").links
        self.assertEqual([link.url for link in links], ["https://shop.example/reset?token=abc"])

    def test_pictures_are_not_links(self):
        links = self.mail(b"Content-Type: text/html\r\n\r\n<img src=https://ours.example/a.png><a href='https://shop.example/x'>x</a>").links
        self.assertEqual([(link.host, link.kind) for link in links], [("shop.example", "link"), ("ours.example", "resource")])

    def test_a_folded_header_is_one_value(self):
        mail = self.mail(b"Subject: a long\r\n subject\r\nX-One: 1\r\n\r\nX-Two: 2\r\n")
        self.assertEqual(mail.headers("subject"), ["a long subject"])
        self.assertEqual((mail.headers("X-One"), mail.headers("X-Two")), (["1"], []))

    def test_broken_mails_are_read_as_far_as_they_go(self):
        for raw in (b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain; charset=nope\r\n\r\nhttps://shop.example/a\r\n",
                    b"Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n!!!not base64",
                    b"Content-Type: text/plain; charset=\"\xff\xfe\"\r\nTo: =?utf-8?b?broken\r\n\r\n\xff\xfe https://shop.example/a",
                    b"Content-Type: multipart/alternative\r\n\r\nno boundary https://shop.example/a",
                    b"To: \"unclosed <alice@shop.example\r\nDate: never\r\nMessage-ID: <<>>\r\n\r\n<a href='https://[broken'>x</a>",
                    b"Subject: \x00\x01\r\n\r\n\x00"):
            mail = self.mail(raw)
            for link in mail.links:
                self.assertIsInstance(link.host, str)
            self.assertIsInstance(mail.text, str)
            mail.headers("to")
            mail_sink.recipients(mail.message)
        for nothing in (b"", b"\r\n\r\njust text"):
            self.assertIsNone(mail_sink.parse(nothing, ALICE, 1.0))

    def test_random_bytes_never_raise(self):
        import random
        rng = random.Random(20261229)
        pieces = [b"Content-Type: ", b"multipart/mixed; boundary=", b"text/html", b"\r\n", b"\r\n\r\n", b"--", b"=?", b"?=", b"<a href=",
                  b"https://", b"\xff", b"\x00", b"To: ", b"<", b">", b";", b"charset=", b"base64", b"Content-Transfer-Encoding: ", b"a"]
        for _ in range(500):
            mail = mail_sink.parse(b"".join(rng.choices(pieces, k=40)), ALICE, 1.0)
            if mail is not None:
                self.assertIsInstance((mail.links, mail.text, mail.headers("to"), mail_sink.recipients(mail.message)), tuple)

    def test_a_result_holds_no_token_and_no_text(self):
        facts = self.mail(b"Subject: s\r\n\r\nx").facts("https://shop.example/reset?token=topsecret", "topsecret")
        self.assertEqual(set(facts), {"address", "received_at", "link_host", "token"})
        self.assertNotIn("topsecret", json.dumps(facts))
        self.assertEqual(facts["link_host"], "shop.example")


class FolderTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = pathlib.Path(temp.name)
        self.sink = mail_sink.FolderSink(settings(source="folder", folder=str(self.dir), max_message_bytes=3000))

    def put(self, name, message, age=0.0):
        path = self.dir / name
        path.write_bytes(message.as_bytes())
        os.utime(path, (time.time() - age,) * 2)
        return path

    def test_only_new_mails_for_the_address(self):
        self.put("a.eml", letter())
        self.put("old.eml", letter(), age=500)
        self.put("b.eml", letter(to=BOB))
        self.put("big.eml", letter(text="x" * 5000))
        self.put("note.txt", letter())
        (self.dir / "broken.eml").write_bytes(b"\xff\xfe")
        since = time.time() - 60
        self.assertEqual(len(got(self.sink, since=since)), 1)
        self.assertEqual(len(got(self.sink, BOB, since)), 1)

    def test_a_link_to_another_file_is_not_followed(self):
        outside = tempfile.NamedTemporaryFile(suffix=".eml", delete=False)
        self.addCleanup(os.unlink, outside.name)
        outside.write(letter().as_bytes())
        outside.close()
        try:
            os.symlink(outside.name, self.dir / "link.eml")
        except OSError:
            self.skipTest("this system makes no symbolic links here")
        self.assertEqual(got(self.sink), [])

    def test_a_missing_folder_is_said(self):
        with self.assertRaisesRegex(mail_sink.MailSinkError, "no directory"):
            got(mail_sink.FolderSink(settings(source="folder", folder=str(self.dir / "none"))))


class CatcherTests(unittest.TestCase):
    """A stand-in for Mailpit's two addresses."""

    def setUp(self):
        test, self.asked, self.stored = self, [], {}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                test.asked.append(self.path)
                if self.path.startswith("/api/v1/messages"):
                    body = json.dumps({"messages": [{"ID": k, "Created": made, "To": [{"Address": to}]}
                                                    for k, (made, to, _raw) in test.stored.items()]}).encode()
                else:
                    body = test.stored[self.path.split("/")[4]][2]
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.url = f"http://127.0.0.1:{server.server_port}"

    def test_the_mails_of_the_address_since_then(self):
        def stamp(age):
            return time.strftime("%Y-%m-%dT%H:%M:%S.123456789Z", time.gmtime(time.time() - age))
        self.stored = {"new": (stamp(1), ALICE, letter(text="new").as_bytes()), "old": (stamp(900), ALICE, letter().as_bytes()),
                       "bob": (stamp(1), BOB, letter(to=BOB).as_bytes()), "../x": (stamp(1), ALICE, b"")}
        sink = mail_sink.HttpSink(settings(source="http", http_url=self.url))
        for _ in range(2):
            mail, = got(sink, since=time.time() - 60)
            self.assertEqual((mail.address, mail.text.strip()), (ALICE, "new"))
        self.assertEqual(sum("/raw" in path for path in self.asked), 2, "each source text is read once")
        self.assertFalse([path for path in self.asked if ".." in path or "/old/" in path])

    def test_only_loopback_or_a_host_in_scope(self):
        for url, hosts, allowed in (("http://127.0.0.1:1", (), True), ("http://localhost:1", (), True), ("http://mail.example", (), False),
                                    ("http://mail.example", ("mail.example",), True), ("ftp://127.0.0.1", (), False), ("", (), False)):
            sink = mail_sink.HttpSink(settings(source="http", http_url=url, allowed_hosts=hosts))
            if allowed:
                sink.start()
            else:
                with self.assertRaises(mail_sink.MailSinkError, msg=url):
                    sink.start()

    def test_a_catcher_that_is_not_there_or_talks_nonsense_is_said(self):
        with socket.socket() as taken:
            taken.bind(("127.0.0.1", 0))
            with self.assertRaisesRegex(mail_sink.MailSinkError, "did not answer"):
                got(mail_sink.HttpSink(settings(source="http", http_url=f"http://127.0.0.1:{taken.getsockname()[1]}",
                                                connection_seconds=1.0)))


class BoxTests(unittest.TestCase):
    CONFIG = {"mail_sink": {"enabled": True, "addresses": {"alice": "Alice@Shop.example"}, "listen_port": 0}}

    def test_off_opens_nothing(self):
        with patch.object(mail_sink, "_Server", side_effect=AssertionError("a port was opened")):
            for config in ({}, {"mail_sink": {"enabled": False, "addresses": {"alice": ALICE}}}, {"mail_sink": {"enabled": True}}):
                box = mail_sink.MailBox.from_config(config)
                self.assertTrue(box.unavailable())
                with self.assertRaises(mail_sink.MailSinkError):
                    box.start()
                with self.assertRaises(mail_sink.MailSinkError):
                    asyncio.run(box.mails(ALICE, 0))
            mail_sink.MailBox.from_config(self.CONFIG)      # and none before the first question

    def test_passive_only_turns_it_off(self):
        config = resolve_operating_profile({"mail_sink": {"enabled": True}, "validators": {"reset_flow": {"enabled": True}}},
                                           "passive-only")
        self.assertIs(config["mail_sink"]["enabled"], False)
        self.assertIs(config["validators"]["reset_flow"]["enabled"], False)

    def test_only_declared_addresses_are_read(self):
        box = mail_sink.MailBox.from_config(self.CONFIG)
        self.assertEqual(box.settings.address_of("", "ALICE"), ALICE)
        self.assertEqual(box.settings.address_of("bob"), "")
        with self.assertRaisesRegex(mail_sink.MailSinkError, "declares"):
            asyncio.run(box.mails(BOB, 0))

    def test_settings_that_cannot_be_are_refused(self):
        for bad in ({"source": "imap"}, {"addresses": {"alice": "no address"}}, {"addresses": {"alice": "a@b\r\nBcc: c@d"}},
                    {"addresses": {"alice": "a@b, c@d"}}, {"max_mails": -1}):
            with self.assertRaises(ValueError, msg=bad):
                mail_sink.Settings.load({"mail_sink": bad})

    def test_waiting_ends_with_the_mail_or_with_the_time(self):
        box = mail_sink.MailBox.from_config(self.CONFIG)
        self.addCleanup(mail_sink.stop_all)
        box.start()

        async def go():
            asyncio.get_running_loop().call_later(0.15, box.source.store, letter(text="late").as_bytes(), [ALICE])
            found = await box.wait(ALICE, 0, lambda mail: mail.text.strip() or None, 5)
            return found, await box.wait(ALICE, 0, lambda mail: None, 0.1)
        self.assertEqual(asyncio.run(go()), ("late", None))
        self.assertIs(mail_sink.MailBox.from_config(self.CONFIG).source, box.source, "one receiver for the same settings")

    def test_the_mails_of_a_run_are_counted_and_spaced(self):
        async def go():
            ledger, conf = mail_sink.MailLedger(), settings(max_mails=3, mail_interval_seconds=0.05)
            started = time.monotonic()
            taken = await asyncio.gather(*(ledger.take(conf) for _ in range(5)))
            return taken.count(True), time.monotonic() - started, ledger.left(conf)
        taken, took, left = asyncio.run(go())
        self.assertEqual((taken, left), (3, 0))
        self.assertGreaterEqual(took, 0.1)


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    unittest.main()
