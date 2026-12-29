"""The run's own mailbox: who may write to it, what it survives, what it keeps, and how many mails a run may cause."""
import asyncio
import contextlib
import io
import json
import os
import smtplib
import tempfile
import threading
import unittest
from email.message import EmailMessage
from pathlib import Path
from unittest import mock

from harness import mail_sink
from harness.mail_sink import Mailroom, MailsSpent, Settings, digest, mailroom, parse
from harness.run_context import RunContext
from harness.testing_fixtures.loopback_app import LoopbackApp

WHO = {"alice": "Alice@Shop.test", "bob": "bob@shop.test"}


def settings(**kw):
    return Settings(enabled=True, addresses={k: v.lower() for k, v in WHO.items()},
                    **{"seconds_between_mails": 0.0, "wait_seconds": 1.0, **kw})


def mail(to="alice@shop.test", text="hello", subject="s"):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = "x@shop.test", to, subject
    m.set_content(text)
    return m.as_bytes()


def receiver(body, **kw):
    """Runs `body(room, port)` in a thread beside an open receiver; returns (its result, the room's mails)."""
    async def go():
        room = Mailroom(settings(listen="127.0.0.1:0", **kw), [])
        assert await room.ready() == ""
        try:
            got = await asyncio.to_thread(body, room, room.reader.port)
            return got, list(room.reader.mails), room.reader
        finally:
            await room.close()
    return asyncio.run(go())


def send(port, to, raw):
    with smtplib.SMTP("127.0.0.1", port, timeout=5) as s:
        return s.sendmail("x@shop.test", to, raw)


class ReceiverTests(unittest.TestCase):
    def test_a_declared_address_is_taken_and_any_other_refused(self):
        def body(_room, port):
            refused = send(port, ["ALICE@shop.test", "eve@shop.test"], mail())
            with self.assertRaises(smtplib.SMTPRecipientsRefused):
                send(port, ["eve@elsewhere.test"], mail())
            return refused
        refused, mails, reader = receiver(body)
        self.assertEqual(list(refused), ["eve@shop.test"])
        self.assertEqual([m.to for m in mails], [("alice@shop.test",)])
        self.assertEqual(reader.refused, 2)
        self.assertEqual(reader.mails, [])       # closed: nothing is kept

    def test_it_has_no_way_to_send(self):
        for word in ("smtplib", "sendmail", "send_message"):
            self.assertNotIn(word, Path(mail_sink.__file__).read_text(encoding="utf-8"))

    def test_too_large_said_before_and_found_out_later(self):
        def body(_room, port):
            with self.assertRaises(smtplib.SMTPException):
                send(port, ["alice@shop.test"], mail(text="a line\n" * 1000))      # announces its size
            with smtplib.SMTP("127.0.0.1", port, timeout=5) as s:
                s.helo()
                s.mail("x@shop.test")
                s.rcpt("alice@shop.test")
                code = s.data(mail(text="a line\n" * 500))[0]
                self.assertEqual(s.noop()[0], 250)          # the connection goes on
            return code
        code, mails, _ = receiver(body, max_message_bytes=2_000)
        self.assertEqual((code, mails), (552, []))

    def test_a_slow_sender_is_cut_off_and_holds_up_nobody(self):
        def body(_room, port):
            with contextlib.closing(__import__("socket").create_connection(("127.0.0.1", port), 5)) as slow:
                slow.recv(100)
                slow.sendall(b"EHLO x\r\nMAIL FR")
                send(port, ["bob@shop.test"], mail("bob@shop.test"))
                slow.settimeout(5)
                while slow.recv(1000):
                    pass
            return True
        done, mails, _ = receiver(body, connection_seconds=1.0)
        self.assertTrue(done)
        self.assertEqual([m.to for m in mails], [("bob@shop.test",)])

    def test_two_mails_at_once_and_the_limits_of_number(self):
        def body(_room, port):
            both = [threading.Thread(target=send, args=(port, [a], mail(a))) for a in ("alice@shop.test", "bob@shop.test")]
            [t.start() for t in both], [t.join() for t in both]
            with self.assertRaises(smtplib.SMTPException):
                send(port, ["alice@shop.test"], mail())
        _, mails, reader = receiver(body, max_messages=2)
        self.assertEqual(sorted(m.to for m in mails), [("alice@shop.test",), ("bob@shop.test",)])
        self.assertEqual(reader.dropped, 1)

        def crowd(_room, port):
            with smtplib.SMTP("127.0.0.1", port, timeout=5):
                with self.assertRaises(smtplib.SMTPException):
                    smtplib.SMTP("127.0.0.1", port, timeout=5)
        receiver(crowd, max_connections=1)

    def test_a_port_in_use_is_said(self):
        async def go(port):
            return await Mailroom(settings(listen=f"127.0.0.1:{port}"), []).ready()
        said, _, _ = receiver(lambda _r, port: asyncio.run(go(port)))
        self.assertIn("cannot listen", said)


class ParseTests(unittest.TestCase):
    def read(self, raw):
        return parse(raw, ("alice@shop.test",), 0.0)

    def test_a_link_split_over_lines(self):
        link = "http://shop.test/reset?token=" + "ab12" * 30
        m = EmailMessage()
        m.set_content(f"Open {link}.\n", cte="quoted-printable")
        raw = m.as_bytes()
        self.assertNotIn(link.encode(), raw)
        self.assertEqual(self.read(raw).links, [link])

    def test_a_folded_header_is_one_header(self):
        got = self.read(b"Subject: one\r\n two\r\nX-A: 1\r\nX-A: 2\r\n\r\nX-B: in the text\r\n")
        self.assertEqual(got.header("subject"), ["one two"])
        self.assertEqual(got.header("X-A"), ["1", "2"])
        self.assertEqual(got.header("X-B"), [])

    def test_broken_mime_is_no_reason_to_stop(self):
        for raw in (b"", b"\xff\xfe\x00", b"no headers at all", b"Content-Type: multipart/mixed\r\n\r\n--x\r\n",
                    b"Content-Type: text/plain; charset=no-such\r\n\r\nhttp://a.test/x \xff",
                    b"Content-Transfer-Encoding: base64\r\n\r\n!!!!", b"To: =?utf-8?b?//?=\r\nDate: x\r\n\r\nt"):
            with self.subTest(raw=raw[:30]):
                self.assertIsInstance(self.read(raw).text, str)
        self.assertEqual(self.read(b"Content-Type: text/plain; charset=no-such\r\n\r\nhttp://a.test/x \xff").links, ["http://a.test/x"])

    def test_what_can_be_clicked_and_what_only_loads(self):
        got = self.read(b'Content-Type: text/html\r\n\r\n<img src="http://i.test/p"><a href="http://l.test/r?token=abcdef">x</a>')
        self.assertEqual((got.links, got.other_urls), (["http://l.test/r?token=abcdef"], ["http://i.test/p"]))

    def test_no_content_in_a_repr_and_no_way_back_from_a_digest(self):
        got = self.read(mail(text="http://a.test/r?token=secret123"))
        self.assertNotIn("secret123", repr(got) + repr(got.facts()))
        self.assertEqual(digest("secret123"), digest("secret123"))
        self.assertNotEqual(digest("secret123"), __import__("hashlib").sha256(b"secret123").hexdigest()[:12])


class ReaderTests(unittest.TestCase):
    def test_a_folder(self):
        async def go():
            with tempfile.TemporaryDirectory() as folder, tempfile.TemporaryDirectory() as outside:
                (Path(folder) / "old.eml").write_bytes(mail(text="old"))
                room = Mailroom(settings(folder=folder), [])
                self.assertEqual(await room.ready(), "")
                since = await room.slot()
                self.assertEqual(await room.mails_for("alice@shop.test", since), [])
                (Path(folder) / "eve.eml").write_bytes(mail("eve@shop.test"))
                (Path(folder) / "new.eml").write_bytes(mail(text="new"))
                (Path(folder) / "note.txt").write_bytes(mail(text="no mail"))
                (Path(outside) / "far.eml").write_bytes(mail(text="far"))
                if hasattr(os, "symlink"):
                    with contextlib.suppress(OSError):
                        os.symlink(Path(outside) / "far.eml", Path(folder) / "link.eml")
                got = await room.mails_for("alice@shop.test", since)
                self.assertEqual([m.text.strip() for m in got], ["new"])
                self.assertEqual(await room.mails_for("bob@shop.test", 0), [])
                await room.close()
        asyncio.run(go())

    def test_a_catcher(self):
        box = {}

        def mailpit(method, path, _headers, _body):
            if path.startswith("/api/v1/messages"):
                return 200, {}, json.dumps({"messages": [{"ID": k, "To": [{"Address": to}]} for k, (to, _) in reversed(box.items())]})
            return 200, {}, box[path.split("/")[4]][1].decode()

        async def go(base):
            room = Mailroom(settings(catcher=base), [])
            self.assertEqual(await room.ready(), "")
            box["a1"] = ("alice@shop.test", mail(text="one"))
            box["e1"] = ("eve@shop.test", mail("eve@shop.test"))
            got = await room.wait_for("alice@shop.test", 0)
            self.assertEqual(got.text.strip(), "one")
            await room.close()
        with LoopbackApp(mailpit) as app:
            asyncio.run(go(app.base))
        self.assertEqual({m for m, _, _ in app.sent}, {"GET"})
        self.assertFalse([p for _, p, _ in app.sent if "/e1/" in p])       # nobody else's mail is read

    def test_a_catcher_elsewhere_is_not_asked(self):
        for address in ("http://mail.elsewhere.test:8025", "ftp://127.0.0.1/", "http://u:p@127.0.0.1/"):
            with mock.patch("httpx.AsyncClient") as client:
                self.assertNotEqual(asyncio.run(Mailroom(settings(catcher=address), ["shop.test"]).ready()), "")
            client.assert_not_called()

    def test_the_budget_of_a_run(self):
        async def go():
            with tempfile.TemporaryDirectory() as folder:
                room, waits = Mailroom(settings(folder=folder, max_mails=2, seconds_between_mails=5.0), []), []

                async def sleep(seconds):
                    waits.append(seconds)
                room._sleep = sleep
                await room.ready()
                await room.slot(), await room.slot()
                self.assertEqual(len(waits), 1)
                self.assertGreater(waits[0], 4.0)
                with self.assertRaises(MailsSpent):
                    await room.slot()
        asyncio.run(go())


class SwitchTests(unittest.TestCase):
    def test_shipped_no_port_is_opened(self):
        async def go():
            async with RunContext.create(allowed_hosts=["127.0.0.1"], config={}) as run:
                room = mailroom(run)
                with mock.patch("asyncio.start_server") as opened:
                    self.assertIn("mail_sink.enabled", await room.ready())
                opened.assert_not_called()
        asyncio.run(go())

    def test_the_receiver_closes_with_the_run(self):
        async def go():
            async with RunContext.create(allowed_hosts=["127.0.0.1"], config={
                    "mail_sink": {"enabled": True, "listen": "127.0.0.1:0", "addresses": WHO}}) as run:
                room = mailroom(run)
                self.assertEqual(await room.ready(), "")
                port = room.reader.port
            with self.assertRaises(OSError):
                await asyncio.open_connection("127.0.0.1", port)
        asyncio.run(go())

    def test_a_closer_that_fails_keeps_nothing_open(self):
        async def go():
            closed = []

            async def fails():
                raise RuntimeError("no")

            async def works():
                closed.append(True)
            run = RunContext.create(allowed_hosts=["127.0.0.1"], config={})
            client = run.default_client()
            run.closers += [works, fails]
            with self.assertLogs("harness", "WARNING"):
                await run.aclose()
            self.assertEqual((closed, client.is_closed), ([True], True))
        asyncio.run(go())

    def test_passive_only_forces_it_off(self):
        import yaml
        shipped = yaml.safe_load((Path(mail_sink.__file__).parent / "config.yaml").read_text(encoding="utf-8"))
        self.assertFalse(shipped["mail_sink"]["enabled"] or shipped["validators"]["reset_flow"]["enabled"])
        shipped["mail_sink"]["enabled"] = shipped["validators"]["reset_flow"]["enabled"] = True
        from harness import config_schema
        with contextlib.redirect_stderr(io.StringIO()):
            out = config_schema.resolve_operating_profile(shipped, "passive-only")
        self.assertIs(out["mail_sink"]["enabled"], False)
        self.assertIs(out["validators"]["reset_flow"]["enabled"], False)


if __name__ == "__main__":
    unittest.main()
