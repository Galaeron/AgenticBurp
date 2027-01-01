"""Alerts: off sends nothing; on, only what is proven is told, without a secret, evidence or
the target's text; a webhook reaches the exact hosts over TLS and follows no redirect; and a
service that fails never holds a run up. Every service here is this test's own, on 127.0.0.1."""
from __future__ import annotations

import datetime
import json
import logging
import os
import re
import ssl
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from harness import alert_channels as ch
from harness import alerts, config_model, store
from harness.testing_fixtures.fake_store import module_temp_store, temp_store
from harness.testing_fixtures.report_site import HOST, HOSTILE, SECRET, ReportSite

setUpModule, tearDownModule = module_temp_store()    # a server app opens the cache too
HOOK = "https://hooks.slack.com/services/T000/B000/hook-secret-0042"
DISCORD_HOOK = "https://discord.com/api/webhooks/123/hook-secret-0042"


def certificate(folder: Path, *names: str) -> tuple[Path, Path]:
    """(certificate, key) files of a self-signed certificate for `names`."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key, now = ec.generate_private_key(ec.SECP256R1()), datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, names[0])])
    built = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
             .not_valid_after(now + datetime.timedelta(days=2))
             .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), False)
             .add_extension(x509.BasicConstraints(ca=True, path_length=None), True).sign(key, hashes.SHA256()))
    cert_file, key_file = folder / "cert.pem", folder / "key.pem"
    cert_file.write_bytes(built.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return cert_file, key_file


class Service:
    """An https service of the test: it answers `answers` in turn, then 200."""

    def __init__(self, test: unittest.TestCase, *names: str, answers=()):
        self.got, answers_left, got = [], list(answers), None
        got = self.got

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                got.append((self.headers["Host"], self.path, json.loads(body)))
                status, headers = answers_left.pop(0) if answers_left else (200, {})
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass
        folder = tempfile.TemporaryDirectory()
        test.addCleanup(folder.cleanup)
        cert, key = certificate(Path(folder.name), *names)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        test.addCleanup(self.server.server_close)
        test.addCleanup(self.server.shutdown)
        self.asked = []

        def here(host, port):
            self.asked.append((host, port))
            return self.server.server_address
        for name, value in (("_resolve", here), ("_tls", lambda: ssl.create_default_context(cafile=str(cert)))):
            patcher = mock.patch.object(ch, name, value)
            patcher.start()
            test.addCleanup(patcher.stop)


def settings(**alerts_section):
    return config_model.settings_from({"alerts": alerts_section})


class SetupTests(unittest.TestCase):
    def test_only_the_exact_hosts_over_https(self):
        for name, address in (("slack", HOOK), ("discord", DISCORD_HOOK), ("slack", HOOK.replace(".com/", ".com:443/"))):
            self.assertIn(ch.Webhook.parse(name, address).host, ch.WEBHOOKS[name][0])
        for name, address in (
                ("slack", HOOK.replace("https", "http")), ("slack", DISCORD_HOOK), ("discord", HOOK),
                ("slack", "https://hooks.slack.com.evil.example/services/x"), ("slack", "https://evil.example/services/x"),
                ("slack", "https://evil.example@hooks.slack.com/services/x"),
                ("slack", "https://hooks.slack.com@evil.example/services/x"),
                ("slack", "https://hooks.slack.com:8443/services/x"), ("slack", "https://hooks.slack.com/other"),
                ("slack", "https://hooks.slack.com/services/../x"), ("slack", HOOK + "?to=https://evil.example"),
                ("slack", "https://127.0.0.1/services/x"), ("slack", "https://[bad/services/x"), ("slack", "")):
            with self.subTest(address=address), self.assertRaises(ch.SetupError) as raised:
                ch.Webhook.parse(name, address)
            self.assertNotIn("evil", str(raised.exception))
            self.assertNotIn("hook-secret", str(raised.exception))

    def test_a_secret_is_named_and_never_written_down(self):
        with mock.patch.dict(os.environ, {"ALERT_HOOK": HOOK}):
            made = alerts.Alerts.of(settings(enabled=True, slack={"webhook_env": "ALERT_HOOK"}))
            self.assertEqual(made.problems, [])
            self.assertNotIn("hook-secret", repr(made._channels) + json.dumps(made.status()))
            from harness.model_key_env import without_model_keys
            self.assertNotIn("ALERT_HOOK", without_model_keys())
        with self.assertLogs("harness.alerts", "WARNING") as logs:
            wrong = alerts.Alerts.of(settings(enabled=True, slack={"webhook_env": HOOK}, discord={"webhook_env": "NOT_SET_X"}))
        self.assertEqual(len(wrong.problems), 2)
        self.assertNotIn("hook-secret", " ".join([*wrong.problems, *logs.output]))

    def test_a_file_can_hold_it(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "hook"
            path.write_text(HOOK + "\n", encoding="utf-8")
            self.assertEqual(ch.read_secret("x", "", str(path)), HOOK)
            for env, file in (("", ""), ("A", str(path)), ("", folder), ("", str(path) + "-none")):
                with self.assertRaises(ch.SetupError):
                    ch.read_secret("x", env, file)

    def test_it_ships_off_and_then_does_nothing(self):
        shipped = alerts.Alerts.of(config_model.settings_from({}))
        self.assertFalse(shipped.enabled)
        shipped.run_started("job", "https://h.test/")
        shipped.run_ended("job", "done")
        self.assertIsNone(shipped._thread)
        self.assertEqual((shipped.status()["channels"], shipped._queue.qsize()), ([], 0))


class WebhookTests(unittest.TestCase):
    def test_a_message_arrives_with_every_markup_off(self):
        service = Service(self, "hooks.slack.com", "discord.com")
        ch.Webhook.parse("slack", HOOK).send("<!channel>", "a & b")
        ch.Webhook.parse("discord", DISCORD_HOOK).send("@everyone", "x")
        (_, path, slack), (_, _, discord) = service.got
        self.assertEqual((path, service.asked[0]), ("/services/T000/B000/hook-secret-0042", ("hooks.slack.com", 443)))
        self.assertEqual((slack["text"], slack["mrkdwn"], slack["link_names"]), ("&lt;!channel&gt;\na &amp; b", False, False))
        self.assertEqual(discord["allowed_mentions"], {"parse": []})

    def test_a_redirect_is_a_failure_and_is_not_followed(self):
        service = Service(self, "hooks.slack.com", answers=[(302, {"Location": "https://hooks.slack.com/services/other"})])
        with self.assertRaisesRegex(ch.NotSent, "not followed") as raised:
            ch.Webhook.parse("slack", HOOK).send("a", "b")
        self.assertEqual((len(service.got), raised.exception.again), (1, False))

    def test_a_certificate_for_another_name_gets_nothing(self):
        service = Service(self, "other.example")
        with self.assertRaisesRegex(ch.NotSent, "certificate"):
            ch.Webhook.parse("slack", HOOK).send("a", "b")
        self.assertEqual(service.got, [])

    def test_no_proxy_of_the_environment_is_used(self):
        service = Service(self, "hooks.slack.com")
        with mock.patch.dict(os.environ, {"HTTPS_PROXY": "http://127.0.0.1:9", "https_proxy": "http://127.0.0.1:9"}):
            ch.Webhook.parse("slack", HOOK).send("a", "b")
        self.assertEqual(len(service.got), 1)


class MailTests(unittest.TestCase):
    """A small SMTP server with STARTTLS, or without."""

    def serve(self, *, tls: bool):
        import socketserver
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        cert, key = certificate(Path(folder.name), "localhost")
        self.seen, seen = [], []
        self.seen = seen

        class Handler(socketserver.StreamRequestHandler):
            timeout = 10

            def say(self, text):
                self.wfile.write(text.encode() + b"\r\n")

            def handle(self):
                self.say("220 test")
                secure = False
                while line := self.rfile.readline().decode().strip():
                    seen.append(("tls " if secure else "clear ") + line)
                    word = line.split()[0].upper()
                    if word == "EHLO":
                        self.say("250-test")
                        self.say("250 STARTTLS" if tls and not secure else "250 AUTH PLAIN")
                    elif word == "STARTTLS":
                        self.say("220 go")
                        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                        context.load_cert_chain(cert, key)
                        sock = context.wrap_socket(self.connection, server_side=True)
                        self.rfile, self.wfile, secure = sock.makefile("rb"), sock.makefile("wb", 0), True
                    elif word == "DATA":
                        self.say("354 go")
                        data = []
                        while (part := self.rfile.readline()) != b".\r\n":
                            data.append(part.decode())
                        seen.append("mail " + "".join(data))
                        self.say("250 ok")
                    elif word == "QUIT":
                        self.say("221 bye")
                        return
                    else:
                        self.say("235 ok" if word == "AUTH" else "250 ok")
        server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        patcher = mock.patch.object(ch, "_tls", lambda: ssl.create_default_context(cafile=str(cert)))
        patcher.start()
        self.addCleanup(patcher.stop)
        return ch.Mail("localhost", server.server_address[1], True, "harness@example.test", ("me@example.test",),
                       "user", "mail-secret-0042")

    def test_a_mail_goes_out_only_inside_tls(self):
        self.serve(tls=True).send("Run x finished", "body text")
        clear = [line for line in self.seen if line.startswith("clear ")]
        self.assertEqual([line.split()[1].upper() for line in clear], ["EHLO", "STARTTLS"])
        [mail] = [line for line in self.seen if line.startswith("mail ")]
        self.assertIn("Subject: Run x finished", mail)
        self.assertIn("body text", mail)

    def test_without_tls_nothing_is_sent(self):
        with self.assertRaisesRegex(ch.NotSent, "no TLS"):
            self.serve(tls=False).send("a", "b")
        self.assertFalse([line for line in self.seen if re.search("AUTH|MAIL|DATA", line)])

    def test_a_line_break_makes_no_header_and_an_address_is_one_address(self):
        mail = ch.Mail("localhost", 1, True, "a@example.test", ("b@example.test",))
        with self.assertRaises(ValueError):
            mail.message("a\r\nBcc: all@evil.example", "b")
        for wrong in ("a@b.test\nBcc: x@y.test", "a@b.test, c@d.test", "x"):
            with self.assertRaises(ch.SetupError):
                ch.Mail("localhost", 25, True, "a@example.test", (wrong,))
        with self.assertRaises(ch.SetupError):
            alerts._starttls("none")


class Channel:
    """A channel that keeps what it is given, or fails as told."""
    name = "slack"

    def __init__(self, *failures):
        self.failures, self.got = list(failures), []

    def send(self, subject, text):
        if self.failures:
            raise self.failures.pop(0)
        self.got.append(f"{subject}\n{text}")


class TellingTests(unittest.TestCase):
    def setUp(self):
        temp_store(self)
        self.site, self.channel, self.waits = ReportSite(), Channel(), []

    def make(self, channel=None, **section):
        cfg = settings(**{"enabled": True, "on_new_issue": "high", **section}).alerts
        return alerts.Alerts(cfg, port=8765, channels=[channel or self.channel], sleep=self.waits.append)

    def ended(self, made, status="done"):
        made.run_ended("job1", status, self.site.url("/"))
        self.assertTrue(made.wait())

    def test_the_end_of_a_run_tells_the_proven_issues_only(self):
        self.site.finding("ssrf", "/old", proven=True)
        made = self.make()
        made.run_started("job1", self.site.url("/"))
        made.wait()
        self.site.finding("sqli", "/a", proven=True, text=HOSTILE, parameter=HOSTILE)
        self.site.finding("csrf", "/m", proven=True, severity="medium")
        self.site.finding("xxe", "/b", severity="critical", text="CONFIRMED")
        self.site.finding("idor", "/c", tool=True, severity="critical")
        self.ended(made)
        [text] = self.channel.got
        self.assertEqual(text, "\n".join([
            "Run job1 finished", "Open proven issues on the target: 3 (2 high, 1 medium).",
            "New proven issues (high or higher): 1", f"- high: sqli, issue {self.site.issue_id('sqli')}",
            "Details, on the harness's own machine: http://127.0.0.1:8765/ui"]))
        for word in (HOST, SECRET, "evil", "/a", "CONFIRMED", "xxe", "idor", "critical"):
            self.assertNotIn(word, text)

    def test_the_host_is_named_only_with_the_switch(self):
        self.ended(self.make(name_host=True))
        self.assertIn(f"Host: {HOST}", self.channel.got[0])

    def test_each_event_has_its_switch(self):
        for section, status, told in (({}, "error", 1), ({"on_run_stopped": False}, "error", 0),
                                      ({"on_run_finished": False}, "done", 0), ({}, "cancelled", 1)):
            with self.subTest(section=section, status=status):
                channel = Channel()
                self.ended(self.make(channel, **section), status)
                self.assertEqual(len(channel.got), told)
                if told:
                    self.assertNotIn("finished", channel.got[0])

    def test_a_new_issue_is_told_once_while_the_run_goes(self):
        with mock.patch.object(alerts, "LOOK_EVERY", 0.05):
            made = self.make()
            made.run_started("job1", self.site.url("/"))
            made.wait()
            self.site.finding("sqli", "/a", proven=True)
            self.site.finding("xxe", "/b", severity="critical")
            end = time.monotonic() + 10
            while not self.channel.got and time.monotonic() < end:
                time.sleep(0.02)
            time.sleep(0.3)
            self.assertEqual(len(self.channel.got), 1)
            self.assertIn("Run job1: new proven issue", self.channel.got[0])
            self.ended(made)
        self.assertNotIn("New proven", self.channel.got[1])

    def test_a_failure_is_tried_a_few_times_and_shown(self):
        channel = Channel(*[ch.NotSent("the server answered 500", again=True)] * 9)
        made = self.make(channel)
        self.ended(made)
        self.assertEqual((len(channel.failures), self.waits), (6, [2.0, 10.0]))
        [shown] = made.status()["channels"]
        self.assertEqual((shown["sent"], shown["failed"], shown["last_error"]), (0, 1, "the server answered 500"))
        once = Channel(*[ch.NotSent("the server answered 404")] * 9)
        self.ended(self.make(once))
        self.assertEqual(len(once.failures), 8)

    def test_a_long_wait_asked_for_is_cut(self):
        self.ended(self.make(Channel(ch.NotSent("429", again=True, after=9999))))
        self.assertEqual(self.waits, [alerts.LONGEST_WAIT])

    def test_the_hourly_limit_holds_back_and_says_so(self):
        now = [1000.0]
        made = self.make(max_per_hour=2)
        made._clock = lambda: now[0]
        for _ in range(5):
            self.ended(made)
        self.assertEqual((len(self.channel.got), made.status()["held_back"]), (2, 3))
        now[0] += 3601
        self.ended(made)
        self.assertIn("3 earlier alert(s) were held back", self.channel.got[-1])

    def test_a_service_that_hangs_holds_nothing_up(self):
        release = threading.Event()
        slow = SimpleNamespace(name="slack", send=lambda subject, text: release.wait(20))
        made, before = self.make(slow), time.monotonic()
        self.addCleanup(lambda: (release.set(), made.wait(60)))     # while the temporary store is still there
        for _ in range(500):
            made.run_ended("job1", "done", self.site.url("/"))
        self.assertLess(time.monotonic() - before, 2.0)
        self.assertGreater(made.status()["lost"], 0)

    def test_an_unexpected_error_shows_its_kind_and_not_its_text(self):
        made = self.make(Channel(RuntimeError(HOOK)))
        with self.assertLogs("harness.alerts", logging.WARNING) as logs:
            self.ended(made)
        self.assertNotIn("hook-secret", json.dumps(made.status()) + " ".join(logs.output))
        self.assertEqual(made.status()["channels"][0]["last_error"], "failed (RuntimeError)")


class ServerTests(unittest.TestCase):
    """The server tells of a run's start and end, and the page shows the state."""

    def test_the_end_of_a_job_reaches_the_alerts_and_cannot_fail_it(self):
        temp_store(self)
        from harness.server_routes_investigate import _InvestigateJob
        for told in (mock.Mock(), mock.Mock(side_effect=RuntimeError("x"))):
            srv = mock.Mock(alerts=SimpleNamespace(run_ended=told))
            job = _InvestigateJob(srv, mock.Mock(base_url="https://h.test/"), {"job_id": "j1"}, mock.Mock(), mock.Mock(),
                                  [], None, None, mock.Mock())
            record = {"job_id": "j1", "status": "done", "result": None, "error": None}
            self.assertIs(job._store_terminal(record), record)
            told.assert_called_once_with("j1", "done", "https://h.test/")
            srv._save_job_status.assert_called_once()

    def test_the_overview_shows_the_state(self):
        temp_store(self)
        from harness.testing_fixtures.server_app import auth_client, make_app
        shown = auth_client(make_app()).get("/ui/api/overview").json()["alerts"]
        self.assertEqual((shown["enabled"], shown["channels"]), (False, []))


if __name__ == "__main__":
    unittest.main()
