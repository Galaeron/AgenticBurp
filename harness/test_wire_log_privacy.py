"""What the HTTP and WebSocket clients log about a message is without its secrets, whoever listens.

The clients log on loggers of their own (`httpcore.http11`, `websockets.client`), and a handler may be
added at any time, on any of them. The levels stay as they are.
"""
import asyncio
import io
import logging
import subprocess
import sys
import unittest
from contextlib import redirect_stderr

import httpx

from harness import security
from harness.testing_fixtures.loopback_app import LoopbackApp

SECRETS = ("c00kie-5b1f0c9d72", "c0de-9d27ae11c4", "t0ken-3be1907c55", "b3arer-77a1c04be2")
HEADERS = [(b"Set-Cookie", b"sid=c00kie-5b1f0c9d72; Path=/"), (b"Location", b"https://a.test/cb?code=c0de-9d27ae11c4&scope=mail"),
           (b"X-Auth-Token", b"t0ken-3be1907c55"), (b"Content-Type", b"text/plain")]


class WireLogTests(unittest.TestCase):
    def listen(self, name):
        """The text a handler gets that is added now, on the logger `name`."""
        text, logger = io.StringIO(), logging.getLogger(name)
        handler, level = logging.StreamHandler(text), logger.level
        logger.addHandler(handler)
        logger.setLevel(logging.DEBUG)
        self.addCleanup(logger.setLevel, level)
        self.addCleanup(logger.removeHandler, handler)
        return text

    def assertWithheld(self, text, *shown):
        self.assertEqual([s for s in SECRETS if s in text], [], text)
        for part in shown:
            self.assertIn(part, text)

    def test_a_child_logger_and_a_handler_added_later(self):
        for name in ("httpcore", "httpcore.http11", "httpcore.http2", "httpx", "websockets.client", "websockets"):
            for listening in (name, name.split(".")[0], ""):
                with self.subTest(name, listening=listening):
                    text = self.listen(listening)
                    logging.getLogger(name).setLevel(logging.DEBUG)
                    self.addCleanup(logging.getLogger(name).setLevel, logging.NOTSET)
                    logging.getLogger(name).debug("receive_response_headers.complete return_value=%r", (b"HTTP/1.1", 302, HEADERS))
                    self.assertWithheld(text.getvalue(), "Set-Cookie", "https://a.test/cb", "scope=mail", "text/plain")

    def test_the_lines_of_a_websocket_client(self):
        text = self.listen("websockets.client")
        for line in ("Authorization: Bearer b3arer-77a1c04be2", "Cookie: sid=c00kie-5b1f0c9d72", "Host: a.test"):
            logging.getLogger("websockets.client").debug("> %s", line)
        self.assertWithheld(text.getvalue(), "> Host: a.test", "> Cookie: ")

    def test_a_real_request(self):
        app = LoopbackApp(lambda *a: (302, {"Set-Cookie": "sid=c00kie-5b1f0c9d72", "Location": "/cb?code=c0de-9d27ae11c4"}, ""))
        with app:
            text = self.listen("")
            for name in ("httpcore.http11", "httpx"):
                logging.getLogger(name).setLevel(logging.DEBUG)
                self.addCleanup(logging.getLogger(name).setLevel, logging.NOTSET)
            async def go():
                async with httpx.AsyncClient() as client:
                    await client.get(app.base + "/x?token=t0ken-3be1907c55", headers={"Authorization": "Bearer b3arer-77a1c04be2"})
            asyncio.run(go())
        self.assertWithheld(text.getvalue(), "receive_response_headers.complete", "/cb?code=", "HTTP Request: GET")

    def test_other_loggers_and_the_levels_are_as_they_were(self):
        text = self.listen("harness.some_module")
        logging.getLogger("harness.some_module").info("%s of %s", 1, 2)
        logging.getLogger("httpcorex").debug("nothing")
        self.assertEqual(text.getvalue(), "1 of 2\n")
        code = ("import logging; before = {n: logging.getLogger(n).level for n in ('', 'httpx', 'httpcore', 'websockets')}; "
                "import harness.security; harness.security.install_privacy_log_filters(); "
                "assert before == {n: logging.getLogger(n).level for n in before}")
        self.assertEqual(subprocess.run([sys.executable, "-c", code], timeout=60).returncode, 0)

    def test_installed_twice_it_is_there_once(self):
        before = logging.getLogRecordFactory()
        security.install_privacy_log_filters()
        self.assertIs(logging.getLogRecordFactory(), before)

    def test_a_message_that_does_not_format_is_still_reported_by_logging(self):
        self.listen("httpcore.http11")
        with redirect_stderr(io.StringIO()):
            logging.getLogger("httpcore.http11").debug(*("%s and %s", "one"))      # must not raise

    def test_the_filter_keeps_a_message_that_does_not_format_without_its_arguments(self):
        record = logging.LogRecord("harness.any", logging.INFO, __file__, 1, "%s and %s", ("only-one-value",), None)
        self.assertTrue(security.PrivacyLogFilter().filter(record))
        self.assertIn("%s and %s [arguments withheld", record.getMessage())
        self.assertNotIn("only-one-value", record.getMessage())


if __name__ == "__main__":
    unittest.main()
