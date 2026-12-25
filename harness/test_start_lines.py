"""The lines `python -m harness.server` prints at start (harness.start_lines).

Driven through server.main() with uvicorn replaced, against a loopback model server that is
working, slow, silent or absent. The model line comes from a thread, so each test waits for it.
"""
import contextlib
import io
import json
import os
import tempfile
import textwrap
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from harness import server, start_lines
from harness.config_model import shipped_config
from harness.testing_fixtures.fake_store import module_temp_store

setUpModule, tearDownModule = module_temp_store()

PATIENCE = 60.0
MODELS = sorted({shipped_config()["coordinator"]["model"], "qwen3:8b"})


class _ModelServer:
    """GET /api/tags on 127.0.0.1, answered once `release` is set."""

    def __init__(self, test: unittest.TestCase, models, *, held: bool = False):
        self.release = threading.Event()
        if not held:
            self.release.set()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                outer.release.wait(PATIENCE)
                body = json.dumps({"models": [{"name": m} for m in models]}).encode()
                with contextlib.suppress(OSError):   # the client may have given up
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.http.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.http.server_address[1]}"
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        test.addCleanup(self.http.server_close)
        test.addCleanup(self.http.shutdown)
        test.addCleanup(self.release.set)


class StartLinesTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.lockfile = self.folder / "token.lock"

    def start(self, model_url: str, extra: str = "", *, environment=None, published=True, while_serving=None):
        """main()'s output lines, with the token it runs with."""
        local = self.folder / "config.local.yaml"
        local.write_text(f"ollama:\n  base_url: \"{model_url}\"\n" + textwrap.dedent(extra), encoding="utf-8")
        printed = io.StringIO()
        seen = {}

        def serve(app, **kwargs):
            seen["token"] = app.state.harness_server._mutation_token()
            if while_serving:
                while_serving(printed.getvalue())

        with patch.object(server, "LOCAL_CONFIG_PATH", local), \
                patch.object(server, "TOKEN_LOCKFILE_PATH", self.lockfile), \
                patch.object(server, "_write_token_lockfile", lambda token: published), \
                patch.dict("os.environ", environment or {}), \
                patch("uvicorn.run", side_effect=serve), contextlib.redirect_stdout(printed):
            if not environment:
                os.environ.pop("HARNESS_BEARER_TOKEN", None)
            self.assertEqual(server.main(), 0)
            for thread in threading.enumerate():
                if thread.name == "harness-start-model-line":
                    thread.join(PATIENCE)
        lines = printed.getvalue().splitlines()
        self.assertEqual([line.split(":")[0] for line in lines],
                         ["Page", "Token", "Active checks", "Scope", "Manual", "Model"])
        self.assertNotIn(seen["token"], printed.getvalue())
        return dict(line.split(": ", 1) for line in lines)

    def test_a_working_model_server(self):
        said = self.start(_ModelServer(self, MODELS).url)
        self.assertRegex(said["Model"], r"^http://127\.0\.0\.1:\d+ answers$")
        self.assertEqual(said["Page"], "http://127.0.0.1:8787/ui")
        self.assertIn(str(self.lockfile), said["Token"])
        self.assertTrue(Path(said["Manual"]).is_file())

    def test_a_model_that_was_not_pulled_is_named_with_the_command(self):
        said = self.start(_ModelServer(self, ["other:1b"]).url)
        self.assertIn("does not have", said["Model"])
        self.assertIn("run `ollama pull ", said["Model"])

    def test_a_dead_model_server(self):
        gone = ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
        port = gone.server_address[1]
        gone.server_close()
        said = self.start(f"http://127.0.0.1:{port}")
        self.assertIn(f"no answer from http://127.0.0.1:{port}; start it (`ollama serve`)", said["Model"])

    def test_a_slow_model_server_does_not_delay_the_start(self):
        slow = _ModelServer(self, MODELS, held=True)

        def while_serving(printed: str) -> None:   # the server is up, the model has not answered
            self.assertIn("Manual: ", printed)
            self.assertNotIn("Model: ", printed)
            slow.release.set()
        with patch.object(start_lines, "MODEL_WAIT_SECONDS", PATIENCE):
            said = self.start(slow.url, while_serving=while_serving)
        self.assertTrue(said["Model"].endswith(" answers"), said["Model"])

    def test_a_model_server_that_never_answers_is_given_up_on(self):
        with patch.object(start_lines, "MODEL_WAIT_SECONDS", 0.5):
            said = self.start(_ModelServer(self, MODELS, held=True).url)
        self.assertIn("no answer from", said["Model"])

    def test_scope_and_active_checks(self):
        url = _ModelServer(self, MODELS).url
        said = self.start(url)
        self.assertIn("no host; active checks send nothing until server.allowed_hosts", said["Scope"])
        self.assertTrue(said["Active checks"].startswith("off (validators.active_enabled"))
        said = self.start(url, """
            server:
              port: 8799
              allowed_hosts: [a.test, b.test, c.test, d.test, e.test, f.test, g.test]
            validators:
              active_enabled: true
            """)
        self.assertEqual(said["Scope"], "a.test, b.test, c.test, d.test, e.test and 2 more")
        self.assertEqual((said["Active checks"], said["Page"]), ("on", "http://127.0.0.1:8799/ui"))

    def test_a_token_the_operator_set_is_named_by_its_place(self):
        url = _ModelServer(self, MODELS).url
        said = self.start(url, environment={"HARNESS_BEARER_TOKEN": "from-the-environment"})
        self.assertIn("environment variable HARNESS_BEARER_TOKEN", said["Token"])
        said = self.start(url, "server:\n  auth_token: \"from-the-config\"\n",
                          environment={"HARNESS_BEARER_TOKEN": "from-the-environment"})
        self.assertIn("server.auth_token", said["Token"])

    def test_a_token_file_that_could_not_be_written_is_not_named(self):
        said = self.start(_ModelServer(self, MODELS).url, published=False)
        self.assertNotIn(str(self.lockfile), said["Token"])
        self.assertIn("could not be written", said["Token"])

    def test_the_address_of_a_server_on_every_interface_can_be_opened(self):
        self.assertEqual(start_lines._page("0.0.0.0", 1), "http://127.0.0.1:1/ui")
        self.assertEqual(start_lines._page("::1", 1), "http://[::1]:1/ui")

    def test_a_key_in_the_model_address_is_not_printed(self):
        said = self.start(_ModelServer(self, MODELS).url.replace("//", "//user:hidden@"))
        self.assertNotIn("hidden", said["Model"])


if __name__ == "__main__":
    unittest.main()
