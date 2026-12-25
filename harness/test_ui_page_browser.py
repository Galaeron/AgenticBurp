"""The web page in a real browser against the real server (testing_fixtures/ui_page_server.py):
what the operator opened stays through refreshes, a stopped server is shown as a lost
connection, a restarted one gives the run's stored state, and a run whose model review did
not take place is never drawn as a good result. Skipped without Chromium."""
import contextlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

from harness.test_browser_context_close import _chromium_available

ROOT = Path(__file__).resolve().parents[1]
HOST, TOKEN = "captured.example", "synthetic-page-token"
REVIEWED = {"status": "complete", "exchanges": {"total": 4, "reviewed": 4, "partly_reviewed": 0, "failed": 0, "unreviewed": 0},
            "agents": {"run": 8, "failed": 0}, "probes": {"run": 0, "failed": 0}, "reason": "", "cause": ""}
FAILED = {**REVIEWED, "status": "failed", "reason": "4 of 4 exchange(s) got no model review", "cause": "model unreachable"}
PARTIAL = {**REVIEWED, "status": "incomplete", "reason": "1 of 4 exchange(s) got no model review", "cause": "timeout"}


class PageServer:
    """The fixture server as a process: start, kill and start again on one port."""

    def __init__(self, folder: Path, hosts=(HOST,)):
        self.folder, self.hosts = folder, list(hosts)
        with contextlib.closing(socket.socket()) as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.process = None

    def start(self):
        env = {**os.environ, "PYTHONPATH": str(ROOT)}
        with (self.folder / "server.log").open("ab") as log:
            self.process = subprocess.Popen(
                [sys.executable, "-m", "harness.testing_fixtures.ui_page_server", str(self.folder), str(self.port),
                 TOKEN, *self.hosts], cwd=ROOT, env=env, stdout=log, stderr=log)
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            with contextlib.suppress(OSError):
                with urllib.request.urlopen(self.base + "/health", timeout=2):
                    return
            if self.process.poll() is not None:
                break
            time.sleep(0.1)
        raise AssertionError("the fixture server did not start: " + (self.folder / "server.log").read_text(errors="replace")[-2000:])

    def kill(self):
        if self.process is not None:
            self.process.kill()
            self.process.wait(timeout=20)
            self.process = None

    def call(self, path, body=None):
        request = urllib.request.Request(self.base + path, headers={"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"},
                                         data=None if body is None else json.dumps(body).encode())
        with urllib.request.urlopen(request, timeout=20) as reply:
            return json.loads(reply.read())

    def run(self, ending: str) -> str:
        return self.call(f"/engagement/{HOST}/investigate",
                         {"base_url": f"https://{HOST}/{ending}", "active_discovery": False})["job_id"]

    def end(self, ending: str, review: dict | None):
        temporary = self.folder / (ending + ".tmp")
        temporary.write_text(json.dumps({"findings": [], "model_review": review}), encoding="utf-8")
        temporary.replace(self.folder / ending)


@unittest.skipUnless(_chromium_available(), "headless Chromium is not installed")
class PageTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp(prefix="ui_page_"))
        self.addCleanup(shutil.rmtree, self.folder, ignore_errors=True)
        self.server = PageServer(self.folder)
        self.addCleanup(self.server.kill)
        self.server.start()
        from playwright.sync_api import sync_playwright
        playwright = sync_playwright().start()
        self.addCleanup(playwright.stop)
        browser = playwright.chromium.launch()
        self.addCleanup(browser.close)
        self.page = browser.new_page(viewport={"width": 1200, "height": 700})
        self.errors = []
        self.page.on("pageerror", lambda e: self.errors.append(str(e)))
        self.page.goto(self.server.base + "/ui")
        self.page.evaluate("t => sessionStorage.setItem('harness_ui_token', t)", TOKEN)

    def open_run(self, job_id, tab=None):
        self.page.goto(self.server.base + "/ui")
        self.page.click(f"tr[data-key='{job_id}']")
        self.page.wait_for_selector("#run-body")
        if tab:
            self.page.click(f"#run-detail button.subtab >> text={tab}")

    def text(self, selector):
        return self.page.inner_text(selector)

    def wait_text(self, selector, wanted, timeout=15000):
        self.page.wait_for_function("([s, w]) => { const e = document.querySelector(s); return e && e.innerText.includes(w); }",
                                    arg=[selector, wanted], timeout=timeout)

    def refreshes(self, n=2):
        """Wait until the page has drawn `n` more answers of the run list."""
        for _ in range(n):
            with self.page.expect_response(lambda r: r.url.endswith("/ui/api/runs"), timeout=15000):
                pass
        self.page.wait_for_timeout(300)

    def test_what_the_operator_opened_stays_through_refreshes(self):
        page, job = self.page, self.server.run("never")
        self.open_run(job, "Findings")
        page.click("#run-body tr.click >> nth=1")
        page.wait_for_selector("#run-body pre")
        opened = self.text("#run-body pre")
        page.evaluate("() => { document.querySelector('#run-body pre').scrollTop = 120; window.scrollTo(0, 260); }")
        page.click("#run-body input[type=text]")
        page.keyboard.type("find")
        page.evaluate("() => { document.querySelector('#run-body input').setSelectionRange(1, 3); window.scrollTo(0, 260); }")
        top = page.evaluate("() => window.scrollY")
        self.refreshes()
        state = page.evaluate("""() => { const i = document.querySelector('#run-body input'), p = document.querySelector('#run-body pre');
            return { pre: p && p.innerText, preTop: p && p.scrollTop, y: window.scrollY, value: i.value,
                     focused: document.activeElement === i, selection: [i.selectionStart, i.selectionEnd] }; }""")
        self.assertEqual(state, {"pre": opened, "preTop": 120, "y": top, "value": "find", "focused": True, "selection": [1, 3]})
        # The event log grows on top of the opened event, which stays open.
        page.click("#run-detail button.subtab >> text=Events")
        page.click("#run-body tr.click >> text=step")
        event = self.text("#run-body pre")
        before = page.locator("#run-body tr.click").count()
        self.refreshes()
        self.assertEqual(self.text("#run-body pre"), event)
        # Control: the refreshes did bring news, so the page was really redrawn.
        self.assertGreater(page.locator("#run-body tr.click").count(), before)
        self.assertEqual(self.errors, [])

    def test_a_stopped_server_is_a_lost_connection_and_a_restart_shows_the_stored_state(self):
        page, job = self.page, self.server.run("never")
        self.open_run(job)
        self.wait_text(f"tr[data-key='{job}']", "running")
        self.assertTrue(page.locator("#conn-banner").is_hidden())   # control: no banner while it answers
        self.server.kill()
        self.wait_text("#conn-banner", "No connection to the harness")
        self.assertRegex(self.text("#conn-banner"), r"Last answer: \d+:\d\d")
        for shown in (self.text(f"tr[data-key='{job}']"), self.text("#run-detail")):
            self.assertRegex(shown, r"was running at \d+:\d\d")
        self.server.start()
        self.wait_text(f"tr[data-key='{job}']", "interrupted")
        self.assertTrue(page.locator("#conn-banner").is_hidden())
        self.wait_text("#run-body", "previous job process ended")
        self.assertIn("not possible", self.text("#run-body"))   # the run journal is off by default
        self.assertNotIn("was running", self.text("#run-detail"))
        self.assertEqual(self.errors, [])

    def test_only_a_reviewed_run_is_drawn_as_a_good_result(self):
        cases = {"good": (REVIEWED, "done", "ok", "complete: 4 exchange(s) reviewed"),
                 "bad": (FAILED, "error", "bad", "did not take place: 4 of 4 exchange(s) got no model review"),
                 "part": (PARTIAL, "incomplete", "warn", "incomplete: 1 of 4 exchange(s) got no model review"),
                 "unknown": (None, "done", "muted", "not recorded")}
        for name, (review, status, kind, line) in cases.items():
            with self.subTest(name):
                job = self.server.run(name)
                self.server.end(name, review)
                self.open_run(job)
                self.wait_text(f"tr[data-key='{job}'] td:nth-child(4)", status)
                badge = self.page.locator(f"tr[data-key='{job}'] td:nth-child(4) .badge").first
                self.assertEqual(badge.get_attribute("class").split(), ["badge", kind])
                self.wait_text("#run-body", line)
                self.assertEqual(self.page.locator("#run-detail .alert").count(), int(review in (FAILED, PARTIAL)))
        self.assertEqual(self.errors, [])


if __name__ == "__main__":
    unittest.main()
