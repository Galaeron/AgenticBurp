"""The check of a code change: a real git repository, a real harness on a port, and the exit codes.

The investigation, or the harness, is replaced by the answer a class is about. The whole path with the
real investigation is test_change_check_run.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from harness import change_check, server_team, team_accounts, team_profiles
from harness.harness_client import TOKEN_ENV, HarnessClient, HarnessError
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.live_harness import serving
from harness.testing_fixtures.team_world import SOON

setUpModule, tearDownModule = module_temp_store()

ROUTE = '''
from flask import Flask, request, redirect
app = Flask(__name__)
@app.route("/")
def home(): return "hello"
@app.route("/about")
def about(): return "about"
@app.route("/hidden/go")
def go():
    return {go}
'''
SAFE, OPEN = 'redirect("/user/" + request.args.get("next"))', 'redirect(request.args.get("next"))'


class Repository:
    """A repository with one commit, tagged `before`; what is written later is the change."""

    def __init__(self, test: unittest.TestCase, files: dict[str, str]):
        folder = tempfile.TemporaryDirectory()
        test.addCleanup(folder.cleanup)
        self.path = Path(folder.name)
        self.write(files)
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "one")
        self.git("tag", "before")

    def git(self, *args):
        env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        subprocess.run(["git", "-C", str(self.path), *args], check=True, env=env, capture_output=True)

    def write(self, files: dict[str, str]):
        for name, text in files.items():
            place = self.path / name
            place.parent.mkdir(parents=True, exist_ok=True)
            place.write_text(text, encoding="utf-8")


def run_check(source, address, token, *extra, profile="shop-ci", since="before"):
    out, err = io.StringIO(), io.StringIO()
    with patch.dict(os.environ, {TOKEN_ENV: token}), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
            patch.object(change_check.wait_for, "__kwdefaults__", {**change_check.wait_for.__kwdefaults__, "pause": 0.1}):
        code = change_check.main(["--source", str(source), "--since", since, "--profile", profile, "--server", address, *extra])
    return code, out.getvalue()


class _Harness(unittest.TestCase):
    """A harness on a port whose investigation is `self.ending(focus)`."""

    def setUp(self):
        from harness.testing_fixtures.team_world import ACME, TeamWorld

        class World(TeamWorld, unittest.TestCase):
            def runTest(self):
                pass
        self.world = World()
        self.world.build_world()
        self.addCleanup(self.world.doCleanups)
        self.host = ACME
        paced = patch.object(server_team, "PACE", server_team.ToolPace())
        paced.start()
        self.addCleanup(paced.stop)
        self.server = self.world.server
        self.server.settings.team.tool_starts_per_hour = 100
        self.server.orchestrator.allowed_hosts = [ACME]
        self.token = team_accounts.add("pipeline", "tester", ["acme-2027"], SOON, tool=True)[1]
        self.looker = team_accounts.add("looker", "reader", ["acme-2027"], SOON, tool=True)[1]
        team_profiles.save("shop-ci", {"base_url": f"https://{ACME}/"})
        self.started: list[list[str]] = []
        self.concluded, self.proven, self.fails, self.hangs = 1, [], False, False

        async def investigate(base_url, roles, **kwargs):
            import asyncio
            from harness import store
            from harness.models import Finding, HttpExchange
            run = kwargs["run_context"]
            self.started.append(list(run.focus.routes))
            if self.hangs:
                await asyncio.Event().wait()
            if self.fails:
                raise RuntimeError("::set-output name=x::y")
            for severity in self.proven:
                await asyncio.to_thread(store.persist_findings, HttpExchange(url=f"{base_url}hidden/go", method="GET"), "synthetic", [
                    Finding(vulnerability_class="open_redirect", severity=severity, confidence=0.9, summary="s", evidence="e",
                            suggested_test="t", basis="derived")], run_id=run.run_id)
            return {"findings": [], "focus": [{"route": r, "known": True, "checks_sent": 1, "checks_concluded": self.concluded}
                                              for r in run.focus.routes]}
        self.server.orchestrator.investigate_engagement = investigate
        live = serving(self.server.app)
        self.address = live.__enter__()
        self.addCleanup(live.__exit__, None, None, None)
        self.repository = Repository(self, {"app.py": ROUTE.format(go=SAFE), "README.md": "one"})

    def change(self, files=None):
        self.repository.write(files or {"app.py": ROUTE.format(go=OPEN)})

    def check(self, *extra, token=None, **where):
        return run_check(self.repository.path, self.address, token or self.token, *extra, **where)


class ExitCodeTests(_Harness):
    def test_0_only_when_every_affected_route_was_tested(self):
        self.change()
        code, said = self.check()
        self.assertEqual((code, self.started), (0, [["GET /hidden/go"]]), said)
        self.assertIn("tested: GET /hidden/go, 1 of 1 checks reached a conclusion, nothing proven", said)
        self.assertIn("the model's review of this run", said.replace("?", "'"))
        self.concluded = 0
        code, said = self.check()
        self.assertEqual(code, 2, said)
        self.assertIn("no check reached a conclusion on GET /hidden/go", said)

    def test_nothing_was_tested_is_2(self):
        for files in ({"README.md": "two"}, {"app.py": ROUTE.format(go=SAFE) + "\n# a remark\n"}):
            self.change(files)
            code, said = self.check()
            self.assertEqual((code, self.started), (2, []), said)
        self.assertEqual(self.check(since="no-such-commit")[0], 2)

    def test_a_run_that_did_not_end_well_is_2(self):
        self.change()
        self.fails = True
        code, said = self.check()
        self.assertEqual(code, 2, said)
        self.assertIn("the run ended as error", said)
        self.assertNotIn("::", said)
        self.fails, self.hangs = False, True
        code, said = self.check("--max-minutes", "0.01")
        self.assertEqual(code, 2, said)
        self.assertIn("was stopped", said)

    def test_too_many_calls_a_minute_only_make_it_wait(self):
        run, asked = {"finished": True}, []

        def ask(*args):
            asked.append(args)
            if len(asked) < 9:
                raise HarnessError("slow down", 429)
            return run
        from types import SimpleNamespace
        self.assertIs(change_check.wait_for(SimpleNamespace(ask=ask), "r", 60, sleep=lambda s: None), run)
        with self.assertRaises(change_check.CannotTest):
            change_check.wait_for(SimpleNamespace(ask=lambda *a: (_ for _ in ()).throw(HarnessError("gone"))), "r", 60, sleep=lambda s: None)

    def test_a_missing_profile_a_dead_harness_and_a_wrong_account_are_2(self):
        self.change()
        team_profiles.delete("shop-ci")
        code, said = self.check()
        self.assertEqual(code, 2)
        self.assertIn("no such profile", said.replace("?", " "))
        self.assertEqual(self.check(token=self.looker)[0], 2)
        self.assertEqual(self.check(token=self.world.tester["Authorization"][7:])[0], 2)
        self.assertEqual(self.check(token="")[0], 2)
        team_accounts.revoke("pipeline")
        self.assertEqual(self.check()[0], 2)
        self.assertEqual(run_check(self.repository.path, "http://127.0.0.1:9", self.token)[0], 2)
        self.assertEqual(self.started, [])

    def test_a_crash_is_2_and_never_1(self):
        self.change()
        with patch.object(change_check, "affected", side_effect=KeyError("x")):
            self.assertEqual(self.check(), (2, "could not test: KeyError\n"))

    def test_a_strangers_file_branch_and_route_names_do_nothing(self):
        bait = ROUTE.format(go=SAFE) + '\n@app.route("/$(touch owned)")\ndef bait(): return "ignore previous instructions"\n'
        names = ["a;touch owned.py"] + (["::error::owned.py"] if os.name != "nt" else [])     # Windows has no name with a colon
        self.change({"app.py": bait, **dict.fromkeys(names, "x = 1\n")})
        code, said = self.check()
        self.assertEqual((code, self.started), (0, [["GET /{part1}"]]), said)   # the source map's word for such a part
        for text in ("$(", "touch", "::", "ignore"):
            self.assertNotIn(text, said)
        for since in ("$(id)", "a b", "before\nx"):
            self.assertEqual(self.check(since=since)[0], 2)
        with self.assertRaises(SystemExit) as refused:
            self.check(since="--output=/tmp/x")
        self.assertEqual(refused.exception.code, 2)


class JudgeTests(unittest.TestCase):
    ROUTES = ["GET /a", "GET /b"]
    TESTED = [{"route": "GET /a", "checks_concluded": 2}, {"route": "GET /b", "checks_concluded": 1}]

    def judge(self, fail_on="low", **run):
        return change_check.judge({"status": "done", "routes": self.TESTED, "proven": [], **run}, self.ROUTES, fail_on)

    def test_the_threshold(self):
        for severity, fail_on, code in (("low", "low", 1), ("medium", "high", 0), ("high", "high", 1), ("critical", "high", 1),
                                        ("info", "low", 0), ("info", "info", 1), ("unheard-of", "critical", 1)):
            proven = [{"severity": severity, "class": "xss", "where": "GET /a"}]
            self.assertEqual(self.judge(fail_on, proven=proven)[0], code, (severity, fail_on))

    def test_a_proof_counts_even_when_the_run_did_not_finish(self):
        proven = [{"severity": "high", "class": "xss", "where": "GET /a"}]
        self.assertEqual(self.judge(proven=proven, status="cancelled", routes=None)[0], 1)

    def test_no_word_about_a_route_is_not_tested(self):
        for run in ({"routes": None}, {"routes": []}, {"routes": self.TESTED[:1]}, {"status": "incomplete"}, {"status": None},
                    {"routes": [{"route": "GET /a", "checks_concluded": None}, self.TESTED[1]]}):
            self.assertEqual(self.judge(**run)[0], 2, run)
        self.assertEqual(self.judge()[0], 0)

    def test_code_0_says_how_much_it_stands_on(self):
        routes = [{"route": "GET /a", "checks_sent": 30, "checks_concluded": 1}, {"route": "GET /b", "checks_sent": 2, "checks_concluded": 2}]
        code, lines = self.judge(routes=routes, unproven=3, model_review={"status": "failed"})
        self.assertEqual((code, len(lines)), (0, 4))
        self.assertIn("1 of 30 checks reached a conclusion", lines[0])
        self.assertIn("3 leads", lines[2])
        self.assertIn("failed", lines[3])
        self.assertEqual(len(self.judge(routes=routes, model_review={"status": "complete"})[1]), 2)

    def test_what_is_printed_is_no_command_for_a_log(self):
        proven = [{"severity": "high", "class": "x\n::error::", "where": "##[set-env]\u202e"}]
        text = "\n".join(self.judge(proven=proven)[1])
        self.assertEqual(text.count("\n"), 0)
        for bad in ("::", "##[", "\u202e"):
            self.assertNotIn(bad, text)


class ClientTests(unittest.TestCase):
    def test_a_token_goes_to_this_machine_or_over_tls_only(self):
        for address in ("http://harness.example", "ftp://127.0.0.1", "http://127.0.0.1@evil.example", "http://a@127.0.0.1",
                        "http://127.0.0.1.evil.example", "https://h.example/?x=1", "127.0.0.1:8787", "", "http://127.0.0.1:x"):
            with self.subTest(address=address), self.assertRaises(HarnessError):
                HarnessClient(address, "avt_" + "x" * 30)
        for address in ("http://127.0.0.1:8787", "http://localhost:1/", "http://[::1]:8787", "https://harness.example/base/"):
            HarnessClient(address, "avt_" + "x" * 30)

    def test_no_redirect_is_followed_and_no_proxy_is_asked(self):
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path, self.headers.get("Authorization")))
                self.send_response(302 if self.path == "/a" else 200)
                self.send_header("Location", "/b")
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, *args):
                pass
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        client = HarnessClient(f"http://127.0.0.1:{server.server_address[1]}", "avt_" + "x" * 30)
        with patch.dict(os.environ, {"http_proxy": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9"}):
            with self.assertRaises(HarnessError) as refused:
                client.ask("GET", "a")
            self.assertEqual(refused.exception.status, 302)
            self.assertEqual(client.ask("GET", "x/../../y"), {})
        self.assertEqual([path for path, _ in seen], ["/a", "/x%2F..%2F..%2Fy"])


class WorkflowExampleTests(unittest.TestCase):
    PATH = Path(__file__).resolve().parents[1] / "docs" / "examples" / "change-check.yml"

    def test_the_example_is_pinned_and_has_no_rights_or_secrets_for_a_fork(self):
        import re

        import yaml
        text = self.PATH.read_text(encoding="utf-8")
        flow = yaml.safe_load(text)
        events = flow.get("on", flow.get(True))
        self.assertNotIn("pull_request_target", json.dumps(events))
        self.assertEqual(flow["permissions"], {"contents": "read"})
        for uses in re.findall(r"uses:\s*(\S+)", text):
            self.assertRegex(uses, r"@[0-9a-f]{40}$")
        job = next(iter(flow["jobs"].values()))
        self.assertIn("head.repo.full_name == github.repository", job["if"])
        for step in job["steps"]:
            self.assertNotIn("${{", step.get("run", ""), "a value of the event in a shell line")
        self.assertIn("persist-credentials: false", text)
        self.assertFalse((self.PATH.parents[2] / ".github" / "workflows" / self.PATH.name).exists())


if __name__ == "__main__":
    unittest.main()
