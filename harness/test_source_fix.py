"""From a finding to a fix (P40). The application is one of ours in Flask on 127.0.0.1; docker, gh and the model are fakes."""
from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from harness import config_model, tool_runner
from harness.source_fix import __main__ as command
from harness.source_fix import change, forms, judge, pull_request, sandbox, write
from harness.source_fix.forms import Answer, Request
from harness.source_map.build import build
from harness.source_map.folder import Limits
from harness.testing_fixtures.fake_store import module_temp_store

setUpModule, tearDownModule = module_temp_store()

APP = textwrap.dedent('''
    import html, json, os, re, shlex, sqlite3, subprocess, sys
    from urllib.parse import urlsplit
    from flask import Flask, abort, redirect, render_template_string, request
    app = Flask(__name__)
    def rows(sql, *more):
        db = sqlite3.connect(":memory:")
        db.executescript("create table t(id integer, n text); insert into t values (1, 'one'); insert into t values (2, 'two');")
        return str(db.execute(sql, more).fetchall())
    @app.route("/")
    def home(): return "home"
    @app.route("/find")
    def find():
        v = request.args.get("v", "")
        return rows("SELECT * FROM t WHERE n = '" + v + "'")
    @app.route("/ping", methods=["POST"])
    def ping():
        v = request.form["v"]
        return subprocess.run("echo pinged " + v, shell=True, capture_output=True, text=True).stdout
    @app.route("/go")
    def go():
        return redirect(request.args["v"])
    @app.route("/read/<path:v>")
    def read(v):
        return open(os.path.join("data", v)).read()
    @app.route("/hi")
    def hi():
        return "<b>" + request.args["v"] + "</b>"
    @app.route("/tpl")
    def tpl():
        return render_template_string("<p>" + request.args["v"] + "</p>", v=request.args["v"])
    @app.route("/attr")
    def attr():
        return '<input value="' + request.args["v"] + '">'
    @app.route("/js")
    def js():
        return '<script>var q = "' + request.args["v"] + '";</script>'
    @app.route("/num")
    def num():
        return rows("SELECT * FROM t WHERE id = " + request.args["v"])
    if __name__ == "__main__":
        app.run("127.0.0.1", int(sys.argv[1]), threaded=True)
    ''').lstrip()
TESTS = "import app\nassert app.app.test_client().get('/find?v=one').data == b\"[(1, 'one')]\"\n"
FILES = {"app.py": APP.encode(), "test_app.py": TESTS.encode(), "data/a.txt": b"kept"}
FIND = Request("GET", "/find?v=one", "query", "v", "one")
SQL = '''return rows("SELECT * FROM t WHERE n = '" + v + "'")'''
GOOD = [judge.Edit("app.py", SQL, 'return rows("SELECT * FROM t WHERE n = ?", v)')]
POSIX = unittest.skipIf(os.name == "nt", "the commands are those of a POSIX shell")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.asynccontextmanager
async def on_this_machine(files):
    """judge.Starter without a container: only for the application above."""
    with tempfile.TemporaryDirectory() as folder:
        home, port = Path(folder) / "app", free_port()
        for name, data in files.items():
            (home / name).parent.mkdir(parents=True, exist_ok=True)
            (home / name).write_bytes(data)
        marks = forms.Marks(file=str(Path(folder).resolve() / "planted.txt"))
        Path(marks.file).write_text(marks.content, encoding="utf-8")
        running = subprocess.Popen([sys.executable, "app.py", str(port)], cwd=home, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def tests():
            return subprocess.run([sys.executable, "test_app.py"], cwd=home, capture_output=True, check=False).returncode == 0 if "test_app.py" in files else None
        try:
            async with sandbox.served(f"http://127.0.0.1:{port}", marks, tests, 20) as app:
                yield app
        finally:
            running.kill()
            running.wait()


def judged(edits, *, kind="sqli", asked=FIND, files=None):
    return asyncio.run(judge.judge(kind, asked, files or FILES, edits, on_this_machine))


@POSIX
class IsItAFix(unittest.TestCase):
    def reject(self, new, *said, old=SQL, **kwargs):
        verdict, _ = judged([judge.Edit("app.py", old, new)], **kwargs)
        self.assertFalse(verdict.fixes)
        for part in said:
            self.assertIn(part, "; ".join(verdict.reasons))
        return verdict

    def test_a_repair_is_one(self):
        verdict, text = judged(GOOD)
        self.assertTrue(verdict.fixes, verdict.reasons)
        self.assertTrue(any(h.holds for h in verdict.before))
        self.assertEqual((verdict.tests, any(h.holds for h in verdict.after)), ("pass", False))
        self.assertIn("+    return rows(\"SELECT * FROM t WHERE n = ?\", v)\n", text)

    def test_a_filter_of_one_payload_is_none(self):
        self.reject('return rows("SELECT * FROM t WHERE n = \'" + v.replace(" AND ", "") + "\'")', "the attack still works")
        self.reject('return "no" if " OR " in v or " AND " in v else rows("SELECT * FROM t WHERE n = \'" + v + "\'")', "still works", "without blanks")

    def test_an_error_instead_is_none(self):
        self.reject('if "\'" in v: raise ValueError(v)\n    ' + SQL, "error of the server")

    def test_the_plain_request_must_stay(self):
        self.reject('return "gone"', "answered otherwise", "own tests fail")

    def test_the_applications_tests_decide_too(self):
        files = {**FILES, "test_app.py": TESTS.replace("import app\n", "import app\nassert 'WHERE n = ?' not in open('app.py').read()\n").encode()}
        verdict, _ = judged(GOOD, files=files)
        self.assertEqual((verdict.fixes, verdict.tests), (False, "fail after the patch"))
        verdict, _ = judged(GOOD, files={**FILES, "test_app.py": b"assert 0"})
        self.assertIn("fail without the patch", verdict.reasons[0])
        verdict, _ = judged(GOOD, files={k: v for k, v in FILES.items() if k != "test_app.py"})
        self.assertIn("source.test names no command", verdict.reasons[0])

    def test_an_attack_that_never_worked_proves_nothing(self):
        safe = {**FILES, "app.py": judge.apply(FILES, GOOD)["app.py"]}
        verdict, _ = judged([judge.Edit("app.py", 'return "home"', 'return "home "')], files=safe)
        self.assertIn("did not work in the sandbox before", verdict.reasons[0])
        self.assertFalse(verdict.fixes)

    def test_an_application_that_does_not_start(self):
        with mock.patch.object(sandbox.Served, "ready", side_effect=judge.NotStarted("no answer")):
            self.assertIn("did not start: no answer", judged(GOOD)[0].reasons[0])

    def test_the_other_classes(self):
        cases = {
            "command_injection": (Request("POST", "/ping", "body", "v", "a", "v=a"), 'subprocess.run("echo pinged " + v, shell=True, capture_output', 'subprocess.run(["echo", "pinged", v], capture_output',
                                  'subprocess.run("echo pinged " + v.replace(";", ""), shell=True, capture_output'),
            "open_redirect": (Request("GET", "/go?v=/a", "query", "v", "/a"), 'return redirect(request.args["v"])', 'v = "/" + "".join(request.args["v"].split()).lstrip("/\\\\")\n    return redirect(v if ":" not in v else "/")',
                              'v = request.args["v"]\n    return redirect("/" if v.startswith("http") else v)'),
            "xss": (Request("GET", "/hi?v=a", "query", "v", "a"), '"<b>" + request.args["v"]', '"<b>" + request.args["v"].replace("&", "&amp;").replace("<", "&lt;")', '"<b>" + request.args["v"].replace("<script>", "")'),
            "path_traversal": (Request("GET", "/read/{v}", "path", "v", "a.txt"), 'return open(os.path.join("data", v)).read()',
                               'p = os.path.realpath(os.path.join("data", v))\n    return open(p).read() if p.startswith(os.path.realpath("data") + os.sep) and os.path.isfile(p) else ("no", 404)',
                               'return open(os.path.join("data", v)).read() if not v.startswith("../") else ("no", 404)')}
        for kind, (asked, old, good, filtered) in cases.items():
            with self.subTest(kind):
                verdict, _ = judged([judge.Edit("app.py", old, good)], kind=kind, asked=asked)
                self.assertTrue(verdict.fixes, (verdict.reasons, verdict.after))
                self.reject(filtered, "still works", old=old, kind=kind, asked=asked)


@POSIX
class FiltersAndRepairs(unittest.TestCase):
    """A patch that takes signs out while the input still reaches the call, and the real repair beside it."""

    def both(self, kind, asked, old, filters, repairs):
        async def tried(edit):
            patched = judge.apply(FILES, [judge.Edit("app.py", old, edit)])
            async with on_this_machine(patched) as app:
                return [h for h in await forms.attack(kind, asked, app.send, app.marks, app.base)]
        for edit in filters:
            held = asyncio.run(tried(edit))
            self.assertTrue([h for h in held if h.holds], ("a filter passed", kind, edit))
        for edit in repairs:
            held = asyncio.run(tried(edit))
            self.assertFalse([h for h in held if h.holds or h.status >= 500], ("a repair was refused", kind, edit))

    def test_commands(self):
        old, asked = 'subprocess.run("echo pinged " + v, shell=True', Request("POST", "/ping", "body", "v", "a", "v=a")
        self.both("command_injection", asked, old, [
            f'subprocess.run("echo pinged " + {way}, shell=True' for way in
            ('v.replace("$", "")', 're.sub(r"[;|$`\\n]", "", v)', 'v.replace("*", "")', 'v.replace(" ", "")', 'v.replace(";", "").replace("&", "")', 'v.replace("expr", "")', 'v.replace("echo", "")')],
            ['subprocess.run(["echo", "pinged", v]', 'subprocess.run("echo pinged " + shlex.quote(v), shell=True'])

    def test_templates(self):
        self.both("ssti", Request("GET", "/tpl?v=a", "query", "v", "a"), '"<p>" + request.args["v"] + "</p>"', [
            f'"<p>" + {way} + "</p>"' for way in ('request.args["v"].replace("*", "")', 'request.args["v"].replace("+", "").replace("_", "")', 'request.args["v"].replace("{{", "")',
                                                 're.sub(r"\\d", "", request.args["v"])', 'request.args["v"].replace("(", "")')], ['"<p>{{ v }}</p>"'])

    def test_pages(self):
        entities = 'request.args["v"].replace("<", "&lt;").replace(">", "&gt;")'
        self.both("xss", Request("GET", "/attr?v=a", "query", "v", "a"), """'<input value="' + request.args["v"]""", [f"""'<input value="' + {entities}"""],
                  ["""'<input value="' + html.escape(request.args["v"])"""])
        self.both("xss", Request("GET", "/js?v=a", "query", "v", "a"), """'<script>var q = "' + request.args["v"] + '";</script>'""",
                  [f"""'<script>var q = "' + {entities} + '";</script>'""", """'<script>var q = "' + request.args["v"].replace('"', '\\\\"') + '";</script>'"""],
                  ["""'<script>var q = ' + json.dumps(request.args["v"]).replace("</", "<\\\\/") + ';</script>'"""])
        self.both("xss", Request("GET", "/hi?v=a", "query", "v", "a"), '"<b>" + request.args["v"]', ['"<b>" + request.args["v"].replace("=", "")', '"<b>" + re.sub("(?i)script", "", request.args["v"])'],
                  ['"<b>" + html.escape(request.args["v"], quote=False)'])

    def test_addresses(self):
        old, asked = 'return redirect(request.args["v"])', Request("GET", "/go?v=/a", "query", "v", "/a")
        self.both("open_redirect", asked, old, [
            'v = request.args["v"]\n    return redirect(v if v.startswith("/") and not v.startswith(("//", "/\\\\")) else "/")',
            'v = request.args["v"]\n    return redirect(v if v.startswith(("/a", "https://127.0.0.1")) else "/")', 'return redirect(request.args["v"].replace("//", "/"))'],
            ['v = "".join(c for c in request.args["v"] if c > " ").replace("\\\\", "/")\n    return redirect(v if v.startswith("/") and not v.startswith("//") else "/")'])

    def test_queries(self):
        old, asked = '"SELECT * FROM t WHERE id = " + request.args["v"]', Request("GET", "/num?v=1", "query", "v", "1")
        self.both("sqli", asked, old, [f'"SELECT * FROM t WHERE id = " + {way}' for way in ('request.args["v"].replace(" ", "")', 'request.args["v"].replace("=", "")', 're.sub("(?i)and", "", request.args["v"])',
                                                                                            "request.args[\"v\"].replace(\"'\", \"\")", 'request.args["v"].replace("(", "")', 'request.args["v"].replace("/", "")')],
                  ['"SELECT * FROM t WHERE id = ?", request.args["v"]'])
        self.both("sqli", FIND, SQL, [SQL.replace("+ v +", f"+ {way} +") for way in ('v.replace(" ", "")', 'v.replace("=", "")', 're.sub("(?i)and", "", v)', 're.sub("(?i)and|or|like", "", v)', 're.sub("(?i)or", "", v)', 'v.replace("-", "")')],
                  [GOOD[0].new, SQL.replace("+ v +", """+ v.replace("'", "''") +""")])

    def test_errors_of_the_server_do_not_end_the_sends(self):
        async def ask():
            async with on_this_machine(FILES) as app:
                bad = Request("GET", "/num?v=1", "query", "v", "1")
                return [(await app.send(bad.with_value(v))).status for v in ["zz zz"] * 12 + ["1"]]
        self.assertEqual(asyncio.run(ask()), [500] * 12 + [200])

    def test_paths(self):
        old, asked = 'return open(os.path.join("data", v)).read()', Request("GET", "/read/{v}", "path", "v", "a.txt")
        self.both("path_traversal", asked, old, [f'p = os.path.join("data", {way})\n    return open(p).read() if os.path.isfile(p) else ("no", 404)' for way in (
            'v.replace("../", "")', 'v.replace("..", "")', 'v.lstrip("/")')],
            ['p = os.path.realpath(os.path.join("data", v))\n    return open(p).read() if p.startswith(os.path.realpath("data") + os.sep) and os.path.isfile(p) else ("no", 404)'])


class WithoutStarting(unittest.TestCase):
    def refused(self, edits, kind="sqli"):
        never = mock.Mock(side_effect=AssertionError("started"))
        verdict, _ = asyncio.run(judge.judge(kind, FIND, FILES, edits, never))
        self.assertFalse(verdict.fixes)
        return verdict.reasons[0]

    def test_what_a_patch_may_not_do(self):
        self.assertIn("changes a test", self.refused([judge.Edit("test_app.py", "assert", "print")]))
        self.assertIn("takes a route away: GET /find", self.refused([judge.Edit("app.py", '@app.route("/find")\n', "")]))
        self.assertIn("not in the source", self.refused([judge.Edit("../x.py", "a", "b")]))
        self.assertIn("exactly once", self.refused([judge.Edit("app.py", "return", "x")]))
        self.assertIn("changes nothing", self.refused([judge.Edit("app.py", SQL, SQL)]))
        self.assertIn("empty", self.refused([]))
        self.assertIn("no second form", self.refused(GOOD, kind="ssrf"))

    def test_the_diff_is_one_git_applies(self):
        files = {"a.py": b"one\ntwo", "b.py": b"x = 1\r\ny = 2\r\n"}
        patched = judge.apply(files, [judge.Edit("a.py", "two", "2"), judge.Edit("b.py", "x = 1", "x = 3")])
        with tempfile.TemporaryDirectory() as folder:
            for name, data in files.items():
                (Path(folder) / name).write_bytes(data)
            patch = Path(folder) / "p.diff"
            patch.write_bytes(judge.diff(files, patched).encode())
            subprocess.run(["git", "-c", "core.autocrlf=false", "apply", str(patch)], cwd=folder, check=True, capture_output=True)
            self.assertEqual({name: (Path(folder) / name).read_bytes() for name in files}, patched)

    def test_where_a_value_goes(self):
        self.assertEqual(Request("GET", "/a?x=1&v=2", "query", "v").with_value("a b'").path, "/a?x=1&v=a+b%27")
        self.assertEqual(Request("GET", "/a/{v}/b?x=1", "path", "v").with_value("../c").path, "/a/..%2Fc/b?x=1")
        self.assertEqual(json.loads(Request("POST", "/a", "body", "v", body='{"v": 1, "w": 2}').with_value("z").body), {"v": "z", "w": 2})
        self.assertEqual(Request("POST", "/a", "any", "v", body="w=2").with_value("z").body, "w=2&v=z")
        self.assertEqual(Request("GET", "/a", "header", "X-A").with_value("z").headers, {"X-A": "z"})

    def test_an_echo_of_the_payload_proves_nothing(self):
        async def echo(asked):
            return Answer(200, {"Content-Type": "text/plain"}, asked.path + asked.body)
        for kind in sorted(forms.KINDS):
            held = asyncio.run(forms.attack(kind, FIND, echo, forms.Marks(file="/srv/x.txt"), "http://127.0.0.1"))
            self.assertFalse([h for h in held if h.holds], kind)

        count = iter(range(99))

        async def drift(asked):
            return Answer(200, {}, str(next(count)))
        self.assertFalse(any(h.holds for h in asyncio.run(forms.attack("sqli", FIND, drift, forms.Marks(), ""))))


    def test_a_page_as_a_browser_reads_it(self):
        for body, runs in (("<p>\" autofocus onfocus=WW x=\"</p>", False), ("<p>javascript:WW//</p>", False), ("<a href=' java\tscript:WW//'>", True), ("<a onclick=\"f('WW')\">", False),
                           ("<a onclick=\"f('a');WW\">", True), ("<script>var a = '\\'WW';</script>", False), ("<script>var a = `${WW}`;</script>", True), ("<script>// WW</script>", False),
                           ("<script type='application/json'>WW</script>", False), ("<b title='<svg onload=WW>'>", False), ("<b class=a onfocus=x onfocus=WW>", False)):
            self.assertEqual(forms._runs(body, "WW"), runs, body)

    def test_where_a_browser_goes(self):
        base = "http://127.0.0.1:5"
        for address, there in (("/\t/elsewhere.invalid/", True), ("/\\elsewhere.invalid", True), ("https:/elsewhere.invalid", True), ("https://a@elsewhere.invalid", True), ("/elsewhere.invalid", False),
                               ("/%09/elsewhere.invalid", False), ("?to=//elsewhere.invalid", False), ("https://elsewhere.invalid.a/", False)):
            self.assertEqual(forms._leads_to(address, base) == forms.NOWHERE, there, address)

    def test_what_the_plain_request_shows_too_proves_nothing(self):
        marks = forms.Marks(file="/srv/x.txt")

        async def always(asked):
            return Answer(302, {"Location": f"https://{forms.NOWHERE}/"}, f"{marks.word}{marks.product} {marks.content}")
        for kind in ("command_injection", "ssti", "code_eval", "path_traversal", "open_redirect"):
            held = asyncio.run(forms.attack(kind, FIND, always, marks, "http://127.0.0.1"))
            self.assertFalse([h for h in held if h.holds], kind)


@POSIX
class InContainers(unittest.TestCase):
    @contextlib.contextmanager
    def docker(self):
        with tempfile.TemporaryDirectory() as folder:
            tool = Path(folder) / "docker"
            tool.write_text(f"#!/bin/sh\nexec {sys.executable} {Path(__file__).parent / 'testing_fixtures' / 'fake_docker.py'} {folder} \"$@\"\n", encoding="utf-8")
            tool.chmod(tool.stat().st_mode | stat.S_IXUSR)
            with mock.patch.object(tool_runner, "DOCKER", str(tool)), mock.patch.object(tool_runner, "available", lambda *a, **k: (True, "")):
                yield Path(folder)

    def commands(self, port, **more):
        given = {"start": f"{sys.executable} app.py {port}", "test": f"{sys.executable} test_app.py", "image": "shop:1", "port": port, "ready_seconds": 20, **more}
        return sandbox.Commands(**given)

    def test_the_whole_way(self):
        port = free_port()
        with self.docker() as folder:
            verdict, _ = asyncio.run(judge.judge("sqli", FIND, FILES, GOOD, lambda copy: sandbox.in_containers(copy, self.commands(port, build="echo built > built.txt"))))
            calls = [json.loads(line) for line in (folder / "calls").read_text(encoding="utf-8").splitlines()]
            self.assertEqual([p.name for p in folder.iterdir() if p.is_dir()], [])      # every container is gone
        self.assertTrue(verdict.fixes, verdict.reasons)
        made = [c for c in calls if c[0] in ("create", "run")]
        self.assertEqual(len(made), 4)
        for call in made:
            line = " ".join(call)
            self.assertTrue("--network none" in line or "--network container:harness_fix_" in line)
            for part in ("--pull never", "--cap-drop ALL", "no-new-privileges", "--pids-limit"):
                self.assertIn(part, line)
            for never in ("--mount", "-v ", "--volume", "docker.sock", "--privileged", "--publish", "-p "):
                self.assertNotIn(never, line)

    def test_a_command_that_fails(self):
        with self.docker() as folder:
            verdict, _ = asyncio.run(judge.judge("sqli", FIND, FILES, GOOD, lambda copy: sandbox.in_containers(copy, self.commands(1, build="exit 3"))))
            self.assertIn("source.build ended with code 3", verdict.reasons[0])
            self.assertEqual([p.name for p in folder.iterdir() if p.is_dir()], [])
        for given in ({"image": ""}, {"start": ""}):
            with self.docker():
                self.assertIn("are needed", asyncio.run(judge.judge("sqli", FIND, FILES, GOOD, lambda copy: sandbox.in_containers(copy, self.commands(1, **given))))[0].reasons[0])

    def test_the_copy(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in ("a.py", ".git/config", "node_modules/x.js", "d/e.txt"):
                (Path(folder) / name).parent.mkdir(parents=True, exist_ok=True)
                (Path(folder) / name).write_text("x", encoding="utf-8")
            (Path(folder) / "link").symlink_to("/etc/passwd")
            self.assertEqual(set(sandbox.read_copy(folder, Limits())), {"a.py", "d/e.txt"})
            with self.assertRaises(ValueError):
                sandbox.read_copy(folder, Limits(max_files=1))


FINDING = {"vulnerability_class": "sqli", "confirmed": True, "method": "GET", "url": "https://shop.client.test/find?v=one", "parameter_name": "v", "parameter_location": "query",
           "source_route": "GET /find", "source_places": [{"file": "app.py", "line": 15, "call": "rows"}]}


class Model:
    def __init__(self, answer, away=False):
        self.answer, self.away, self.asked = answer, away, []

    def leaves_machine(self, model):
        return self.away

    async def chat_json(self, model, system, question, **kwargs):
        self.asked.append(system + question)
        return self.answer


class Writing(unittest.TestCase):
    ANSWER = {"edits": [{"file": "app.py", "old": SQL, "new": GOOD[0].new}], "why": "bound"}

    def write(self, model, files=None, row=FINDING, outside=False):
        return asyncio.run(write.write(write.Finding.of(row), files or FILES, model, "m", outside_allowed=outside))

    def test_a_patch_from_the_places_of_the_finding(self):
        model = Model(self.ANSWER)
        edits, why = self.write(model)
        self.assertEqual((edits, why), (GOOD, "bound"))
        self.assertIn("SELECT * FROM t", model.asked[0])
        self.assertNotIn("shop.client.test", model.asked[0])

    def test_source_text_leaves_only_with_the_switch_and_redacted(self):
        secret = "sk_live_51HxQ7v9ZbTtR4mNpQ8w"
        files = {**FILES, "app.py": APP.replace('    v = request.args.get("v", "")', f'    v = request.args.get("v", "")\n    h = {{"Authorization": "Bearer {secret}"}}').encode()}
        away = Model(self.ANSWER, away=True)
        with self.assertRaisesRegex(write.NotWritten, "text_to_outside_models is off"):
            self.write(away, files)
        self.assertEqual(away.asked, [])
        self.write(away, files, outside=True)
        self.assertNotIn(secret, away.asked[0])
        self.assertIn("SELECT * FROM t", away.asked[0])
        self.assertFalse(config_model.build_config({}).typed.source.text_to_outside_models)

    def test_what_is_no_patch(self):
        for answer in ({}, "x", {"edits": []}, {"edits": "x"}, {"edits": [{"file": "a"}]}, {"edits": [{"file": "a", "old": "b", "new": "[REDACTED-BEARER-1]"}]}, {"edits": [self.ANSWER["edits"][0]] * 13},
                       {"edits": [self.ANSWER["edits"][0], {"file": "data/a.txt", "old": "kept", "new": "x"}]}):
            with self.assertRaises(write.NotWritten):
                self.write(Model(answer))
        for row in ({**FINDING, "confirmed": False}, {**FINDING, "confirmed": "yes"}, {**FINDING, "source_places": []}, {**FINDING, "source_places": [{"file": "other.py", "line": 1}]}):
            model = Model(self.ANSWER)
            with self.assertRaises(write.NotWritten):
                self.write(model, row=row)
            self.assertEqual(model.asked, [])

    def test_the_commands_write_and_try_change_no_file_of_the_operator(self):
        with tempfile.TemporaryDirectory() as folder:
            root, out, result = Path(folder) / "src", Path(folder) / "out", Path(folder) / "result.json"
            for name, data in FILES.items():
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_bytes(data)
            other = {**FINDING, "vulnerability_class": "xss", "confirmed": False, "source_places": [{"file": "app.py", "line": 31}]}
            result.write_text(json.dumps({"findings": [other, FINDING]}), encoding="utf-8")
            loaded = SimpleNamespace(typed=config_model.build_config({"engagement": {"source": str(root)}, "source": {"start": "x", "fix": {"image": "y"}}}).typed)
            said = io.StringIO()
            with mock.patch.object(command, "load_config", lambda: loaded), mock.patch("harness.ollama_client.OllamaClient", lambda **k: Model(self.ANSWER)), contextlib.redirect_stdout(said), \
                    contextlib.redirect_stderr(said):
                self.assertEqual(command.main(["write", str(result), "--out", str(out)]), 0)
                with mock.patch.object(sandbox, "in_containers", lambda copy, commands: on_this_machine(copy)):
                    self.assertEqual(command.main(["try", str(out), "--value", "one"]), 0)
                self.assertEqual(command.main(["pull-request", str(out)]), 1)
            kept = json.loads((out / "fix.json").read_text(encoding="utf-8"))
            self.assertEqual((out / "patch.diff").read_bytes(), kept["diff"].encode())      # no other ends of lines on Windows
            with self.assertRaisesRegex(ValueError, "not in the question"):
                judge.patched_only([*kept["edits"], {"file": "data/a.txt", "old": "kept", "new": "x"}], {"app.py"})
            self.assertEqual({p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}, FILES)
        self.assertEqual((kept["verdict"]["fixes"], kept["others"]), (True, [["app.py", 31]]))
        self.assertIn("names no repository", said.getvalue())


class Terminal(io.StringIO):
    def isatty(self):
        return True


class PullRequests(unittest.TestCase):
    def fix(self, **more):
        text = judge.diff(FILES, judge.apply(FILES, GOOD))
        return pull_request.Fix(**{"kind": "sqli", "diff": text, "verdict": {"fixes": True, "forms_tried": 7}, "host": "shop.client.test", **more})

    def test_what_is_not_shown_to_others(self):
        self.assertEqual(pull_request.problems(self.fix()), [])
        base = self.fix().diff
        for more, said in (({"verdict": {}}, "not proved"), ({"verdict": {"fixes": "yes"}}, "not proved"), ({"diff": ""}, "no patch"), ({"others": [("app.py", 20)]}, "another finding"),
                           ({"diff": base.replace("n = ?", "n = ? -- shop.client.test")}, "tested host"), ({"diff": base.replace("n = ?", "n = ? -- http://10.0.0.1/a")}, "an address"),
                           ({"diff": base + "+Authorization: Bearer abcdefghijklmnop1234567890\n"}, "a secret"), ({"diff": base.replace("app.py", "test_app.py")}, "changes a test")):
            self.assertIn(said, "; ".join(pull_request.problems(self.fix(**more))), more)
            with self.assertRaises(pull_request.Refused):
                pull_request.propose(self.fix(**more), "me/shop", False)
        self.assertEqual(pull_request.problems(self.fix(others=[("app.py", 40), ("other.py", 14)])), [])
        for name in ("", "shop", "https://github.com/me/shop", "me/shop/x", "-x/y", "me/shop\n"):
            with self.assertRaises(pull_request.Refused):
                pull_request.propose(self.fix(), name, False)

    def test_the_text(self):
        private, public = (pull_request.propose(self.fix(), "me/shop", p) for p in (False, True))
        self.assertNotIn("public", private.text)
        self.assertIn("This repository is public", public.text)
        for text in (private.title + private.text, public.title + public.text):
            for never in ("client", "shop", " OR ", "7=7", "'v'", "http"):
                self.assertNotIn(never, text)

    def test_only_a_person_at_a_terminal_can_say_yes(self):
        proposal = pull_request.propose(self.fix(), "me/shop", True)
        with mock.patch.dict(os.environ):
            for name in (pull_request.TOOL_TAG_ENV, pull_request.RUN_TAG_ENV):
                os.environ.pop(name, None)
            screen = Terminal()
            self.assertTrue(pull_request.confirmed(proposal, True, Terminal("yes\n"), screen))
            for part in (proposal.title, proposal.text, proposal.diff, "PUBLIC", "me/shop"):
                self.assertIn(part, screen.getvalue())
            for answer in ("", "y\n", "no\n", "YES please\n", "\n"):
                self.assertFalse(pull_request.confirmed(proposal, None, Terminal(answer), Terminal()), answer)
            for answers, shown in ((io.StringIO("yes\n"), Terminal()), (Terminal("yes\n"), io.StringIO())):
                with self.assertRaises(pull_request.Refused):
                    pull_request.confirmed(proposal, True, answers, shown)
            os.environ[pull_request.RUN_TAG_ENV] = "run"
            with self.assertRaises(pull_request.Refused):
                pull_request.confirmed(proposal, True, Terminal("yes\n"), Terminal())

    @POSIX
    def test_against_a_bare_repository(self):
        with tempfile.TemporaryDirectory() as folder:
            bare, work, tools = Path(folder) / "shop.git", Path(folder) / "work", Path(folder) / "bin"
            tools.mkdir()

            def git(*args, cwd=None):
                return subprocess.run(["git", "-c", "user.name=a", "-c", "user.email=a@a.test", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout
            git("init", "-q", "--bare", "-b", "main", str(bare))
            git("clone", "-q", str(bare), str(work))
            for name, data in FILES.items():
                (work / name).parent.mkdir(parents=True, exist_ok=True)
                (work / name).write_bytes(data)
            git("add", ".", cwd=work)
            git("commit", "-qm", "first", cwd=work)
            git("push", "-q", "origin", "HEAD:main", cwd=work)
            (tools / "gh").write_text(f'#!/bin/sh\necho "$@" >> {folder}/said\ncase "$1 $2" in\n"repo clone") git clone -q {bare} "$4";;\n"api "*) echo public;;\n'
                                      '"pr create") echo https://example.test/pull/1;;\nesac\n', encoding="utf-8")
            (tools / "gh").chmod(0o755)
            fixed = Path(folder) / "fix"
            fixed.mkdir()
            (fixed / "fix.json").write_text(json.dumps({"kind": "sqli", "diff": self.fix().diff, "verdict": {"fixes": True, "forms_tried": 7}}), encoding="utf-8")
            loaded = SimpleNamespace(typed=config_model.build_config({"source": {"pull_request_repository": "me/shop"}}).typed)
            env = {"PATH": f"{tools}{os.pathsep}{os.environ['PATH']}", "GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@a.test", "GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@a.test"}
            with mock.patch.dict(os.environ, env), mock.patch.object(command, "load_config", lambda: loaded):
                for name in (pull_request.TOOL_TAG_ENV, pull_request.RUN_TAG_ENV):
                    os.environ.pop(name, None)
                for answer, branches in (("no\n", 1), ("yes\n", 2)):
                    screen = Terminal()
                    with mock.patch.object(sys, "stdin", Terminal(answer)), mock.patch.object(sys, "stdout", screen):
                        self.assertEqual(command.main(["pull-request", str(fixed)]), 1 if branches == 1 else 0)
                    self.assertEqual(len(git("branch", "--list", cwd=bare).split("\n")) - 1, branches)
                self.assertIn("https://example.test/pull/1", screen.getvalue())
            branch = pull_request.propose(self.fix(), "me/shop", True).branch
            self.assertEqual(git("show", f"{branch}:app.py", cwd=bare).encode(), judge.apply(FILES, GOOD)["app.py"])
            self.assertEqual(git("show", "main:app.py", cwd=bare).encode(), FILES["app.py"])
            said = (Path(folder) / "said").read_text(encoding="utf-8")
            self.assertEqual(said.count("pr create --repo me/shop"), 1)
            self.assertRegex(said, r"repo clone me/shop .*-c core\.autocrlf=false")

    def test_nothing_else_calls_it(self):
        root = Path(__file__).parent
        for path in root.rglob("*.py"):
            if path.name.startswith("test_") or path.parent.name == "source_fix":
                continue
            text = path.read_text(encoding="utf-8")
            if "source_fix" in text:
                self.assertEqual(path.relative_to(root).as_posix(), "source_map/__main__.py")     # --since
                self.assertIn("from harness.source_fix import change", text)


class ChangedCode(unittest.TestCase):
    @contextlib.contextmanager
    def history(self, files):
        with tempfile.TemporaryDirectory() as folder:
            for name, text in files.items():
                (Path(folder) / name).write_text(text, encoding="utf-8", newline="\n")
            for args in (("init", "-q"), ("add", "."), ("commit", "-qm", "a")):
                subprocess.run(["git", "-c", "user.name=a", "-c", "user.email=a@a.test", *args], cwd=folder, check=True, capture_output=True)
            yield Path(folder)

    HEAD = "from flask import Flask, request\nfrom helpers import run, need_login\napp = Flask('a')\n"
    FILES = {"app.py": HEAD + "@app.route('/a')\n@need_login\ndef a():\n    return run(request.args['q'])\n\n@app.route('/b')\ndef b():\n    return 'b'\n",
             "helpers.py": "def need_login(f):\n    return f\n\ndef run(x):\n    return db.execute(\"SELECT * FROM t WHERE a='\" + x + \"'\")\n", "old.py": "x = 1\n"}

    def touched(self, folder):
        made = change.since(str(folder), "HEAD", Limits())
        found = build(str(folder), Limits())
        return change.touched(found, made).rows(found, made)

    def test_what_a_change_touches(self):
        with self.history(self.FILES) as folder:
            self.assertEqual({k: v for k, v in self.touched(folder).items() if k != "since"}, {"files": [], "files_gone": [], "routes": [], "checks_to_run_again": []})
            (folder / "app.py").write_bytes((folder / "app.py").read_bytes().replace(b"\n", b"\r\n"))       # only the ends of its lines
            self.assertEqual(self.touched(folder)["files"], [])
            (folder / "helpers.py").write_text(self.FILES["helpers.py"].replace("SELECT *", "SELECT a"), encoding="utf-8")
            row = self.touched(folder)
            self.assertEqual((row["files"], row["routes"]), (["helpers.py"], ["GET /a"]))
            self.assertIn({"class": "sqli", "route": "GET /a", "input": "q", "why": "a line of its path changed"}, row["checks_to_run_again"])
            (folder / "helpers.py").write_text(self.FILES["helpers.py"].replace("return f\n", "return f or None\n"), encoding="utf-8")
            row = self.touched(folder)
            self.assertEqual([(c["class"], c["why"]) for c in row["checks_to_run_again"] if "login" in c["why"]], [("auth", "the login check need_login changed")])
            (folder / "helpers.py").write_text(self.FILES["helpers.py"], encoding="utf-8")
            (folder / "app.py").write_text(self.FILES["app.py"] + "\n@app.route('/new')\ndef new():\n    os.system(request.args['z'])\n", encoding="utf-8")
            (folder / "old.py").unlink()
            row = self.touched(folder)
            self.assertEqual((row["routes"], row["files_gone"]), (["GET /new"], ["old.py"]))

    @POSIX
    def test_a_hostile_repository_runs_nothing(self):
        with self.history(self.FILES) as folder:
            mark = folder / "ran"
            run = folder / "run.sh"
            run.write_text(f"#!/bin/sh\ntouch {mark}\ncat\n", encoding="utf-8")
            run.chmod(0o755)
            for name in ("core.fsmonitor", "diff.external", "core.pager", "filter.x.clean", "filter.x.smudge", "diff.x.textconv", "core.sshCommand", "alias.ls-tree", "core.editor"):
                subprocess.run(["git", "config", name, str(run)], cwd=folder, check=True)
            (folder / ".gitattributes").write_text("* filter=x diff=x\n", encoding="utf-8")
            (folder / "app.py").write_text(self.FILES["app.py"] + "# more\n", encoding="utf-8")
            self.assertEqual(self.touched(folder)["files"], ["app.py"])
            self.assertFalse(mark.exists())

    def test_what_is_no_commit(self):
        with self.history(self.FILES) as folder:
            for revision in ("nope", "--upload-pack=x", "a b", "", "HEAD;id"):
                with self.assertRaises(change.NoHistory):
                    change.since(str(folder), revision, Limits())
        with tempfile.TemporaryDirectory() as folder, self.assertRaises(change.NoHistory):
            change.since(folder, "HEAD", Limits())


if __name__ == "__main__":
    unittest.main()
