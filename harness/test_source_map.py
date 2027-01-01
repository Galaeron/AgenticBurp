"""The map of an application's source (P38): routes, dangerous calls, paths. The folders are written by the tests."""
from __future__ import annotations

import contextlib
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

from harness.source_map import __main__ as command
from harness.source_map import build as building
from harness.source_map.folder import Clock, Limits, read_folder
from harness.source_map.tokens import tokens


def mapped(files: dict[str, str], **limits):
    """The map of a folder with these files."""
    with tempfile.TemporaryDirectory() as folder:
        for name, text in files.items():
            path = Path(folder) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(textwrap.dedent(text), encoding="utf-8")
        return building.build(folder, Limits(**limits))


def leads(found) -> set[tuple]:
    """(class, method, path, where, name) of each open path."""
    return {(t.kind, *(found.routes[t.route].key if t.route >= 0 else ("", "")), t.where, t.name) for t in found.open_traces}


def routes(found) -> dict[str, tuple]:
    return {f"{r.method} {r.path}": (r.login, r.role) for r in found.routes if not r.test}


FLASK = """
    from flask import Flask, request, redirect, render_template, jsonify, Blueprint
    import os, subprocess, pickle, requests, yaml
    from helpers import run_query
    app = Flask(__name__)
    ALLOWED = {"a", "b"}
    BASE = "/srv"
"""


def flask(body: str, **more):
    return mapped({"app.py": textwrap.dedent(FLASK) + textwrap.dedent(body), "helpers.py": "def run_query(sql):\n    return db.execute(sql)\n", **more})


class PythonPaths(unittest.TestCase):
    def test_each_class_and_its_look_alike(self):
        pairs = {
            "sqli": ('db.execute("SELECT * FROM t WHERE n=\'" + v + "\'")', 'db.execute("SELECT * FROM t WHERE n=?", (v,))'),
            "command_injection": ('subprocess.run("ping " + v, shell=True)', 'subprocess.run(["ping", v])'),
            "ssti": ("render_template_string('<b>' + v)", "render_template('a.html', v=v)"),
            "path_traversal": ("open(os.path.join(BASE, v))", "open(os.path.join(BASE, secure_filename(v)))"),
            "ssrf": ("requests.get(v)", "requests.get('https://api.example.test/' + v)"),
            "deserialization": ("pickle.loads(v)", "yaml.load(v, Loader=yaml.SafeLoader)"),
            "open_redirect": ("redirect(v)", "redirect('/user/' + v)"),
            "code_eval": ("eval(v)", "eval('1 + 1')"),
        }
        for kind, (bad, good) in pairs.items():
            with self.subTest(kind):
                found = flask(f"@app.route('/x')\ndef x():\n    v = request.args.get('v')\n    {bad}\n    return 'ok'\n")
                self.assertEqual(leads(found), {(kind, "GET", "/x", "query", "v")})
                self.assertEqual([t.sure for t in found.open_traces], [3])
                safe = flask(f"@app.route('/x')\ndef x():\n    v = request.args.get('v')\n    {good}\n    return 'ok'\n")
                self.assertEqual(leads(safe), set())

    def test_html_as_an_answer_and_in_a_template(self):
        page = "@app.route('/x')\ndef x():\n    return {}\n"
        for value, there in (("f'<h1>{request.args[\"v\"]}</h1>'", True), ("escape(request.args['v'])", False), ("jsonify(request.args['v'])", False),
                             ("{'v': request.args['v']}", False)):
            self.assertEqual(bool(leads(flask(page.format(value)))), there, value)
        shown = flask(page.format("render_template('hi.html', v=request.args['v'], w=request.args['w'])"), **{"templates/hi.html": "\n{{ v|safe }} {{ w }}"})
        self.assertEqual(leads(shown), {("xss", "GET", "/x", "query", "v")})

    def test_known_clean_ups_end_a_path(self):
        for step in ("v = int(v)", "if v not in ALLOWED:\n        return 'no'", "if not re.fullmatch(r'[a-z]+', v):\n        abort(400)", "v = shlex.quote(v)",
                     "if v != 'on':\n        return 'no'", "v = re.sub(r'[^a-z0-9]', '', v)"):
            with self.subTest(step):
                found = flask(f"@app.route('/x')\ndef x():\n    v = request.args['v']\n    {step}\n    os.system('run ' + v)\n    return ''\n")
                self.assertEqual(leads(found), set())
                self.assertEqual([t.clean for t in found.traces], [True])

    def test_a_look_that_leaves_the_attack_is_no_clean_up(self):
        for step, sure in (("if not v:\n        return 'no'", 3), ("if not re.match(r'[a-z]+', v):\n        abort(400)", 3), ("if v in ALLOWED:\n        log(v)", 3),
                           ("if not is_valid_host(v):\n        return 'no'", 1), ("v = v.strip().lower()", 3), ("v = escape(v)", 3)):
            with self.subTest(step):
                found = flask(f"@app.route('/x')\ndef x():\n    v = request.args['v']\n    {step}\n    os.system('run ' + v)\n    return ''\n")
                self.assertEqual([t.sure for t in found.open_traces], [sure])

    def test_a_look_at_the_host_of_an_address(self):
        text = "@app.route('/x')\ndef x():\n    v = request.args['v']\n    if not v or {}:\n        v = '/home'\n    return redirect(v)\n"
        self.assertEqual(leads(flask(text.format("urlsplit(v).netloc != ''"))), set())
        self.assertEqual(leads(flask(text.format("urlsplit(v).path != ''"))), {("open_redirect", "GET", "/x", "query", "v")})

    def test_the_full_path_behind_a_folder(self):
        text = "@app.route('/f/<path:n>')\ndef f(n):\n    p = {}\n    if not p.startswith(BASE):\n        abort(404)\n    return open(p)\n"
        self.assertEqual(leads(flask(text.format("os.path.realpath(os.path.join(BASE, n))"))), set())
        self.assertEqual(leads(flask(text.format("os.path.join(BASE, n)"))), {("path_traversal", "GET", "/f/{n}", "path", "n")})

    def test_across_functions_and_files(self):
        found = flask("""
            def build(name):
                return "SELECT * FROM t WHERE n='%s'" % name
            @app.route('/s', methods=['POST'])
            def s():
                return jsonify(run_query(build(request.form['q'])))
            def never(x):
                os.system(x)
            """)
        (trace,) = found.open_traces
        self.assertEqual((trace.kind, trace.file, trace.line, trace.sure), ("sqli", "helpers.py", 2, 3))
        self.assertEqual([s.file for s in trace.steps], ["app.py", "app.py", "app.py", "helpers.py"])
        # A call no input reaches is listed, and it is no lead.
        self.assertIn(("command_injection", "never"), {(c.kind, c.function) for c in found.calls})

    def test_tests_comments_and_generated_code_are_no_leads(self):
        bad = "from flask import Flask, request\nimport os\napp = Flask('x')\n@app.route('/x')\ndef x():\n    os.system(request.args['v'])\n"
        found = mapped({"tests/test_app.py": bad, "gen.py": "# Generated by tool. DO NOT EDIT\n" + bad, "node_modules/a/app.py": bad,
                        "ok.py": "# " + bad.replace("\n", "\n# ") + '\n"""\n' + bad + '\n"""\n'})
        self.assertEqual((leads(found), routes(found)), (set(), {}))
        self.assertEqual(found.left_out, {"generated or minified code": 1, "a folder of others' code (node_modules)": 1})
        self.assertTrue(all(c.test for c in found.calls))

    def test_flask_routes_and_logins(self):
        found = mapped({"app.py": """
            from flask import Flask
            from users import bp
            app = Flask(__name__)
            app.register_blueprint(bp, url_prefix="/users")
            app.add_url_rule("/item/<int:n>", view_func=ItemView.as_view("i"))
            class ItemView(MethodView):
                decorators = [admin_required]
                def get(self, n): db.execute(f"SELECT * FROM t WHERE a={n}")
                def post(self, n): return ""
            @app.route("/open")
            def shown(): return ""
            @app.route("/mine", methods=["GET", "POST"])
            @login_required
            def mine(): return ""
            """, "users.py": """
            from flask import Blueprint
            bp = Blueprint("u", __name__)
            @bp.before_request
            def need_login(): pass
            @bp.route("/<uid>")
            def one(uid): db.execute("SELECT * FROM u WHERE a=%s" % uid)
            """})
        self.assertEqual(routes(found), {
            "GET /open": ("none seen", ""), "GET /mine": ("yes", ""), "POST /mine": ("yes", ""), "GET /item/{n}": ("yes", "admin_required"),
            "POST /item/{n}": ("yes", "admin_required"), "GET /users/{uid}": ("yes", "")})
        self.assertEqual(leads(found), {("sqli", "GET", "/users/{uid}", "path", "uid")})     # <int:n> is a number

    def test_fastapi_and_django(self):
        found = mapped({"api.py": """
            from fastapi import FastAPI, APIRouter, Depends, Header
            app = FastAPI()
            r = APIRouter(prefix="/items", dependencies=[Depends(get_current_user)])
            app.include_router(r, prefix="/v1")
            @r.get("/{item}")
            async def one(item: str, n: int, q: str = "", x: str = Header(None)):
                await db.execute(f"SELECT * FROM t WHERE a={n}")
                await db.execute(f"SELECT * FROM t WHERE a='{q}'")
                os.system(x)
            @app.post("/run")
            def run(cmd: Command, admin=Depends(require_admin)): os.system(cmd.name)
            """, "site/urls.py": """
            from django.urls import path, include
            urlpatterns = [path("shop/", include("shop.urls")), path("a/<int:n>/", views.a)]
            """, "shop/urls.py": """
            from django.urls import path
            from . import views
            urlpatterns = [path("b/<str:n>/", views.b), path("c/", views.C.as_view())]
            """, "shop/views.py": """
            @login_required
            def b(request, n):
                if request.method == "POST": pass
                return HttpResponse("<b>%s" % n)
            class C(PermissionRequiredMixin, View):
                def post(self, request): cursor.execute("DELETE FROM t WHERE a='%s'" % request.POST["a"])
            """})
        self.assertEqual(routes(found), {
            "GET /v1/items/{item}": ("yes", ""), "POST /run": ("yes", "require_admin"), "GET /a/{n}/": ("not known", ""), "GET /shop/b/{n}/": ("yes", ""),
            "POST /shop/b/{n}/": ("yes", ""), "POST /shop/c/": ("yes", "PermissionRequiredMixin")})
        self.assertEqual(leads(found), {
            ("sqli", "GET", "/v1/items/{item}", "query", "q"), ("command_injection", "GET", "/v1/items/{item}", "header", "x"),
            ("command_injection", "POST", "/run", "body", "name"), ("xss", "GET", "/shop/b/{n}/", "path", "n"), ("xss", "POST", "/shop/b/{n}/", "path", "n"),
            ("sqli", "POST", "/shop/c/", "body", "a")})


class OtherLanguages(unittest.TestCase):
    def test_express(self):
        found = mapped({"server.js": """
            const express = require('express'); const { exec } = require('child_process'); const db = require('./db')
            const app = express()
            app.use('/api/items', requireAuth, require('./routes/items'))
            app.get('/ping', (rq, rs) => { exec('ping ' + rq.query.host, (e, out) => rs.json(out)) })
            app.get('/s', async (req, res) => { res.json(await db.query(`SELECT * FROM u WHERE n='${req.query.n}'`)) })
            app.get('/s2', async (req, res) => { res.json(await db.query('SELECT * FROM u WHERE n=$1', [req.query.n])) })
            app.get('/r', (req, res) => { if (!['a', 'b'].includes(req.query.to)) return res.sendStatus(400); res.redirect(req.query.to) })
            app.get('/n', (req, res) => { const n = parseInt(req.query.n); db.query('SELECT * FROM x WHERE a=' + n) })
            // app.get('/old', (req, res) => exec(req.query.x))
            """, "routes/items.js": """
            const router = require('express').Router()
            const items = require('../ctrl')
            router.get('/:id', items.show)
            router.route('/').post(isAdmin, items.make)
            module.exports = router
            """, "ctrl.js": """
            const fs = require('fs')
            exports.show = (req, res) => { res.send('<b>' + req.params.id + '</b>') }
            module.exports.make = async function (req, res) { const { name } = req.body; fs.readFile('/data/' + name, cb) }
            """})
        self.assertEqual(leads(found), {
            ("command_injection", "GET", "/ping", "query", "host"), ("sqli", "GET", "/s", "query", "n"), ("xss", "GET", "/api/items/{id}", "path", "id"),
            ("path_traversal", "POST", "/api/items/", "body", "name")})
        self.assertEqual({k: v for k, v in routes(found).items() if "items" in k}, {"GET /api/items/{id}": ("yes", ""), "POST /api/items/": ("yes", "isAdmin")})
        self.assertNotIn("GET /old", routes(found))
        self.assertEqual({t.sure for t in found.open_traces}, {2})      # read by names, and it says so

    def test_nest(self):
        found = mapped({"cats.controller.ts": """
            @Controller('cats') @UseGuards(AuthGuard('jwt'))
            export class CatsController {
              constructor(private readonly cats: CatsService) {}
              @Get(':id') find(@Param('id') id: string): Promise<Cat> { return this.cats.find(id) }
              @Get('n/:id') num(@Param('id', ParseIntPipe) id: number) { return this.cats.find(id) }
              @Public() @Post() @Roles('admin') make(@Body() dto: CreateCat) { return 1 }
            }""", "cats.service.ts": """
            @Injectable() export class CatsService { async find(id: string) { return this.db.query(`SELECT * FROM cats WHERE id = '${id}'`) } }"""})
        self.assertEqual(routes(found), {"GET /cats/{id}": ("yes", ""), "GET /cats/n/{id}": ("yes", ""), "POST /cats": ("yes", "Roles admin")})
        self.assertEqual(leads(found), {("sqli", "GET", "/cats/{id}", "path", "id")})

    def test_spring(self):
        found = mapped({"C.java": """
            @RestController @RequestMapping("/api")
            public class C {
              @Autowired Repo repo;
              @GetMapping("/u/{id}") @PreAuthorize("hasRole('ADMIN')")
              public List<Object> get(@PathVariable String id, @RequestParam int n) { return repo.find(id, n); }
              @PostMapping(value = "/ping") public void ping(@RequestBody Cmd cmd) throws Exception { Runtime.getRuntime().exec("ping " + cmd.getHost()); }
              @GetMapping("/hi") public String hi(@RequestParam String name) { return "<b>" + HtmlUtils.htmlEscape(name); }
              @GetMapping("/hello") public String hello(@RequestParam("who") String name) { return "<b>" + name; }
            }""", "Repo.java": """
            public class Repo { JdbcTemplate jdbc;
              public List<Object> find(String id, int n) { String sql = "SELECT * FROM u WHERE id='" + id + "' LIMIT " + n; return jdbc.queryForList(sql); }
              public List<Object> safe(String id) { return jdbc.queryForList("SELECT * FROM u WHERE id=?", id); } }"""})
        self.assertEqual(leads(found), {("sqli", "GET", "/api/u/{id}", "path", "id"), ("command_injection", "POST", "/api/ping", "body", "host"),
                                        ("xss", "GET", "/api/hello", "query", "who")})
        self.assertEqual(routes(found)["GET /api/u/{id}"], ("yes", "PreAuthorize hasRole('ADMIN')"))

    def test_php_laravel_and_rails(self):
        found = mapped({"public/page.php": """<html><?php $id = $_GET['id']; $r = mysqli_query($c, "SELECT * FROM u WHERE id='$id'"); $n = (int)$_GET['n'];
            mysqli_query($c, "SELECT * FROM a WHERE b=$n"); echo htmlspecialchars($id); header("Location: " . $_GET['u']); ?><b><?= $_GET['z'] ?></b>""",
                        "routes/web.php": """<?php
            Route::middleware('auth')->prefix('shop')->group(function () { Route::get('/i/{id}', [ItemController::class, 'show']); });
            Route::post('/run', 'ItemController@run')->middleware('can:admin');""", "app/ItemController.php": """<?php
            class ItemController extends Controller {
              public function show(Request $request, $id) { return DB::select("select * from i where a = '" . $request->input('q') . "' and id = ?", [$id]); }
              public function run(Request $request) { system(escapeshellarg($request->input('c'))); } }""",
                        "config/routes.rb": """
            Rails.application.routes.draw do
              get "go" => "users#go"
              resources :users, only: [:index, :show]
            end""", "app/controllers/users_controller.rb": """
            class UsersController < ApplicationController
              before_action :authenticate_user!, except: [:index]
              def index
                @users = User.where("name = '#{params[:name]}'")
              end
              def show
                @user = User.where(id: params[:id]).first
                system("mk #{params[:d].shellescape}")
              end
              def go = redirect_to(params[:to])
            end"""})
        self.assertEqual(leads(found), {
            ("sqli", "GET", "/page.php", "query", "id"), ("open_redirect", "GET", "/page.php", "query", "u"), ("xss", "GET", "/page.php", "query", "z"),
            ("sqli", "GET", "/shop/i/{id}", "any", "q"), ("sqli", "GET", "/users", "any", "name"), ("open_redirect", "GET", "/go", "any", "to")})
        known = routes(found)
        self.assertEqual((known["GET /shop/i/{id}"], known["POST /run"], known["GET /users"], known["GET /users/{id}"]),
                         (("yes", ""), ("yes", "can:admin"), ("none seen", ""), ("yes", "")))

    def test_aspnet(self):
        found = mapped({"ItemsController.cs": """
            [ApiController] [Route("api/[controller]")]
            public class ItemsController : ControllerBase {
              [HttpGet("{id}")] [Authorize(Roles = "Admin")]
              public async Task<IActionResult> Get(string id, [FromQuery] int? n) {
                var cmd = new SqlCommand($"SELECT * FROM a WHERE id='{id}' AND n={n}", conn); return Ok(1); }
              [HttpGet("f")] public IActionResult F(string name) { return Ok(System.IO.File.ReadAllText(Path.Combine("/d", Path.GetFileName(name)))); }
            }""", "Program.cs": 'var app = builder.Build();\napp.MapGet("/go", (string to) => Results.Redirect(to));\n'
                                'app.MapGet("/in", (string to) => Results.LocalRedirect(to)).RequireAuthorization();\n'})
        self.assertEqual(leads(found), {("sqli", "GET", "/api/Items/{id}", "path", "id"), ("open_redirect", "GET", "/go", "query", "to")})
        self.assertEqual(routes(found)["GET /in"][0], "yes")
        self.assertEqual(routes(found)["GET /api/Items/{id}"], ("yes", "Authorize Admin"))


class CleanUps(unittest.TestCase):
    """A clean-up ends a path only for the class, and only where the value stands, that it is made for. `sure`: 0 ended, 1 doubted, else open."""

    def sure(self, files: dict[str, str], kind: str) -> list[int]:
        return [0 if t.clean else t.sure for t in mapped(files).traces if t.kind == kind]

    def php(self, code: str, kind: str = "sqli") -> list[int]:
        return self.sure({"a.php": f"<?php {code}"}, kind)

    def py(self, line: str, kind: str) -> list[int]:
        return self.sure({"app.py": textwrap.dedent(FLASK) + f"@app.route('/x')\ndef x():\n    v = request.args['v']\n    {line}\n    return ''\n"}, kind)

    def js(self, line: str, kind: str, head: str = "") -> list[int]:
        return self.sure({"a.js": f"const app = require('express')()\n{head}\napp.get('/x', (req, res) => {{ const v = req.query.v; {line} }})\n"}, kind)

    def java(self, line: str, kind: str) -> list[int]:
        return self.sure({"C.java": f"@RestController class C {{ @GetMapping(\"/x\") public Object x(@RequestParam String v) {{ {line} return null; }} }}"}, kind)

    def test_an_escaped_value_needs_its_quotes(self):
        for escape in ("mysqli_real_escape_string($c, $_GET['v'])", "addslashes($_GET['v'])", "$db->real_escape_string($_GET['v'])"):
            self.assertEqual(self.php(f"$v = {escape}; mysqli_query($c, \"SELECT * FROM t WHERE n = '$v'\");"), [0], escape)
            self.assertEqual(self.php(f"$v = {escape}; mysqli_query($c, \"SELECT * FROM t WHERE n = 'a' AND id = $v\");"), [1], escape)
        self.assertEqual(self.php("$v = addslashes($_GET['v']); mysqli_query($c, \"SELECT * FROM t WHERE n LIKE '%$v%'\");"), [0])
        self.assertEqual(self.php("$v = addslashes($_GET['v']); mysqli_query($c, sprintf(\"SELECT * FROM t WHERE n='%s' AND id=%s\", $v, $v));"), [1])
        self.assertEqual(self.php("$q = \"SELECT * FROM t WHERE id = \"; $q .= addslashes($_GET['v']); mysqli_query($c, $q);"), [1])
        self.assertEqual(self.py("db.execute(\"SELECT * FROM t WHERE n='%s'\" % db.escape_string(v))", "sqli"), [0])
        self.assertEqual(self.py("db.execute(\"SELECT * FROM t WHERE id=%s\" % db.escape_string(v))", "sqli"), [1])
        self.assertEqual(self.php("mysqli_query($c, 'SELECT * FROM t WHERE n = ' . $pdo->quote($_GET['v']));"), [0])

    def test_what_is_no_clean_up_for_a_query(self):
        self.assertEqual(self.php("mysqli_query($c, \"SELECT * FROM t WHERE n = '\" . json_encode($_GET['v']) . \"'\");"), [2])
        self.assertEqual(self.php("$pdo->prepare(\"SELECT * FROM t WHERE id = \" . $_GET['v']);"), [2])
        head = "const util = require('util'); const mysql = require('mysql2')"
        for call, there in (("util.format('SELECT * FROM t WHERE n=%s', v)", [2]), ("escape(v)", [2]), ("mysql.format('SELECT * FROM t WHERE n=?', [v])", [0]),
                            ("mysql.escape(v)", [0]), ("mysql.format('SELECT * FROM t WHERE n=' + v)", [2])):
            query = call if "SELECT" in call else f"'SELECT * FROM t WHERE n=' + {call}"
            self.assertEqual(self.js(f"db.query({query})", "sqli", head), there, call)

    def test_paths_and_addresses(self):
        self.assertEqual(self.java("new File(\"/d/\" + StringUtils.cleanPath(v)).delete();", "path_traversal"), [2])
        self.assertEqual(self.java("new File(\"/d/\" + FilenameUtils.getName(v)).delete();", "path_traversal"), [0])
        for call, there in (("urllib.parse.quote(v)", 3), ("urllib.parse.quote(v, safe='')", 0), ("urllib.parse.quote_plus(v)", 0)):
            self.assertEqual(self.py(f"open('/d/' + {call})", "path_traversal"), [there], call)
            self.assertEqual(self.py(f"return redirect({call})", "open_redirect"), [there], call)

    def test_a_page_has_places_where_an_escape_does_not_help(self):
        for page, there in (("<b>{}</b>", 0), ("<b title=\\\"{}\\\">", 0), ("<b title={}>", 1), ("<a href=\\\"{}\\\">", 1), ("<b onclick=\\\"{}\\\">", 1), ("<script>a={}</script>", 1),
                            ("<script>a</script><b>{}</b>", 0)):
            front, back = page.replace('\\"', '"').split("{}")
            self.assertEqual(self.php(f"echo '{front}' . htmlspecialchars($_GET['v']) . '{back}';", "xss"), [there], page)
        self.assertEqual(self.php("echo htmlspecialchars($_GET['v']);", "xss"), [0])
        self.assertEqual(self.php("echo '<b title=\"' . strip_tags($_GET['v']) . '\">';", "xss"), [1])
        self.assertEqual(self.py("return '<b>' + re.escape(v)", "xss"), [])      # an unknown call ends the reading, and is counted

    def test_a_shell(self):
        self.assertEqual(self.py("os.system('ls ' + shlex.quote(v))", "command_injection"), [0])
        self.assertEqual(self.py("os.system('ls \"' + shlex.quote(v) + '\"')", "command_injection"), [1])
        self.assertEqual(self.php("system('ls ' . escapeshellcmd($_GET['v']));", "command_injection"), [1])

    def test_a_value_chosen_from_a_map_is_fixed(self):
        order = "'SELECT * FROM t ORDER BY ' + "
        self.assertEqual(self.py(f"db.execute({order}{{'a': 'id'}}.get(v, 'id'))", "sqli"), [])
        self.assertEqual(self.py(f"db.execute({order}{{'a': 'id'}}[v])", "sqli"), [])
        self.assertEqual(self.py(f"db.execute({order}{{'a': 'id'}}.get(v, v))", "sqli"), [3])
        self.assertEqual(self.js(f"db.query({order}({{a: 'id'}}[v] || 'id'))", "sqli"), [])
        self.assertEqual(self.php("$m = ['a' => 'id']; mysqli_query($c, 'SELECT * FROM t ORDER BY ' . ($m[$_GET['v']] ?? 'id'));"), [])
        self.assertEqual(self.java("jdbc.queryForList(\"SELECT * FROM t ORDER BY \" + Map.of(\"a\", \"id\").getOrDefault(v, \"id\"));", "sqli"), [])
        self.assertEqual(self.java("Files.readString(Paths.get(\"/d\", v));", "path_traversal"), [2])

    def test_a_list_that_is_filled_and_joined(self):
        found = flask("""
            @app.route('/x')
            def x():
                w = []
                for k, v in request.args.items():
                    w.append("%s = '%s'" % (k, v))
                db.execute("SELECT * FROM t WHERE " + " AND ".join(w))
            """)
        self.assertEqual([(t.kind, t.clean) for t in found.traces], [("sqli", False)])
        self.assertEqual(self.java("StringBuilder q = new StringBuilder(\"SELECT * FROM t WHERE a=\"); q.append(v); jdbc.queryForList(q.toString());", "sqli"), [2])

    def test_a_lock_without_a_name_is_a_login(self):
        for head in ('[Authorize][HttpGet("x")]', '[Authorize, HttpGet("x")]', '[HttpGet("x")]\n[Authorize]'):
            found = mapped({"A.cs": f'[Route("api")]\npublic class AController : Controller {{\n{head} public IActionResult A(string q) => Ok(q);\n}}'})
            self.assertEqual(routes(found), {"GET /api/x": ("yes", "")}, head)
        self.assertEqual(routes(mapped({"P.cs": 'app.MapGet("/x", [Authorize] (string q) => q);'})), {"GET /x": ("yes", "")})
        self.assertEqual(routes(mapped({"a.js": "const app = require('express')(); app.get('/author', author, (req, res) => {})"})), {"GET /author": ("none seen", "")})


class TheFolder(unittest.TestCase):
    def test_nothing_is_run_sent_or_written_and_no_link_is_followed(self):
        with tempfile.TemporaryDirectory() as outer:
            folder, secret, mark = Path(outer) / "src", Path(outer) / "secret.py", Path(outer) / "ran"
            folder.mkdir()
            secret.write_text("SECRET = 1\n", encoding="utf-8")
            (folder / "setup.py").write_text(f"open({str(mark)!r}, 'w')\nraise SystemExit\n", encoding="utf-8")
            (folder / "conftest.py").write_text(f"open({str(mark)!r}, 'w')\n", encoding="utf-8")
            try:
                (folder / "link.py").symlink_to(secret)
                (folder / "up").symlink_to(outer, target_is_directory=True)
            except OSError:
                self.skipTest("no links here")
            before = sorted(p.name for p in folder.iterdir())
            refuse = mock.Mock(side_effect=AssertionError("not here"))
            with mock.patch.object(socket, "socket", refuse), mock.patch.object(subprocess, "Popen", refuse), mock.patch.object(os, "system", refuse):
                found = building.build(str(folder), Limits())
            self.assertEqual((found.left_out, found.files), ({"a link (not followed)": 2}, {"python": 2}))
            self.assertFalse(mark.exists())
            self.assertEqual(sorted(p.name for p in folder.iterdir()), before)
            self.assertNotIn("setup", sys.modules)

    def test_limits_end_the_reading_and_say_so(self):
        files = {f"d/{n}.py": "x = 1\n" * 10 for n in range(5)}
        self.assertIn("source.max_files", mapped(files, max_files=3).ended)
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "big.py").write_text("#" * 3_000_000, encoding="utf-8")
            deep = Path(folder) / "a/b/c"
            deep.mkdir(parents=True)
            (deep / "x.py").write_text("x = 1", encoding="utf-8")
            read = read_folder(folder, Limits(max_depth=2), Clock(60))
            self.assertEqual(read.left_out, {"a file larger than source.max_file_mb": 1, "a folder deeper than source.max_depth": 1})
        now = [0.0]

        def clock():
            now[0] += 1
            return now[0]
        with tempfile.TemporaryDirectory() as folder:
            for n in range(9):
                (Path(folder) / f"{n}.py").write_text("x = 1", encoding="utf-8")
            self.assertIn("source.max_seconds", building.build(folder, Limits(), Clock(5, clock)).ended)
        with self.assertRaises(ValueError):
            building.build("/nowhere/at/all", Limits())

    def test_what_is_not_understood_is_counted_and_named(self):
        found = mapped({"a.py": "print 'old python'\n", "b.go": "package main", "c.js": "const a = 1; ) ) x y z ( ;\nfoo(1)\n",
                        "d.py": "from flask import Flask\napp = Flask('a')\n@app.route(PATH)\ndef x(): pass\n"})
        self.assertEqual(found.not_understood, {"a python file that could not be parsed (SyntaxError)": 1, "a statement of js": mock.ANY, "the framework: no route was found": 1,
                                                "a route whose path or view is made by the program": 1})
        self.assertEqual(found.examples["a python file that could not be parsed (SyntaxError)"], ["a.py"])
        self.assertEqual(found.left_out, {"Go, a language that is not read here": 1})

    def test_damaged_files_end_and_break_nothing(self):
        text = "class A { m() { return x.map(a => `b ${c}`) } }\nif (a) { b({ c: [1, 2] }) }\n"
        pieces = ["(", "{", "[", "`", "'", "${", "=>", "<", "class ", "function "]
        for language, name in (("js", "a.js"), ("java", "A.java"), ("php", "a.php"), ("ruby", "a.rb"), ("csharp", "a.cs")):
            for at in range(0, len(text), 7):
                for piece in pieces:
                    body = ("<?php " if language == "php" else "") + text[:at] + piece + text[at:at + 30]
                    tokens(body, language)
                    from harness.source_map import sign_reader
                    sign_reader.read(name, language, body)
        nested = mapped({"a.js": "x = " + "(" * 5000, "b.py": "x = " + "(" * 5000, "c.rb": "foo " * 5000, "d.java": "class A {" * 3000})
        self.assertFalse(nested.ended)

    def test_names_of_a_hostile_folder_say_nothing_in_the_report(self):
        name = "a\x1b[31m<b>`x`.py"
        try:
            found = mapped({name: "x = (\n"})
        except OSError:
            self.skipTest("this file system takes no such name")
        text = command.as_text(found) + json.dumps(found.rows())
        for sign in ("\x1b", "<b>", "`"):
            self.assertNotIn(sign, text)

    def test_the_command(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "app.py").write_text(textwrap.dedent(FLASK) + "@app.route('/x')\ndef x():\n    os.system(request.args['v'])\n", encoding="utf-8")
            out = Path(folder) / "map.json"
            said = io.StringIO()
            with contextlib.redirect_stdout(said):
                self.assertEqual(command.main([folder, "--json", str(out)]), 0)
            rows = json.loads(out.read_text(encoding="utf-8"))
        self.assertIn("only a live check confirms", said.getvalue())
        self.assertEqual([(p["class"], p["route"], p["sure"]) for p in rows["paths"]], [("command_injection", "GET /x", "followed step by step")])
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(command.main(["/nowhere/at/all"]), 1)


if __name__ == "__main__":
    unittest.main()
