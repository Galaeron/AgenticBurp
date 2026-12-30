"""app_files: programs of the application read offline (P33). Every file is built here; what they say is in the test."""
import contextlib
import io
import json
import random
import struct
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from harness.advisory_snapshot import AdvisorySnapshot
from harness.app_files import __main__ as command, box, reading
from harness.app_files.box import Limits
from harness.app_files.report import LEAD, LOOKS_LIKE, SHOWN, as_text
from harness.testing_fixtures import app_files as make
from harness.testing_fixtures.machine_speed import allowance

A = "android.intent."


def read(data, name="app.bin", **kw):
    return reading.read(data if isinstance(data, bytes) else data.encode(), name, **{"allowed_hosts": ["shop.test"], **kw})


def said(report, state=None):
    return {n.title for n in report.notes if state in (None, n.state)}


def addresses(report):
    return {r.address for r in report.routes}


class ElectronTests(unittest.TestCase):
    MAIN = """
    const { app, BrowserWindow, shell } = require('electron')   // nodeIntegration: true would be wrong
    const w = new BrowserWindow({ webPreferences: { %s } })
    w.loadURL('%s')
    """

    def app(self, settings, *, url="https://shop.test/app", more="", preload="", package='{"name": "shop", "main": "main.js"}', **files):
        return read(make.archive({"resources/app.asar": make.asar({
            "main.js": self.MAIN % (settings, url) + more, "preload.js": preload, "package.json": package, **files})}))

    def test_settings_that_open_a_window(self):
        for settings in ("nodeIntegration: true, contextIsolation: false, webSecurity: false, sandbox: false",
                         "nodeIntegration:!0,contextIsolation:!1,webSecurity:!1,sandbox:!1"):
            with self.subTest(settings):
                report = self.app(settings)
                self.assertEqual(report.kind, "Electron program")
                self.assertEqual(said(report, SHOWN), {"Electron window with nodeIntegration: true", "Electron window with contextIsolation: false",
                                                       "Electron window with webSecurity: false", "Electron window with sandbox: false"})
                self.assertEqual({n.file for n in report.notes}, {"resources/app.asar!/main.js"})
                self.assertEqual({n.place for n in report.notes}, {"line 3"})

    def test_safe_settings_comments_and_libraries_say_nothing(self):
        report = self.app("nodeIntegration: false, contextIsolation: true, sandbox: true, webSecurity: true",
                          more="/* webPreferences: { webSecurity: false } */\nshell.openExternal('https://shop.test/help')",
                          **{"node_modules/x/index.js": "// electron BrowserWindow\nx = {nodeIntegration: true}; fetch('/api/of/a/library')"})
        self.assertEqual(report.notes, [])
        self.assertEqual(addresses(report), {"https://shop.test/app", "https://shop.test/help"})

    def test_what_a_preload_script_gives_away(self):
        give = "const { contextBridge, ipcRenderer, shell } = require('electron'); contextBridge.exposeInMainWorld('api', %s)"
        for given, title in (("{ ipcRenderer }", "The preload script gives the page the whole ipcRenderer"),
                             ("{ send: ipcRenderer.send }", "The preload script gives the page a function of ipcRenderer as it is"),
                             ("{ send: (c, ...a) => ipcRenderer.send(c, ...a) }", "The preload script lets the page name the channel"),
                             ("{ send: function(c, a) { ipcRenderer.invoke(c, a) } }", "The preload script lets the page name the channel"),
                             ("{ run: (c) => require('child_process').exec(c) }", "The preload script gives the page a way to start programs")):
            with self.subTest(given):
                self.assertIn(title, said(self.app("", preload=give % given), SHOWN))
        self.assertEqual(self.app("", preload=give % "{ save: (text) => ipcRenderer.invoke('save', text) }").notes, [])

    def test_foreign_addresses(self):
        def state(more):
            return [(n.state, n.severity) for n in self.app("", more=more).notes]
        self.assertEqual(state("on('x', (e, url) => shell.openExternal(url))"), [(LEAD, "medium")])
        self.assertEqual(state("on('x', (e, url) => { if (new URL(url).protocol === 'https:') shell.openExternal(url) })"), [(LEAD, "info")])
        self.assertEqual(state("openExternal(url)"), [])     # a function of the program's own

    def test_updates_and_pages_over_http(self):
        self.assertEqual(said(self.app("", url="http://shop.test/app"), SHOWN), {"The program loads its page over http"})
        self.assertEqual(said(self.app("", url="http://localhost:3000/")), set())
        update = {"The program asks for updates over http"}
        self.assertEqual(said(self.app("", more="autoUpdater.setFeedURL({url: 'http://shop.test/up'})"), SHOWN), update)
        self.assertEqual(said(self.app("", package='{"build": {"publish": [{"url": "http://shop.test/up"}]}}'), SHOWN), update)
        for text, found in (("provider: generic\nurl: http://shop.test/up\n", update), ("url: https://shop.test/up\n", set())):
            self.assertEqual(said(read(make.archive({"resources/app-update.yml": text}))), found)

    def test_parts_and_what_the_advisory_file_says(self):
        snapshot = AdvisorySnapshot([{"ecosystem": "npm", "package": "electron", "vulnerable_range": "< 28.1.0", "cve_id": "CVE-1-2"}])
        report = read(make.asar({"package.json": '{"devDependencies": {"electron": "27.0.1"}}',
                                 "node_modules/left/package.json": '{"name": "left", "version": "1.3.0"}'}), snapshot=snapshot)
        parts = {p.name: (p.version, p.known) for p in report.parts}
        self.assertEqual(set(parts), {"electron", "left"})
        self.assertIn("CVE-1-2", parts["electron"][1])
        self.assertIn("no entry", parts["left"][1])


class AndroidTests(unittest.TestCase):
    FORMS = (lambda x: make.binary_xml(x), lambda x: make.binary_xml(x, eight=True), make.packed_xml)

    def both(self, tree, others=None):
        for form in self.FORMS:
            yield read(make.archive({"AndroidManifest.xml": form(tree), **{k: form(v) for k, v in (others or {}).items()}}))

    def test_what_the_manifest_opens(self):
        def part(kind, name, *inside, **values):
            return (kind, {"name": name, **values}, list(inside))
        def seen(action, category="", *data):
            return ("intent-filter", {}, [("action", {"name": A + "action." + action}, []), ("category", {"name": A + "category." + category}, []),
                                          *(("data", d, []) for d in data)])
        tree = make.manifest(
            {"debuggable": True, "allowBackup": True, "usesCleartextTraffic": True},
            part("activity", "Start", seen("MAIN", "LAUNCHER"), exported=True),
            part("activity", "Pay", seen("VIEW", "BROWSABLE", {"scheme": "shop", "host": "pay"}, {"scheme": "https", "host": "shop.test", "path": "/pay/now"}), exported=True),
            part("service", "Sync", exported=True), part("service", "Guarded", exported=True, permission="android.permission.BIND_JOB_SERVICE"),
            part("service", "Own", exported=True, permission="test.shop.SIGNED"), part("service", "Weak", exported=True, permission="test.shop.WEAK"),
            part("receiver", "Closed", exported=False), part("receiver", "Quiet"), part("service", "Off", exported=True, enabled=False),
            part("provider", "Files", exported=True, authorities="test.shop.files"),
            others=[("permission", {"name": "test.shop.SIGNED", "protectionLevel": 2}, []), ("permission", {"name": "test.shop.WEAK", "protectionLevel": 0}, [])])
        for report in self.both(tree):
            self.assertEqual(report.kind, "Android app")
            self.assertEqual(said(report, SHOWN), {"The app can be debugged", "The app's data goes into backups", "The app may talk without encryption"})
            self.assertEqual(said(report, LEAD), {"Other apps can start the activity Pay", "Other apps can start the service Sync",
                                                  "Other apps can start the service Weak", "Other apps can ask the provider Files"})
            self.assertEqual(addresses(report), {"https://shop.test/pay/now"})
            self.assertTrue(any("shop://pay" in f for f in report.facts))

    def test_a_closed_app_says_nothing(self):
        for report in self.both(make.manifest({"debuggable": False, "allowBackup": False, "usesCleartextTraffic": False})):
            self.assertEqual(report.notes, [])

    def test_what_is_so_by_default_is_a_lead(self):
        tree = make.manifest({}, ("receiver", {"name": "Old"}, [("intent-filter", {}, [])]), target=26)
        for report in self.both(tree):
            self.assertEqual(said(report, SHOWN), set())
            self.assertEqual(said(report, LEAD), {"The app's data may go into backups", "The app may talk without encryption", "Other apps can start the receiver Old"})

    def test_attributes_known_by_their_number_only(self):
        data = make.binary_xml(make.manifest({"debuggable": True}), numbers={"debuggable": 0x0101000F, "name": 0x01010003})
        self.assertEqual(said(read(make.archive({"AndroidManifest.xml": data})), SHOWN), {"The app can be debugged"})

    def test_network_rules_and_file_providers(self):
        rules = ("network-security-config", {}, [
            ("base-config", {"cleartextTrafficPermitted": False}, [("trust-anchors", {}, [("certificates", {"src": "system"}, [])])]),
            ("domain-config", {"cleartextTrafficPermitted": True}, [("domain", {"includeSubdomains": True}, ["old.shop.test"]),
                                                                  ("trust-anchors", {}, [("certificates", {"src": "user"}, [])])]),
            ("domain-config", {"cleartextTrafficPermitted": True}, [("domain", {}, ["10.0.2.2"])]),
            ("debug-overrides", {}, [("trust-anchors", {}, [("certificates", {"src": "user"}, [])])])])
        wide = ("paths", {}, [("root-path", {"name": "all", "path": "."}, []), ("files-path", {"name": "own", "path": "."}, []),
                              ("external-path", {"name": "one", "path": "photos/"}, [])])
        for report in self.both(make.manifest({"allowBackup": False}), {"res/xml/a.xml": rules, "res/b.xml": wide}):
            self.assertEqual(said(report, SHOWN), {
                "The app may talk to old.shop.test without encryption", "The app trusts certificates the user adds, for old.shop.test",
                "A file provider may hand out every file the app can read"})
            self.assertIn("https://old.shop.test/", addresses(report))

    def test_texts_of_the_code_and_the_resources(self):
        report = read(make.archive({
            "classes.dex": make.dex(["Landroid/app/Activity;", "https://shop.test/api/v2/", "/api/orders", "users/{id}/cards", "/system/bin/su", "text/plain", make.TOKEN]),
            "resources.arsc": make.resources({"base_url": "https://api.other.test/v1?key=12", "payment_secret": "q8Zr2Lw9Xk4Tn7Vb3Mc6Hd1J", "app_name": "Shop"})}))
        standing = {r.address: r.standing for r in report.routes}
        self.assertEqual(standing, {"https://shop.test/api/v2/": "in scope", "/api/orders": "no host", "/users/{id}/cards": "no host",
                                    "https://api.other.test/v1?key=": "out of scope"})
        self.assertEqual({s.kind: s.state for s in report.secrets}, {"GitHub token": SHOWN, "Value named secret": LEAD})


class AppleTests(unittest.TestCase):
    def ipa(self, more, **files):
        base = {"CFBundleIdentifier": "test.shop", "CFBundleShortVersionString": "3.1"}
        for binary in (True, False):
            yield read(make.archive({"Payload/Shop.app/Info.plist": make.plist({**base, **more}, binary=binary), **files}))

    def test_exceptions_of_transport_security(self):
        rules = {"NSAllowsArbitraryLoads": True, "NSExceptionDomains": {
            "old.shop.test": {"NSExceptionAllowsInsecureHTTPLoads": True, "NSExceptionMinimumTLSVersion": "TLSv1.0"}, "new.shop.test": {}, "localhost": {"NSExceptionAllowsInsecureHTTPLoads": True}}}
        for report in self.ipa({"NSAppTransportSecurity": rules, "CFBundleURLTypes": [{"CFBundleURLSchemes": ["shop"]}]}):
            self.assertEqual(report.kind, "iOS app")
            self.assertEqual(said(report, SHOWN), {"The app may talk to every host without encryption", "The app may talk to old.shop.test without encryption",
                                                   "The app takes an old TLS version from old.shop.test"})
            self.assertTrue(any("shop://" in f for f in report.facts))
            self.assertIn("https://new.shop.test/", addresses(report))

    def test_the_files_of_one_program_are_one_finding(self):
        rights = make.plist({"com.apple.security.cs.disable-library-validation": True}, binary=False)
        part = b"\xcf\xfa\xed\xfe" + bytes(64) + b"\xfa\xde\x71\x71" + struct.pack(">I", len(rights) + 8) + rights
        report = read(make.archive({**{f"One.app/Contents/{i}": part for i in range(5)}, "Two.app/Contents/x": part}))
        self.assertEqual([(n.file, n.evidence) for n in report.notes], [
            ("One.app", "5 files: One.app/Contents/0, One.app/Contents/1, One.app/Contents/2 ..."), ("Two.app/Contents/x", "")])

    def test_a_closed_app_and_a_library_say_nothing(self):
        loose = make.plist({"CFBundleIdentifier": "lib", "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}})
        for report in self.ipa({"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": False}}, **{"Payload/Shop.app/Frameworks/L.framework/Info.plist": loose}):
            self.assertEqual(report.notes, [])

    def test_entitlements(self):
        def rights(on):
            return make.plist({"get-task-allow": on, "com.apple.developer.associated-domains": ["applinks:shop.test"]}, binary=False)
        signed = lambda on: b"\xcf\xfa\xed\xfe" + bytes(64) + b"\xfa\xde\x71\x71" + struct.pack(">I", len(rights(on)) + 8) + rights(on)  # noqa: E731
        profile = lambda on: b"\x30\x82\x01" + make.plist(  # noqa: E731
            {"Entitlements": {"get-task-allow": on, "com.apple.developer.associated-domains": ["applinks:shop.test"]}}, binary=False) + b"\0sig"
        for name, form in (("Payload/Shop.app/Shop", signed), ("Payload/Shop.app/embedded.mobileprovision", profile)):
            for on in (True, False):
                with self.subTest(name, on=on):
                    report = read(make.archive({name: form(on)}))
                    self.assertEqual(said(report), {"A debugger may attach to the app"} if on else set())
                    self.assertIn("https://shop.test/", addresses(report))


class ContractTests(unittest.TestCase):
    def contract(self, body, pragma="0.8.20", more=""):
        return read(f"pragma solidity {pragma};\n{more}\ncontract Shop {{\n address public owner;\n modifier onlyOwner() {{ require(msg.sender == owner); _; }}\n"
                    f" constructor() {{ owner = msg.sender; }}\n{body}\n}}\n", "Shop.sol")

    def test_what_reading_shows(self):
        for body, title in (
                ("function end() public { selfdestruct(payable(msg.sender)); }", "Anyone can destroy the contract with Shop.end"),
                ("function setOwner(address who) external { owner = who; }", "Anyone can take over the contract with Shop.setOwner"),
                ("function pay() public { require(tx.origin == owner); }", "tx.origin decides who may do this"),
                ("function pay() public { if (owner != tx.origin) revert(); }", "tx.origin decides who may do this")):
            with self.subTest(body):
                self.assertEqual(said(self.contract(body), SHOWN), {title})

    def test_what_is_guarded_or_no_such_thing(self):
        for body in ("function end() public onlyOwner { selfdestruct(payable(owner)); }",
                     "function end() public { require(msg.sender == owner); selfdestruct(payable(owner)); }",
                     "function end() internal { selfdestruct(payable(owner)); }",
                     "function setOwner(address who) external { _checkOwner(); owner = who; }",
                     "function look() public { address owner = msg.sender; emit Seen(owner); }",
                     "function drop() public { owner = address(0); }",
                     "function noContract() public { require(tx.origin == msg.sender); }",
                     "// function end() public { selfdestruct(payable(msg.sender)); }",
                     'function say() public pure returns (string memory) { return "function x() public { selfdestruct(y); }"; }'):
            with self.subTest(body):
                self.assertEqual(self.contract(body).notes, [])
        self.assertEqual(said(read("pragma solidity 0.8.20;\ninterface I { function setOwner(address who) external; }", "I.sol")), set())

    def test_what_another_place_could_guard_is_a_lead(self):
        for body in ("function end() public lockedOut { selfdestruct(payable(msg.sender)); }",
                     "function setOwner(address who) external { gate(); owner = who; }", "function setOwner(address who) external { admin = who; }"):
            with self.subTest(body):
                report = self.contract(body)
                self.assertEqual((said(report, SHOWN), len(said(report, LEAD))), (set(), 1))

    def test_a_condition_makes_it_a_lead(self):
        for body in ("function setup() external { if (owner == address(0)) { owner = msg.sender; } }",
                     "function setup(address o) external { if (done) { return; } done = true; owner = o; }",
                     "function setup(address o) external { require(!done); owner = o; }", "function setup(address o) external { owner = o; require(gate); }",
                     "function setup(address o) external { assembly { if sload(0) { stop() } } owner = o; }",
                     "function end() external { if (late) { selfdestruct(payable(msg.sender)); } }"):
            with self.subTest(body):
                report = self.contract(body)
                self.assertEqual([(n.state, n.severity) for n in report.notes], [(LEAD, "medium")])
                self.assertIn("the first caller may do it, once", report.notes[0].evidence)

    def test_a_name_that_hides_the_contracts_own_is_none(self):
        for body in ("function mk(address o) external { address owner; owner = o; }", "function mk(address owner, address o) external { owner = o; }",
                     "function mk(address o) external returns (address owner) { owner = o; }"):
            with self.subTest(body):
                self.assertEqual(self.contract(body).notes, [])
        both = "function mk(address o) external { address admin; admin = o; owner = o; }"
        self.assertEqual(said(self.contract(both), SHOWN), {"Anyone can take over the contract with Shop.mk"})

    def test_places_where_nothing_goes_on_a_chain(self):
        text = f'pragma solidity 0.7.6;\ncontract A {{ address owner; function f(address o) public {{ owner = o; }} }}\n// PRIVATE_KEY="{make.CHAIN_KEY}"\n'
        for path, key in (("test/A.sol", LEAD), ("src/mocks/A.sol", LEAD), ("ext/TokenMock.sol", LEAD), ("a/MockToken.sol", LEAD), ("b/PoolHarness.sol", LEAD),
                          ("src/A.t.sol", LEAD), ("README.md", LEAD), ("script/Deploy.s.sol", SHOWN), ("src/A.sol", SHOWN), ("hardhat.config.js", SHOWN)):
            with self.subTest(path):
                report = read(make.archive({path: text}))
                self.assertEqual([(s.state, s.severity) for s in report.secrets if "chain" in s.kind], [(key, "critical" if key == SHOWN else "low")])
                if key == LEAD or path.endswith(".s.sol"):
                    self.assertEqual({(n.state, n.severity) for n in report.notes} - {(LEAD, "low")}, set())
                elif path == "src/A.sol":
                    self.assertIn(("critical", SHOWN), {(n.severity, n.state) for n in report.notes})

    def test_a_bound_of_the_curve_is_no_key(self):
        for value in ("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140", "0" * 52 + "123456789abc"):
            self.assertEqual(read(f"_bound(privateKey, 1, 0x{value})", "a.txt").secrets, [])

    def test_compilers(self):
        old = "Written for a compiler older than 0.8"
        for pragma, shown, lead in (("^0.4.24", {old}, set()), ("0.7.6", {old}, set()), (">=0.6.0", set(), {old}), (">=0.6.0 <0.8.0", {old}, set()),
                                    ("^0.8.4", set(), set())):
            with self.subTest(pragma):
                report = self.contract("", pragma)
                self.assertEqual((said(report, SHOWN), said(report, LEAD)), (shown, lead))
        self.assertEqual([(p.name, p.version) for p in self.contract("", "0.7.6").parts], [("solc", "0.7.6")])

    def test_keys_in_scripts(self):
        known = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
        for text, state in ((f'PRIVATE_KEY="{make.CHAIN_KEY}"', SHOWN), (f'accounts: ["0x{make.CHAIN_KEY}"]', SHOWN), (f"PRIVATE_KEY={make.CHAIN_KEY}", SHOWN),
                            (f"accounts: ['{known}']", LOOKS_LIKE), (f"tx_hash = '0x{make.CHAIN_KEY}'", None), ("PRIVATE_KEY=" + "0" * 64, None),
                            ("PRIVATE_KEY=" + "f" * 64, None)):
            with self.subTest(text):
                rows = [s for s in read(text, "deploy.txt").secrets if "chain" in s.kind]
                self.assertEqual([s.state for s in rows], [state] if state else [])
                self.assertNotIn(make.CHAIN_KEY, as_text(read(text, "deploy.txt").rows()))

    def test_an_interface(self):
        rows = [{"type": "function", "name": n, "stateMutability": s, "inputs": []} for n, s in (("setOwner", "nonpayable"), ("owner", "view"))]
        for data in (rows, {"contractName": "Shop", "abi": rows}):
            report = read(json.dumps(data), "Shop.json")
            self.assertEqual([(n.state, n.evidence) for n in report.notes], [(LEAD, "setOwner; 1 of 2 functions change something")])


class SecretTests(unittest.TestCase):
    def test_a_value_is_never_shown(self):
        password = "Tr4vel!ing-Salesman"
        text = (f"const t = '{make.TOKEN}'\nconst db = 'postgres://shop:{password}@db.shop.test/x'\n"
                f"fetch('https://shop.test/hook/{make.TOKEN}?t={password}')\nconst apiSecret = 'k3J9x!vQ2m8Z'\n{make.PEM}")
        report = read(make.archive({"src/app.js": text, f"{make.TOKEN}.txt": "fetch('/api/of/a/file')"}))
        rows = report.rows()
        self.assertIn("/api/of/a/file", {r["address"] for r in rows["routes"]})      # its file is named by a token
        self.assertEqual({s["kind"]: s["state"] for s in rows["secrets"]}, {
            "GitHub token": SHOWN, "Login in a postgres address": SHOWN, "Value named Secret": LEAD, "Private key": SHOWN})
        for shown in (json.dumps(rows), as_text(rows)):
            for value in (make.TOKEN, password, "k3J9x!vQ2m8Z", make.PEM_BODY, make.TOKEN[8:28]):
                self.assertNotIn(value, shown)

    def test_look_alikes(self):
        for path, text in (("src/a.js", "k = 'AKIAIOSFODNN7EXAMPLE'"), ("node_modules/x/key.js", make.PEM), ("test/fixtures/key.pem", make.PEM)):
            with self.subTest(path):
                self.assertEqual({s.state for s in read(make.archive({path: text})).secrets}, {LOOKS_LIKE})
        begin, end = "-----BEGIN " + "PRIVATE KEY-----", "-----END " + "PRIVATE KEY-----"
        for text in (f"if (s.startsWith('{begin}')) return s.endsWith('{end}')", f"{begin}\n" + "A" * 64 + f"\n{end}", f"{begin}\n...\n{end}",
                     "password: 'Password'", "names = ['PasswordMgr', 'HTTPPasswordMgrWithPriorAuthAndDefaultRealm']",
                     "password_mgr = 'request.HTTPPasswordMgrWithDefaultRealm2(x9)'", "password: '${PASSWORD}'", "api_key = 'your_api_key_here'", "secret: 'settings.secret'",
                     "https://user:pass@shop.test/", "passwordLabel = 'Enter-a-password'"):
            with self.subTest(text):
                self.assertEqual([s for s in read(text, "a.js").secrets if s.state != LOOKS_LIKE], [])

    def test_a_locked_key_is_named_so(self):
        text = "-----BEGIN RSA PRIVATE " + "KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n" + make.PEM_BODY + "\n-----END RSA PRIVATE " + "KEY-----"
        self.assertEqual([s.kind for s in read(text, "k.pem").secrets], ["Private key, locked by a password"])

    def test_no_control_character_of_a_name_reaches_the_terminal(self):
        report = read(make.archive({"a\x1b[2Jb.js": f"t = '{make.TOKEN}'"}))
        self.assertNotIn("\x1b", as_text(report.rows()))


class HostileFileTests(unittest.TestCase):
    def test_names_and_links_that_point_out(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(folder))
        before = sorted(Path(folder).rglob("*"))
        for data in (make.archive({"in/../../x.js": "fetch('/api/x')"}, links={"in/l": "../../etc/passwd", "in/ok": "../b"}),
                     make.tar({"in/../../x.js": "fetch('/api/x')"}, links={"in/l": "../../etc/passwd", "in/ok": "../b"}),
                     make.asar({"x.js": "fetch('/api/x')"}, extra={"l": {"link": "../../etc/passwd"}, "ok": {"link": "x.js"}})):
            with self.subTest(data[:4]), contextlib.chdir(folder), mock.patch("builtins.open", side_effect=AssertionError("a file was opened")):
                report = read(data)
                self.assertEqual(addresses(report), {"/api/x"})
                self.assertEqual(sum("link that points out" in t for t in report.incomplete), 1)
                self.assertTrue(any("2 links were not followed" in f for f in report.facts))
        self.assertEqual(sorted(Path(folder).rglob("*")), before)

    def test_bombs(self):
        bomb = make.archive({"a.txt": b"\0" * 40_000_000})
        report = read(bomb)
        self.assertTrue(any("unpacks far larger" in t for t in report.incomplete), report.incomplete)
        # Many entries that share one body: the sum counts.
        report = read(make.archive({f"{i}.txt": b"abcdefgh" * 100_000 for i in range(10)}), limits=Limits(max_unpacked_mb=3))
        self.assertTrue(any("max_unpacked_mb" in t for t in report.incomplete))
        report = read(make.archive({f"{i}": "x" for i in range(200)}), limits=Limits(max_entries=50))
        self.assertTrue(any("max_entries" in t for t in report.incomplete))
        inner = b"fetch('/api/x')"
        for _ in range(8):
            inner = make.archive({"in": inner})
        self.assertTrue(any("max_depth" in t for t in read(inner).incomplete))
        self.assertTrue(any("max_file_mb" in t for t in read(b"x" * (1 << 20) + b"x", limits=Limits(max_file_mb=1)).incomplete))

    def test_the_time_is_over(self):
        ticks = iter(range(0, 100_000, 40))
        spent = box.Box(Limits(max_seconds=100), clock=lambda: next(ticks))
        report = read(make.archive({f"{i}.js": "x" for i in range(50)}), box=spent)
        self.assertTrue(any("max_seconds" in t for t in report.incomplete))

    def test_files_that_are_not_what_they_say(self):
        script = "fetch('/api/x')"
        report = read(make.archive({"logo.png": script, "classes.dex": script, "AndroidManifest.xml": script, "Info.plist": script}))
        self.assertEqual(addresses(report), {"/api/x"})
        self.assertEqual(said(report), set())
        for data in (b"", b"PK\x03\x04", b"PK\x05\x06" + bytes(18), b"dex\n035\0", b"\x03\0\x08\0", b"\x02\0\x0c\0", b"bplist00", b"\x1f\x8b\x08", b"{" * 100_000):
            with self.subTest(data[:9]):
                self.assertEqual(said(read(data)), set())

    def test_a_file_cut_in_the_middle(self):
        whole = make.archive({"a.js": "fetch('/api/x')", "b.js": random.Random(1).randbytes(50_000)})
        report = read(whole[:len(whole) // 2])
        self.assertEqual(addresses(report), {"/api/x"})
        self.assertTrue(any("cut off" in t for t in report.incomplete))

    def test_encrypted_and_unknown_packing_is_named(self):
        data = bytearray(make.archive({"a.js": "x" * 100}))
        at = data.rfind(b"PK\x01\x02")
        self.assertEqual(read(bytes(data[:at + 8] + b"\1" + data[at + 9:])).incomplete, [])    # the mark alone: nothing is encrypted
        for offset, value, words in ((8, 1, "encrypted"), (10, 97, "method 97")):
            changed = bytearray(data)
            changed[at + offset] = value
            changed[at - 3] ^= 0x55 if value == 1 else 0
            self.assertTrue(any(words in t for t in read(bytes(changed)).incomplete))

    def test_a_shared_list_that_unfolds_is_read_once(self):
        row = "x"
        for _ in range(40):
            row = [row, row]
        report = read(make.plist({"CFBundleIdentifier": "x", "CFBundleURLTypes": row, "NSAppTransportSecurity": {"NSExceptionDomains": row}}), "Info.plist")
        self.assertEqual(said(report), set())

    def samples(self):
        tree = make.manifest({"debuggable": True}, ("activity", {"name": "x", "exported": True}, []))
        return {"axml": make.binary_xml(tree), "packed.xml": make.packed_xml(tree), "dex": make.dex(["/api/x", "b" * 200, make.TOKEN]),
                "arsc": make.resources({"a": "/api/x", "b": "two"}), "asar": make.asar({"a/b.js": "BrowserWindow({sandbox:!1})", "package.json": "{}"}),
                "zip": make.archive({"a.js": "fetch('/api/x')" * 9, "b": "x"}), "tar": make.tar({"a.js": "x"}, links={"l": "a"}),
                "plist": make.plist({"CFBundleIdentifier": "x", "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}}),
                "xml.plist": make.plist({"CFBundleIdentifier": "x"}, binary=False), "sol": b"pragma solidity ^0.4.1;\ncontract A { function f() public { selfdestruct(x); } }",
                "abi.json": json.dumps([{"type": "function", "name": "kill", "inputs": []}]).encode()}

    def test_a_thousand_damaged_files_of_each_kind(self):
        dice = random.Random(33)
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


class CommandTests(unittest.TestCase):
    def run_it(self, *args, files=None):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        for name, data in (files or {}).items():
            Path(folder.name, name).write_bytes(data)
        loaded = command.load_config()
        loaded.typed.server.allowed_hosts = ["shop.test"]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.chdir(folder.name), mock.patch.object(command, "load_config", return_value=loaded), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch("socket.socket.connect", side_effect=AssertionError("something was sent")):
            code = command.main(list(args))
            return code, out.getvalue(), err.getvalue(), {p.name: p.read_text() for p in Path(folder.name).glob("*.json")}

    APP = make.archive({"classes.dex": make.dex(["/api/orders", "https://shop.test/api/items?q=1", "/api/orders/delete", "/api/users/{id}", "https://else.test/x"])})

    def test_the_routes_start_a_run(self):
        code, out, _, files = self.run_it("app.apk", "--json", "r.json", "--target", "https://shop.test/start", "--out", "run.json", files={"app.apk": self.APP})
        self.assertEqual(code, 0)
        body = json.loads(files["run.json"])
        self.assertEqual((body["base_url"], {e["url"] for e in body["seed_exchanges"]}),
                         ("https://shop.test/", {"https://shop.test/api/orders", "https://shop.test/api/items?q="}))
        from harness.server_routes_investigate import InvestigateRequest
        self.assertEqual(len(InvestigateRequest(**body).seed_exchanges), 2)
        for words in ("1 (another origin)", "1 (a value to fill in)", "1 (reads like a state change)", "out of scope, never contacted (1)"):
            self.assertIn(words, out)
        self.assertEqual(json.loads(files["r.json"])[0]["file"], "app.apk")

    def test_what_it_refuses(self):
        for args, words in ((("none.apk",), "no file"), (("a", "--target", "https://else.test/", "--out", "r.json"), "not in server.allowed_hosts"),
                            (("a", "--target", "ftp://shop.test/", "--out", "r.json"), "http or https")):
            with self.subTest(args):
                code, _, err, files = self.run_it(*args, files={"a": b"x"})
                self.assertEqual((code, files), (1, {}))
                self.assertIn(words, err)
        with self.assertRaises(SystemExit):
            self.run_it("a", "--out", "x")

    def test_the_limits_come_from_the_settings(self):
        loaded = command.load_config()
        self.assertEqual(Limits(**loaded.typed.app_files.model_dump()), Limits())


if __name__ == "__main__":
    unittest.main()
