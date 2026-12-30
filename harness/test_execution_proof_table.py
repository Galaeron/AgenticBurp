"""The rule of the payload table, checked on every entry: a payload calls our own listener and does
nothing else. Each condition is also broken once, to show that the check sees it."""
import ast
import base64
import re
import unittest
from dataclasses import replace
from pathlib import Path

from harness.testing_fixtures.execution_engines import object_host
from harness.validators import execution_proof_table as table
from harness.validators.execution_proof_table import ENTRIES, FETCHES, JAVA, LEFT_OUT, RESOLVES, Entry
from harness.validators.ssti_validator import _SYNTAXES

HARNESS = Path(__file__).resolve().parent
ZONE = "oob.example.org"
TOKENS = ("oob" + "3f" * 16, "oob" + "a1" * 16)

# What no payload may name, whatever the engine: a command, a process, a file, the environment, a write,
# a wait, reflection, an import, an engine's sandbox internals, or a class of a known gadget chain.
FORBIDDEN = re.compile(
    r"exec|system|popen|spawn|process|runtime|shell|cmd|bash|/bin|powershell|eval|assert|file_get|fopen|readfile|"
    r"\bopen\b|File\b|IO\.|/etc|passwd|\benv|getenv|ENV|\$_|\bputs?\b|write|unlink|delete|rename|mkdir|sleep|delay|wait|benchmark|"
    r"import|require|include|load|__|class\b|getClass|forName|constructor|prototype|send\(|method|invoke|reflect|"
    r"self|config|request|session|this\.|global|param|\bset\b|assign|"
    r"InvokerTransformer|TemplatesImpl|commons|BeanComparator|AnnotationInvocation|LazyMap|Groovy|JRMP|jndi|ldap|rmi|`|\||;|&",
    re.IGNORECASE)
# The one place a listed word is the documented name of the call itself.
ALLOWED = {("Smarty", "twin"): "|default:''", ("Smarty", "attack"): "{fetch file='"}     # the attribute's name
# Exactly what each payload is, around its address.
FORMS = {
    "Smarty": (r"\{fetch file='A'\}", r"\{'A'\|default:''\}"),
    "Laravel Blade": (r"\{\{ Http::get\('A'\) \}\}", r"\{\{ urldecode\('A'\) \}\}"),
    "ERB": (r"<%= Net::HTTP\.get\(URI\('A'\)\) %>", r"<%= Kernel\.String\(URI\('A'\)\) %>"),
    "Haml or Slim": (r"#\{Net::HTTP\.get\(URI\('A'\)\)\}", r"#\{Kernel\.String\(URI\('A'\)\)\}"),
}


def address(entry: Entry, token: str) -> str:
    return f"http://127.0.0.1:8123/{token}" if entry.effect == FETCHES else f"{token}.{ZONE}"


def text_of(entry: Entry, payload: str) -> str:
    """The payload as text; an object's bytes one character each."""
    return base64.b64decode(payload, validate=True).decode("latin-1") if entry.format == JAVA else payload


def faults(entry: Entry) -> list[str]:
    """Every condition of the rule that `entry` breaks."""
    found: list[str] = []
    ours = address(entry, TOKENS[0])
    try:
        texts = {"attack": text_of(entry, entry.attack(ours)), "twin": text_of(entry, entry.twin(ours))}
        other = text_of(entry, entry.attack(address(entry, TOKENS[1])))
    except ValueError as exc:
        return [f"cannot be built: {exc}"]
    if not entry.source.strip() or not entry.does.strip():
        found.append("no source or no words for what it shows")
    if entry.effect not in (FETCHES, RESOLVES):
        found.append("not one of the two effects")
    if bool(entry.syntaxes) == bool(entry.format):
        found.append("neither a template entry nor an object entry")
    if len(entry.attack(ours)) != len(entry.twin(ours)):
        found.append("the twin has another length")
    if texts["attack"] == texts["twin"]:
        found.append("the twin is the payload")
    for side, text in texts.items():
        if text.count(ours) != 1 or text.count(TOKENS[0]) != 1:
            found.append(f"{side}: not exactly one address")
        rest = text.replace(ours, "").replace(ALLOWED.get((entry.name, side), "\0"), "")
        if re.search(r"https?:|//|\d+\.\d+\.\d+\.\d+|\.(?:com|net|org|io)\b", rest.replace("java.net.URL", "")):
            found.append(f"{side}: a second address")
        if entry.format == JAVA:
            names = set(re.findall(r"java[.\w/]+", rest))
            if names != {"java.util.HashMap", "java.net.URL", "java/lang/String"}:
                found.append(f"{side}: other classes {sorted(names)}")
        elif re.search(FORBIDDEN, rest):
            found.append(f"{side}: more than the one call ({re.search(FORBIDDEN, rest)[0]})")
    if other != texts["attack"].replace(TOKENS[0], TOKENS[1]):
        found.append("something other than the address differs between two requests")
    return found


class RuleTests(unittest.TestCase):
    def test_every_entry_keeps_the_rule(self):
        for entry in ENTRIES:
            with self.subTest(entry=entry.name):
                self.assertEqual(faults(entry), [])

    def test_the_forms_are_exactly_these(self):
        for entry in ENTRIES:
            if entry.format == JAVA:
                continue
            ours = address(entry, TOKENS[0])
            for form, payload in zip(FORMS[entry.name], (entry.attack(ours), entry.twin(ours)), strict=True):
                self.assertRegex(payload, "^" + form.replace("A", re.escape(ours)) + "$")
        self.assertEqual({e.name for e in ENTRIES}, set(FORMS) | {"Java"})

    def test_an_address_that_is_not_the_listeners_is_refused(self):
        token = TOKENS[0]
        bad = {FETCHES: ("http://127.0.0.1:8123/x", "https://127.0.0.1:8123/" + token, f"http://h:1/{token}?u=admin",
                         f"http://h:1/{token}'", f"http://u@h:1/{token}", f"file:///{token}", f"http://h:1/{token}\n", "",
                         f"http://h/{token}", f"http://h:1/a/{token}"),
               RESOLVES: (token, f"admin.{token}.{ZONE}", f"{token}.{ZONE}/x", f"{token}..org", "localhost", f"{token}.A.org",
                          f"{token}.{ZONE}\n", f"{token}.{'a.' * 200}org")}
        for entry in ENTRIES:
            for text in bad[entry.effect]:
                for make in (entry.attack, entry.twin):
                    with self.subTest(entry=entry.name, address=text), self.assertRaises(ValueError):
                        make(text)

    def test_the_check_sees_each_condition_broken(self):
        smarty = next(e for e in ENTRIES if e.name == "Smarty")
        java = next(e for e in ENTRIES if e.format == JAVA)
        broken = {
            "a second address": replace(smarty, build=lambda a: f"{{fetch file='{a}'}}http://h/", inert=lambda a: f"{{'{a}'|default:''}}http://h/"),
            "the address twice": replace(smarty, build=lambda a: f"{{fetch file='{a}{a}'}}"),
            "a command": replace(smarty, build=lambda a: f"{{system('{a}')}}   "),
            "a file": replace(smarty, build=lambda a: f"{{fetch file='{a}'}}{{fetch file='/etc/hosts'}}"),
            "an environment value": replace(smarty, build=lambda a: f"{{fetch file='{a}'}}{{$smarty.env.PATH}}"),
            "reflection": replace(smarty, build=lambda a: f"{{'{a}'.__class__}}"),
            "a wait": replace(smarty, build=lambda a: f"{{fetch file='{a}'}}{{sleep(5)}}"),
            "a second stage": replace(smarty, build=lambda a: f"{{fetch file='{a}' assign='x'}}{{eval var=$x}}"),
            "a longer twin": replace(smarty, inert=lambda a: f"{{'{a}'|default:''}} "),
            "a twin that is the payload": replace(smarty, inert=smarty.build),
            "no source": replace(smarty, source=" "),
            "another effect": replace(smarty, syntaxes=(), format=""),
            "something of its own in each request": replace(smarty, build=lambda a: f"{{fetch file='{a}'}}{a[-2:]}"),
            "a foreign class": replace(java, build=lambda a: base64.b64encode(
                table.java_lookup_object(a, -1).replace(b"java.util.HashMap", b"java.util.HashSet")).decode()),
        }
        for what, entry in broken.items():
            with self.subTest(what=what):
                self.assertTrue(faults(entry))

    def test_only_the_table_makes_a_payload(self):
        """No other module of the harness holds the forms, and the stage takes them from here."""
        forms = re.compile(r"Net::HTTP|Http::get\(|fetch file=|java_lookup_object|HashMap\"")
        holders = {p.relative_to(HARNESS).as_posix() for p in HARNESS.rglob("*.py")
                   if forms.search(p.read_text(encoding="utf-8")) and not p.name.startswith("test_")
                   and "testing_fixtures" not in p.parts}
        # The source map names Ruby's web library to find calls of it in the source it reads, and no other form.
        self.assertEqual(set(forms.findall((HARNESS / "source_map/rules.py").read_text(encoding="utf-8"))), {"Net::HTTP"})
        self.assertEqual(holders - {"source_map/rules.py"}, {"validators/execution_proof_table.py"})
        for name in ("execution_proof", "execution_proof_table", "java_object_proof"):
            tree = ast.parse((HARNESS / f"validators/{name}.py").read_text(encoding="utf-8"))
            imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
            self.assertFalse(imported & {"subprocess", "os", "pickle", "socket", "ctypes", "shutil"}, name)

    def test_which_entries_fit_which_engine(self):
        names = {s: [e.name for e in table.for_syntax(s)] for s in _SYNTAXES}
        self.assertEqual(names, {"{{%s}}": ["Smarty", "Laravel Blade"], "${%s}": [], "#{%s}": ["Haml or Slim"],
                                 "${{%s}}": [], "<%%= %s %%>": ["ERB"], "{%s}": ["Smarty"]})
        self.assertTrue(all(s in _SYNTAXES for e in ENTRIES for s in e.syntaxes))
        self.assertEqual([e.name for e in table.for_format(JAVA)], ["Java"])
        for name in ("php", "dotnet_viewstate"):
            self.assertEqual(table.for_format(name), ())
            self.assertTrue(LEFT_OUT[name])
        self.assertEqual(table.for_format(""), ())

    def test_code_execution_is_said_only_where_the_call_shows_it(self):
        for entry in ENTRIES:
            self.assertEqual("code execution" in entry.does, entry.runs_code, entry.name)
        self.assertEqual({e.name for e in ENTRIES if e.runs_code}, {"Laravel Blade", "ERB", "Haml or Slim"})


# The object for the host "aaaa.oob.test", part by part. The same bytes came from the serializer
# of OpenJDK 21 for such a map (written only; nothing here or there was read back).
PARTS = (
    ("stream magic and version", "aced 0005"),
    ("an object, whose class is described next", "73 72"),
    ("class name, 17 bytes: java.util.HashMap", "0011 6a6176612e7574696c2e486173684d6170"),
    ("its serialVersionUID", "0507dac1c31660d1"),
    ("flags: serializable, writes data of its own", "03"),
    ("two fields", "0002"),
    ("float loadFactor", "46 000a 6c6f6164466163746f72"),
    ("int threshold", "49 0009 7468726573686f6c64"),
    ("end of the class, no superclass to describe", "78 70"),
    ("loadFactor 0.75, threshold 12", "3f400000 0000000c"),
    ("eight bytes of the map's own: 16 buckets, 1 entry", "77 08 00000010 00000001"),
    ("the key: an object, whose class is described next", "73 72"),
    ("class name, 12 bytes: java.net.URL", "000c 6a6176612e6e65742e55524c"),
    ("its serialVersionUID", "962537361afce472"),
    ("flags: serializable, writes data of its own", "03"),
    ("seven fields", "0007"),
    ("int hashCode", "49 0008 68617368436f6465"),
    ("int port", "49 0004 706f7274"),
    ("String authority, with the type's name", "4c 0009 617574686f72697479 74 0012 4c6a6176612f6c616e672f537472696e673b"),
    ("String file, type as above", "4c 0004 66696c65 71 007e0003"),
    ("String host", "4c 0004 686f7374 71 007e0003"),
    ("String protocol", "4c 0008 70726f746f636f6c 71 007e0003"),
    ("String ref", "4c 0003 726566 71 007e0003"),
    ("end of the class, no superclass to describe", "78 70"),
    ("hashCode -1: not computed yet, so it is computed when the map asks", "ffffffff"),
    ("port -1: none given", "ffffffff"),
    ("authority aaaa.oob.test", "74 000d 616161612e6f6f622e74657374"),
    ("file /", "74 0001 2f"),
    ("host: the same string as authority", "71 007e0005"),
    ("protocol http", "74 0004 68747470"),
    ("ref: none", "70"),
    ("end of the URL's data", "78"),
    ("the value: null", "70"),
    ("end of the map's data", "78"),
)


class JavaObjectTests(unittest.TestCase):
    def test_the_bytes_are_the_fixtures_part_by_part(self):
        made, at = table.java_lookup_object("aaaa.oob.test", -1), 0
        for what, text in PARTS:
            part = bytes.fromhex(text)
            self.assertEqual(made[at:at + len(part)].hex(), part.hex(), what)
            at += len(part)
        self.assertEqual(at, len(made))

    def test_the_twin_differs_in_the_stored_hash_code_only(self):
        entry = table.for_format(JAVA)[0]
        attack, twin = (base64.b64decode(make(f"{TOKENS[0]}.{ZONE}")) for make in (entry.attack, entry.twin))
        different = [i for i, (a, b) in enumerate(zip(attack, twin, strict=True)) if a != b]
        start = sum(len(bytes.fromhex(t)) for _, t in PARTS[:24])
        self.assertEqual(different, list(range(start, start + 4)))
        self.assertEqual(object_host(attack), (f"{TOKENS[0]}.{ZONE}", -1))
        self.assertEqual(object_host(twin), (f"{TOKENS[0]}.{ZONE}", 1))


if __name__ == "__main__":
    unittest.main()
