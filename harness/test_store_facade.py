"""Guard for the store split: harness.store is a facade over fourteen modules.

The contract (harness/store.py): the mutable state lives in store_state; every other store
module imports the module that owns a name (`from harness import store_schema`) and reads it
there at call time (`store_schema._connect()`), never through the facade and never through a
copy bound at import. So a patch on the owner reaches every caller inside the store, a patch on
the facade reaches callers outside it, and the import-time graph of the store modules has no
cycle. The facade shows the state: `store._DB_PATH = tmp` and patch.object(store, "_DB_PATH")
rebind it in store_state. The checker finds the shapes that break this; the negative controls
feed it each one and require it to be flagged.
"""
from __future__ import annotations

import ast
import importlib
import os
import sqlite3
import subprocess
import sys
import symtable
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from harness import evidence_ledger, store, store_state
from harness.models import Finding, HttpExchange

HARNESS = Path(__file__).resolve().parent
REPO = HARNESS.parent
REPOSITORIES = ("store_ddl", "store_rows", "store_schema", "store_layout", "store_findings", "store_observations", "store_plans",
                "store_proofs", "store_ledger", "store_team", "store_engagement", "store_maintenance", "store_writer",
                "store_migrations")
MODULES = ("store_state",) + REPOSITORIES


def _source(name: str) -> str:
    return (HARNESS / f"{name}.py").read_text(encoding="utf-8-sig")


def top_level_definitions(source: str) -> set[str]:
    """Names a module defines itself (def, class, assignment); imports excluded."""
    names = set()
    for st in ast.parse(source).body:
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(st.name)
        elif isinstance(st, (ast.Assign, ast.AnnAssign)):
            for t in (st.targets if isinstance(st, ast.Assign) else [st.target]):
                elements = t.elts if isinstance(t, ast.Tuple) else [t]
                names.update(e.id for e in elements if isinstance(e, ast.Name))
    return names


def owners() -> dict[str, str]:
    """Every store name and the module that defines it."""
    found = {}
    for module in MODULES:
        for name in top_level_definitions(_source(module)):
            found.setdefault(name, module)
    return found


def _store_imports(tree: ast.AST) -> list[tuple[ast.AST, str]]:
    found = []
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom) and n.module == "harness":
            found += [(n, a.name) for a in n.names if a.name == "store" or a.name.startswith("store_")]
        elif isinstance(n, ast.ImportFrom) and n.module and (n.module == "harness.store"
                                                          or n.module.startswith("harness.store_")):
            found.append((n, n.module))
        elif isinstance(n, ast.Import):
            found += [(n, a.name) for a in n.names
                      if a.name == "harness.store" or a.name.startswith("harness.store_")]
    return found


def facade_violations(source: str, module: str, names: dict[str, str]) -> list[str]:
    """What breaks the contract in one store module's source:
    - an import of the facade, or a `from harness.store_x import name` (a copy bound at import),
      or a store module imported under another name;
    - a function that declares `global` (state is rebound as store_state.<name>);
    - `store_x.<name>` where store_x does not define name (a read through a module that is
      not the owner);
    - a rebinding of a store module's attribute that is not store_state state;
    - a definition of state outside store_state."""
    problems = []
    tree = ast.parse(source)

    def walk(table):
        for child in table.get_children():
            for sym in child.get_symbols():
                if sym.is_declared_global():
                    problems.append(f"{child.get_name()}: `global {sym.get_name()}`")
            walk(child)
    walk(symtable.symtable(source, "<repository>", "exec"))

    for n, imported in _store_imports(tree):
        text = ast.unparse(n)
        if imported in ("store", "harness.store"):
            problems.append(f"line {n.lineno}: {text} (imports the facade)")
        elif isinstance(n, ast.ImportFrom) and n.module != "harness":
            problems.append(f"line {n.lineno}: {text} (binds store names at import)")
        elif any(a.asname for a in n.names):
            problems.append(f"line {n.lineno}: {text} (import the owner under its own name)")
    for n in ast.walk(tree):
        if (isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id in MODULES
                and names.get(n.attr) != n.value.id):
            problems.append(f"line {n.lineno}: {n.value.id}.{n.attr} is not defined by {n.value.id}")
    targets: list[ast.AST] = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign):
            targets += n.targets
        elif isinstance(n, (ast.AugAssign, ast.AnnAssign)):
            targets.append(n.target)
    for t in (e for target in targets for e in ast.walk(target)):
        if (isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id in MODULES
                and not (t.value.id == "store_state" and t.attr in store_state.STATE_NAMES)):
            problems.append(f"line {t.lineno}: rebinds {t.value.id}.{t.attr}, which is not store_state state")
    if module != "store_state":
        for name in sorted(top_level_definitions(source) & store_state.STATE_NAMES):
            problems.append(f"defines state {name} (it lives in store_state)")
    return problems


def import_time_edges() -> dict[str, set[str]]:
    """The store modules each store module imports when it is imported (module level only)."""
    edges = {}
    for module in MODULES:
        tree = ast.parse(_source(module))
        top = [st for st in tree.body if isinstance(st, (ast.Import, ast.ImportFrom))]
        edges[module] = {imported.rpartition(".")[2] for st in top
                         for n, imported in _store_imports(st)} & set(MODULES)
    return edges


def first_cycle(edges: dict[str, set[str]]) -> list[str]:
    state: dict[str, int] = {}
    path: list[str] = []

    def visit(node):
        state[node] = 1
        path.append(node)
        for nxt in sorted(edges.get(node, ())):
            if state.get(nxt) == 1:
                return path[path.index(nxt):] + [nxt]
            if nxt not in state and (found := visit(nxt)):
                return found
        state[node] = 2
        path.pop()
        return []
    for node in sorted(edges):
        if node not in state and (found := visit(node)):
            return found
    return []


def sees_patched_db_path(read_path, target_module=store) -> bool:
    """Whether `read_path()` (the database file a caller would use) follows a patch of
    `target_module._DB_PATH`, by both forms tests use: patch.object and plain assignment."""
    with tempfile.TemporaryDirectory() as d:
        target = Path(d) / "patched.db"
        with patch.object(target_module, "_DB_PATH", target):
            by_patch = Path(read_path()) == target
        original = target_module._DB_PATH
        target_module._DB_PATH = target
        try:
            by_assignment = Path(read_path()) == target
        finally:
            target_module._DB_PATH = original
    return by_patch and by_assignment


def connected_file(connect) -> Path:
    conn = connect()
    try:
        return Path(next(row[2] for row in conn.execute("PRAGMA database_list") if row[1] == "main"))
    finally:
        conn.close()


def call_reaches_patch(target: str, call, **patch_kwargs) -> bool:
    """Patch `target`, make the call, and report whether the patch was called."""
    with patch(target, **patch_kwargs) as mock:
        call()
    return mock.called


def synthetic_module(source: str) -> types.ModuleType:
    module = types.ModuleType("synthetic_repository")
    exec(compile(source, "<synthetic_repository>", "exec"), module.__dict__)
    return module


BOUND_AT_IMPORT = ("from pathlib import Path\nfrom harness.store_state import _DB_PATH\n"
                   "from harness.store_schema import _db_identity\n\n"
                   "def db_path():\n    return Path(_DB_PATH)\n\n"
                   "def identity(conn):\n    return _db_identity(conn)\n")
READ_THROUGH_OWNER = ("from pathlib import Path\nfrom harness import store_schema, store_state\n\n"
                      "def db_path():\n    return Path(store_state._DB_PATH)\n\n"
                      "def identity(conn):\n    return store_schema._db_identity(conn)\n")


def _exchange(**headers) -> HttpExchange:
    return HttpExchange(url="https://example.com/api/users", method="GET", request_headers=dict(headers),
                        request_body="", response_status=200, response_headers={}, response_body="ok")


def _finding() -> Finding:
    return Finding(vulnerability_class="xss", confidence=0.5, summary="s", evidence="e",
                   suggested_test="t", basis="derived")


class FacadeShapeTests(unittest.TestCase):
    def test_every_store_definition_is_the_same_object_on_the_facade(self):
        for repo in REPOSITORIES:
            module = importlib.import_module(f"harness.{repo}")
            for name in sorted(top_level_definitions(_source(repo))):
                with self.subTest(repo=repo, name=name):
                    self.assertTrue(hasattr(store, name), "the facade must re-export it")
                    self.assertIs(getattr(store, name), getattr(module, name))
        for name in sorted(store_state.STATE_NAMES):
            with self.subTest(state=name):
                self.assertIs(getattr(store, name), getattr(store_state, name))

    def test_the_state_names_are_what_store_state_defines(self):
        defined = {n for n in top_level_definitions(_source("store_state")) if n[:1] == "_" and n.isupper()}
        self.assertEqual(defined - {"_DB_SWITCH_HOOKS", "_WRITER_IDLE_HOOKS", "_MIRRORS"}, set(store_state.STATE_NAMES))
        typed = {a.name for n in ast.walk(ast.parse(_source("store"))) if isinstance(n, ast.ImportFrom)
                 and n.module == "harness.store_state" for a in n.names}
        self.assertEqual(typed, set(store_state.STATE_NAMES), "the facade's TYPE_CHECKING list")

    def test_no_name_is_defined_twice(self):
        self.assertEqual(top_level_definitions(_source("store")) & set(owners()), set())
        seen: dict[str, str] = {}
        for module in MODULES:
            for name in top_level_definitions(_source(module)):
                self.assertNotIn(name, seen, f"{name} defined in {seen.get(name)} and {module}")
                seen[name] = module

    def test_store_modules_keep_the_contract(self):
        names = owners()
        problems = {m: found for m in MODULES if (found := facade_violations(_source(m), m, names))}
        self.assertEqual(problems, {})

    def test_the_import_time_graph_of_the_store_modules_has_no_cycle(self):
        self.assertEqual(first_cycle(import_time_edges()), [])

    def test_callers_outside_the_store_never_import_a_store_module(self):
        # A caller that imported harness.store_x directly would bypass every facade patch.
        offenders = []
        roots = [HARNESS, REPO / "testing", REPO / "evaluation_integrity", REPO / "evaluation"]
        for path in sorted(p for root in roots if root.is_dir() for p in root.rglob("*.py")):
            if ("__pycache__" in path.parts or path.name.startswith("test_")
                    or path.stem in MODULES + ("store",)):
                continue
            try:
                tree = ast.parse(path.read_text(encoding="utf-8-sig"))
            except (SyntaxError, UnicodeDecodeError):
                continue   # not importable either, so it cannot bypass a patch
            for n in ast.walk(tree):
                mods = ([n.module or ""] + [f"harness.{a.name}" for a in n.names] if isinstance(n, ast.ImportFrom)
                        else [a.name for a in n.names] if isinstance(n, ast.Import) else [])
                if any(m.startswith("harness.store_") for m in mods):
                    offenders.append(f"{path.relative_to(REPO).as_posix()}:{n.lineno}")
        self.assertEqual(offenders, [])

    def test_each_store_module_imports_without_the_facade(self):
        env = {k: v for k, v in os.environ.items() if k != "HARNESS_ENGAGEMENT_ID"}
        env["PYTHONPATH"] = str(REPO)
        for module in MODULES:
            code = (f"import harness.{module}, sys; "
                    f"assert 'harness.store' not in sys.modules, 'loaded the facade'; "
                    f"from harness import store; assert store._connect and store.persist_findings")
            with self.subTest(module=module):
                proc = subprocess.run([sys.executable, "-c", code], cwd=REPO, env=env,
                                      capture_output=True, text=True, timeout=120)
                self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])

    def test_a_retried_import_after_a_failed_selection_starts_from_fresh_state(self):
        # An invalid HARNESS_ENGAGEMENT_ID makes the facade's import raise. The retried import
        # must load the store modules afresh (store_state included). Negative control: the
        # same facade source with its cleanup removed keeps the modules of the failed import.
        env = {k: v for k, v in os.environ.items() if k != "HARNESS_ENGAGEMENT_ID"}
        env["PYTHONPATH"] = str(REPO)
        cleanup = "        del sys.modules[_repository]\n"
        self.assertIn(cleanup, _source("store").replace("\r\n", "\n"))
        for strip_cleanup, expected in ((False, "fresh"), (True, "stale")):
            code = RETRY_SCRIPT.format(strip=strip_cleanup)
            with self.subTest(strip_cleanup=strip_cleanup):
                proc = subprocess.run([sys.executable, "-c", code], cwd=REPO, env=env,
                                      capture_output=True, text=True, timeout=120)
                self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
                self.assertEqual(proc.stdout.strip(), expected)


RETRY_SCRIPT = '''
import os, sys, types
from pathlib import Path
import harness
path = Path(harness.__file__).with_name("store.py")
source = path.read_text(encoding="utf-8").replace("\\r\\n", "\\n")
if {strip}:
    source = source.replace("        del sys.modules[_repository]\\n", "        pass\\n")
module = types.ModuleType("harness.store")
module.__file__ = str(path)
sys.modules["harness.store"] = module          # what the import system does, then undoes on failure
os.environ["HARNESS_ENGAGEMENT_ID"] = " surrounded by whitespace "
try:
    exec(compile(source, str(path), "exec"), module.__dict__)
except ValueError:
    sys.modules.pop("harness.store", None)
else:
    sys.exit("the invalid engagement ID was accepted")
failed_state = sys.modules.get("harness.store_state")
del os.environ["HARNESS_ENGAGEMENT_ID"]
from harness import store
import harness.store_schema as schema, harness.store_state as state
assert store._connect is schema._connect and store._DB_PATH is state._DB_PATH
print("stale" if state is failed_state else "fresh")
'''


class ContractCheckerNegativeControls(unittest.TestCase):
    """The checker must flag each way a store module can bypass the owner."""

    def setUp(self):
        self.names = owners()

    def check(self, source, module="store_findings"):
        return facade_violations(source, module, self.names)

    def test_an_import_bound_copy_is_flagged(self):
        found = self.check(BOUND_AT_IMPORT)
        self.assertTrue(any("from harness.store_state import _DB_PATH" in p for p in found), found)
        self.assertTrue(any("from harness.store_schema import _db_identity" in p for p in found), found)

    def test_a_facade_import_is_flagged(self):
        found = self.check("from harness import store as _store\n\ndef f():\n    return _store._DB_PATH\n")
        self.assertTrue(any("imports the facade" in p for p in found), found)

    def test_an_aliased_owner_import_is_flagged(self):
        found = self.check("from harness import store_schema as s\n\ndef f():\n    return s._connect()\n")
        self.assertTrue(any("under its own name" in p for p in found), found)

    def test_a_read_through_a_module_that_is_not_the_owner_is_flagged(self):
        found = self.check("from harness import store_layout\n\ndef f():\n    return store_layout._connect()\n")
        self.assertEqual(found, ["line 4: store_layout._connect is not defined by store_layout"])

    def test_a_local_copy_of_state_is_flagged(self):
        found = self.check("_DB_PATH = None\n\ndef f():\n    return _DB_PATH\n")
        self.assertTrue(any("defines state _DB_PATH" in p for p in found), found)

    def test_a_global_rebinding_is_flagged(self):
        found = self.check("def f(path):\n    global _DB_PATH\n    _DB_PATH = path\n")
        self.assertTrue(any("`global _DB_PATH`" in p for p in found), found)

    def test_rebinding_a_function_on_its_owner_is_flagged(self):
        found = self.check("from harness import store_schema\n\ndef f():\n    store_schema._connect = None\n")
        self.assertTrue(any("rebinds store_schema._connect" in p for p in found), found)

    def test_a_real_module_mutated_to_read_state_through_a_non_owner_is_flagged(self):
        source = _source("store_writer")
        self.assertIn("or store_state._DB_PATH", source)
        found = self.check(source.replace("or store_state._DB_PATH", "or store_schema._DB_PATH", 1), "store_writer")
        self.assertEqual(len(found), 1, found)
        self.assertIn("store_schema._DB_PATH is not defined by store_schema", found[0])

    def test_the_read_through_owner_form_passes(self):
        self.assertEqual(self.check(READ_THROUGH_OWNER), [])

    def test_an_import_time_cycle_is_found(self):
        self.assertEqual(first_cycle({"a": {"b"}, "b": {"c"}, "c": {"a"}}), ["a", "b", "c", "a"])
        self.assertEqual(first_cycle({"a": {"b"}, "b": {"c"}, "c": set()}), [])


class PatchReachTests(unittest.TestCase):
    """A patch on the owner reaches the store's own calls; one on the facade reaches outside callers."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._original = store._DB_PATH
        store._DB_PATH = Path(self._tmp.name) / "facade.db"

    def tearDown(self):
        store._DB_PATH = self._original
        self._tmp.cleanup()

    def test_db_path_on_the_facade_or_the_owner_reaches_the_connection_and_the_layout(self):
        from harness import store_layout, store_schema
        for target in (store, store_state):
            with self.subTest(target=target.__name__):
                self.assertTrue(sees_patched_db_path(lambda: connected_file(store._connect), target))
                self.assertTrue(sees_patched_db_path(lambda: connected_file(store_schema._connect), target))
                self.assertTrue(sees_patched_db_path(store_layout.legacy_store_path, target))
                self.assertTrue(sees_patched_db_path(lambda: store._DB_PATH, target))
        self.assertEqual(store.active_engagement(), "")   # a fixture path counts as the legacy store

    def test_db_path_negative_control_a_module_bound_at_import_fails(self):
        bound = synthetic_module(BOUND_AT_IMPORT)
        self.assertFalse(sees_patched_db_path(bound.db_path))
        through = synthetic_module(READ_THROUGH_OWNER)
        self.assertTrue(sees_patched_db_path(through.db_path))

    def test_switching_the_database_on_the_facade_drains_queued_writes_first(self):
        calls = []
        with patch.object(store_state, "_DB_SWITCH_HOOKS", [lambda: calls.append("drain")]):
            store._DB_PATH = Path(self._tmp.name) / "other.db"
        self.assertEqual(calls, ["drain"])
        from harness import store_writer
        self.assertIn(store_writer._drain_before_switch, store_state._DB_SWITCH_HOOKS)

    def test_a_write_in_every_repository_lands_in_the_patched_database(self):
        exchange = _exchange()
        store.persist_findings(exchange, "facade_agent", [_finding()])
        store.suppress_finding("fp-facade", "test")
        self.assertEqual(store.record_observation(exchange)["status"], "stored")
        store.save_engagement("facade.example", {"endpoints": {"GET /": {}}})
        blob = store.put_evidence_blob(b"facade blob")
        store.persist_ledger_event({"event_id": "ev-facade", "event_type": "observation",
                                    "finding_ref": "f-facade", "summary": "s"})
        self.assertTrue(store.save_knowledge_note(["facade"], "note"))
        conn = sqlite3.connect(store._DB_PATH)
        try:
            counts = {t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                      for t in ("findings", "finding_suppressions", "exchange_observations", "engagement_parts",
                                "evidence_blobs", "ledger_events", "ledger_chain", "knowledge_notes")}
        finally:
            conn.close()
        self.assertTrue(all(counts.values()), counts)
        self.assertTrue(store.evidence_blob_resolves(blob))
        # store_maintenance: the purge deletes from the same file.
        self.assertGreaterEqual(store.purge_evidence_blobs_older_than(1, now=time.time() + 100), 1)
        self.assertFalse(store.evidence_blob_resolves(blob))

    def test_db_identity_patch_on_the_owner_reaches_connect(self):
        from harness import store_schema
        self.assertTrue(call_reaches_patch("harness.store_schema._db_identity", lambda: store._connect().close(),
                                           wraps=store_schema._db_identity))

    def test_db_identity_negative_control_a_facade_patch_misses_the_store_and_a_bound_copy_misses_both(self):
        self.assertFalse(call_reaches_patch("harness.store._db_identity", lambda: store._connect().close(),
                                            return_value=None))
        conn = sqlite3.connect(":memory:")
        try:
            bound, through = synthetic_module(BOUND_AT_IMPORT), synthetic_module(READ_THROUGH_OWNER)
            self.assertFalse(call_reaches_patch("harness.store_schema._db_identity", lambda: bound.identity(conn),
                                                return_value=None))
            self.assertTrue(call_reaches_patch("harness.store_schema._db_identity", lambda: through.identity(conn),
                                               return_value=None))
        finally:
            conn.close()

    def test_captured_principal_patch_on_the_owner_reaches_findings_and_observations(self):
        exchange = _exchange(Authorization="Bearer facade")
        with patch("harness.store_layout.captured_principal_id", return_value="captured:patched") as mock:
            store.persist_findings(exchange, "facade_agent", [_finding()])
            store.record_observation(exchange)
        self.assertEqual(mock.call_count, 2)
        conn = sqlite3.connect(store._DB_PATH)
        try:
            self.assertEqual(conn.execute("SELECT captured_principal_id FROM findings").fetchall(),
                             [("captured:patched",)])
            self.assertEqual(conn.execute("SELECT captured_principal_id FROM exchange_observations").fetchall(),
                             [("captured:patched",)])
        finally:
            conn.close()

    def test_persist_ledger_event_patch_on_the_facade_reaches_the_ledger_emit(self):
        ledger = evidence_ledger.EvidenceLedger()
        with patch.object(store, "persist_ledger_event") as mock:
            ev = evidence_ledger.emit(evidence_ledger.EventType.OBSERVATION, "f-facade", "s", ledger=ledger)
        mock.assert_called_once()
        self.assertEqual(mock.call_args.args[0]["event_id"], ev.event_id)

    def test_caller_helpers_are_looked_up_on_the_facade(self):
        # put_evidence_blob, persist_test_plans and persist_validation_submission are called
        # from outside the store, as `store.<name>` on `from harness import store`. This checks
        # that binding (statically, and for module-level bindings by identity under a patch); the
        # caller-level reach of these patches is exercised by the tests that patch them
        # (test_evidence_ledger_wiring, test_agent_routing_caller, test_parameter_binding_caller...).
        callers = {"put_evidence_blob": ["run_context", "browser_driver"],
                   "persist_test_plans": ["orchestrator_detect", "orchestrator_confirm", "pivot_memory"],
                   "persist_validation_submission": ["orchestrator_confirm"]}
        for name, modules in callers.items():
            for caller in modules:
                with self.subTest(name=name, caller=caller):
                    tree = ast.parse(_source(caller))
                    self.assertTrue(any(isinstance(n, ast.Attribute) and n.attr == name
                                        and isinstance(n.value, ast.Name) and n.value.id == "store"
                                        for n in ast.walk(tree)), f"{caller} reads store.{name}")
                    self.assertTrue(any(isinstance(n, ast.ImportFrom) and n.module == "harness"
                                        and any(a.name == "store" and a.asname is None for a in n.names)
                                        for n in ast.walk(tree)), f"{caller} binds the facade as store")
                    module = importlib.import_module(f"harness.{caller}")
                    with patch(f"harness.store.{name}") as mock:
                        if hasattr(module, "store"):   # bound at module level
                            self.assertIs(module.store, store)
                            self.assertIs(getattr(module.store, name), mock)


if __name__ == "__main__":
    unittest.main()
