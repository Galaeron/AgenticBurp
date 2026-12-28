"""Every production module is in use, or says that it is not.

The list is derived from the files, so a new module is covered the day it is added. A module
of the `harness` package needs one of:

  - a production importer (tests, fixtures, the test-only helpers of setup.py and modules
    marked EXPERIMENTAL do not count);
  - a loader entry: the validator table (validators/factory.py SPECS), the agent scan
    (agents/plugin.py), the server's router list, or mitmproxy's `addons`;
  - a `__main__` block, or being a package's `__main__.py`;
  - the marker: an `EXPERIMENTAL = True` constant and an "EXPERIMENTAL" line in its docstring.

The dead library modules in DELETED_MODULES must stay off disk (the run scheduler is
the in-memory harness/run_queue.py, not `work_queue`). Wiring a marked module in or deleting
it is an owner decision; this test only makes sure the state is stated, not hidden.
"""
import ast
import functools
import importlib
import os
import unittest

import harness
from harness.test_wheel_contents import SETUP

DELETED_MODULES = ("execution_planes", "report_share", "provider_trace",
                   "mcp_adapter", "fix_verifier", "rag_retriever", "work_queue")
_MARKED = '"""EXPERIMENTAL -- not enforced. No production code imports this module."""\nEXPERIMENTAL = True\n'

_ROOT = os.path.dirname(os.path.abspath(harness.__file__))


def _module_name(path: str) -> str:
    """'validators.cors_validator' for its file; a package's name for its __init__.py."""
    parts = os.path.relpath(path, _ROOT)[:-3].split(os.sep)
    return ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


def _production_files() -> dict[str, str]:
    """module name -> path of every production module: no test, fixture or test-only helper."""
    found = {}
    for dirpath, dirnames, filenames in os.walk(_ROOT):
        dirnames[:] = [d for d in dirnames if d not in ("__pycache__", "testing_fixtures")]
        for fn in filenames:
            path = os.path.join(dirpath, fn)
            top = "harness" if dirpath == _ROOT else ""
            if fn.endswith(".py") and not SETUP.is_test_only(top, fn[:-3]) and path != os.path.join(_ROOT, "__init__.py"):
                found[_module_name(path)] = path
    return found


@functools.lru_cache(maxsize=None)
def _tree_of(path: str) -> ast.Module:
    """The parsed AST of an on-disk production file."""
    with open(path, encoding="utf-8-sig") as f:
        return ast.parse(f.read())


def _imported_names(tree: ast.Module, module: str, is_package: bool) -> set[str]:
    """Every dotted name below `harness` that `tree` imports, in any form: `import harness.m`,
    `from harness import m`, `from harness.m import x`, relative forms, and a "harness.m"
    string (import_module), a logger's name excepted."""
    names: set[str] = set()
    package = module.split(".") if is_package else module.split(".")[:-1]
    loggers = {id(arg) for node in ast.walk(tree) if isinstance(node, ast.Call)
               and isinstance(node.func, ast.Attribute) and node.func.attr == "getLogger" for arg in node.args}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = ["harness", *package][:len(package) + 2 - node.level]
                source = ".".join([*base, *([node.module] if node.module else [])])
            else:
                source = node.module or ""
            names.update([source, *(f"{source}.{a.name}" for a in node.names)])
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in loggers:
            names.add(node.value)
    return {n.removeprefix("harness.") for n in names if n.startswith("harness.")}


def _marker_gaps(tree: ast.Module) -> list[str]:
    doc = ast.get_docstring(tree) or ""
    has_constant = any(
        isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "EXPERIMENTAL"
                                          for t in n.targets)
        and isinstance(n.value, ast.Constant) and n.value.value is True
        for n in tree.body)
    problems = []
    if "EXPERIMENTAL" not in doc:
        problems.append("the docstring has no EXPERIMENTAL header")
    if not has_constant:
        problems.append("there is no module-level EXPERIMENTAL = True")
    return problems


def _runs_as_a_program(module: str, tree: ast.Module) -> bool:
    return module.endswith("__main__") or any(
        isinstance(n, ast.If) and isinstance(n.test, ast.Compare)
        and isinstance(n.test.left, ast.Name) and n.test.left.id == "__name__" for n in tree.body)


@functools.lru_cache(maxsize=None)
def loader_entries() -> frozenset[str]:
    """Modules that a loader reaches by name, read from the loaders themselves."""
    from harness import safety_proxy_addon, server_app
    from harness.agents import get_all_agent_classes
    from harness.validators import factory
    entries = {f"validators{spec[0].partition(':')[0]}" for spec in factory.SPECS.values()}
    entries |= {cls.__module__.removeprefix("harness.") for cls in get_all_agent_classes().values()}
    entries |= set(server_app.ROUTER_MODULE_NAMES)
    if safety_proxy_addon.addons:   # what `mitmdump -s harness/safety_proxy_addon.py` loads
        entries.add("safety_proxy_addon")
    return frozenset(entries)


@functools.lru_cache(maxsize=None)
def _on_disk() -> dict[str, tuple[ast.Module, set[str]]]:
    """module -> (its AST, what it imports), for every production module."""
    return {m: (tree, _imported_names(tree, m, path.endswith("__init__.py")))
            for m, path in _production_files().items() for tree in [_tree_of(path)]}


def _modules(overrides: dict | None = None) -> dict[str, tuple[ast.Module, set[str]]]:
    """_on_disk with `overrides` (module name -> source) replacing or adding modules (the controls)."""
    changed = {m: (tree, _imported_names(tree, m, False))
               for m, text in (overrides or {}).items() for tree in [ast.parse(text)]}
    return {**_on_disk(), **changed}


def production_importers(module: str, overrides: dict | None = None) -> list[str]:
    """Production modules, not marked EXPERIMENTAL, that import `harness.<module>` (or, for a
    package, a module in it)."""
    return sorted(other for other, (tree, names) in _modules(overrides).items()
                  if other != module and any(n == module or n.startswith(module + ".") for n in names)
                  and _marker_gaps(tree))


def unused_modules(overrides: dict | None = None) -> dict[str, list[str]]:
    """module -> what is missing from its marker, for every module nothing uses."""
    found = {}
    for module, (tree, _names) in _modules(overrides).items():
        if module in loader_entries() or _runs_as_a_program(module, tree):
            continue
        gaps = _marker_gaps(tree)
        if gaps and not production_importers(module, overrides):
            found[module] = gaps
    return found


class UnusedModuleTests(unittest.TestCase):
    NEW = "zz_new_module"
    BOTH = ["the docstring has no EXPERIMENTAL header", "there is no module-level EXPERIMENTAL = True"]

    def _found(self, source: str, **others: str) -> list[str] | None:
        return unused_modules({self.NEW: source, **others}).get(self.NEW)

    def test_every_production_module_is_used_or_marked(self):
        self.assertGreater(len(_on_disk()), 300)   # the scan sees the real package
        self.assertEqual(unused_modules(), {}, "nothing in the product uses these modules: wire them in, "
                                               "or mark them EXPERIMENTAL")

    def test_the_marked_modules_are_the_known_ones(self):
        """A marked module that gains an importer must lose the marker, and a new one is a decision."""
        marked = [m for m, (tree, _names) in _on_disk().items() if not _marker_gaps(tree)]
        self.assertEqual(marked, ["burp_sitemap"])
        for module in marked:
            self.assertEqual(production_importers(module), [], module)
            loaded = importlib.import_module(f"harness.{module}")
            self.assertIs(loaded.EXPERIMENTAL, True)

    def test_deleted_modules_stay_deleted(self):
        for module in DELETED_MODULES:
            self.assertFalse(os.path.exists(os.path.join(_ROOT, module + ".py")), module)

    def test_the_importer_scan_sees_each_import_form(self):
        for text in (f"import harness.{self.NEW}\n", f"from harness import {self.NEW}\n",
                     f"from harness.{self.NEW} import WorkItem\n", f"from . import {self.NEW}\n",
                     f"from .{self.NEW} import WorkItem\n",
                     f"import importlib\nimportlib.import_module('harness.{self.NEW}')\n"):
            self.assertEqual(production_importers(self.NEW, {"zz_importer": text}), ["zz_importer"], text)
        for text in ("import harness.store\n", f"import logging\nlogging.getLogger('harness.{self.NEW}')\n"):
            self.assertEqual(production_importers(self.NEW, {"zz_importer": text}), [], text)

    def test_a_relative_import_inside_a_package_names_the_module_beside_it(self):
        self.assertIn("validators.cors_validator", production_importers("validators.base"))
        self.assertEqual(production_importers("base"), [])

    # ---- negative controls ----
    def test_control_a_new_module_without_importer_or_marker_fails(self):
        self.assertEqual(self._found('"""A helper."""\n'), self.BOTH)

    def test_control_half_a_marker_fails(self):
        self.assertEqual(self._found(_MARKED.replace("EXPERIMENTAL = True", "")), self.BOTH[1:])
        self.assertEqual(self._found("EXPERIMENTAL = True\n"), self.BOTH[:1])

    def test_control_the_marker_an_importer_or_a_main_block_is_enough(self):
        self.assertIsNone(self._found(_MARKED))
        self.assertIsNone(self._found("x = 1\n", zz_importer=f"from harness import {self.NEW}\nEXPERIMENTAL = 1\n"
                                                             "if __name__ == '__main__':\n    pass\n"))
        self.assertIsNone(self._found("if __name__ == '__main__':\n    pass\n"))

    def test_control_a_marked_importer_does_not_count(self):
        self.assertEqual(self._found("x = 1\n", zz_importer=_MARKED + f"from harness import {self.NEW}\n"), self.BOTH)

    def test_control_a_validator_or_agent_no_loader_names_fails(self):
        found = unused_modules({"validators.zz_validator": "x = 1\n", "agents.zz_agent": "x = 1\n",
                                "server_routes_zz": "x = 1\n"})
        self.assertEqual(sorted(found), ["agents.zz_agent", "server_routes_zz", "validators.zz_validator"])


if __name__ == "__main__":
    unittest.main()
