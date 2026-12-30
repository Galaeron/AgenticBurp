"""The wheel ships the runtime `harness` package, never its tests.

setup.py's build_py drops every `test_*` module and the listed test-only helpers;
pyproject.toml excludes `harness.testing_fixtures`; evaluation tooling lives in the
top-level `evaluation/` package, outside the wheel. These tests compute the shipped file
list with the same rules (always) and, when setuptools is importable, run the real
`build_py` into a temp dir and inspect what it wrote.

Controls: a no-op filter lets the test modules through and is caught; the problem check
flags each kind of forbidden path; the import check flags a shipped module that imports a
test-only helper (that would break an installed copy at import time).

The non-Python files the installed server reads (config.yaml and every file the web UI
serves) come from pyproject.toml's package-data and are checked against the routes.
"""
import ast
import importlib.util
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
HARNESS = REPO / "harness"
EVAL_MODULES = ("ar10_acceptance", "ar10_freeze", "ar10_scorer", "ablation_harness",
                "eval_health", "paired_comparison", "score_provenance")
EXCLUDED_PACKAGES = ("harness.testing_fixtures",)


def _load_setup():
    spec = importlib.util.spec_from_file_location("_harness_setup_build", REPO / "setup.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)      # not __main__: setuptools is never imported
    return mod


SETUP = _load_setup()


def shipped_modules(is_test_only=None) -> list[str]:
    """Repo-relative posix paths of the .py files the wheel's build_py would include."""
    is_test_only = is_test_only or SETUP.is_test_only
    out = []
    for init in sorted(HARNESS.rglob("__init__.py")):
        pkg_dir = init.parent
        if "__pycache__" in pkg_dir.parts:
            continue
        package = ".".join(pkg_dir.relative_to(REPO).parts)
        if any(package == p or package.startswith(p + ".") for p in EXCLUDED_PACKAGES):
            continue
        for path in sorted(pkg_dir.glob("*.py")):
            if not is_test_only(package, path.stem):
                out.append(path.relative_to(REPO).as_posix())
    return out


def platform_pack_patterns() -> list[str]:
    data = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
    return data["tool"]["setuptools"]["package-data"]["harness.platform_packs"]


def package_data() -> list[str]:
    """pyproject.toml's package-data patterns for `harness`."""
    data = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
    return data["tool"]["setuptools"]["package-data"]["harness"]


def runtime_data_files() -> set[str]:
    """The non-Python files an installed server opens, relative to harness/."""
    from harness.server_routes_ui import UI_FILES
    return {"config.yaml"} | {f"ui/{name}" for name, _media in UI_FILES.values()}


def data_files_matched(patterns) -> set[str]:
    return {path.relative_to(HARNESS).as_posix() for pattern in patterns for path in HARNESS.glob(pattern)}


def wheel_problems(paths) -> list[str]:
    """The paths a wheel must not contain, each with the reason."""
    problems = []
    for p in paths:
        parts = p.split("/")
        name = parts[-1]
        if name.startswith("test_") and name.endswith(".py"):
            problems.append(f"{p}: test module")
        elif "testing_fixtures" in parts:
            problems.append(f"{p}: test fixture")
        elif parts[0] == "harness" and len(parts) == 2 and name[:-3] in SETUP.TEST_ONLY_MODULES:
            problems.append(f"{p}: test-only helper")
        elif parts[0] == "evaluation" or name[:-3] in EVAL_MODULES:
            problems.append(f"{p}: evaluation tooling")
    return problems


def dropped_module_imports(sources: dict[str, str]) -> list[str]:
    """Shipped modules (path -> source) that import a module the wheel does not carry."""
    banned = {f"harness.{m}" for m in SETUP.TEST_ONLY_MODULES} | set(EXCLUDED_PACKAGES)
    bad = []
    for path, text in sources.items():
        for node in ast.walk(ast.parse(text)):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module] + [f"{node.module}.{a.name}" for a in node.names]
            for n in names:
                if n.split(".")[0] == "evaluation" or any(
                        n == b or n.startswith(b + ".") for b in banned):
                    bad.append(f"{path}: imports {n}")
    return bad


class WheelContentsTests(unittest.TestCase):
    def test_the_shipped_set_has_no_test_or_evaluation_module(self):
        shipped = shipped_modules()
        self.assertEqual(wheel_problems(shipped), [])
        for needed in ("harness/__init__.py", "harness/orchestrator.py", "harness/server.py",
                       "harness/validators/__init__.py", "harness/agents/__init__.py"):
            self.assertIn(needed, shipped)

    def test_every_test_module_on_disk_is_filtered(self):
        tests = [p for p in HARNESS.rglob("test_*.py") if "__pycache__" not in p.parts]
        self.assertGreater(len(tests), 400)
        shipped = set(shipped_modules())
        self.assertEqual([p for p in tests if p.relative_to(REPO).as_posix() in shipped], [])

    def test_evaluation_tooling_lives_outside_the_runtime_package(self):
        for m in EVAL_MODULES:
            self.assertFalse((HARNESS / f"{m}.py").exists(), m)
            self.assertTrue((REPO / "evaluation" / f"{m}.py").exists(), m)

    def test_no_shipped_module_imports_what_the_wheel_drops(self):
        sources = {p: (REPO / p).read_text(encoding="utf-8-sig") for p in shipped_modules()}
        self.assertEqual(dropped_module_imports(sources), [])

    def test_every_file_the_server_reads_is_packaged(self):
        self.assertGreater(len(runtime_data_files()), 9)
        self.assertEqual(runtime_data_files() - data_files_matched(package_data()), set())

    def test_every_script_the_page_loads_is_served(self):
        import re
        from harness.server_routes_ui import UI_FILES
        page = (HARNESS / "ui" / "index.html").read_text(encoding="utf-8")
        loaded = set(re.findall(r'(?:src|href)="(/ui/[^"]+)"', page))
        self.assertIn("/ui/boot.js", loaded)
        self.assertEqual(loaded - set(UI_FILES), set())

    def test_the_real_build_py_output(self):
        # find_spec, not import: setuptools is the build backend, not a dev-extra test
        # dependency (test_dev_extra_and_testing_doc scans test imports).
        if importlib.util.find_spec("setuptools") is None:
            self.skipTest("setuptools not installed; the rule-level tests above still ran")
        with tempfile.TemporaryDirectory() as tmp:
            build_lib = Path(tmp) / "lib"
            proc = subprocess.run(
                [sys.executable, "setup.py", "-q", "build_py", "--build-lib", str(build_lib),
                 "--force"],
                cwd=REPO, capture_output=True, text=True, timeout=300)
            self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
            built = sorted(p.relative_to(build_lib).as_posix()
                           for p in build_lib.rglob("*.py"))
            missing = [f for f in sorted(runtime_data_files()) if not (build_lib / "harness" / f).is_file()]
        self.assertEqual(wheel_problems(built), [])
        self.assertEqual(built, sorted(shipped_modules()))
        self.assertEqual(missing, [])

    # ---- negative controls ----
    def test_control_naming_one_script_misses_the_others(self):
        matched = data_files_matched(["config.yaml", "ui/index.html", "ui/app.js", "ui/app.css"])
        self.assertIn("ui/boot.js", runtime_data_files() - matched)

    def test_control_a_no_op_filter_lets_tests_through(self):
        leaky = shipped_modules(is_test_only=lambda package, module: False)
        problems = wheel_problems(leaky)
        self.assertTrue(any("harness/test_wheel_contents.py: test module" == p for p in problems))
        self.assertTrue(any(p.endswith("harness/suite.py: test-only helper") for p in problems))

    def test_control_each_forbidden_kind_is_flagged(self):
        self.assertEqual(wheel_problems([
            "harness/test_x.py", "harness/validators/test_y.py",
            "harness/testing_fixtures/leg_fault.py", "harness/chain_stage_patch.py",
            "evaluation/ar10_scorer.py", "harness/ablation_harness.py",
            "harness/orchestrator.py"]), [
            "harness/test_x.py: test module", "harness/validators/test_y.py: test module",
            "harness/testing_fixtures/leg_fault.py: test fixture",
            "harness/chain_stage_patch.py: test-only helper",
            "evaluation/ar10_scorer.py: evaluation tooling",
            "harness/ablation_harness.py: evaluation tooling"])

    def test_control_the_filter_itself(self):
        self.assertTrue(SETUP.is_test_only("harness", "test_store"))
        self.assertTrue(SETUP.is_test_only("harness.validators", "test_x"))
        self.assertTrue(SETUP.is_test_only("harness", "suite"))
        self.assertFalse(SETUP.is_test_only("harness.validators", "suite"))
        self.assertFalse(SETUP.is_test_only("harness", "orchestrator"))

    def test_control_an_import_of_a_dropped_module_is_flagged(self):
        self.assertEqual(dropped_module_imports({
            "harness/a.py": "from harness import store\n",
            "harness/b.py": "import harness.chain_stage_patch\n",
            "harness/c.py": "from harness.testing_fixtures import leg_fault\n",
            "harness/d.py": "from evaluation.ar10_scorer import decide\n"}), [
            "harness/b.py: imports harness.chain_stage_patch",
            "harness/c.py: imports harness.testing_fixtures",
            "harness/c.py: imports harness.testing_fixtures.leg_fault",
            "harness/d.py: imports evaluation.ar10_scorer",
            "harness/d.py: imports evaluation.ar10_scorer.decide"])


if __name__ == "__main__":
    unittest.main()
