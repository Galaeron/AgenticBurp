"""Build hook: the wheel ships the runtime `harness` package, never its tests.

All metadata lives in pyproject.toml. This file only swaps in a `build_py` that drops
test modules and test-only helpers: the 485 `harness/test_*.py`
modules stay next to the code they test, but an installed copy must not carry them.
`harness/testing_fixtures/` is excluded at the package level in pyproject.toml.

`is_test_only` is plain stdlib so `harness/test_wheel_contents.py` can import this file
without setuptools; setuptools is imported only when a build runs it as __main__.
"""

# Test-only helpers that live in `harness/` but production code never imports.
TEST_ONLY_MODULES = frozenset({
    "suite",               # the test-suite runner (python -m harness.suite)
    "suite_parallel",      # its parallel unittest runner
    "suite_skips",         # its skip report and allowlist check
    "coverage_evidence_case",  # unittest base that records requirement evidence
    "chain_stage_patch",   # patch helper for engagement-stage tests
    "transport_inventory",  # call-site inventory read only by guard tests
})


def is_test_only(package: str, module: str) -> bool:
    """True for a module the wheel must not contain: any `test_*` module, a
    `conftest`, or a listed test-only helper of the top-level `harness` package."""
    if module.startswith("test_") or module == "conftest":
        return True
    return package == "harness" and module in TEST_ONLY_MODULES


def _main() -> None:
    from setuptools import setup
    from setuptools.command.build_py import build_py

    class BuildPyWithoutTests(build_py):
        def find_package_modules(self, package, package_dir):
            return [entry for entry in super().find_package_modules(package, package_dir)
                    if not is_test_only(entry[0], entry[1])]

    setup(cmdclass={"build_py": BuildPyWithoutTests})


if __name__ == "__main__":
    _main()
