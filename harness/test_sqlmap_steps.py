"""SqlmapValidator._validate_request is a short driver over typed steps.

Every function in the sqlmap validator modules stays at or under MAX_LINES, except the
RATCHET entries (not split yet: each may only shrink). The driver calls every
`_request_step_*` method, so a step cannot be defined and silently left out.
"""
from __future__ import annotations

import ast
import pathlib
import unittest

VALIDATORS = pathlib.Path(__file__).resolve().parent / "validators"
MAX_LINES = 80
# "module.py:qualname" -> current length. May only shrink; delete an entry once it fits.
RATCHET = {
    "sqlmap.py:SqlmapValidator._boolean_probe_fallback": 218,
    "sqlmap.py:SqlmapValidator._technique_probe": 151,
}


def _functions(node: ast.AST, prefix: str = ""):
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield f"{prefix}{child.name}", child
            yield from _functions(child, f"{prefix}{child.name}.")
        elif isinstance(child, ast.ClassDef):
            yield from _functions(child, f"{prefix}{child.name}.")
        else:
            yield from _functions(child, prefix)


def _lengths(sources: dict[str, str]) -> dict[str, int]:
    out = {}
    for module, text in sources.items():
        for name, node in _functions(ast.parse(text)):
            out[f"{module}:{name}"] = node.end_lineno - node.lineno + 1
    return out


def _sources() -> dict[str, str]:
    return {p.name: p.read_text(encoding="utf-8") for p in sorted(VALIDATORS.glob("sqlmap*.py"))}


def _too_long(lengths: dict[str, int]) -> dict[str, int]:
    return {k: n for k, n in lengths.items() if n > MAX_LINES and k not in RATCHET}


class SqlmapStepSizeTests(unittest.TestCase):
    def test_no_function_over_the_limit(self):
        lengths = _lengths(_sources())
        self.assertIn("sqlmap.py:SqlmapValidator._validate_request", lengths)
        self.assertEqual(_too_long(lengths), {}, f"split these below {MAX_LINES} lines")

    def test_ratchet_entries_only_shrink(self):
        lengths = _lengths(_sources())
        for key, limit in RATCHET.items():
            self.assertIn(key, lengths, f"{key} is gone: delete its RATCHET entry")
            self.assertLessEqual(lengths[key], limit, f"{key} grew past its RATCHET length")
            self.assertGreater(lengths[key], MAX_LINES, f"{key} now fits: delete its RATCHET entry")

    def test_the_limit_bites(self):
        # Negative control: a long function is reported.
        text = "class V:\n    def _validate_request(self):\n" + "        x = 1\n" * MAX_LINES
        self.assertEqual(_too_long(_lengths({"sqlmap.py": text})),
                         {"sqlmap.py:V._validate_request": MAX_LINES + 1})

    def test_the_driver_calls_every_step(self):
        tree = ast.parse(_sources()["sqlmap.py"])
        methods = dict(_functions(tree))
        steps = {name.rsplit(".", 1)[1] for name in methods
                 if name.startswith("SqlmapValidator._request_step_")}
        driver = methods["SqlmapValidator._validate_request"]
        called = {n.func.attr for n in ast.walk(driver)
                  if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
        self.assertGreaterEqual(len(steps), 5, sorted(steps))
        self.assertEqual(steps - called, set(), "a _request_step_* method the driver never calls")


if __name__ == "__main__":
    unittest.main()
