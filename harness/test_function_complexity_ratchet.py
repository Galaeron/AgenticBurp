"""REV-16b: a per-function size and complexity ratchet for the harness's production code.

The module-size guard (test_orchestrator_split_guard) limits MODULE size, so splitting a file met it
while 500- to 900-line functions moved across verbatim (review 2026-12-12, items #3 and #16).
This guard limits FUNCTIONS: a function over either threshold below must be listed in
function_complexity_baseline.json, and it may not grow past its listed size. A listed
function that shrinks under both thresholds must leave the baseline (run this module with
`--write` after an intended change, and review the diff).

Size counts code lines only (not blank, not comment-only, not the docstring), so a comment
never trips the ratchet. Complexity is cyclomatic: 1 + each branch point.
"""
from __future__ import annotations

import ast
import io
import json
import sys
import tokenize
import unittest
from pathlib import Path

HARNESS = Path(__file__).resolve().parent
BASELINE = HARNESS / "function_complexity_baseline.json"
MAX_CODE_LINES = 120
MAX_COMPLEXITY = 30
_BRANCHES = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp,
             ast.comprehension, ast.Match, ast.Assert)


def production_files() -> list[Path]:
    return sorted(p for p in HARNESS.rglob("*.py")
                  if not p.name.startswith("test_") and "__pycache__" not in p.parts
                  and "testing_fixtures" not in p.parts)


def _code_lines(source: str) -> set[int]:
    """Line numbers that hold a code token (not a comment, not blank)."""
    lines: set[int] = set()
    skip = {tokenize.COMMENT, tokenize.NL, tokenize.NEWLINE, tokenize.INDENT,
            tokenize.DEDENT, tokenize.ENCODING, tokenize.ENDMARKER}
    for tok in tokenize.generate_tokens(io.StringIO(source).readline):
        if tok.type not in skip:
            lines.update(range(tok.start[0], tok.end[0] + 1))
    return lines


def complexity(node: ast.AST) -> int:
    score = 1
    for child in ast.walk(node):
        if isinstance(child, _BRANCHES):
            score += 1
        elif isinstance(child, ast.BoolOp):
            score += len(child.values) - 1
    return score


def measure(path: Path) -> dict[str, dict[str, int]]:
    """{qualified name: {"lines": code lines, "complexity": cyclomatic}} per function.
    A nested function is measured on its own and also counts inside its parent."""
    source = path.read_text(encoding="utf-8")
    code = _code_lines(source)
    tree = ast.parse(source)
    module = path.relative_to(HARNESS).with_suffix("").as_posix().replace("/", ".")
    found: dict[str, dict[str, int]] = {}

    def docstring_lines(node) -> set[int]:
        body = getattr(node, "body", [])
        if (body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)):
            return set(range(body[0].lineno, body[0].end_lineno + 1))
        return set()

    def visit(node, prefix: str):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                name = f"{prefix}{child.name}"
                span = set(range(child.lineno, child.end_lineno + 1))
                metrics = {"lines": len((span & code) - docstring_lines(child)),
                           "complexity": complexity(child)}
                key = f"{module}:{name}"
                previous = found.get(key)
                if previous is None or metrics["lines"] > previous["lines"]:
                    found[key] = metrics       # same-named siblings: keep the larger
                visit(child, name + ".")
            elif isinstance(child, ast.ClassDef):
                visit(child, f"{prefix}{child.name}.")
            else:
                visit(child, prefix)

    visit(tree, "")
    return found


def over_threshold() -> dict[str, dict[str, int]]:
    result = {}
    for path in production_files():
        for key, metrics in measure(path).items():
            if metrics["lines"] > MAX_CODE_LINES or metrics["complexity"] > MAX_COMPLEXITY:
                result[key] = metrics
    return result


def problems(current: dict, baseline: dict) -> list[str]:
    found = []
    for key, metrics in sorted(current.items()):
        listed = baseline.get(key)
        if listed is None:
            found.append(f"{key}: {metrics['lines']} code lines, complexity "
                         f"{metrics['complexity']}; a new function must stay within "
                         f"{MAX_CODE_LINES} lines and complexity {MAX_COMPLEXITY}")
            continue
        for measure_name in ("lines", "complexity"):
            if metrics[measure_name] > listed[measure_name]:
                found.append(f"{key}: {measure_name} grew from {listed[measure_name]} "
                             f"to {metrics[measure_name]}")
    for key in sorted(set(baseline) - set(current)):
        found.append(f"{key}: now within the thresholds (or gone); remove it from "
                     f"{BASELINE.name} (python -m harness.test_function_complexity_ratchet --write)")
    return found


class FunctionComplexityRatchetTest(unittest.TestCase):
    def test_no_function_grows_past_its_baseline(self):
        baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
        self.assertEqual(problems(over_threshold(), baseline), [])

    def test_guard_catches_growth_and_new_offenders(self):
        # Negative control: the check itself must fail on a regression.
        baseline = {"m:f": {"lines": 200, "complexity": 40}}
        self.assertEqual(problems({"m:f": {"lines": 200, "complexity": 40}}, baseline), [])
        self.assertTrue(problems({"m:f": {"lines": 201, "complexity": 40}}, baseline))
        self.assertTrue(problems({"m:f": {"lines": 200, "complexity": 41}}, baseline))
        self.assertTrue(problems({"m:f": {"lines": 200, "complexity": 40},
                                  "m:g": {"lines": 121, "complexity": 2}}, baseline))
        self.assertTrue(problems({}, baseline))

    def test_comments_and_docstrings_do_not_count(self):
        source = ('def f():\n    """Doc.\n\n    More doc."""\n    # a comment\n\n'
                  '    x = 1  # trailing\n    return x\n')
        tree = ast.parse(source)
        code = _code_lines(source)
        fn = tree.body[0]
        doc = set(range(fn.body[0].lineno, fn.body[0].end_lineno + 1))
        span = set(range(fn.lineno, fn.end_lineno + 1))
        self.assertEqual(len((span & code) - doc), 3)   # def, x = 1, return x


if __name__ == "__main__":
    if "--write" in sys.argv:
        current = over_threshold()
        BASELINE.write_text(json.dumps(current, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        print(f"wrote {len(current)} functions to {BASELINE}")
    else:
        unittest.main()
