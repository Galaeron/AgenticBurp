"""Catch-all handler check (review item 18, docs/ERROR_POLICY.md).

Fails when a source file has more unmarked catch-all handlers than its line in
tools/error_policy_baseline.txt allows (a file with no line allows none).

A catch-all is `except:`, `except Exception`, `except BaseException`, or a tuple
holding one of them. It is marked, and so allowed, when:
  - its `except` line carries a `# boundary: <why>` comment, or
  - the handler's last statement is a `raise` (it re-raises or translates).
Test files (test_*.py) and testing_fixtures/ are out of scope.

Usage: python tools/error_policy.py [--list]   (exit 1 on a violation)
"""
from __future__ import annotations

import argparse
import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCAN_DIRS = ("harness", "tools", "evaluation", "evaluation_integrity")
BASELINE = ROOT / "tools" / "error_policy_baseline.txt"
MARKER = "# boundary:"


def _is_catchall(node: ast.expr | None) -> bool:
    if node is None:
        return True
    if isinstance(node, ast.Name):
        return node.id in ("Exception", "BaseException")
    if isinstance(node, ast.Attribute):
        return node.attr in ("Exception", "BaseException")
    if isinstance(node, ast.Tuple):
        return any(_is_catchall(e) for e in node.elts)
    return False


def unmarked_catchalls(source: str) -> list[int]:
    """Line numbers of the unmarked catch-all handlers in `source`."""
    lines = source.splitlines()
    out = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.ExceptHandler) or not _is_catchall(node.type):
            continue
        if node.body and isinstance(node.body[-1], ast.Raise):
            continue
        header_end = node.body[0].lineno - 1 if node.body else node.lineno
        header = lines[node.lineno - 1:max(header_end, node.lineno)]
        if any(MARKER in line for line in header):
            continue
        out.append(node.lineno)
    return sorted(out)


def _in_scope(path: Path) -> bool:
    parts = path.relative_to(ROOT).parts
    return not (path.name.startswith("test_") or "testing_fixtures" in parts)


def scan(root: Path = ROOT) -> dict[str, list[int]]:
    found: dict[str, list[int]] = {}
    for top in SCAN_DIRS:
        base = root / top
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.py")):
            if not _in_scope(path):
                continue
            hits = unmarked_catchalls(path.read_text(encoding="utf-8"))
            if hits:
                found[path.relative_to(root).as_posix()] = hits
    return found


def load_baseline(path: Path = BASELINE) -> dict[str, int]:
    allowed: dict[str, int] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            name, count = line.rsplit(None, 1)
            allowed[name] = int(count)
    return allowed


def check(found: dict[str, list[int]], allowed: dict[str, int]) -> tuple[list[str], list[str]]:
    """(violations, notes): a file over its allowance is a violation; one under
    it is a note asking for the baseline to come down."""
    violations, notes = [], []
    for name, hits in sorted(found.items()):
        limit = allowed.get(name, 0)
        if len(hits) > limit:
            violations.append(f"{name}: {len(hits)} unmarked catch-all(s), baseline allows {limit} "
                              f"(lines {', '.join(map(str, hits))}). Catch a narrower type, re-raise, "
                              f"or mark a real boundary with '{MARKER} <why>' (docs/ERROR_POLICY.md).")
    for name, limit in sorted(allowed.items()):
        have = len(found.get(name, []))
        if have < limit:
            notes.append(f"{name}: {have} unmarked, baseline {limit}: lower its baseline line")
    return violations, notes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--list", action="store_true", help="print every unmarked site")
    args = parser.parse_args(argv)
    found = scan()
    violations, notes = check(found, load_baseline())
    if args.list:
        for name, hits in sorted(found.items()):
            for line in hits:
                print(f"{name}:{line}")
    for note in notes:
        print("note:", note)
    for violation in violations:
        print("VIOLATION:", violation)
    print(f"unmarked_catchalls={sum(map(len, found.values()))} files={len(found)} "
          f"violations={len(violations)}")
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
