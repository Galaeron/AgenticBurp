"""Import-layer rules for the harness package (refactor item 16, batch J1).

    python tools/import_rules.py            # check rules + ceilings; exit 1 on a new violation
    python tools/import_rules.py --metrics  # print the numbers only
    python tools/import_rules.py --write-baseline  # rewrite the allowed-edge file (review the diff!)

Why an in-repo checker instead of import-linter: harness/ is a flat package, so the
layers are module-name prefixes (`harness.server*`, `harness.orchestrator*`,
`harness.test_*`), which import-linter cannot express as wildcards; its contracts
would have to list every module and would silently miss a new `server_routes_x`.
This checker matches prefixes with fnmatch, counts direct imports only (any
nesting level, including function-local and TYPE_CHECKING imports), and also
reports the two numbers item 7 (batch J2) must reduce: the largest import cycle
and the modules loaded by `import harness.validators.base`.

Every violation that existed when the check was added is listed in
tools/import_rules_allowed.txt. A violation not in that file fails; an entry that
no longer occurs is reported (delete it). The cycle size and module count may not
grow past the ceilings in CEILINGS; lower them when J2 shrinks the numbers.
"""
from __future__ import annotations

import argparse
import ast
import fnmatch
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "harness"
ALLOWED_FILE = Path(__file__).with_name("import_rules_allowed.txt")

# Not checked as sources: tests and test fixtures may import anything.
EXEMPT_SOURCES = ("harness.test_*", "harness.*.test_*", "harness.testing_fixtures*")

SERVER = ("harness.server", "harness.server_*")
ORCHESTRATOR = ("harness.orchestrator", "harness.orchestrator_*")

# (name, source patterns, forbidden target patterns, source patterns exempt from this rule)
RULES: list[tuple[str, tuple[str, ...], tuple[str, ...], tuple[str, ...]]] = [
    ("core-not-orchestrator-or-server",
     ("harness.validators.base", "harness.models", "harness.api_models"),
     SERVER + ORCHESTRATOR, ()),
    ("agents-not-validators",
     ("harness.agents", "harness.agents.*"),
     ("harness.validators", "harness.validators.*"), ()),
    ("nothing-imports-server",
     ("harness.*",),
     SERVER, SERVER),
]

# Today's numbers (c7e2bef9). They may only go down. (The review measured an
# 82-module cycle and 89 modules for validators.base on an older tree.)
# largest_cycle counts every import (function-local and TYPE_CHECKING ones too);
# import_time_cycle only those that run when the module is imported.
# validators_base_loads 15 -> 16 (batch H, item 2): validators.base imports harness.evidence, the one
# rule for "confirmed"; evidence imports only the standard library.
CEILINGS = {"largest_cycle": 114, "import_time_cycle": 12, "validators_base_loads": 16}


def _module_name(path: Path) -> str:
    parts = list(path.relative_to(ROOT).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def discover() -> dict[str, Path]:
    return {_module_name(p): p for p in sorted(PACKAGE.rglob("*.py"))}


def _resolve(name: str, modules: dict[str, Path]) -> str | None:
    """The longest known module that `name` is or lies inside."""
    while name:
        if name in modules:
            return name
        name = name.rpartition(".")[0]
    return None


def _is_type_checking(node: ast.If) -> bool:
    test = node.test
    return (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or (
        isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING")


def _import_time_nodes(tree: ast.Module) -> list[ast.AST]:
    """Nodes that run when the module is imported: everything except function
    bodies and `if TYPE_CHECKING:` blocks (class bodies do run)."""
    out: list[ast.AST] = []
    todo: list[ast.AST] = list(tree.body)
    while todo:
        node = todo.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            continue
        if isinstance(node, ast.If) and _is_type_checking(node):
            todo.extend(node.orelse)
            continue
        out.append(node)
        todo.extend(ast.iter_child_nodes(node))
    return out


def imports_of(module: str, path: Path, modules: dict[str, Path], *, import_time: bool = False) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    package = module if path.name == "__init__.py" else module.rpartition(".")[0]
    found: set[str] = set()
    for node in (_import_time_nodes(tree) if import_time else ast.walk(tree)):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                anchor = package.split(".")
                anchor = anchor[: len(anchor) - (node.level - 1)]
                base = ".".join(anchor + ([base] if base else []))
            names = [f"{base}.{alias.name}" for alias in node.names] + [base]
        else:
            continue
        for name in names:
            target = _resolve(name, modules)
            if target and target != module and target != "harness":
                found.add(target)
    return found


def graph(*, import_time: bool = False) -> dict[str, set[str]]:
    """Source modules (tests and test fixtures left out) and the harness modules
    each imports: every import, or with import_time only those run at import."""
    modules = discover()
    return {m: imports_of(m, p, modules, import_time=import_time)
            for m, p in modules.items() if not _match(m, EXEMPT_SOURCES)}


def _match(name: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatchcase(name, p) for p in patterns)


def violations(g: dict[str, set[str]]) -> set[str]:
    out: set[str] = set()
    for src, targets in g.items():
        for rule, sources, forbidden, exempt in RULES:
            if not _match(src, sources) or _match(src, exempt):
                continue
            for dst in targets:
                if _match(dst, forbidden):
                    out.add(f"{rule}: {src} -> {dst}")
    return out


def largest_cycle(g: dict[str, set[str]]) -> int:
    """Size of the largest strongly connected component (iterative Tarjan)."""
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    on_stack: set[str] = set()
    stack: list[str] = []
    best = 0
    counter = 0
    for root in g:
        if root in index:
            continue
        work = [(root, iter(sorted(g[root])))]
        index[root] = low[root] = counter
        counter += 1
        stack.append(root)
        on_stack.add(root)
        while work:
            node, it = work[-1]
            advanced = False
            for nxt in it:
                if nxt not in g:
                    continue
                if nxt not in index:
                    index[nxt] = low[nxt] = counter
                    counter += 1
                    stack.append(nxt)
                    on_stack.add(nxt)
                    work.append((nxt, iter(sorted(g[nxt]))))
                    advanced = True
                    break
                if nxt in on_stack:
                    low[node] = min(low[node], index[nxt])
            if advanced:
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node])
            if low[node] == index[node]:
                size = 0
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    size += 1
                    if member == node:
                        break
                best = max(best, size)
    return best


def validators_base_loads() -> int:
    code = ("import sys, harness.validators.base; "
            "print(sum(1 for m in sys.modules if m == 'harness' or m.startswith('harness.')))")
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True,
                         check=True, env=None)
    return int(out.stdout.strip().splitlines()[-1])


def read_allowed() -> set[str]:
    if not ALLOWED_FILE.exists():
        return set()
    lines = ALLOWED_FILE.read_text(encoding="utf-8").splitlines()
    return {line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--metrics", action="store_true", help="print the numbers and exit 0")
    parser.add_argument("--write-baseline", action="store_true", help="rewrite the allowed-edge file")
    args = parser.parse_args(argv)

    g = graph()
    numbers = {"largest_cycle": largest_cycle(g),
               "import_time_cycle": largest_cycle(graph(import_time=True)),
               "validators_base_loads": validators_base_loads()}
    found = violations(g)
    print(f"source_modules={len(g)} " + " ".join(f"{k}={v}" for k, v in numbers.items())
          + f" violations={len(found)}")
    if args.metrics:
        return 0
    if args.write_baseline:
        header = ("# Import-layer violations allowed because they existed when tools/import_rules.py\n"
                  "# was added (refactor item 16). Never add a line for new code; delete lines as\n"
                  "# they are fixed. Format: <rule>: <importer> -> <imported>\n")
        ALLOWED_FILE.write_text(header + "".join(f"{v}\n" for v in sorted(found)), encoding="utf-8")
        print(f"wrote {len(found)} entries to {ALLOWED_FILE.name}")
        return 0

    allowed = read_allowed()
    failed = False
    for v in sorted(found - allowed):
        print(f"NEW VIOLATION {v}")
        failed = True
    for v in sorted(allowed - found):
        print(f"stale allowed entry (no longer occurs, delete it): {v}")
    for key, value in numbers.items():
        if value > CEILINGS[key]:
            print(f"CEILING EXCEEDED {key}={value} > {CEILINGS[key]}")
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
