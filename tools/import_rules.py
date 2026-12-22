"""Import-layer rules for the harness package.

    python tools/import_rules.py                 # check layers, rules + ceilings; exit 1 on a new violation
    python tools/import_rules.py --metrics       # print the numbers only
    python tools/import_rules.py --cycle-report  # cycle members, edge kinds, splitting cuts, upward edges
    python tools/import_rules.py --write-baseline  # rewrite the allowed-edge file (review the diff!)

Why an in-repo checker instead of import-linter: harness/ is a flat package, so the
layers are module-name patterns (`harness.server*`, `harness.orchestrator*`), which
import-linter cannot express as wildcards; its contracts would have to list every
module and would silently miss a new `server_routes_x`.

The layers, lowest first, are data in tools/import_rules_layers.txt. A source module
may import only modules of its own layer or a lower one; tests and test fixtures may
import anything. Every source module must land in a layer, by its exact name or its
longest matching pattern, so a new module that matches no pattern fails until it is
given a line. RULES adds the constraints a layer cannot express (two families of one
layer that must stay apart).

Imports are direct ones at any nesting level, function-local and TYPE_CHECKING ones
included. A module-level `if __name__ == "__main__":` block does not count: it runs
only when the file is the program (the `__main__` module, a different module object),
so its imports are an entry point's and can never close an import cycle. The checker also reports the numbers to keep reducing: the largest import
cycle (every import), the largest cycle of the imports that run when a module is
imported, and the modules loaded by `import harness.validators.base`.

Every violation that existed when its rule was added is listed in
tools/import_rules_allowed.txt. A violation not in that file fails; an entry that no
longer occurs is reported (delete it). The numbers may not grow past CEILINGS; lower
a ceiling whenever a cut shrinks its number.

A cycle kept on purpose is named in the layers file's [named cycles] section, one line
per cycle: its members (short names, without `harness.`), " -- ", and why a cut would
cost more than it gives. The cycle numbers leave out a cycle whose members are exactly
a named line; once it gains or loses a member it counts again, and a named line that
matches no cycle is reported (update or delete it).
"""
from __future__ import annotations

import argparse
import ast
import fnmatch
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "harness"
ALLOWED_FILE = Path(__file__).with_name("import_rules_allowed.txt")
LAYERS_FILE = Path(__file__).with_name("import_rules_layers.txt")

# Not checked as sources: tests and test fixtures may import anything.
EXEMPT_SOURCES = ("harness.test_*", "harness.*.test_*", "harness.testing_fixtures*")

NAMED_CYCLES = "named cycles"   # the layers-file section of cycles kept on purpose

LAYER_RULE = "layers"
UNMAPPED_RULE = "unmapped-module"

# Constraints inside one layer: (name, source patterns, forbidden target patterns,
# source patterns exempt from this rule).
RULES: list[tuple[str, tuple[str, ...], tuple[str, ...], tuple[str, ...]]] = [
    ("agents-not-validators",
     ("harness.agents", "harness.agents.*"),
     ("harness.validators", "harness.validators.*"), ()),
]

# Today's numbers. They may only go down.
# largest_cycle counts every import (function-local and TYPE_CHECKING ones too);
# import_time_cycle only those that run when the module is imported. validators_base_loads
# includes read_bodies (stdlib-only read-shape rules cross_identity_validator imports,
# which validators/__init__ loads through registry).
CEILINGS = {"largest_cycle": 1, "import_time_cycle": 1, "validators_base_loads": 6}

# Import modes: every import; every import but `if TYPE_CHECKING:` ones (what can run);
# only those that run when the module is imported.
ALL, RUNTIME, IMPORT_TIME = "all", "runtime", "import_time"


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


def _is_main_guard(node: ast.stmt) -> bool:
    """A module-level `if __name__ == "__main__":` block."""
    test = node.test if isinstance(node, ast.If) else None
    return (isinstance(test, ast.Compare) and isinstance(test.left, ast.Name)
            and test.left.id == "__name__" and len(test.comparators) == 1
            and isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value == "__main__")


def _nodes(tree: ast.Module, mode: str) -> Iterable[ast.AST]:
    """The nodes whose imports count in `mode`. Every mode skips a module-level
    `if __name__ == "__main__":` block. RUNTIME and IMPORT_TIME skip
    `if TYPE_CHECKING:` blocks; IMPORT_TIME also skips function bodies (class
    bodies do run)."""
    body = [node for node in tree.body if not _is_main_guard(node)]
    if mode == ALL:
        return [n for node in body for n in ast.walk(node)]
    out: list[ast.AST] = []
    todo: list[ast.AST] = list(body)
    while todo:
        node = todo.pop()
        if mode == IMPORT_TIME and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            continue
        if isinstance(node, ast.If) and _is_type_checking(node):
            todo.extend(node.orelse)
            continue
        out.append(node)
        todo.extend(ast.iter_child_nodes(node))
    return out


def imports_of(module: str, path: Path, modules: dict[str, Path], *, mode: str = ALL) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    package = module if path.name == "__init__.py" else module.rpartition(".")[0]
    found: set[str] = set()
    for node in _nodes(tree, mode):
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


def graph(*, mode: str = ALL) -> dict[str, set[str]]:
    """Source modules (tests and test fixtures left out) and the harness modules
    each imports in `mode`."""
    modules = discover()
    return {m: imports_of(m, p, modules, mode=mode)
            for m, p in modules.items() if not _match(m, EXEMPT_SOURCES)}


def _match(name: str, patterns: Iterable[str]) -> bool:
    return any(fnmatch.fnmatchcase(name, p) for p in patterns)


# --- layers -------------------------------------------------------------------------

class LayerMap:
    """The layers of tools/import_rules_layers.txt, lowest first, and the module
    names and patterns of each."""

    def __init__(self, layers: list[str], lines: list[tuple[str, str]],
                 named_cycles: list[tuple[frozenset[str], str]] | None = None):
        self.layers = layers
        self.named_cycles = list(named_cycles or [])
        self.rank = {name: i for i, name in enumerate(layers)}
        self.exact: dict[str, str] = {}
        self.patterns: list[tuple[str, str]] = []
        for entry, layer in lines:
            if any(ch in entry for ch in "*?["):
                self.patterns.append((entry, layer))
            elif entry in self.exact and self.exact[entry] != layer:
                raise ValueError(f"{entry} is listed in two layers: {self.exact[entry]}, {layer}")
            else:
                self.exact[entry] = layer

    @classmethod
    def parse(cls, text: str) -> LayerMap:
        layers: list[str] = []
        lines: list[tuple[str, str]] = []
        named: list[tuple[frozenset[str], str]] = []
        in_named = False
        for number, raw in enumerate(text.splitlines(), 1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if line.startswith("[") and line.endswith("]"):
                name = line[1:-1].strip()
                in_named = name == NAMED_CYCLES
                if in_named:
                    continue
                if not name or name in layers:
                    raise ValueError(f"line {number}: empty or repeated layer [{name}]")
                layers.append(name)
            elif in_named:
                members, sep, reason = line.partition(" -- ")
                names = frozenset(f"harness.{m}" for m in members.split())
                if not sep or not reason.strip() or len(names) < 2:
                    raise ValueError(f"line {number}: a named cycle is '<two or more modules> -- <reason>'")
                named.append((names, reason.strip()))
            elif not layers:
                raise ValueError(f"line {number}: {line!r} comes before the first [layer]")
            else:
                lines.append((line, layers[-1]))
        return cls(layers, lines, named)

    @classmethod
    def load(cls, path: Path = LAYERS_FILE) -> LayerMap:
        return cls.parse(path.read_text(encoding="utf-8"))

    def layer_of(self, module: str) -> str | None:
        """The layer of the module's exact line, else of its longest matching pattern;
        None when nothing matches. Two equally long patterns in different layers that
        both match are an error in the map."""
        if module in self.exact:
            return self.exact[module]
        hits = [(len(p), p, layer) for p, layer in self.patterns if fnmatch.fnmatchcase(module, p)]
        if not hits:
            return None
        longest = max(length for length, _p, _layer in hits)
        best = {(p, layer) for length, p, layer in hits if length == longest}
        if len({layer for _p, layer in best}) > 1:
            raise ValueError(f"{module} matches equally long patterns in different layers: "
                             + ", ".join(f"{p} [{layer}]" for p, layer in sorted(best)))
        return next(iter(best))[1]

    def upward(self, src: str, dst: str) -> bool:
        a, b = self.layer_of(src), self.layer_of(dst)
        return a is not None and b is not None and self.rank[b] > self.rank[a]


def layer_violations(g: dict[str, set[str]], layer_map: LayerMap) -> set[str]:
    out: set[str] = set()
    for src, targets in g.items():
        src_layer = layer_map.layer_of(src)
        if src_layer is None:
            out.add(f"{UNMAPPED_RULE}: {src}")
            continue
        for dst in targets:
            if layer_map.upward(src, dst):
                out.add(f"{LAYER_RULE}: {src} ({src_layer}) -> {dst} ({layer_map.layer_of(dst)})")
    return out


def rule_violations(g: dict[str, set[str]]) -> set[str]:
    out: set[str] = set()
    for src, targets in g.items():
        for rule, sources, forbidden, exempt in RULES:
            if not _match(src, sources) or _match(src, exempt):
                continue
            for dst in targets:
                if _match(dst, forbidden):
                    out.add(f"{rule}: {src} -> {dst}")
    return out


def violations(g: dict[str, set[str]], layer_map: LayerMap | None = None) -> set[str]:
    layer_map = layer_map or LayerMap.load()
    return layer_violations(g, layer_map) | rule_violations(g)


# --- cycles -------------------------------------------------------------------------

def components(g: dict[str, set[str]]) -> list[list[str]]:
    """Strongly connected components with more than one member, largest first
    (iterative Tarjan; edges to modules outside g are ignored)."""
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    on_stack: set[str] = set()
    stack: list[str] = []
    found: list[list[str]] = []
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
                members = []
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    members.append(member)
                    if member == node:
                        break
                if len(members) > 1:
                    found.append(sorted(members))
    return sorted(found, key=lambda c: (-len(c), c))


def largest_cycle(g: dict[str, set[str]], named: Iterable[frozenset[str]] = ()) -> int:
    """Size of the largest strongly connected component whose members are not exactly
    one of the `named` cycles."""
    keep = set(named)
    comps = [c for c in components(g) if frozenset(c) not in keep]
    return len(comps[0]) if comps else (1 if g else 0)


def greedy_cuts(g: dict[str, set[str]], limit: int = 12) -> list[tuple[str, str, int]]:
    """Edges inside the largest cycle whose removal, one after another, shrinks it
    most: (importer, imported, largest cycle after the cut). Stops when no single
    edge shrinks it further."""
    comps = components(g)
    if not comps:
        return []
    members = set(comps[0])
    sub = {m: {d for d in g[m] if d in members} for m in members}
    current = len(members)
    cuts: list[tuple[str, str, int]] = []
    while len(cuts) < limit and current > 1:
        best: tuple[int, str, str] | None = None
        for src in sorted(sub):
            for dst in sorted(sub[src]):
                sub[src].discard(dst)
                size = largest_cycle(sub)
                sub[src].add(dst)
                if best is None or size < best[0]:
                    best = (size, src, dst)
        if best is None or best[0] >= current:
            break
        current, src, dst = best
        sub[src].discard(dst)
        cuts.append((src, dst, current))
    return cuts


def edge_kind(src: str, dst: str, runtime: dict[str, set[str]], import_time: dict[str, set[str]]) -> str:
    """top: runs at import; local: inside a function; type: only under TYPE_CHECKING."""
    if dst in import_time.get(src, ()):
        return "top"
    if dst in runtime.get(src, ()):
        return "local"
    return "type"


def _short(module: str) -> str:
    return module.removeprefix("harness.") or module


def cycle_report(layer_map: LayerMap, out=print) -> None:
    g_all, g_run, g_imp = graph(), graph(mode=RUNTIME), graph(mode=IMPORT_TIME)

    def kind(src: str, dst: str) -> str:
        return edge_kind(src, dst, g_run, g_imp)

    reasons = dict(layer_map.named_cycles)
    for label, g in (("every import", g_all), ("import-time imports", g_imp)):
        comps = components(g)
        out(f"== cycles, {label}: sizes {[len(c) for c in comps]}")
        for comp in comps:
            members = set(comp)
            edges = [(s, d) for s in comp for d in sorted(g[s] & members)]
            kinds = {k: sum(1 for s, d in edges if kind(s, d) == k) for k in ("top", "local", "type")}
            reason = reasons.get(frozenset(comp))
            out(f"-- {len(comp)} modules, {len(edges)} edges ({kinds['top']} top, {kinds['local']} local,"
                f" {kinds['type']} type): {' '.join(_short(m) for m in comp)}"
                + (f"\n   named: {reason}" if reason else ""))
        cuts = greedy_cuts(g)
        if cuts:
            out(f"-- edges that split the largest cycle most, cut in this order ({label}):")
            for src, dst, after in cuts:
                out(f"   {_short(src)} -> {_short(dst)} [{kind(src, dst)}] => {after}")

    upward = sorted((layer_map.rank[layer_map.layer_of(s) or ""], s, d)
                    for s, ds in g_all.items() if layer_map.layer_of(s)
                    for d in ds if layer_map.upward(s, d))
    out(f"== upward edges: {len(upward)}")
    for _rank, src, dst in upward:
        out(f"   {layer_map.layer_of(src)}: {_short(src)} -> {_short(dst)} "
            f"({layer_map.layer_of(dst)}) [{kind(src, dst)}]")
    up = {(s, d) for _r, s, d in upward}
    rest = {s: {d for d in ds if (s, d) not in up} for s, ds in g_all.items()}
    out(f"== cycles left inside layers once the upward edges go: {[len(c) for c in components(rest)]}")
    for comp in components(rest):
        layers = sorted({layer_map.layer_of(m) or "?" for m in comp})
        out(f"-- {len(comp)} [{', '.join(layers)}]: {' '.join(_short(m) for m in comp)}")
    counts: dict[str, int] = {}
    for module in g_all:
        layer = layer_map.layer_of(module) or "(unmapped)"
        counts[layer] = counts.get(layer, 0) + 1
    out("== modules per layer, lowest first: "
        + " ".join(f"{name}={counts.get(name, 0)}" for name in layer_map.layers)
        + (f" (unmapped)={counts['(unmapped)']}" if "(unmapped)" in counts else ""))


# --- entry point --------------------------------------------------------------------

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


def check(found: set[str], allowed: set[str], numbers: dict[str, int],
          stale_named: Iterable[frozenset[str]] = ()) -> tuple[list[str], list[str]]:
    """(failures, notes): a violation not allowed and a number past its ceiling fail;
    an allowed entry or a named cycle that no longer occurs is a note."""
    failures = [f"NEW VIOLATION {v}" for v in sorted(found - allowed)]
    failures += [f"CEILING EXCEEDED {k}={v} > {CEILINGS[k]}" for k, v in numbers.items() if v > CEILINGS[k]]
    notes = [f"stale allowed entry (no longer occurs, delete it): {v}" for v in sorted(allowed - found)]
    notes += [f"stale named cycle (no cycle has exactly these members, update or delete it): "
              f"{' '.join(sorted(_short(m) for m in names))}" for names in stale_named]
    return failures, notes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--metrics", action="store_true", help="print the numbers and exit 0")
    parser.add_argument("--cycle-report", action="store_true",
                        help="print cycle members, edge kinds, splitting cuts and upward edges; exit 0")
    parser.add_argument("--write-baseline", action="store_true", help="rewrite the allowed-edge file")
    args = parser.parse_args(argv)

    layer_map = LayerMap.load()
    if args.cycle_report:
        cycle_report(layer_map)
        return 0
    g = graph()
    named = [names for names, _reason in layer_map.named_cycles]
    numbers = {"largest_cycle": largest_cycle(g, named),
               "import_time_cycle": largest_cycle(graph(mode=IMPORT_TIME), named),
               "validators_base_loads": validators_base_loads()}
    found = violations(g, layer_map)
    print(f"source_modules={len(g)} " + " ".join(f"{k}={v}" for k, v in numbers.items())
          + f" violations={len(found)} named_cycles={len(named)}")
    if args.metrics:
        return 0
    if args.write_baseline:
        header = ("# Import-layer violations allowed because they existed when their rule was added\n"
                  "# (layers: tools/import_rules_layers.txt). Never add a line for new code; delete\n"
                  "# lines as they are fixed. Format: <rule>: <importer> [(layer)] -> <imported> [(layer)]\n")
        ALLOWED_FILE.write_text(header + "".join(f"{v}\n" for v in sorted(found)), encoding="utf-8")
        print(f"wrote {len(found)} entries to {ALLOWED_FILE.name}")
        return 0

    present = {frozenset(c) for c in components(g)}
    failures, notes = check(found, read_allowed(), numbers, [n for n in named if n not in present])
    for line in failures + notes:
        print(line)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
