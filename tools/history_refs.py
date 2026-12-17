"""History-reference check: comments describe the code as it is now, not its history.

Fails when a source file's comments and docstrings hold more history references
than its line in tools/history_refs_baseline.txt allows (a file with no line
allows none). Only comments and docstrings are read; code and other string
literals are never counted, because tests, Java and reports match on them.

What counts as a history reference (it goes):
  backlog / ticket / review ids: the prefixes in HISTORY_PREFIXES followed by
  a dash and a number or letter (ARC-, RV-, W-, WL-, WG-, AR-, PR-, FR-, SC-,
  RB-, EFF-, HU-, TOK-, LB-, RA-, NC-, INV-, ARCH-, SEC-, OPS-, BP-, SKL-, BM-,
  ER-, GAP-, DOC-, STATE-, P0- to P3-, B1-, B2-, review rows such as R11-8 and
  finding ids such as I05-D, T05-T08); bare review rows and findings in
  parentheses or lists, such as (R01) or I07; and refactor bookkeeping:
  "item 16", "review item", "batch X", "part 2".
  Every prefix is a row of IMPROVEMENT_BACKLOG.md, docs/IMPROVEMENT_BACKLOG_ARCHIVE.md,
  CHANGELOG.md or a review under reviews/ or docs/, not a name in the domain.

What is a domain id (it stays, never counted):
  OWASP WSTG test ids and the coverage catalog's category rows (WSTG-INPV-05,
  bare INFO, CONF, IDNT, ATHN, ATHZ, SESS, INPV, ERRH, CRYP, BUSL, CLNT, APIT,
  INJT rows), the catalog's own check and property ids (AV-..., HS-...), CWE,
  CVE, PYSEC/GHSA advisories, OWASP Top 10 / API Top 10 (A01, API1), RFC
  numbers, and standard names such as SHA-256, UTF-8 or ISO-8601.

Narration such as "was", "used to", "previously", "now (since ...)" or a dated
"2026-09-23:" goes too, but is not counted: those words have ordinary uses.

How to fix a violation: keep the explanation, drop the ticket. A comment that
only names a ticket is deleted; "why" stays, "when / which ticket" goes.

Usage: python tools/history_refs.py [--list] [--write-baseline]   (exit 1 on a violation)
"""
from __future__ import annotations

import argparse
import ast
import io
import re
import sys
import tokenize
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCAN_DIRS = ("harness", "tools", "evaluation", "evaluation_integrity", "testing", "burp-extension")
SCAN_FILES = ("setup.py",)
SKIP_PARTS = {"build", "node_modules", "__pycache__", ".gradle", "seclists"}
BASELINE = ROOT / "tools" / "history_refs_baseline.txt"
SELF = "tools/history_refs.py"

HISTORY_PREFIXES = (
    "ARC", "RV", "WL", "WG", "AR", "PR", "FR", "SC", "RB", "EFF", "HU", "TOK", "LB", "RA",
    "NC", "INV", "ARCH", "SEC", "OPS", "BP", "SKL", "BM", "ER", "GAP", "DOC", "STATE", "W",
    "P0", "P1", "P2", "P3", "B1", "B2",
)
_PREFIX = "|".join(sorted(HISTORY_PREFIXES, key=len, reverse=True))
HISTORY_RE = re.compile(
    r"(?<![\w-])(?:"
    rf"(?:{_PREFIX})-(?:[A-Z]?\d+[A-Za-z]?|[A-Z])(?![\w-])"   # ARC-14, RV-J, PR-D, B1-T2
    r"|R\d{1,2}(?:-\d+)?(?![\w-])"                            # R11, R11-8, R01
    r"|I\d{2}(?:-[A-Z])?(?![\w-])"                            # I05-D, I07
    r"|T\d{2}(?:-T\d{2})?(?![\w-])"                           # T05-T08
    r")"
)
# Refactor bookkeeping words, any case: "item 16", "Review item 20", "batch RV-N", "part 2".
WORDS_RE = re.compile(r"\b(?:(?:review|refactor) )?item \d+\b"
                      r"|\bbatch [A-Z][A-Za-z0-9]*(?:-[A-Z0-9]+)?\b"
                      r"|\bpart \d+\b", re.IGNORECASE)


def history_refs(text: str) -> list[str]:
    """The history references in one comment or docstring ("batch RV-N" counts once)."""
    ids = list(HISTORY_RE.finditer(text))
    words = [w for w in WORDS_RE.finditer(text)
             if not any(w.start() < m.end() and m.start() < w.end() for m in ids)]
    return [m.group(0) for m in ids] + [w.group(0) for w in words]


def python_texts(source: str) -> list[tuple[int, str]]:
    """(line, text) of every comment and docstring in Python source."""
    out: list[tuple[int, str]] = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(source).readline):
            if tok.type == tokenize.COMMENT:
                out.append((tok.start[0], tok.string))
    except (tokenize.TokenError, SyntaxError):
        return out
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return out
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
                    and isinstance(body[0].value.value, str):
                out.append((body[0].lineno, body[0].value.value))
    return out


def java_comments(source: str) -> list[tuple[int, str]]:
    """(line, text) of every // and /* */ comment in Java source; skips string,
    char and text-block literals."""
    out: list[tuple[int, str]] = []
    i, n, line = 0, len(source), 1
    while i < n:
        c = source[i]
        if source.startswith('"""', i):
            end = source.find('"""', i + 3)
            end = n if end < 0 else end + 3
        elif c in "\"'":
            end = i + 1
            while end < n and source[end] != c and source[end] != "\n":
                end += 2 if source[end] == "\\" else 1
            end += 1
        elif source.startswith("//", i):
            end = source.find("\n", i)
            end = n if end < 0 else end
            out.append((line, source[i:end]))
        elif source.startswith("/*", i):
            end = source.find("*/", i + 2)
            end = n if end < 0 else end + 2
            out.append((line, source[i:end]))
        else:
            if c == "\n":
                line += 1
            i += 1
            continue
        line += source.count("\n", i, end)
        i = end
    return out


def file_refs(path: Path) -> list[tuple[int, str]]:
    source = path.read_text(encoding="utf-8", errors="replace")
    texts = python_texts(source) if path.suffix == ".py" else java_comments(source)
    return [(line, ref) for line, text in texts for ref in history_refs(text)]


def _files(root: Path) -> list[Path]:
    paths = [root / name for name in SCAN_FILES if (root / name).is_file()]
    for top in SCAN_DIRS:
        base = root / top
        if base.is_dir():
            paths += [p for suffix in ("*.py", "*.java") for p in base.rglob(suffix)
                      if not SKIP_PARTS.intersection(p.relative_to(root).parts)]
    return sorted(paths)


def scan(root: Path = ROOT) -> dict[str, list[tuple[int, str]]]:
    found: dict[str, list[tuple[int, str]]] = {}
    for path in _files(root):
        rel = path.relative_to(root).as_posix()
        if rel == SELF:
            continue
        refs = file_refs(path)
        if refs:
            found[rel] = refs
    return found


def load_baseline(path: Path = BASELINE) -> dict[str, int]:
    allowed: dict[str, int] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            name, count = line.rsplit(None, 1)
            allowed[name] = int(count)
    return allowed


def check(found: dict[str, list[tuple[int, str]]],
          allowed: dict[str, int]) -> tuple[list[str], list[str]]:
    """(violations, notes): a file over its allowance is a violation; one under
    it is a note asking for the baseline to come down."""
    violations, notes = [], []
    for name, refs in sorted(found.items()):
        limit = allowed.get(name, 0)
        if len(refs) > limit:
            sample = ", ".join(f"{line}:{ref}" for line, ref in refs[:6])
            violations.append(f"{name}: {len(refs)} history reference(s) in comments, baseline allows "
                              f"{limit} ({sample}). Describe what the code does now and drop the "
                              f"ticket (tools/history_refs.py docstring).")
    for name, limit in sorted(allowed.items()):
        have = len(found.get(name, []))
        if have < limit:
            notes.append(f"{name}: {have} history refs, baseline {limit}: lower its baseline line")
    return violations, notes


HEADER = """\
# History-reference baseline (review item 20). Backlog/ticket/review ids in comments and
# docstrings per file (tools/history_refs.py). A file may only go DOWN: rewrite the comment
# to say what the code does now, then lower or delete its line. Never add a line for new code.
"""


def write_baseline(found: dict[str, list[tuple[int, str]]], path: Path = BASELINE) -> None:
    lines = [f"{name} {len(refs)}" for name, refs in sorted(found.items())]
    path.write_text(HEADER + "\n".join(lines) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--list", action="store_true", help="print every reference")
    parser.add_argument("--write-baseline", action="store_true",
                        help="rewrite the baseline from the tree (only after lowering counts)")
    args = parser.parse_args(argv)
    found = scan()
    if args.write_baseline:
        allowed = load_baseline() if BASELINE.exists() else None
        if allowed is not None:
            grown = [n for n, refs in found.items() if len(refs) > allowed.get(n, 0)]
            if grown:
                print("refusing: counts grew in", ", ".join(sorted(grown)))
                return 1
        write_baseline(found)
    violations, notes = check(found, load_baseline())
    if args.list:
        for name, refs in sorted(found.items()):
            for line, ref in refs:
                print(f"{name}:{line}: {ref}")
    for note in notes:
        print("note:", note)
    for violation in violations:
        print("VIOLATION:", violation)
    print(f"history_refs={sum(map(len, found.values()))} files={len(found)} "
          f"violations={len(violations)}")
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
