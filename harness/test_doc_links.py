"""Relative links in the top-level and docs Markdown resolve, and docs/API.md lists every served route.

Every `[text](target)` link outside code in README.md, AGENTS.md, CLAUDE.md, CURRENT_STATE.md,
docs/*.md and burp-extension/*.md that is not a URL must name an existing file or folder, and a
`#anchor` must be a heading of that file (GitHub's slug rules) or an explicit `id=`/`name=` anchor.
Offline and fast: it reads files only.

The docs/API.md endpoint table must also list every route create_app() serves (the route table pinned in
test_server_create_app); test_readme_routes checks the other direction.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
TOP_LEVEL = ("README.md", "AGENTS.md", "CLAUDE.md", "CURRENT_STATE.md")

_FENCE = re.compile(r"^\s*(```|~~~)")
_INLINE_CODE = re.compile(r"(`+)(?:(?!\1).)+?\1")
_LINK = re.compile(r"(?<!\\)\[(?:[^\[\]]|\[[^\]]*\])*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
_REF_DEF = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*<?(\S+?)>?(?:\s+.*)?$")
_HEADING = re.compile(r"^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
_HTML_ANCHOR = re.compile(r"<[^>]+\b(?:id|name)\s*=\s*[\"']([^\"']+)[\"']")


def doc_files() -> list[Path]:
    files = [ROOT / name for name in TOP_LEVEL if (ROOT / name).exists()]
    files += sorted((ROOT / "docs").glob("*.md"))
    files += sorted((ROOT / "burp-extension").glob("*.md"))
    return files


def _prose_lines(text: str):
    """(line number, line) outside fenced code blocks."""
    fenced = False
    for number, line in enumerate(text.splitlines(), 1):
        if _FENCE.match(line):
            fenced = not fenced
            continue
        if not fenced:
            yield number, line


def slug(heading: str) -> str:
    """GitHub's heading anchor: drop markup, lowercase, keep word chars, '-' and spaces, spaces -> '-'."""
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", heading)
    text = re.sub(r"<[^>]+>", "", text).replace("`", "")
    text = re.sub(r"[^\w\- ]", "", text.strip().lower())
    return text.replace(" ", "-")


def anchors(path: Path) -> set[str]:
    found: set[str] = set()
    seen: dict[str, int] = {}
    text = path.read_text(encoding="utf-8")
    for _number, line in _prose_lines(text):
        found.update(_HTML_ANCHOR.findall(line))
        match = _HEADING.match(line)
        if match:
            base = slug(match[2])
            count = seen.get(base, 0)
            seen[base] = count + 1
            found.add(base if count == 0 else f"{base}-{count}")
    return found


def links(path: Path):
    """(line number, target) for each Markdown link outside code."""
    for number, line in _prose_lines(path.read_text(encoding="utf-8")):
        prose = _INLINE_CODE.sub("", line)
        for target in _LINK.findall(prose):
            yield number, target
        ref = _REF_DEF.match(prose)
        if ref:
            yield number, ref[1]


def dead_links(path: Path) -> list[str]:
    dead = []
    for number, target in links(path):
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", target) or target.startswith("//"):
            continue  # a URL (https:, mailto:, ...): not checked offline
        file_part, _, anchor = target.partition("#")
        dest = (path.parent / unquote(file_part)).resolve() if file_part else path
        where = f"{path.relative_to(ROOT).as_posix()}:{number}: {target}"
        if not dest.exists():
            dead.append(where + " (no such file)")
        elif anchor and dest.suffix.lower() == ".md" and dest.is_file() and unquote(anchor) not in anchors(dest):
            dead.append(where + " (no such anchor)")
    return dead


class DocLinkTests(unittest.TestCase):
    def test_every_relative_link_resolves(self):
        files = doc_files()
        self.assertIn(ROOT / "README.md", files)
        dead = [d for f in files for d in dead_links(f)]
        self.assertEqual(dead, [], "\n" + "\n".join(dead))

    def test_negative_control_a_missing_file_and_anchor_are_reported(self):
        tmp = ROOT / "docs" / "_doc_links_control.md"
        tmp.write_text("# Real heading\n\n[ok](#real-heading) [gone](NO_SUCH_FILE.md) [bad](#no-heading)\n"
                       "```\n[in code](NOT_CHECKED.md)\n```\n", encoding="utf-8")
        try:
            dead = dead_links(tmp)
        finally:
            tmp.unlink()
        self.assertEqual(len(dead), 2, dead)
        self.assertIn("NO_SUCH_FILE.md (no such file)", dead[0])
        self.assertIn("#no-heading (no such anchor)", dead[1])

    def test_slug_follows_github_rules(self):
        self.assertEqual(slug("Harness Server (`harness/server.py`)"), "harness-server-harnessserverpy")
        self.assertEqual(slug("Non-negotiable safeguards"), "non-negotiable-safeguards")


class ReadmeListsEveryRouteTests(unittest.TestCase):
    def test_the_readme_table_lists_every_served_route(self):
        from harness.test_readme_routes import API_DOC, _normal, readme_routes
        from harness.test_server_create_app import ROUTE_TABLE_BEFORE_CREATE_APP, ROUTES_ADDED_SINCE
        served = {(method, _normal(path)) for method, path, _module, _name
                  in ROUTE_TABLE_BEFORE_CREATE_APP + ROUTES_ADDED_SINCE}
        self.assertEqual(sorted(served - readme_routes(API_DOC)), [])

    def test_negative_control_a_dropped_row_is_noticed(self):
        from harness.test_readme_routes import API_DOC, readme_routes
        dropped = API_DOC.replace("| `GET /tools` / `POST /tools/recommend` |", "| tools |")
        self.assertNotIn(("GET", "/tools"), readme_routes(dropped))


if __name__ == "__main__":
    unittest.main()
