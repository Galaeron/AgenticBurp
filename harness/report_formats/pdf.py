"""A report of the harness as a PDF: its Markdown made into a plain page and printed by the
Chromium that Playwright drives (PlaywrightDriver.print_html: scripts off, no network).

The page knows only the few forms our reports use: headings, paragraphs, bold labels, code,
lists, quotes, tables, code blocks and rules. There is no form for a link, a picture or HTML,
and all text is escaped before a form is looked for. Target text in a report's findings is
first made inert (`inert`): its characters that could be read as a form are swapped for
private ones, which are put back when the text is already on the page.
"""
from __future__ import annotations

import html
import re
from collections.abc import Iterator

NO_BROWSER = ("No PDF: Chromium is not available. Install it with `pip install playwright` and "
              "`python -m playwright install chromium`, or take the Markdown report.")

_SPECIAL = "\\`*_#|>-+[]()!~<&"
_AS_PRIVATE = str.maketrans({c: chr(0xE000 + n) for n, c in enumerate(_SPECIAL)})
_AS_SHOWN = {0xE000 + n: html.escape(c) for n, c in enumerate(_SPECIAL)}
_PRIVATE = re.compile("[\ue000-\uf8ff]")

_STYLE = """
body { font: 10pt/1.45 sans-serif; color: #1a1a1a; }
h1 { font-size: 18pt; } h2 { font-size: 14pt; margin-top: 18pt; } h3 { font-size: 11pt; }
h1, h2, h3, h4 { break-after: avoid; overflow-wrap: anywhere; }
p, li, td, th, blockquote { overflow-wrap: anywhere; }
code, pre { font: 8.5pt/1.4 monospace; background: #f3f3f3; }
pre { white-space: pre-wrap; overflow-wrap: anywhere; padding: 6pt; border: 1px solid #ddd; }
th, td:first-child { white-space: nowrap; }
table { border-collapse: collapse; width: 100%; } td, th { border: 1px solid #bbb; padding: 3pt 5pt; text-align: left; vertical-align: top; }
blockquote { border-left: 3pt solid #bbb; margin-left: 0; padding-left: 8pt; }
"""


class NoBrowser(RuntimeError):
    """There is no Chromium to print with."""


def inert(finding: dict) -> dict:
    """The finding with target text that no form of the page can be read from. Masked first:
    the redaction needs the characters this swaps."""
    from harness.report_formats.items import one_line
    out = dict(finding)
    for name in ("summary", "suggested_test"):
        if out.get(name):
            out[name] = one_line(out[name], 6000).translate(_AS_PRIVATE)
    for name in ("vulnerability_class", "url", "agent"):     # identity: only line breaks go
        if out.get(name):
            out[name] = " ".join(_PRIVATE.sub(" ", str(out[name])).split())
    if out.get("evidence"):     # shown in a code block; only the private range is taken out
        out["evidence"] = _PRIVATE.sub(" ", str(out["evidence"]))
    return out


def _inline(text: str) -> str:
    """Escaped text with code spans, bold and italic labels. Our one link names a CWE: its
    number is enough."""
    text = re.sub(r"\[(CWE-\d+)\]\(https://cwe\.mitre\.org/[\w/.]+\)", r"\1", text.replace("&nbsp;", " "))
    text = re.sub(r"(^| )_(\(.+\)|(?<=^_).+)_$", r"\1<em>\2</em>", html.escape(text))
    parts = re.split(r"(`[^`]+`)", text)
    for n, part in enumerate(parts):
        if n % 2:
            parts[n] = f"<code>{part[1:-1]}</code>"
        else:
            parts[n] = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", part)
    return "".join(parts)


def _table(rows: list[str]) -> str:
    cells = [[c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", row.strip().strip("|"))] for row in rows]
    head, body = cells[0], [r for r in cells[1:] if not all(re.fullmatch(r":?-+:?", c) for c in r)]
    line = "".join(f"<th>{_inline(c)}</th>" for c in head)
    return f"<table><tr>{line}</tr>" + "".join(
        "<tr>" + "".join(f"<td>{_inline(c)}</td>" for c in row) + "</tr>" for row in body) + "</table>"


def _blocks(lines: list[str]) -> Iterator[str]:
    n = 0

    def run(prefix: str) -> list[str]:
        nonlocal n
        start = n
        while n < len(lines) and lines[n].startswith(prefix):
            n += 1
        return lines[start:n]
    while n < len(lines):
        line = lines[n]
        heading = re.match(r"(#{1,4}) (.*)", line)
        if line.startswith("```"):
            n, start = n + 1, n + 1
            while n < len(lines) and not lines[n].startswith("```"):
                n += 1
            yield f"<pre>{html.escape(chr(10).join(lines[start:n]))}</pre>"
            n += 1
        elif line.startswith("|"):
            yield _table(run("|"))
        elif line.startswith("- "):
            yield "<ul>" + "".join(f"<li>{_inline(i[2:])}</li>" for i in run("- ")) + "</ul>"
        elif line.startswith(">"):
            yield f"<blockquote>{'<br>'.join(_inline(q[1:].strip()) for q in run('>'))}</blockquote>"
        else:
            n += 1
            if heading:
                level = len(heading[1])
                yield f"<h{level}>{_inline(heading[2])}</h{level}>"
            elif line.strip() == "---":
                yield "<hr>"
            elif line.strip() and not line.startswith("<!--"):
                yield f"<p>{_inline(line.strip())}</p>"


def page(markdown: str, title: str) -> str:
    """The Markdown of a report of ours as a page that loads nothing. Characters nobody sees,
    such as those that turn the direction of the text, go first."""
    from harness.report_formats.items import _visible
    text = _visible(markdown.replace("\r\n", "\n"), "\n" + "".join(_AS_PRIVATE.values()))
    body = "\n".join(_blocks(text.split("\n")))
    return ("<!doctype html><html><head><meta charset=\"utf-8\">"
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            f"<title>{html.escape(title)}</title><style>{_STYLE}</style></head><body>"
            f"{body.translate(_AS_SHOWN)}</body></html>")


async def print_pdf(markdown: str, title: str) -> bytes:
    """The PDF. Raises NoBrowser, with what to do, when no Chromium starts."""
    from harness import browser_driver
    if not browser_driver.playwright_available():
        raise NoBrowser(NO_BROWSER)
    from playwright.async_api import Error
    try:
        return await browser_driver.PlaywrightDriver(launch_timeout_ms=60_000).print_html(page(markdown, title))
    except Error as exc:
        raise NoBrowser(f"{NO_BROWSER} ({(str(exc).strip().splitlines() or ['no reason given'])[0][:200]})") from exc
