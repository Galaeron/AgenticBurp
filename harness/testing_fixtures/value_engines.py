"""What the pages of the P13 checks run on: a tiny evaluator, programs that exist only as their
texts, and readers of page directives. Nothing here evaluates code, starts a program or
opens a file; the only request is `fetch`, to loopback.
"""
from __future__ import annotations

import re
import shlex
import time
import urllib.request
from collections.abc import Callable
from urllib.parse import urlsplit

_TOKEN = re.compile(r"""\s*(?:(\d+)|'([^'\\]*)'|"([^"\\]*)"|([-+.%*(),:/]))""")
Value = int | str


class BadSource(ValueError):
    """The evaluator does not take this text."""


class _Reader:
    """A recursive-descent reader of strings, whole numbers, brackets, joining and products."""

    def __init__(self, language: str, source: str) -> None:
        self.language, self.tokens = language, list[tuple[str, Value]]()
        at = 0
        source = source.strip()
        while at < len(source):
            found = _TOKEN.match(source, at)
            if found is None:
                raise BadSource(f"unexpected {source[at:at + 5]!r}")
            number, single, double, sign = found.groups()
            text = single if single is not None else double
            self.tokens.append(("sign", sign) if sign else ("number", int(number)) if number else ("text", text or ""))
            at = found.end()

    def take(self, *signs: str) -> str:
        if self.tokens and self.tokens[0][0] == "sign" and self.tokens[0][1] in signs:
            return str(self.tokens.pop(0)[1])
        return ""

    def value(self) -> Value:
        result = self.joined()
        if self.tokens:
            raise BadSource("something is left over")
        return result

    def joined(self) -> Value:
        left = self.product()
        while sign := self.take("+", "."):
            left = self.join(sign, left, self.product())
        return left

    def join(self, sign: str, left: Value, right: Value) -> Value:
        if (sign == ".") != (self.language == "php"):
            raise BadSource(f"{sign!r} does not join here")
        if self.language == "python" and type(left) is not type(right):
            raise BadSource("text and number do not join")
        if isinstance(left, int) and isinstance(right, int) and self.language != "php":
            return left + right
        return f"{left}{right}"

    def product(self) -> Value:
        left = self.atom()
        while sign := self.take("*", "%"):
            right = self.atom()
            if sign == "%" and self.language == "python" and left == "%d" and isinstance(right, int):
                left = str(right)
            elif isinstance(left, int) and isinstance(right, int) and right:
                left = left * right if sign == "*" else left % right
            else:
                raise BadSource("not two numbers")
        return left

    def atom(self) -> Value:
        if self.take("("):
            inside = self.joined()
            if not self.take(")"):
                raise BadSource("a bracket is open")
            return inside
        if not self.tokens or self.tokens[0][0] == "sign":
            raise BadSource("a value is missing")
        return self.tokens.pop(0)[1]


# What only the general language has: how it is read, and what that gives.
_OWN_NAMES = {"js": ("(typeof globalThis)", "'object'"), "python": ("().__class__.__name__", "'tuple'"),
              "ruby": ("RUBY_ENGINE", "'ruby'"), "php": ("PHP_INT_SIZE", "8")}


def evaluate(language: str, source: str, *, closed: bool = False) -> str:
    """The text an evaluator of "js", "python", "ruby" or "php" gives for `source`; `closed` is a
    formula language of the same looks, which knows none of the language's own names."""
    if not closed:
        source = source.replace(*_OWN_NAMES[language])
    return str(_Reader("python" if language == "ruby" else language, source).value())


def template(language: str, source: str, delimiters: tuple[str, str] = ("{{", "}}")) -> str:
    """`source` with every delimited expression worked out."""
    begin, end = map(re.escape, delimiters)
    return re.sub(f"{begin}(.*?){end}", lambda m: evaluate(language, m[1]), source, flags=re.S)


# --- programs -------------------------------------------------------------------------

CURL = ("curl 8.16.0 (x86_64-pc-linux-gnu) libcurl/8.16.0 OpenSSL/3.5.10 zlib/1.3\n"
        "Release-Date: 2025-09-10\nProtocols: http https")
GIT_USAGE = "usage: git log [<options>] [<revision-range>] [[--] <path>...]\n   or: git show [<options>] <object>..."


def fetch(url: str) -> str:
    """What a server-side fetch gets; only loopback is ever asked."""
    if urlsplit(url).scheme != "http" or urlsplit(url).hostname != "127.0.0.1":
        return ""
    try:
        with urllib.request.urlopen(url, timeout=2) as answer:     # nosec B310 - loopback only
            return str(answer.read(2000).decode("utf-8", "replace"))
    except (OSError, ValueError):
        return ""


def curl(arguments: list[str], get: Callable[[str], str] = fetch) -> str:
    out = []
    for argument in arguments:
        name, _, value = argument.partition("=")
        if argument in ("--version", "-V"):
            return CURL
        if name == "--url" and value:
            out.append("HTTP/1.1 200 OK\n" + get(value))
        elif argument.startswith("-"):
            return f"curl: option {argument}: is unknown\ncurl: try 'curl --help' or 'curl --manual' for more information"
        else:
            out.append(("HTTP/1.1 200 OK\n" + get(argument)) if argument.startswith("http://") else
                       f"curl: (6) Could not resolve host: {argument}")
    return "\n".join(out)


def git_log(arguments: list[str]) -> str:
    for argument in arguments:
        if argument == "-h":
            return GIT_USAGE
        if argument.startswith("-"):
            return f"fatal: unrecognized argument: {argument}"
        if argument != "main":
            return f"fatal: ambiguous argument '{argument}': unknown revision or path not in the working tree."
    return "commit 1f0c9d2e4b7a68350c1d9e8f7a6b5c4d3e2f1a0b\nAuthor: Ann <ann@shop.invalid>\n\n    More tea"


def through_a_shell(program: Callable[[list[str]], str], text: str) -> str:
    """The words a POSIX shell makes of `text`, handed to `program`."""
    return program(shlex.split(re.sub(r"\$\{\w+\}", "", text)))


# --- page directives --------------------------------------------------------------------

def includes(page: str) -> str:
    """`page` after a server that reads config timefmt, echo DATE_LOCAL and if/else/endif."""
    form = ["%A"]

    def one(found: re.Match[str]) -> str:
        if found[1] == "config":
            form[0] = found[2]
            return ""
        return time.strftime(form[0])
    page = re.sub(r"""<!--#if expr="'(\w*)' = '(\w*)'" -->(.*?)<!--#else -->(.*?)<!--#endif -->""",
                  lambda m: m[3] if m[1] == m[2] else m[4], page, flags=re.S)
    return re.sub(r'<!--#(config|echo) (?:timefmt|var)="([^"]*)" -->', one, page)


def edge_includes(page: str, get: Callable[[str], str] = fetch) -> str:
    """`page` after a cache that reads esi:remove, <!--esi --> and esi:include."""
    page = re.sub(r"<esi:remove>.*?</esi:remove>", "", page, flags=re.S)
    page = re.sub(r"<!--esi(.*?)-->", r"\1", page, flags=re.S)
    return re.sub(r'<esi:include src="([^"]*)"/>', lambda m: get(m[1]), page)


# --- what a request made a target call ------------------------------------------------------

_SHELL_FETCH = re.compile(r"(?:[;|&`\n]|\$\()\s*(?:curl -s|wget -qO-) (http://[\w.:/-]+)")
_ENTITY_FETCH = re.compile(r'<!ENTITY\s+\w+\s+SYSTEM\s+"(http://[^"]+)"')


def called_by_a_shell(text: str) -> list[str]:
    """The addresses a shell calls that is given `text`: only a command it starts, never a word."""
    return _SHELL_FETCH.findall(text.replace("\\n", "\n"))


def called_by_a_parser(text: str) -> list[str]:
    """The addresses an XML parser with external entities calls for the document `text`."""
    return _ENTITY_FETCH.findall(text)


def called_by_a_preview(text: str) -> list[str]:
    """The addresses a page calls that fetches every one it finds."""
    return re.findall(r"http://[\w.:/-]+", text)


def called_by_unpickling(raw: bytes) -> list[str]:
    """The addresses that reading the pickle `raw` calls: only through the function it names."""
    if not any(name in raw for name in (b"urlopen", b"system")):
        return []
    return called_by_a_preview(raw.decode("latin-1"))
