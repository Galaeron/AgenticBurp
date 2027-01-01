"""The signs of JavaScript, TypeScript, Java, PHP, C# and Ruby: names, texts, numbers, operators. Comments are dropped."""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field


@dataclass(slots=True)
class Token:
    kind: str               # name | text | made (a text with values in it) | number | op | end
    text: str
    line: int
    first: bool = False     # the first of its line
    parts: list[str | list[Token]] = field(default_factory=list)
    spaced: bool = False    # a blank stands in front


_SPACE = re.compile(r"[ \t\r\f\v\u00a0]+|\\\n")
_NAME = {"js": re.compile(r"[A-Za-z_$#\u0080-\uffff][\w$]*"), "php": re.compile(r"\$?[A-Za-z_\\\u0080-\uffff][\w\\]*"),
         "ruby": re.compile(r"@{0,2}[A-Za-z_\u0080-\uffff]\w*(?:[?!](?!=))?"), "": re.compile(r"@?[A-Za-z_$\u0080-\uffff][\w$]*")}
_NUMBER = re.compile(r"0[xXbB][0-9a-fA-F_]+[lLuUn]*|\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d+)?[lLfFdDmMnuU]*")
_OPS = re.compile(r">>>=|\.\.\.?|===|!==|\*\*=|<=>|<<=|>>=|&&=|\|\|=|\?\?=|\?->|=>|->|::|==|!=|=~|!~|<=|>=|&&|\|\||\?\?|\?\.|&\.|\+\+|--"
                  r"|\.=(?!=)|\+=|-=|\*=|/=|%=|&=|\|=|\^=|\*\*|<<|>>|.", re.DOTALL)
_HEREDOC = {"php": re.compile(r"<<<[ \t]*([\"']?)(\w+)\1[ \t]*\r?\n"), "ruby": re.compile(r"<<[~-]?([\"'`]?)([A-Z_]\w*)\1")}
_REGEX = re.compile(r"/(?![*/])(?:[^\\/\[\n]|\\.|\[(?:[^\]\\\n]|\\.)*\])+/[a-z]*")
_BEFORE_REGEX = frozenset({"return", "typeof", "case", "in", "of", "and", "or", "not", "if", "unless", "when", "while"})
_PERCENT = {"(": ")", "[": "]", "{": "}", "<": ">", "|": "|", "!": "!"}
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0"}
_PHP_VALUE = re.compile(r"\$[A-Za-z_]\w*(?:\[[^\]\n]{0,80}\]|->\w+)?")
_ESCAPE = re.compile(r"\\(.)", re.DOTALL)


def _plain(text: str) -> str:
    return _ESCAPE.sub(lambda m: _ESCAPES.get(m[1], m[1]), text)


def _closing(source: str, at: int, opened: str, closed: str) -> int:
    """The place of the sign that closes the one before `at`; texts inside are stepped over. The end when none does."""
    depth = 1
    while at < len(source):
        sign = source[at]
        if sign in "\"'`":
            at = _text_end(source, at + 1, sign)
            continue
        if sign == opened:
            depth += 1
        elif sign == closed:
            depth -= 1
            if not depth:
                return at
        at += 1
    return at


def _text_end(source: str, at: int, sign: str) -> int:
    """The place after the closing sign of a plain text."""
    while at < len(source):
        if source[at] == "\\":
            at += 2
        elif source[at] == sign:
            return at + 1
        else:
            at += 1
    return at


class Reader:
    def __init__(self, source: str, language: str, line: int = 1, depth: int = 0,
                 tick: Callable[[], None] | None = None) -> None:
        self.tick = tick
        self.source, self.language, self.line, self.at, self.depth = source, language, line, 0, depth
        self.names = _NAME.get(language, _NAME[""])
        self.tokens: list[Token] = []
        self.fresh, self.spaced = True, False

    def add(self, kind: str, text: str, upto: int, parts: list[str | list[Token]] | None = None) -> None:
        self.tokens.append(Token(kind, text, self.line, self.fresh, parts or [], self.spaced))
        self.fresh = self.spaced = False
        self.line += self.source.count("\n", self.at, upto)
        self.at = upto

    def skip(self, upto: int) -> None:
        passed = self.source.count("\n", self.at, upto)
        self.line += passed
        self.fresh = self.fresh or bool(passed)
        self.spaced = True
        self.at = upto

    def read(self) -> list[Token]:
        while self.at < len(self.source):
            source = self.source        # a heredoc of Ruby takes its text out of it
            sign = source[self.at]
            if self.tick is not None and not len(self.tokens) % 512:
                self.tick()
            if sign == "\n":
                self.skip(self.at + 1)
            elif space := _SPACE.match(source, self.at):
                self.skip(space.end())
            elif not (self.comment(sign) or self.text(sign)):
                if (number := _NUMBER.match(source, self.at)) and sign.isdigit():
                    self.add("number", number[0], number.end())
                elif name := self.names.match(source, self.at):
                    self.add("name", name[0], name.end())
                elif found := _OPS.match(source, self.at):
                    self.add("op", found[0], found.end())
        self.tokens.append(Token("end", "", self.line, True))
        return self.tokens

    def comment(self, sign: str) -> bool:
        source, at = self.source, self.at
        if sign == "/" and source[at + 1:at + 2] == "*" and self.language != "ruby":
            end = source.find("*/", at + 2)
            self.skip(len(source) if end < 0 else end + 2)
            return True
        line = (sign == "/" and source[at + 1:at + 2] == "/" and self.language != "ruby") or (
            sign == "#" and (self.language == "ruby" or (self.language == "php" and source[at + 1:at + 2] != "[")
                             or (self.language == "csharp" and self.fresh)))
        if not line and sign == "=" and self.language == "ruby" and self.fresh and source.startswith("=begin", at):
            end = source.find("\n=end", at)
            self.skip(len(source) if end < 0 else end + 5)
            return True
        if not line:
            return False
        end = source.find("\n", at)
        self.skip(len(source) if end < 0 else end)
        return True

    # -- texts

    def text(self, sign: str) -> bool:
        source, at, language = self.source, self.at, self.language
        if source.startswith('"""', at) and language in ("java", "csharp"):
            end = source.find('"""', at + 3)
            end = len(source) if end < 0 else end
            self.add("text", source[at + 3:end], min(end + 3, len(source)))
            return True
        if language == "csharp" and sign in "$@" and (start := re.compile(r'[$@]{1,2}"').match(source, at)):
            return self._csharp(start.end(), "$" in start[0], "@" in start[0])
        if sign == "<" and (shape := _HEREDOC.get(language)) and (start := shape.match(source, at)):
            return self._heredoc(start)
        if language == "ruby" and sign == "%" and (start := re.compile(r"%([qQwWixr]?)([(\[{<|!])").match(source, at)) \
                and not self._after_value():
            end = _closing(source, start.end(), start[2] if start[2] != "|" else "\0", _PERCENT[start[2]])
            kind = "text" if start[1] in ("q", "w", "i", "r") else "`" if start[1] == "x" else "made"
            self.made(source[start.end():end], min(end + 1, len(source)), kind)
            return True
        if sign == "/" and language in ("js", "ruby") and not self._after_value() and (found := _REGEX.match(source, at)):
            self.add("text", found[0].strip("/"), found.end())
            return True
        if sign not in "\"'`" or (sign == "`" and language in ("java", "csharp")):
            return False
        if sign == "`" and language == "js":
            return self._template()
        end = _text_end(source, at + 1, sign)
        inner = source[at + 1:end - 1]
        if sign == "`" and language in ("php", "ruby"):
            self.made(inner, end, "`")
        elif sign == '"' and language in ("php", "ruby"):
            self.made(inner, end, "made")
        else:
            self.add("text", _plain(inner), end)
        return True

    def _after_value(self) -> bool:
        """Whether a value stands in front: then `/` divides and `%` is no text."""
        if not self.tokens:
            return False
        last = self.tokens[-1]
        if last.kind == "name":
            return last.text not in _BEFORE_REGEX and not (self.language == "ruby" and self.spaced
                                                           and self.source[self.at + 1:self.at + 2] not in " =")
        return last.kind in ("number", "text", "made") or last.text in (")", "]", "}")

    def _inner(self, source: str, line: int) -> list[Token]:
        return Reader(source, self.language, line, self.depth + 1, self.tick).read() if self.depth < 6 else [Token("end", "", line)]

    def made(self, inner: str, upto: int, kind: str) -> None:
        """A text of Ruby or PHP with its values; `kind` "`" is a shell command."""
        parts: list[str | list[Token]] = []
        at = start = 0
        while at < len(inner) and kind != "text":
            if inner[at] == "\\":
                at += 2
                continue
            end = -1
            if self.language == "ruby" and inner.startswith("#{", at):
                end = _closing(inner, at + 2, "{", "}")
                value, after = inner[at + 2:end], end + 1
            elif self.language == "php" and inner.startswith(("{$", "${"), at):
                end = _closing(inner, at + 1, "{", "}")
                value, after = inner[at + 1:end], end + 1
            elif self.language == "php" and (found := _PHP_VALUE.match(inner, at)):
                end = after = found.end()
                value = re.sub(r"\[([A-Za-z_]\w*)\]", r"['\1']", found[0])
            if end < 0:
                at += 1
                continue
            parts += [_plain(inner[start:at]), self._inner(value, self.line)]
            at = start = after
        if kind == "`" or parts:
            parts.append(_plain(inner[start:]))
            self.add("made", "`" if kind == "`" else "", upto, parts)
        else:
            self.add("text", _plain(inner), upto)

    def _template(self) -> bool:
        source, at = self.source, self.at + 1
        parts: list[str | list[Token]] = []
        start = at
        while at < len(source) and source[at] != "`":
            if source[at] == "\\":
                at += 2
            elif source.startswith("${", at):
                end = _closing(source, at + 2, "{", "}")
                parts += [_plain(source[start:at]), self._inner(source[at + 2:end], self.line)]
                at = start = end + 1
            else:
                at += 1
        if parts:
            self.add("made", "", min(at + 1, len(source)), [*parts, _plain(source[start:at])])
        else:
            self.add("text", _plain(source[start:at]), min(at + 1, len(source)))
        return True

    def _csharp(self, at: int, values: bool, raw: bool) -> bool:
        source = self.source
        parts: list[str | list[Token]] = []
        start = at
        while at < len(source) and source[at] != '"':
            if source[at] == "\\" and not raw:
                at += 2
            elif raw and source.startswith('""', at):
                at += 2
            elif values and source.startswith("{{", at):
                at += 2
            elif values and source[at] == "{":
                end = _closing(source, at + 1, "{", "}")
                parts += [source[start:at], self._inner(source[at + 1:end], self.line)]
                at = start = end + 1
            else:
                at += 1
        if parts:
            self.add("made", "", min(at + 1, len(source)), [*parts, source[start:at]])
        else:
            self.add("text", source[start:at], min(at + 1, len(source)))
        return True

    def _heredoc(self, start: re.Match[str]) -> bool:
        source = self.source
        body = source.find("\n", start.start()) + 1 if self.language == "ruby" else start.end()
        end = re.compile(rf"^[ \t]*{start[2]}\b", re.MULTILINE).search(source, body)
        if not body or end is None:
            return False
        if self.language == "ruby":     # the rest of the first line still belongs to the statement
            rest = source[start.end():body - 1]
            self.made(source[body:end.start()], start.end(), "text" if start[1] == "'" else "made")
            line = self.line
            self.source = source = source[:start.end()] + rest + "\n" + source[end.end():]
            self.line = line
            return True
        self.made(source[body:end.start()], end.end(), "text" if start[1] == "'" else "made")
        return True


_PHP_BLOCK = re.compile(r"<\?(?:php\b|=)?")


def php_code(source: str) -> str:
    """The PHP of a page: what stands outside the tags becomes blanks, `<?= x ?>` an echo. The lines stay the same."""
    out: list[str] = []
    at = 0
    while (start := _PHP_BLOCK.search(source, at)) is not None:
        out.append("\n" * source.count("\n", at, start.end()))
        out.append(" echo " if start[0] == "<?=" else " ")
        end = source.find("?>", start.end())
        end = len(source) if end < 0 else end
        out.append(source[start.end():end] + ";")
        at = min(end + 2, len(source))
    return "".join(out)


def tokens(source: str, language: str, tick: Callable[[], None] | None = None) -> list[Token]:
    return Reader(php_code(source) if language == "php" else source, language, tick=tick).read()


__all__ = ["Token", "php_code", "tokens"]
