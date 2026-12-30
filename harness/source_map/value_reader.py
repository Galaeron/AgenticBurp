"""Values from signs (tokens.py): calls, names, texts, assignments, objects, functions written in place, annotations."""
from __future__ import annotations

import re
from collections.abc import Callable

from .tokens import Token
from .tree import E, FileTree, Function, Param, S, constant

COMPARE = frozenset({"==", "===", "!=", "!==", "<", ">", "<=", ">=", "<=>", "=~", "!~", "!", "instanceof", "in", "is"})
ASSIGN = frozenset({"=", "+=", "||=", "??=", ".=", "&&=", "<<="})
_OPENS_VALUE = frozenset({"(", "[", "{", "->", "@", "::", "&", "...", "*", "**", "|", ":", "#"})
_LINKS = frozenset({".", "?.", "->", "::", "&.", "?->"})
_CLOSERS = frozenset({")", "]", "}", ",", ";"})
MODIFIERS = frozenset("public private protected internal static final abstract async export default readonly sealed override virtual "
                      "declare partial synchronized transient volatile native extern unsafe required open const let var".split())
STARTS_RUBY = frozenset({"if", "unless", "while", "until", "rescue", "do", "then", "and", "or", "end", "else", "elsif", "when",
                          "ensure", "in"})
_CONSTANTS = frozenset("true false null nil undefined None True False NULL TRUE FALSE this super".split()) - {"this", "super"}
_SIMPLE_CAST = re.compile(r"(?i)^(?:int|integer|long|short|byte|float|double|bool|boolean|decimal|string|object|array|char|[A-Z][\w.]*)$")
NUMBER_TYPES = re.compile(r"(?i)^(?:java\.lang\.)?(?:u?int(?:eger)?(?:16|32|64)?|u?long|u?short|s?byte|float|double|decimal|bool(?:ean)?|number|guid|"
                          r"uuid|date|datetime|localdate|localdatetime|bigdecimal|biginteger|objectid)\??$")


class Unread(Exception):
    """A statement that this reader does not understand."""


class Values:
    def __init__(self, tree: FileTree, signs: list[Token], tick: Callable[[], None] | None = None) -> None:
        self.tree, self.signs, self.tick, self.at = tree, signs, tick, 0
        self.language = tree.language
        self.ruby = tree.language == "ruby"
        self.typed = tree.language in ("java", "csharp")
        self.owner = ""
        self.nested = 0
        self.read_values = self.past = 0
        self.in_command = False         # Ruby: a `do` belongs to the command, not to its last argument

    # -- signs

    @property
    def here(self) -> Token:
        if self.at >= len(self.signs):
            self.at = len(self.signs) - 1
        return self.signs[self.at]

    def ahead(self, by: int) -> Token:
        return self.signs[min(self.at + by, len(self.signs) - 1)]

    def next(self) -> Token:
        sign = self.here
        if self.at < len(self.signs) - 1:
            self.at += 1
            return sign
        self.past += 1
        if self.past > 50:          # no loop may wait for a sign that a file cut off does not have
            raise Unread("the end")
        return sign

    def op(self, text: str) -> bool:
        return self.here.kind == "op" and self.here.text == text

    def word(self, *texts: str) -> bool:
        return self.here.kind == "name" and self.here.text in texts

    def take(self, text: str) -> bool:
        if self.op(text) or self.word(text):
            self.next()
            return True
        return False

    def need(self, text: str) -> None:
        if not self.take(text):
            raise Unread(text)

    def closing(self, at: int) -> int:
        """The place of the sign that closes the bracket at `at`."""
        depth = 0
        while at < len(self.signs):
            sign = self.signs[at]
            if sign.kind == "op":
                if sign.text in ("(", "[", "{"):
                    depth += 1
                elif sign.text in (")", "]", "}"):
                    depth -= 1
                    if not depth:
                        return at
            at += 1
        raise Unread("a bracket that is not closed")

    # -- expressions

    def ends(self, after_value: bool) -> bool:
        sign = self.here
        if sign.kind == "end" or (sign.kind == "op" and (sign.text in _CLOSERS or sign.text == ":" and after_value)):
            return True
        if self.ruby and sign.kind == "name" and sign.text in STARTS_RUBY and (after_value or sign.text in ("end", "do", "then")):
            return True
        if sign.first and after_value and self.language in ("js", "ruby"):
            return not (sign.kind == "op" and sign.text in (".", "&.", "?.", "&&", "||", "+", "?", ":", "??", "=", "|", "*", "=>"))
        return False

    def expr(self) -> E:
        """One expression, up to a comma, a closing bracket or the end of the statement."""
        self.nested += 1
        self.read_values += 1
        if self.tick is not None and not self.read_values % 256:
            self.tick()
        if self.nested > 200:
            raise Unread("too deep")
        try:
            return self._expr()
        finally:
            self.nested -= 1

    def _expr(self) -> E:
        """Pieces between `or`, each of pieces between `and`: a condition keeps what must hold together."""
        line = self.here.line
        groups: list[list[E]] = [[]]
        while True:
            groups[-1].append(self._piece())
            if self.op("&&") or self.word("and"):
                self.next()
            elif self.op("||") or self.op("??") or self.word("or"):
                self.next()
                groups.append([])
            else:
                break
        sides = [group[0] if len(group) == 1 else E("cond", "and", group, line=line) for group in groups]
        value = sides[0] if len(sides) == 1 else E("join", "either", sides, line=line)
        if self.op("?"):
            self.next()
            chosen = [] if self.op(":") else [self.expr()]
            self.need(":")
            chosen.append(self.expr())
            return E("join", "either", [*chosen, E("cond", "?", [value], line=line)], line=line)
        return value

    def _piece(self) -> E:
        line = self.here.line
        parts: list[E] = []
        texts = cond = either = value = False
        operator = ""
        while not self.ends(value):
            sign = self.here
            if value and self._between_pieces(sign):
                break
            if sign.kind == "op" and sign.text in ASSIGN and value and parts:
                self.next()
                return self._assignment(parts, sign.text, line)
            if self._compares(sign, value):
                if sign.text == "<" and value and (after := self._type_arguments()):
                    self.at = after
                    parts[-1] = self.after(parts[-1])
                    continue
                self.next()
                cond, value = True, False
                operator = operator or {"!==": "!=", "===": "==", "!": "not"}.get(sign.text, sign.text)
                continue
            if sign.kind == "op" and (sign.text not in _OPENS_VALUE or value and sign.text != "@"):
                either = either or sign.text == "|"
                texts = texts or sign.text in ("+", ".", "%", "<<")
                self.next()
                value = False
                continue
            if value:
                break           # two values without a sign between them: another statement
            parts.append(self.postfix())
            value = True
        if not parts:
            if self.here.kind == "end" or self.op(";"):
                return constant("", line)
            raise Unread("no value")
        if cond:
            return E("cond", operator, parts, line=line)
        if len(parts) == 1:
            return parts[0]
        return E("join", "either" if either else "str" if texts else "", parts, line=line)

    @staticmethod
    def _between_pieces(sign: Token) -> bool:
        return sign.text in ("&&", "||", "??", "?", "=>") if sign.kind == "op" else sign.kind == "name" and sign.text in ("and", "or")

    @staticmethod
    def _compares(sign: Token, value: bool) -> bool:
        if sign.kind == "op":
            return sign.text in COMPARE
        return sign.kind == "name" and (sign.text == "not" or value and sign.text in ("instanceof", "in", "is"))

    def _assignment(self, parts: list[E], operator: str, line: int) -> E:
        value = self.expr()
        target = parts[-1]
        text = "" if operator in ("=", "??=", "||=") else "+="
        if target.kind == "index":
            text, target = "+=", target.base or target
        names = target.names if target.kind == "dict" else [target.text] if target.kind == "name" else \
            [f"().{target.text}"] if target.kind == "attr" else []
        if target.kind == "dict" and value is not None:     # {a, b} = value: each takes its own part
            return E("call", "<sequence>", [E("assign", names=[part.text if part.kind == "name" else name],
                                              parts=[E("index", parts=[constant(name)], base=value, line=line)], line=line)
                                            for name, part in zip(target.names, target.parts)], [""] * len(target.parts), line=line)
        return E("assign", text, [value], names, line=line)

    def _type_arguments(self) -> int:
        """`f<T>(...)`: the place after `>` when these signs are types in front of a call, else 0."""
        if self.language not in ("js", "java", "csharp"):
            return 0
        at, depth = self.at, 0
        for at in range(self.at, min(self.at + 40, len(self.signs))):
            sign = self.signs[at]
            if sign.text == "<":
                depth += 1
            elif sign.text in (">", ">>", ">>>"):
                depth -= len(sign.text)
                if depth <= 0:
                    return at + 1 if self.signs[at + 1].text in ("(", "::") else 0
            elif not (sign.kind == "name" or sign.text in (",", ".", "[", "]", "?", "|", "&")):
                return 0
        return 0

    def arguments(self, closed: str = ")") -> tuple[list[E], list[str]]:
        """After the opening bracket: the arguments and their keywords; the closing bracket is taken."""
        before, self.in_command = self.in_command, False
        try:
            return self._arguments(closed)
        finally:
            self.in_command = before

    def item(self) -> E:
        """An expression in a list. One that takes no sign would be read for ever."""
        start = self.at
        value = self.expr()
        if self.at == start:
            raise Unread("no value")
        return value

    def _arguments(self, closed: str) -> tuple[list[E], list[str]]:
        parts, names = [], []
        while not self.op(closed):
            if self.here.kind == "end":
                raise Unread(closed)
            if self.take(","):
                continue
            name = ""
            if self.here.kind == "name" and self.ahead(1).text == ":" and self.language in ("csharp", "ruby", "php") \
                    and self.ahead(2).text != ":":
                name = self.next().text
                self.next()
            if self.language == "csharp":
                while self.word("out", "ref"):
                    self.next()
            part = self.item()
            if self.take("=>") or (self.ruby and self.op(":") and self.take(":")):     # 'key' => value, "key": value
                name, part = part.text or name, self.expr()
            parts.append(part)
            names.append(name.lstrip(":"))
        self.next()
        return parts, names

    def postfix(self) -> E:
        return self.after(self.primary())

    def after(self, value: E) -> E:
        """What follows a value: `.name`, `(...)`, `[...]`, a block."""
        while True:
            sign = self.here
            told = self._ruby_follow(value, sign) if self.ruby else None
            if sign.kind == "op" and sign.text in _LINKS and not (sign.text == "." and self.language == "php") and not (sign.text == "->" and self.typed):
                value = self._link(value, sign)
            elif self._bracket_follows(sign, "("):
                self.next()
                parts, names = self.arguments()
                value = self.call(value, parts, names, sign.line)
            elif self._bracket_follows(sign, "["):
                value = self._key(value, sign.line)
            elif sign.kind == "made" and self.language == "js" and value.kind == "name" and not sign.first:
                self.next()
                value = self.call(value, [self.made(sign)], [""], sign.line)
            elif sign.text in ("++", "--") or self._sure_sign(sign):
                self.next()
            elif sign.text == "as" and self.language in ("js", "csharp") and not sign.first:
                self.next()
                self.type()
            elif told is not None:
                value = told
            else:
                return value

    def _bracket_follows(self, sign: Token, text: str) -> bool:
        """Not on a new line, where one is a new statement; not after a blank in Ruby, where it opens an argument."""
        return sign.kind == "op" and sign.text == text and not (sign.first and self.language in ("js", "ruby")) and not (self.ruby and sign.spaced)

    def _sure_sign(self, sign: Token) -> bool:
        """TypeScript's and C#'s `value!`"""
        return sign.text == "!" and self.language in ("js", "csharp") and not sign.spaced and self.ahead(1).text in (".", ")", ",", ";", "[")

    def _link(self, value: E, sign: Token) -> E:
        if self.ahead(1).text in ("(", "[") and sign.text == "?.":
            self.next()
            return value
        if self.ahead(1).kind != "name":
            if self.language == "php" and self.ahead(1).text == "{":
                self.next()
                self.at = self.closing(self.at) + 1
                return value
            raise Unread("a name")
        self.next()
        name = self.next()
        if value.kind == "name":
            return E("name", f"{value.text}.{name.text}", line=name.line)
        return E("attr", name.text, base=value, line=name.line)

    def _key(self, value: E, line: int) -> E:
        self.next()
        if self.take("]"):
            return value
        key = self.expr()
        if not self.take("]"):
            while not self.op("]") and self.here.kind != "end":
                self.next()
            self.next()
        return E("index", parts=[key], base=value, line=line)

    def _ruby_follow(self, value: E, sign: Token) -> E | None:
        """A block, or the arguments of a command without brackets; None when neither follows."""
        if value.kind in ("name", "attr", "call") and self._block_ahead():
            made = self.ruby_block()
            if value.kind != "call":
                value = self.call(value, [], [], sign.line)
            value.parts.append(made)
            value.names.append("")
            return value
        if value.kind not in ("name", "attr") or not self._command_ahead():
            return None
        before, self.in_command = self.in_command, True
        try:
            parts, names = self.command()
        finally:
            self.in_command = before
        return self.call(value, parts, names, sign.line)

    def call(self, callee: E, parts: list[E], names: list[str], line: int) -> E:
        if callee.kind == "name":
            front = callee.text.rpartition(".")[0]
            return E("call", callee.text, parts, names, E("name", front, line=line) if front else None, line)
        if callee.kind == "attr" and callee.base is not None:
            base = callee.base
            front = f"{base.text}()" if base.kind == "call" else base.text if base.kind == "attr" else ""
            return E("call", f"{front}.{callee.text}", parts, names, base, line)
        return E("call", "()", parts, names, callee, line)

    def made(self, sign: Token) -> E:
        parts = [constant(p, sign.line) if isinstance(p, str) else self.inner(p) for p in sign.parts]
        value = E("join", "str", parts, line=sign.line)
        return E("call", "`", [value], [""], line=sign.line) if sign.text == "`" else value

    def inner(self, signs: list[Token]) -> E:
        kept, self.signs, self.at = (self.signs, self.at), signs, 0
        try:
            return self.expr()
        except Unread:
            return constant("")
        finally:
            self.signs, self.at = kept

    def primary(self) -> E:
        sign = self.next()
        line = sign.line
        if sign.kind in ("text", "number"):
            return constant(sign.text, line)
        if sign.kind == "made":
            return self.made(sign)
        if sign.kind == "op":
            return self._bracket(sign)
        if sign.kind == "end":
            raise Unread("a value")
        return self._word(sign, line)

    def _word(self, sign: Token, line: int) -> E:
        name = sign.text
        if (self.op("=>") and self.language != "php" and not self.ruby) or (self.op("->") and self.language == "java"):
            return self.arrow([Param(name)], line)
        if name in _CONSTANTS:
            return constant(name, line)
        if name == "new" and not self.ruby:
            return self._new(line)
        if name == "async" and (self.word("function") or self.op("(") or self.here.kind == "name") and not self.here.first:
            return self.primary()
        if (name == "function" and self.language in ("js", "php")) or (name == "fn" and self.language == "php"):
            return self._function_value(name, line)
        if name in ("await", "typeof", "yield", "void", "delete", "clone", "print", "throw", "ref", "out", "not", "defined?") and not self.ends(False):
            return self.postfix()
        if name in ("include", "include_once", "require", "require_once") and self.language == "php":
            return E("call", name, [self.expr()], [""], line=line)
        if name == "class" and self.language == "js":
            self.at -= 1
            self.type_body([])
            return constant("", line)
        if self.language == "php":
            name = name.lstrip("$").rpartition("\\")[2] if not sign.text.startswith("$") else sign.text
        return E("name", name, line=line)

    def _bracket(self, sign: Token) -> E:
        line = sign.line
        if sign.text == "(":
            return self._round(line)
        if sign.text == "[" and self.language == "csharp" and self.here.kind == "name" and self.signs[self.closing(self.at - 1) + 1].text in ("(", "["):
            self.at -= 1            # [Authorize] (string q) => ...
            notes, value = self.notes(), self.primary()
            if value.func is not None:
                value.func.notes = [*notes, *value.func.notes]
            return value
        if sign.text == "[":
            parts, names = self.arguments("]")
            return E("dict", "list" if not any(names) else "map", parts, names, line=line)
        if sign.text == "{":
            return self._object(line)
        if sign.text in ("...", "&", "*", "**"):
            return self.postfix()
        if sign.text in ("@", "#", "::"):
            return self.primary()
        if sign.text == ":" and self.ruby:
            return constant(self.next().text, line)
        if sign.text == "->" and self.ruby:
            params = []
            if self.op("("):
                end = self.closing(self.at)
                self.next()
                params = self.params(end)
                self.at = end + 1
            made = self.ruby_block()
            if made.func is not None:
                made.func.params = params or made.func.params
            return made
        raise Unread(sign.text)

    def _round(self, line: int) -> E:
        """`(a, b) => ...`, `(int) a`, `(a)`"""
        end = self.closing(self.at - 1)
        after = self.signs[end + 1] if end + 1 < len(self.signs) else self.signs[-1]
        arrow = after.text == "=>" and self.language in ("js", "csharp") or after.text == "->" and self.language == "java"
        if self.language == "js" and after.text == ":" and not arrow:
            arrow = self._typed_arrow(end + 2)
        if arrow:
            params = self.params(end)
            self.at = end + 1
            while not (self.op("=>") or self.op("->")):
                self.next()
            return self.arrow(params, line)
        if end - self.at == 1 and _SIMPLE_CAST.match(self.here.text.lstrip("\\")) and self.language in ("java", "csharp", "php") and (
                after.kind in ("name", "text", "made", "number") or after.text == "("):
            kind = self.next().text
            self.next()
            return E("call", f"({kind})", [self.postfix()], [""], line=line)
        if end == self.at:
            self.next()
            return constant("", line)
        value = self.expr()
        while self.take(","):
            value = self.expr()
        self.need(")")
        return value

    def _typed_arrow(self, at: int) -> bool:
        """`(a: string): Promise<void> => ...`"""
        for sign in self.signs[at:at + 16]:
            if sign.text == "=>":
                return True
            if sign.kind != "name" and sign.text not in ("<", ">", ">>", ".", "[", "]", "|", ","):
                return False
        return False

    def _new(self, line: int) -> E:
        if self.word("class") or self.op("{"):          # an object without a class name
            return self.primary()
        if self.op("("):
            return E("call", "new", *self._after_type(line), line=line)
        name = self.type()
        parts, names = self._after_type(line)
        return E("call", f"new {name}", parts, names, line=line)

    def _after_type(self, line: int) -> tuple[list[E], list[str]]:
        parts: list[E] = []
        names: list[str] = []
        if self.take("("):
            parts, names = self.arguments()
        elif self.op("[") and self.typed:
            self.at = self.closing(self.at) + 1
        if self.op("{") and self.typed:
            if self.language == "java" and (self.ahead(1).text in ("@", "public", "protected", "private")):
                self.next()
                self.members()
                return parts, names
            self.next()
            more, called = self._pairs()
            parts, names = [*parts, *more], [*names, *called]
        return parts, names

    def _pairs(self) -> tuple[list[E], list[str]]:
        """C#'s `{ Name = value, value }` after an object; also the values of an array."""
        parts, names = [], []
        while not self.take("}"):
            if self.here.kind == "end":
                raise Unread("}")
            if self.take(","):
                continue
            name = ""
            if self.here.kind == "name" and self.ahead(1).text == "=":
                name = self.next().text
                self.next()
            parts.append(self.item())
            names.append(name)
        return parts, names

    def _object(self, line: int) -> E:
        parts, names = [], []
        while not self.take("}"):
            sign = self.here
            if sign.kind == "end":
                raise Unread("}")
            if self.take(",") or self.take(";"):
                continue
            if self.op("...") or self.op("**"):
                self.next()
                parts.append(self.expr())
                names.append("")
                continue
            while self.word("async", "get", "set", "static") and self.ahead(1).text not in (",", ":", "(", "}"):
                self.next()
            self.take("*")
            if self.op("["):
                self.at = self.closing(self.at) + 1
                name = ""
            else:
                key = self.next()
                name = key.text
            if self.op("(") and self.language == "js":
                parts.append(self.method(name, [], sign.line))
            elif self.take(":") or self.take("=>") or self.take("="):
                if self.ruby and (self.op(",") or self.op("}")):
                    parts.append(E("name", name, line=sign.line))
                else:
                    parts.append(self.expr())
                if self.take("="):       # {a: b = 1} = value
                    self.expr()
            elif self.op(",") or self.op("}"):
                parts.append(E("name", name, line=sign.line))
            else:
                raise Unread("an object")
            names.append(name)
        return E("dict", "map", parts, names, line=line)

    # -- functions

    def keep(self, made: Function) -> Function:
        made.file, made.owner = self.tree.path, self.owner
        self.tree.functions.append(made)
        return made

    def arrow(self, params: list[Param], line: int) -> E:
        self.next()
        if self.take("{"):
            body = self.block()
        else:
            body = [S("return", self.here.line, self.expr())]
        return E("func", func=self.keep(Function("<in place>", line=line, params=params, body=body)), line=line)

    def _function_value(self, word: str, line: int) -> E:
        self.take("*")
        self.take("&")
        name = self.next().text if self.here.kind == "name" else "<in place>"
        params = self.bracketed_params()
        if self.word("use"):
            self.next()
            self.at = self.closing(self.at) + 1
        self.return_type()
        if word == "fn":
            self.need("=>")
            body = [S("return", self.here.line, self.expr())]
        else:
            self.need("{")
            body = self.block()
        return E("func", name, func=self.keep(Function(name, line=line, params=params, body=body)), line=line)

    def bracketed_params(self) -> list[Param]:
        if not self.op("("):
            raise Unread("(")
        end = self.closing(self.at)
        self.next()
        params = self.params(end)
        self.at = end + 1
        return params

    def params(self, end: int) -> list[Param]:
        """The parameters from here to the closing bracket at `end`."""
        out = []
        while self.at < end:
            if self.take(","):
                continue
            notes = self.notes()
            while self.here.text in MODIFIERS or self.here.text in ("out", "ref", "params", "in") and self.ahead(1).kind == "name":
                self.next()
            made = Param("", notes=notes)
            while self.here.text in ("...", "*", "**", "&"):
                self.next()
            if self.op("{") or self.op("["):
                closed = self.closing(self.at)
                made.picks = [s.text for i, s in enumerate(self.signs[self.at:closed], self.at) if s.kind == "name"
                              and self.signs[i - 1].text in ("{", ",", "[") and self.signs[i + 1].text in (",", "}", "]", "=", ":")]
                self.at = closed + 1
            elif self.typed or (self.language == "php" and not self.here.text.startswith("$")):
                kind = self.type()
                if self.here.kind == "name":
                    made.type = kind
                    made.name = self.next().text
                else:
                    made.name = kind
            else:
                made.name = self.next().text
            self.take("?")
            if self.op(":") and not self.ruby:
                self.next()
                made.type = self.type_text(end)
            elif self.ruby and self.take(":"):
                made.default = None if self.op(",") or self.at >= end else self.expr()
            if self.take("="):
                made.default = self.expr()
            if self.at < end and not self.op(","):
                self.to_comma(end)
            out.append(made)
        return out

    def to_comma(self, end: int) -> None:
        while self.at < end and not self.op(","):
            self.at = self.closing(self.at) + 1 if self.here.text in ("(", "[", "{") and self.here.kind == "op" else self.at + 1

    def type_text(self, end: int) -> str:
        start = self.at
        depth = 0
        while self.at < end:
            text = self.here.text
            if self.here.kind == "op" and text in ("<", "(", "[", "{"):
                depth += 1
            elif self.here.kind == "op" and text in (">", ")", "]", "}"):
                depth -= 1
            elif not depth and text in (",", "="):
                break
            self.at += 1
        return "".join(s.text for s in self.signs[start:self.at])[:100]

    def type(self) -> str:
        """`a.b.C<D, E>[]?`; its text."""
        self.take("?")
        if self.here.kind != "name":
            raise Unread("a type")
        out = self.next().text.lstrip("\\")
        while True:
            if self.op(".") and self.ahead(1).kind == "name":
                self.next()
                out += "." + self.next().text
            elif self.op("<"):
                depth, at = 0, self.at
                while at < min(self.at + 80, len(self.signs)):
                    text = self.signs[at].text
                    depth += 1 if text == "<" else -len(text) if text in (">", ">>", ">>>") else 0
                    at += 1
                    if depth <= 0:
                        break
                    if text in (";", "{", "(") and self.signs[at - 1].kind == "op":
                        return out
                out += "".join(s.text for s in self.signs[self.at:at])
                self.at = at
            elif self.op("[") and self.ahead(1).text == "]":
                self.next()
                self.next()
                out += "[]"
            elif self.op("?") and self.typed and self.ahead(1).kind == "name":
                self.next()
                out += "?"
            elif self.op("|") and self.language in ("php", "js"):
                self.next()
                out += "|" + self.next().text
            elif self.op("...") and self.typed:
                self.next()
            else:
                return out[:200]

    def return_type(self) -> None:
        if self.language in ("js", "php") and self.take(":"):
            while not (self.op("{") or self.op(";") or self.op("=>") or self.here.kind == "end"):
                self.next()
        while self.word("throws", "where") and self.typed:
            while not (self.op("{") or self.op(";") or self.op("=>") or self.here.kind == "end"):
                self.next()

    def method(self, name: str, notes: list[E], line: int, returns: str = "") -> E:
        params = self.bracketed_params()
        self.return_type()
        if self.op(":") and self.language == "csharp":      # : base(...)
            while not (self.op("{") or self.here.kind == "end"):
                self.next()
        if self.take("=>"):
            body = [S("return", self.here.line, self.expr())]
        elif self.take("{"):
            body = self.block()
        else:
            self.take(";")
            body = []
        return E("func", name, func=self.keep(Function(name, line=line, params=params, body=body, notes=notes, returns=returns)), line=line)

    # -- annotations

    def notes(self) -> list[E]:
        out: list[E] = []
        while True:
            if self.op("@") and self.ahead(1).kind == "name" and self.ahead(1).text != "interface":
                self.next()
                out.append(self._note())
            elif self.here.kind == "name" and self.here.text.startswith("@") and self.language == "java" and self.here.text != "@interface":
                name = self.next()
                out.append(self._note(name.text[1:]))
            elif self.language == "csharp" and self.op("[") and self.ahead(1).kind == "name" or (
                    self.language == "php" and self.op("#") and self.ahead(1).text == "["):
                self.take("#")
                end = self.closing(self.at)
                self.next()
                while self.at < end:
                    if self.ahead(1).text == ":" and self.ahead(2).text != ":":       # [return: ...]
                        self.next()
                        self.next()
                    out.append(self._note())
                    self.to_comma(end)
                    self.take(",")
                self.at = end + 1
            else:
                return out

    def _note(self, name: str = "") -> E:
        line = self.here.line
        name = (name or self.next().text).rpartition("\\")[2]
        while self.op(".") and self.ahead(1).kind == "name":
            self.next()
            name = self.next().text
        parts: list[E] = []
        names: list[str] = []
        if self.op("(") and not self.here.first:
            end = self.closing(self.at)
            self.next()
            while self.at < end:
                if self.take(","):
                    continue
                called = ""
                if self.here.kind == "name" and self.ahead(1).text in ("=", ":") and self.typed or (
                        self.language == "php" and self.ahead(1).text == ":" and self.here.kind == "name"):
                    called = self.next().text
                    self.next()
                if self.op("{") and self.language == "java":
                    self.next()
                    more, _ = self.arguments("}")
                    parts.append(E("dict", "list", more, [""] * len(more), line=line))
                else:
                    parts.append(self.item())
                names.append(called)
            self.at = end + 1
        return E("call", name, parts, names, line=line)

    # -- what the readers of statements bring

    def block(self) -> list[S]:
        raise NotImplementedError

    def members(self) -> list[S]:
        raise NotImplementedError

    def type_body(self, notes: list[E]) -> list[S]:
        raise NotImplementedError

    def ruby_block(self) -> E:
        raise NotImplementedError

    def _block_ahead(self) -> bool:
        raise NotImplementedError

    def _command_ahead(self) -> bool:
        raise NotImplementedError

    def command(self) -> tuple[list[E], list[str]]:
        raise NotImplementedError


__all__ = ["MODIFIERS", "NUMBER_TYPES", "STARTS_RUBY", "Unread", "Values"]
