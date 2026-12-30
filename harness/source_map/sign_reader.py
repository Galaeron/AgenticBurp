"""JavaScript, TypeScript, Java, PHP, C# and Ruby from their signs (tokens.py), without a compiler.

This is a reader of patterns, not of the languages: it knows calls, names, texts, assignments, branches, functions, classes and
annotations. A statement it cannot read is stepped over and counted (`FileTree.skipped`)."""
from __future__ import annotations

from collections.abc import Callable

from .ruby_reader import RubyStatements
from .tokens import Token, tokens
from .tree import Class, E, FileTree, Function, Param, S, constant
from .value_reader import MODIFIERS, NUMBER_TYPES, Unread

_KEYWORDS = frozenset("if else for foreach while do switch case try catch finally return throw new class function in instanceof "
                      "break continue await yield typeof delete void".split())


class Parser(RubyStatements):
    # -- statements

    def block(self) -> list[S]:
        """After `{`: the statements up to its `}`, which is taken."""
        out: list[S] = []
        while not self.op("}"):
            if self.here.kind == "end":
                return out
            out.extend(self.guarded(self.statement))
        self.next()
        return out

    def guarded(self, read: Callable[[], list[S]]) -> list[S]:
        """A statement; one that is not understood is stepped over, and counted."""
        if self.tick is not None and not self.at % 64:
            self.tick()
        start = self.at
        try:
            out = read()
            if self.at == start:
                self.next()
            return out
        except (Unread, IndexError):        # the last signs of a file that is cut off have no next one
            self.tree.skipped += 1
            self.nested = 0
            self.at = max(self.at, start)
            self.recover(start)
            return []

    def recover(self, start: int) -> None:
        """To the next statement: past `;`, or to the bracket that ends the block, or in front of a new line."""
        if self.at == start:
            self.next()
        while self.here.kind != "end":
            if self.op(";"):
                self.next()
                return
            if self.op("}") or (self.here.first and self.language in ("js", "ruby")):
                return
            if self.op("{"):
                return
            self.next()

    def file(self) -> list[S]:
        out: list[S] = []
        while self.here.kind != "end":
            if self.op("}") or (self.ruby and self.word("end")):
                self.next()
                continue
            out.extend(self.guarded(self.ruby_statement if self.ruby else self.statement))
        return out

    def body_of(self) -> list[S]:
        if self.take("{"):
            return self.block()
        if self.take(":") and self.language == "php":       # if (...): ... endif;
            out: list[S] = []
            while not self.word("endif", "endforeach", "endfor", "endwhile", "endswitch", "else", "elseif") and self.here.kind != "end":
                out.extend(self.guarded(self.statement))
            if not self.word("else", "elseif"):
                self.next()
            return out
        return self.guarded(self.statement)

    def condition(self) -> E:
        self.need("(")
        value = self.expr() if not self.op(")") else constant("")
        while not self.op(")"):
            if self.here.kind == "end":
                raise Unread(")")
            self.next()
            if not self.op(")") and not self.op(";"):
                value = E("join", "", [value, self.expr()], line=value.line)
        self.next()
        return value

    def statement(self) -> list[S]:
        notes = self.notes()
        while self.here.kind == "name" and self.here.text in MODIFIERS and self.ahead(1).text not in ("(", "=", ".", ";", "=>", ")", ",", ":", "->"):
            word = self.next().text
            if word in ("let", "var", "const", "final") and (self.op("{") or self.op("[") or self.language == "js"):
                return self.declaration()
            notes += self.notes()
        sign = self.here
        line = sign.line
        if sign.kind == "op":
            if sign.text == "{":
                self.next()
                return [S("block", line, body=self.block())]
            if sign.text == ";":
                self.next()
                return []
        if sign.kind == "name" and (self.ahead(1).text not in ("=", ".", ":") or sign.text == "default" and self.ahead(1).text == ":") and (made := getattr(self, f"_{sign.text}_statement", None)):
            self.next()
            return made(line)
        if sign.kind == "name":
            if sign.text in ("class", "interface", "trait", "enum", "record", "struct") and self.ahead(1).kind == "name":
                return self.type_body(notes)
            if sign.text == "@interface":
                self.next()
                self.next()
                self.at = self.closing(self.at) + 1
                return []
            if sign.text in ("function", "async") and self.language in ("js", "php") and (sign.text == "function" or self.ahead(1).text == "function"):
                self.take("async")
                self.next()
                return [S("expr", line, self._declared_function(notes, line))]
            if self.typed and (made := self.typed_statement(notes)) is not None:
                return made
        value = self.expr()
        while self.take(","):
            value = E("call", "<sequence>", [value, self.expr()], ["", ""], line=line)
        if self.take(":"):      # a label, or `case x:`
            return []
        self.finish()
        return [S("expr", line, value)]

    def finish(self) -> None:
        if not self.take(";") and self.typed and not self.op("}") and not self.op(")") and self.here.kind != "end":
            raise Unread(";")

    def _declared_function(self, notes: list[E], line: int) -> E:
        self.take("*")
        self.take("&")
        name = self.next().text
        made = self.method(name, notes, line)
        return E("assign", names=[name], parts=[made], line=line)

    def declaration(self) -> list[S]:
        """After const, let or var."""
        out = []
        while True:
            line = self.here.line
            if self.op("{") or self.op("["):
                target = self.primary()
            elif self.typed and self.ahead(1).kind == "name":
                self.type()
                target = E("name", self.next().text, line=line)
            else:
                target = E("name", self.next().text, line=line)
            self.take("!")
            if self.op(":"):
                self.next()
                self.type_text(len(self.signs) - 1)
            if self.take("="):
                out.append(S("expr", line, self._assignment([target], "=", line)))
            elif self.word("of", "in") or self.op(":"):
                self.next()
                out.append(S("expr", line, self._assignment([target], "=", line)))
            if not self.take(","):
                break
        self.take(";")
        return out

    def _if_statement(self, line: int) -> list[S]:
        value = self.condition()
        body = self.body_of()
        orelse: list[S] = []
        if self.word("else"):
            self.next()
            orelse = self.body_of()
        elif self.word("elseif"):
            inner = self.next().line
            orelse = self._if_statement(inner)
        return [S("if", line, value, body, orelse)]

    def _loop_head(self, line: int) -> list[S]:
        """for (x of xs), for (T x : xs), foreach ($xs as $k => $x), for (;;)"""
        self.take("await")
        if not self.op("("):
            raise Unread("(")
        end = self.closing(self.at)
        self.next()
        out: list[S] = []
        signs = self.signs[self.at:end]
        words = [s.text for s in signs]
        for word in ("of", "in", ":", "as"):
            if word in words and ";" not in words:
                at = words.index(word)
                left, right = signs[:at], signs[at + 1:]
                if word == "as":
                    left, right = right, left
                names = [s.text for s in left if s.kind == "name" and s.text not in MODIFIERS]
                last = [*right, Token("end", "", line)]
                out.append(S("expr", line, E("assign", names=names[-1:] if self.typed else names, parts=[self.inner(last)], line=line)))
                break
        self.at = end + 1
        return out

    def _for_statement(self, line: int) -> list[S]:
        return [*self._loop_head(line), S("block", line, body=self.body_of())]

    _foreach_statement = _for_statement

    def _while_statement(self, line: int) -> list[S]:
        return [S("expr", line, self.condition()), S("block", line, body=self.body_of())]

    def _do_statement(self, line: int) -> list[S]:
        body = self.body_of()
        if self.take("while"):
            self.condition()
        self.take(";")
        return body

    def _switch_statement(self, line: int) -> list[S]:
        value = self.condition()
        self.need("{")
        body = [s for s in self.block() if s.kind != "exit"]       # a `break` leaves the switch, not the function
        return [S("expr", line, value), S("block", line, body=body)]

    def _case_statement(self, line: int) -> list[S]:
        self.expr()
        if not self.take(":"):
            self.take("->")
        return []

    def _default_statement(self, line: int) -> list[S]:
        if not self.take(":"):
            self.take("->")
        return []

    def _try_statement(self, line: int) -> list[S]:
        out = []
        if self.op("("):
            end = self.closing(self.at)
            self.next()
            while self.at < end:
                out.extend(self.statement())
            self.at = end + 1
        self.need("{")
        return [*out, *self.block()]

    def _catch_statement(self, line: int) -> list[S]:
        if self.op("("):
            self.at = self.closing(self.at) + 1
        if self.word("when"):
            self.next()
            self.at = self.closing(self.at) + 1
        self.need("{")
        return [S("block", line, body=self.block())]

    def _finally_statement(self, line: int) -> list[S]:
        return self.body_of()

    def _else_statement(self, line: int) -> list[S]:
        return self.body_of()

    def _using_statement(self, line: int) -> list[S]:
        if self.op("("):
            end = self.closing(self.at)
            self.next()
            out = self.typed_statement([]) or [S("expr", line, self.expr())]
            self.at = end + 1
            return [*out, *self.body_of()]
        if self.ahead(1).text in (";", ".") and self.typed:
            return self._skip_line()
        return self.statement()

    def _lock_statement(self, line: int) -> list[S]:
        self.condition()
        return self.body_of()

    _synchronized_statement = _lock_statement

    def _return_statement(self, line: int) -> list[S]:
        if self.op(";") or self.op("}") or (self.here.first and self.language == "js"):
            self.take(";")
            return [S("return", line)]
        value = self.expr()
        self.take(";")
        return [S("return", line, value)]

    def _throw_statement(self, line: int) -> list[S]:
        value = self.expr()
        self.take(";")
        return [S("expr", line, value), S("exit", line)]

    def _break_statement(self, line: int) -> list[S]:
        self.take(";")
        return [S("exit", line)]

    _continue_statement = _break_statement

    def _die_statement(self, line: int) -> list[S]:
        value = E("call", "die", line=line)
        if self.take("("):
            value.parts, value.names = self.arguments()
        self.take(";")
        return [S("expr", line, value), S("exit", line)]

    _exit_statement = _die_statement

    def _echo_statement(self, line: int) -> list[S]:
        parts = [self.expr()]
        while self.take(","):
            parts.append(self.expr())
        self.take(";")
        return [S("expr", line, E("call", "echo", parts, [""] * len(parts), line=line))]

    def _skip_line(self) -> list[S]:
        while not self.op(";") and self.here.kind != "end":
            self.next()
        self.next()
        return []

    def _import_statement(self, line: int) -> list[S]:
        if self.op("("):
            self.at -= 1
            value = self.expr()
            self.take(";")
            return [S("expr", line, value)]
        names, origin = [], ""
        words: list[str] = []
        while not self.op(";") and self.here.kind != "end":
            sign = self.next()
            if sign.kind == "text":
                origin = sign.text
                break
            words.append(sign.text)
        self.take(";")
        if self.language == "js":
            star = "*" in words
            inside = False
            for i, word in enumerate(words):
                inside = word == "{" or (inside and word != "}")
                if word in ("{", "}", ",", "as", "*", "from", "type") or (i + 1 < len(words) and words[i + 1] == "as"):
                    continue
                real = words[i - 2] if i >= 2 and words[i - 1] == "as" and not star else word
                names.append((word, real if inside else ""))
            for name, real in names:
                self.tree.imports[name] = f"{origin}.{real}" if real and real != "default" else origin
        elif words:
            self.tree.imports[words[-1]] = "".join(w for w in words if w != "static")
        return []

    def _use_statement(self, line: int) -> list[S]:
        words = []
        while not self.op(";") and self.here.kind != "end":
            words.append(self.next().text)
        self.take(";")
        if words:
            self.tree.imports[words[-1].rpartition("\\")[2]] = words[0].replace("\\", ".")
        return []

    def _package_statement(self, line: int) -> list[S]:
        return self._skip_line()

    def _namespace_statement(self, line: int) -> list[S]:
        while not self.op(";") and not self.op("{") and self.here.kind != "end":
            self.next()
        return self.block() if self.take("{") else self._skip_line()

    def typed_statement(self, notes: list[E]) -> list[S] | None:
        """Java and C#: `Type name = value;`, `Type name(...) {...}`; None when it is neither."""
        start, line = self.at, self.here.line
        if (self.here.text in _KEYWORDS and self.here.text != "void") or self.ahead(1).text in ("(", "=", "=>"):
            if self.owner and self.here.text not in _KEYWORDS and self.ahead(1).text == "(" and self.here.text == self.owner:
                return [S("expr", line, self.method(self.next().text, notes, line))]
            return None
        try:
            if self.take("<"):
                while not self.take(">"):
                    self.next()
            kind = self.type()
        except Unread:
            self.at = start
            return None
        if self.here.kind != "name" or self.here.text in ("instanceof", "is", "as", "in", "switch") or self.here.first and self.language == "js":
            self.at = start
            return None
        name = self.next().text
        if self.op("("):
            return [S("expr", line, self.method(name, notes, line, kind))]
        if self.language == "csharp" and self.op("{"):      # a property
            self.at = self.closing(self.at) + 1
            if self.take("="):
                self.expr()
                self.take(";")
            return [S("expr", line, E("name", f"{name}:{kind}", line=line))]
        out = [S("expr", line, E("name", f"{name}:{kind}", line=line))]
        while True:
            if self.take("=") or self.take("=>"):
                if self.op("{"):
                    self.next()
                    parts, names = self.arguments("}")
                    value = E("dict", "list", parts, names, line=line)
                else:
                    value = self.expr()
                out.append(S("expr", line, E("assign", names=[name], parts=[value], line=line)))
            if not self.take(","):
                break
            name = self.next().text
        self.finish()
        return out

    # -- classes

    def type_body(self, notes: list[E]) -> list[S]:
        """class, interface, trait, enum, record: its functions and what stands beside them."""
        line = self.next().line
        name = self.next().text if self.here.kind == "name" and not self.word("extends") else ""
        if self.op("<"):
            self.at -= 1
            self.type()
        fields: list[Param] = self.bracketed_params() if self.op("(") else []
        bases = []
        while not self.op("{") and not self.op(";") and self.here.kind != "end":
            sign = self.next()
            if sign.kind == "name" and sign.text not in ("extends", "implements", "where", "with"):
                bases.append(sign.text.rpartition("\\")[2])
        if self.take(";") or not self.take("{"):
            self.tree.classes.append(Class(name, line, bases, notes, _fields(fields)))
            return []
        before, self.owner = self.owner, name
        first = len(self.tree.functions)
        body = self.members()
        made = Class(name, line, bases, notes, [*_fields(fields), *body], [f for f in self.tree.functions[first:] if f.owner == name])
        self.tree.classes.append(made)
        self.owner = before
        return []

    def members(self) -> list[S]:
        out: list[S] = []
        while not self.take("}"):
            if self.here.kind == "end":
                break
            out.extend(self.guarded(self.member))
        return out

    def member(self) -> list[S]:
        notes = self.notes()
        while self.here.kind == "name" and (self.here.text in MODIFIERS or self.here.text in ("get", "set", "accessor")) \
                and self.ahead(1).text not in ("(", "=", ";", ":"):
            self.next()
            notes += self.notes()
        sign, line = self.here, self.here.line
        if self.take(";") or self.take(","):
            return []
        if sign.kind == "op" and sign.text == "{":      # static { }
            self.next()
            return self.block()
        if sign.kind == "name" and sign.text in ("class", "interface", "enum", "record", "trait", "struct") and self.ahead(1).kind == "name":
            return self.type_body(notes)
        if self.language == "php" and self.word("function"):
            self.next()
            self.take("&")
            name = self.next().text
            self.method(name, notes, line)
            return []
        if self.language == "js":
            return self._script_member(notes, line)
        if self.typed:
            return self._typed_member(notes)
        while not self.op(";") and self.here.kind != "end":     # PHP: a property or a constant
            if self.here.text.startswith("$") or self.ahead(1).text == "=":
                value = self.expr()
                self.take(";")
                return [S("expr", line, value)]
            self.next()
        self.next()
        return []

    def _script_member(self, notes: list[E], line: int) -> list[S]:
        self.take("*")
        name = self.next().text
        self.take("?")
        self.take("!")
        if self.op("<"):
            self.at = self._type_arguments() or self.at + 1
        if self.op("("):
            self.method(name, notes, line)
            return []
        if self.take(":"):
            self.type_text(len(self.signs) - 1)
        if self.take("="):
            value = self.expr()
            if value.kind == "func" and value.func is not None:
                value.func.name, value.func.notes = name, notes
            self.take(";")
            return [S("expr", line, E("assign", names=[name], parts=[value], line=line))]
        self.take(";")
        return []

    def _typed_member(self, notes: list[E]) -> list[S]:
        if (made := self.typed_statement(notes)) is not None:
            return [s for s in made if s.value is not None and s.value.kind != "func"]
        self.next()     # an enum's constant
        if self.op("("):
            self.at = self.closing(self.at) + 1
        if self.op("{"):
            self.next()
            self.members()
        return []


def _fields(params: list[Param]) -> list[S]:
    return [S("expr", 0, E("name", f"{p.name}:{p.type}")) for p in params if p.name]


def read(path: str, language: str, text: str, test: bool = False, tick: Callable[[], None] | None = None) -> FileTree:
    tree = FileTree(path, language, test)
    tree.main = Function("<file>", path, 1)
    tree.main.body = Parser(tree, tokens(text, language, tick), tick).file()
    return tree


__all__ = ["NUMBER_TYPES", "read"]
