"""Statements of Ruby, which end with a line and close with `end`."""
from __future__ import annotations

from collections.abc import Callable

from .tree import Class, E, Function, Param, S
from .value_reader import STARTS_RUBY, Unread, Values


class RubyStatements(Values):
    # -- Ruby

    def _block_ahead(self) -> bool:
        return (self.word("do") and not self.in_command) or (self.op("{") and self.here.spaced and not self.here.first)

    def _command_ahead(self) -> bool:
        """`redirect_to x`: a name, a blank, and the start of a value on the same line."""
        sign = self.here
        if not sign.spaced or sign.first or sign.kind == "end":
            return False
        if sign.kind in ("text", "made", "number"):
            return True
        if sign.kind == "name":
            return sign.text not in STARTS_RUBY and sign.text not in ("=", "is")
        after = self.ahead(1)
        return sign.text == "(" or (sign.text in (":", "[", "*", "&", "->", "::", "-", "!") and not after.spaced and after.kind != "end")

    def command(self) -> tuple[list[E], list[str]]:
        parts, names = [], []
        while True:
            name = ""
            if self.here.kind in ("name", "text") and self.ahead(1).text == ":" and not self.ahead(1).spaced:
                name = self.next().text
                self.next()
            part = self.item()
            if self.take("=>"):
                name, part = part.text, self.expr()
            parts.append(part)
            names.append(name)
            if not self.take(","):
                return parts, names

    def ruby_block(self) -> E:
        """`do |x| ... end` or `{ |x| ... }`"""
        line = self.here.line
        closed = "}" if self.next().text == "{" else "end"
        params = []
        before, self.in_command = self.in_command, False
        if self.take("|"):
            while not self.take("|"):
                sign = self.next()
                if sign.kind == "end":
                    raise Unread("|")
                if sign.kind == "name":
                    params.append(Param(sign.text))
        body = self.ruby_body(closed)
        self.next()
        self.in_command = before
        return E("func", func=self.keep(Function("<in place>", line=line, params=params, body=body)), line=line)

    def ruby_body(self, *closed: str) -> list[S]:
        out: list[S] = []
        while self.here.kind != "end" and not (self.word(*closed) or (self.here.kind == "op" and self.here.text in closed)):
            out.extend(self.guarded(self.ruby_statement))
        return out

    def ruby_statement(self) -> list[S]:
        sign, line = self.here, self.here.line
        if self.take(";") or self.take(","):
            return []
        if sign.kind == "name" and (made := {
                "def": self._def, "class": self._ruby_class, "module": self._ruby_class, "if": self._ruby_if, "unless": self._ruby_if,
                "case": self._ruby_case, "while": self._ruby_loop, "until": self._ruby_loop, "for": self._ruby_loop, "begin": self._begin,
                "return": self._ruby_return, "raise": self._ruby_return, "next": self._ruby_return, "break": self._ruby_return}.get(sign.text)):
            self.next()
            out = made(sign.text, line)
        else:
            value = self.expr()
            while self.take(","):
                value = E("call", "<sequence>", [value, self.expr()], ["", ""], line=line)
            out = [S("expr", line, value)]
        while self.word("if", "unless", "rescue", "while", "until") and not self.here.first:
            word = self.next().text
            cond = self.expr()
            if word in ("if", "unless"):
                out = [S("if", line, cond, out, [])] if word == "if" else [S("if", line, cond, [], out)]
        return out

    def _def(self, _word: str, line: int) -> list[S]:
        notes: list[E] = []
        name = self.next().text
        if self.take("."):
            name = self.next().text
        if self.op("=") and not self.here.spaced:
            self.next()
        params: list[Param] = []
        if self.op("("):
            params = self.bracketed_params()
        elif self.op("="):          # def name = value
            pass
        else:
            end = self.at
            while not self.signs[end].first and self.signs[end].kind != "end":
                end += 1
            params = self.params(end)
            self.at = end
        if self.take("="):
            body = [S("return", line, self.expr())]
        else:
            body = self.ruby_body("end", "rescue", "ensure")
            while self.word("rescue", "ensure"):
                while not self.here.first or self.word("rescue", "ensure"):
                    self.next()
                body.append(S("block", line, body=self.ruby_body("end", "rescue", "ensure")))
            self.next()
        if body and body[-1].kind == "expr":        # the last value is what comes back
            body.append(S("return", body[-1].line, body[-1].value))
        self.keep(Function(name, line=line, params=params, body=body, notes=notes))
        return []

    def _ruby_class(self, word: str, line: int) -> list[S]:
        if self.op("<<"):
            while not self.here.first:
                self.next()
            self.ruby_body("end")
            self.next()
            return []
        parts = [self.next().text]
        while self.take("::"):
            parts.append(self.next().text)
        bases = []
        if self.take("<"):
            base = self.next().text
            while self.take("::"):
                base = self.next().text
            bases.append(base)
        before, self.owner = self.owner, parts[-1] if word == "class" else self.owner
        first = len(self.tree.functions)
        body = self.ruby_body("end")
        self.next()
        if word == "class":
            self.tree.classes.append(Class(parts[-1], line, bases, [], body, [f for f in self.tree.functions[first:] if f.owner == parts[-1]]))
        self.owner = before
        return [] if word == "class" else body

    def _ruby_if(self, word: str, line: int) -> list[S]:
        value = self.expr()
        self.take("then")
        body = self.ruby_body("end", "else", "elsif")
        orelse: list[S] = []
        if self.word("elsif"):
            inner = self.next().line
            orelse = self._ruby_if("if", inner)
        else:
            if self.take("else"):
                orelse = self.ruby_body("end")
            self.next()
        return [S("if", line, value, orelse, body)] if word == "unless" else [S("if", line, value, body, orelse)]

    def _ruby_case(self, _word: str, line: int) -> list[S]:
        out = [S("expr", line, self.expr())] if not self.here.first else []
        while self.word("when", "in", "else"):
            if self.next().text != "else":
                self.expr()
                while self.take(","):
                    self.expr()
                self.take("then")
            out.append(S("block", line, body=self.ruby_body("when", "in", "else", "end")))
        self.next()
        return out

    def _ruby_loop(self, word: str, line: int) -> list[S]:
        value = self.expr()
        if word == "for" and self.take("in"):
            value = E("assign", names=[value.text], parts=[self.expr()], line=line)
        self.take("do")
        body = self.ruby_body("end")
        self.next()
        return [S("expr", line, value), S("block", line, body=body)]

    def _begin(self, _word: str, line: int) -> list[S]:
        body = self.ruby_body("end", "rescue", "ensure", "else")
        while self.word("rescue", "ensure", "else"):
            self.next()
            while not self.here.first and self.here.kind != "end":
                self.next()
            body.append(S("block", line, body=self.ruby_body("end", "rescue", "ensure", "else")))
        self.next()
        return body

    def _ruby_return(self, word: str, line: int) -> list[S]:
        value = None if self.here.first or self.word("if", "unless") or self.op(";") or self.op("}") or self.word("end") else self.expr()
        while self.take(","):
            self.expr()
        return [S("return", line, value)] if word == "return" else [S("expr", line, value), S("exit", line)] if value else [S("exit", line)]

    def guarded(self, read: Callable[[], list[S]]) -> list[S]:
        raise NotImplementedError


__all__ = ["RubyStatements"]
