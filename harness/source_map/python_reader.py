"""Python by the standard library's own `ast`: the file is parsed, never imported or compiled to run."""
from __future__ import annotations

import ast
import warnings

from .tree import Class, E, FileTree, Function, Param, S, constant


def _dotted(node: ast.AST) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    return ".".join([node.id, *reversed(parts)])


class _Reader:
    def __init__(self, tree: FileTree) -> None:
        self.tree = tree
        self.owner = ""

    # -- expressions

    def expr(self, node: ast.AST | None) -> E:
        line = getattr(node, "lineno", 0)
        if node is None:
            return constant("", line)
        if (name := _dotted(node)) is not None:
            return E("name", name, line=line)
        if isinstance(node, ast.Constant):
            return constant(node.value if isinstance(node.value, str) else node.value.decode("latin-1")
                            if isinstance(node.value, bytes) else str(node.value)[:50], line)
        if isinstance(node, ast.Attribute):
            return E("attr", node.attr, base=self.expr(node.value), line=line)
        if isinstance(node, ast.Call):
            return self._call(node)
        return self._operation(node, line) or self._collection(node, line)

    def _operation(self, node: ast.AST, line: int) -> E | None:
        """Texts put together, comparisons, and `a if b else c`."""
        if isinstance(node, ast.JoinedStr):
            return E("join", "str", [self.expr(v.value if isinstance(v, ast.FormattedValue) else v) for v in node.values], line=line)
        if isinstance(node, ast.BinOp):
            left, right = self.expr(node.left), self.expr(node.right)
            text = "str" if isinstance(node.op, (ast.Add, ast.Mod)) else ""
            if text == "str" and left.kind == "join" and left.text == "str" and isinstance(node.op, ast.Add):
                left.parts.append(right)        # a + b + c: one join, not one inside the other
                return left
            if isinstance(node.op, ast.Mod) and right.kind == "dict":
                return _formatted(left, right.parts, line)
            return E("join", text, [left, right], line=line)
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.Or):
                return E("join", "either", [self.expr(v) for v in node.values], line=line)
            return E("cond", "and", [self.expr(v) for v in node.values], line=line)
        if isinstance(node, ast.UnaryOp):
            return E("cond", "not", [self.expr(node.operand)], line=line) if isinstance(node.op, ast.Not) else constant("0", line)
        if isinstance(node, ast.Compare):
            signs = {ast.In: "in", ast.NotIn: "not in", ast.Eq: "==", ast.NotEq: "!=", ast.Is: "==", ast.IsNot: "!="}
            return E("cond", signs.get(type(node.ops[0]), "<") if len(node.ops) == 1 else "<",
                     [self.expr(node.left), *(self.expr(c) for c in node.comparators)], line=line)
        if isinstance(node, ast.IfExp):
            return E("join", "either", [self.expr(node.body), self.expr(node.orelse)], line=line)
        return None

    def _collection(self, node: ast.AST, line: int) -> E:
        if isinstance(node, ast.Subscript):
            if isinstance(node.slice, ast.Slice):
                return self.expr(node.value)
            return E("index", parts=[self.expr(node.slice)], base=self.expr(node.value), line=line)
        if isinstance(node, ast.Dict):
            names = [k.value if isinstance(k, ast.Constant) and isinstance(k.value, str) else "" for k in node.keys]
            return E("dict", "map", [self.expr(v) for v in node.values], names, line=line)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return E("dict", "list", [self.expr(v) for v in node.elts], [""] * len(node.elts), line=line)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return E("join", "either", [self._comprehension(node.generators, node.elt, line)], line=line)
        if isinstance(node, ast.DictComp):
            return E("join", "either", [self._comprehension(node.generators, node.value, line)], line=line)
        if isinstance(node, ast.Lambda):
            made = self.function("<lambda>", node.args, [S("return", line, self.expr(node.body))], line)
            return E("func", func=made, line=line)
        if isinstance(node, (ast.Await, ast.Starred, ast.YieldFrom, ast.FormattedValue)):
            return self.expr(node.value)
        if isinstance(node, ast.Yield):
            return self.expr(node.value)
        if isinstance(node, ast.NamedExpr):
            return E("assign", names=[node.target.id], parts=[self.expr(node.value)], line=line)
        return constant("", line)

    def _comprehension(self, generators: list[ast.comprehension], value: ast.AST, line: int) -> E:
        """`f(x) for x in xs`: xs goes into x, then into the value."""
        steps = [E("assign", names=_targets(g.target), parts=[self.expr(g.iter)], line=line) for g in generators]
        return E("call", "<sequence>", [*steps, self.expr(value)], [""] * (len(steps) + 1), line=line)

    def _call(self, node: ast.Call) -> E:
        line = node.lineno
        args = [self.expr(a) for a in node.args] + [self.expr(k.value) for k in node.keywords]
        names = [""] * len(node.args) + [k.arg or "**" for k in node.keywords]
        dotted = _dotted(node.func)
        base: E | None = None
        if dotted is not None:
            if "." in dotted:
                base = E("name", dotted.rpartition(".")[0], line=line)
            return E("call", dotted, args, names, base, line)
        if isinstance(node.func, ast.Attribute):
            base = self.expr(node.func.value)
            if node.func.attr == "format" and base.kind in ("const", "join"):
                return _formatted(base, args, line)
            front = f"{base.text}()" if base.kind == "call" else base.text if base.kind in ("name", "attr") else ""
            return E("call", f"{front}.{node.func.attr}", args, names, base, line)
        return E("call", "()", args, names, self.expr(node.func), line)

    # -- statements

    def body(self, nodes: list[ast.stmt]) -> list[S]:
        out: list[S] = []
        for node in nodes:
            out.extend(self.statement(node))
        return out

    def statement(self, node: ast.stmt) -> list[S]:
        line = node.lineno
        if isinstance(node, ast.Expr):
            return [S("expr", line, self.expr(node.value))]
        if isinstance(node, ast.Return):
            return [S("return", line, self.expr(node.value) if node.value else None)]
        if isinstance(node, ast.Assign):
            value = self.expr(node.value)
            out = [S("expr", line, self._assign(target, value, line)) for target in node.targets]
            return out
        if isinstance(node, ast.AnnAssign) and node.value is not None:
            return [S("expr", line, self._assign(node.target, self.expr(node.value), line))]
        if isinstance(node, ast.AugAssign):
            made = self._assign(node.target, self.expr(node.value), line)
            made.text = "+="
            return [S("expr", line, made)]
        if isinstance(node, ast.If):
            return [S("if", line, self.expr(node.test), self.body(node.body), self.body(node.orelse))]
        if isinstance(node, (ast.For, ast.AsyncFor)):
            turn = S("expr", line, E("assign", names=_targets(node.target), parts=[self.expr(node.iter)], line=line))
            return [turn, S("block", line, body=self.body(node.body)), *self.body(node.orelse)]
        if isinstance(node, ast.While):
            return [S("expr", line, self.expr(node.test)), S("block", line, body=self.body(node.body)), *self.body(node.orelse)]
        if isinstance(node, (ast.With, ast.AsyncWith)):
            out = [S("expr", line, self._assign(item.optional_vars, self.expr(item.context_expr), line) if item.optional_vars
                     else self.expr(item.context_expr)) for item in node.items]
            return [*out, *self.body(node.body)]
        if isinstance(node, (ast.Try, ast.TryStar)):
            out = self.body(node.body)
            out.extend(S("block", h.lineno, body=self.body(h.body)) for h in node.handlers)
            return [*out, *self.body(node.orelse), *self.body(node.finalbody)]
        if isinstance(node, ast.Match):
            asked = S("expr", line, self.expr(node.subject))
            return [asked, *(S("block", line, body=self.body(case.body)) for case in node.cases)]
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self._function(node)
            return []
        if isinstance(node, ast.ClassDef):
            self._class(node)
            return []
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            self._import(node)
            return []
        if isinstance(node, ast.Raise):
            return [S("expr", line, self.expr(node.exc)), S("exit", line)]
        if isinstance(node, (ast.Continue, ast.Break)):
            return [S("exit", line)]
        return []

    def _assign(self, target: ast.expr, value: E, line: int) -> E:
        if isinstance(target, ast.Subscript):       # d[k] = v puts v into d
            return E("assign", "+=", [value], [_dotted(target.value) or ""], line=line)
        return E("assign", names=_targets(target), parts=[value], line=line)

    def _import(self, node: ast.Import | ast.ImportFrom) -> None:
        if isinstance(node, ast.Import):
            for name in node.names:
                self.tree.imports[name.asname or name.name.partition(".")[0]] = name.name if name.asname else name.name.partition(".")[0]
            return
        module = "." * node.level + (node.module or "")
        for name in node.names:
            self.tree.imports[name.asname or name.name] = f"{module}.{name.name}" if module.strip(".") else f"{module}{name.name}"

    # -- functions and classes

    def function(self, name: str, args: ast.arguments, body: list[S], line: int, notes: list[E] | None = None, returns: str = "") -> Function:
        plain = [*args.posonlyargs, *args.args]
        defaults: list[ast.expr | None] = [*[None] * (len(plain) - len(args.defaults)), *args.defaults]
        params = [Param(a.arg, _type(a.annotation), default=self.expr(d) if d is not None else None) for a, d in zip(plain, defaults)]
        params += [Param(a.arg, _type(a.annotation), default=self.expr(d) if d is not None else None)
                   for a, d in zip(args.kwonlyargs, args.kw_defaults)]
        if args.vararg:
            params.append(Param("*" + args.vararg.arg))
        if args.kwarg:
            params.append(Param("**" + args.kwarg.arg))
        made = Function(name, self.tree.path, line, params, body, notes or [], self.owner, returns)
        self.tree.functions.append(made)
        return made

    def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        notes = [self.expr(d) for d in node.decorator_list]
        self.function(node.name, node.args, self.body(node.body), node.lineno, notes, _type(node.returns))

    def _class(self, node: ast.ClassDef) -> None:
        before, self.owner = self.owner, node.name
        first = len(self.tree.functions)
        made = Class(node.name, node.lineno, [_dotted(b) or "" for b in node.bases], [self.expr(d) for d in node.decorator_list])
        made.body = self.body([*node.body])
        for item in node.body:      # `name: Type` without a value: the fields of a request body
            if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                made.body.append(S("expr", item.lineno, E("name", f"{item.target.id}:{_type(item.annotation)}", line=item.lineno)))
        made.functions = [f for f in self.tree.functions[first:] if f.owner == node.name]
        self.tree.classes.append(made)
        self.owner = before


def _formatted(pattern: E, args: list[E], line: int) -> E:
    """"...{}..." % args: the text in front counts, whose place is not looked at."""
    return E("join", "str", [pattern, *args], line=line)


def _targets(node: ast.AST) -> list[str]:
    if isinstance(node, (ast.Tuple, ast.List)):
        return [name for item in node.elts for name in _targets(item)]
    if isinstance(node, ast.Starred):
        return _targets(node.value)
    return [name] if (name := _dotted(node)) else []


def _type(node: ast.AST | None) -> str:
    if node is None:
        return ""
    try:
        return ast.unparse(node)[:200]
    except (RecursionError, ValueError):
        return ""


def read(path: str, text: str, test: bool = False) -> FileTree:
    """SyntaxError, ValueError, RecursionError or MemoryError when Python itself cannot read it."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        module = ast.parse(text)
    tree = FileTree(path, "python", test)
    tree.main = Function("<file>", path, 1)
    tree.main.body = _Reader(tree).body(module.body)
    return tree


__all__ = ["read"]
