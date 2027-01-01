"""Routes of Express (and the routers written like it: Koa, Fastify, Restify) and of Nest."""
from __future__ import annotations

import posixpath
import re
from collections.abc import Iterator

from . import rules
from .flow import Project, V
from .routes import METHODS, UNKNOWN, Route, entry, first_text, function_of, is_guard, joined, note, placeholders, template, text_list
from .routes_python import bodies
from .sign_reader import NUMBER_TYPES
from .tree import E, FileTree, Function, argument, calls, expressions, literal

_MAKERS = re.compile(r"^(?:express|fastify|Fastify|restify\.createServer|jsonServer\.create|new (?:Koa|Hono|Router|KoaRouter|OpenAPIHono|Elysia)|(?:\w+\.)?Router|require\(\)|polka)$")
_USUAL = re.compile(r"(?i)^(?:app|router|server|api|fastify|route|routes|\w*(?:router|routes|api))$")
_NEST = {"Get": "GET", "Post": "POST", "Put": "PUT", "Patch": "PATCH", "Delete": "DELETE", "All": "GET"}
_NEST_PARAMS = {"Param": rules.IN_PATH, "Query": rules.QUERY, "Body": rules.BODY, "Headers": rules.HEADER, "Cookies": rules.COOKIE, "UploadedFile": rules.FILE}
_REQUEST_PARTS = {"query": rules.QUERY, "body": rules.BODY, "params": rules.IN_PATH, "headers": rules.HEADER, "cookies": rules.COOKIE, "file": rules.FILE,
                  "files": rules.FILE}
Node = tuple[str, str]


class Script:
    def __init__(self, project: Project) -> None:
        self.project = project
        self.trees = [t for t in project.files if t.language == "js"]
        self.paths = {t.path: t for t in self.trees}
        self.required: dict[str, dict[str, str]] = {}               # file -> name -> what it was required from
        self.routers: set[Node] = set()
        self.exported: dict[str, str] = {}                          # file -> the name it exports
        self.mounts: dict[Node, list[tuple[str, Node, list[str]]]] = {}
        self.guards: dict[Node, list[tuple[int, str, list[str]]]] = {}   # line, prefix, names: they hold for what comes later
        self.not_read = 0

    def read(self) -> list[Route]:
        for tree in self.trees:
            self._names(tree)
        for tree in self.trees:
            for body in bodies(tree):
                self._uses(tree, body)
        out: list[Route] = []
        seen: set[tuple] = set()
        for tree in self.trees:
            for body in bodies(tree):
                for route in self._routes(tree, body):
                    spot = route.method, route.path, route.file, route.line
                    if spot not in seen:        # a function in place is read with the body around it too
                        seen.add(spot)
                        out.append(route)
            out.extend(self._nest(tree))
        return out

    # -- names and files

    def _names(self, tree: FileTree) -> None:
        names = self.required[tree.path] = dict(tree.imports)
        for body in bodies(tree):
            for e in expressions(body):
                if e.kind != "assign" or not e.names or not e.parts:
                    continue
                name, value = e.names[0], e.parts[0]
                if value.kind == "call" and value.text == "require" and value.parts and value.parts[0].kind == "const":
                    names[name] = value.parts[0].text
                elif value.kind == "index" and value.base is not None and value.base.text == "require" and value.base.parts:
                    names[name] = f"{value.base.parts[0].text}.{value.parts[0].text}"
                elif value.kind == "call" and (_MAKERS.match(value.text) or (value.text == "()" and value.base is not None and value.base.text == "require")):
                    self.routers.add((tree.path, name))
                if name in ("module.exports", "exports", "exports.default") and value.kind == "name":
                    self.exported[tree.path] = value.text
        for s in tree.main.body:        # `export default router` is read as the bare name
            if s.kind == "expr" and s.value is not None and s.value.kind == "name" and (tree.path, s.value.text) in self.routers:
                self.exported.setdefault(tree.path, s.value.text)

    def _file(self, tree: FileTree, origin: str) -> FileTree | None:
        if not origin.startswith("."):
            return None
        at = posixpath.normpath(posixpath.join(posixpath.dirname(tree.path), origin))
        for ending in ("", ".js", ".ts", ".mjs", ".cjs", "/index.js", "/index.ts"):
            if at + ending in self.paths:
                return self.paths[at + ending]
        return self.paths.get(re.sub(r"\.js$", ".ts", at))

    def _node(self, tree: FileTree, value: E) -> Node | None:
        """The router a value stands for."""
        while value.kind == "call" and value.text not in ("require",) and value.base is not None and value.base.kind in ("name", "call") and value.text.endswith((".routes", ".router")):
            value = value.base
        if value.kind == "call" and value.text == "require" and value.parts and value.parts[0].kind == "const":
            other = self._file(tree, value.parts[0].text)
            return self._export(other) if other else None
        if value.kind == "call" and value.text == "()" and value.base is not None:      # require('./x')(app)
            return self._node(tree, value.base)
        if value.kind != "name":
            return None
        if (tree.path, value.text) in self.routers:
            return tree.path, value.text
        origin = self.required[tree.path].get(value.text.partition(".")[0], "")
        for name in (origin, origin.rpartition(".")[0]):
            if name and (other := self._file(tree, name)) is not None:
                last = origin.rpartition(".")[2]
                return (other.path, last) if (other.path, last) in self.routers else self._export(other)
        return None

    def _export(self, tree: FileTree) -> Node:
        name = self.exported.get(tree.path, "")
        if not name:
            own = [n for p, n in self.routers if p == tree.path]
            name = own[0] if len(own) == 1 else "module.exports"
        return tree.path, name

    # -- what stands in front

    @staticmethod
    def _shown(value: E) -> str:
        if value.kind in ("name", "call"):
            texts = [p.text for p in value.parts if p.kind == "const"] if value.kind == "call" else []
            return f"{value.text}({', '.join(texts)})" if texts else value.text
        return ""

    def _front(self, tree: FileTree, call: E) -> Node | None:
        front = call.text.rpartition(".")[0]
        if (tree.path, front) in self.routers or _USUAL.match(front):
            return tree.path, front
        return None

    def _uses(self, tree: FileTree, body: list) -> None:
        for call in calls(body):
            last = call.text.rpartition(".")[2]
            if last not in ("use", "register", "all") or not call.parts or (parent := self._front(tree, call)) is None:
                continue
            path = literal(call.parts[0])
            rest = call.parts[1:] if path is not None else call.parts
            if last == "register":
                path = self._option(call, "prefix")
            names: list[str] = []
            for part in rest:
                for value in part.parts if part.kind == "dict" and part.text == "list" else [part]:
                    node = self._node(tree, value)
                    if node is not None and node != parent:
                        self.mounts.setdefault(node, []).append((path or "", parent, list(names)))
                    elif (shown := self._shown(value)) and is_guard(shown):
                        names.append(shown)
            if names and not any(self._node(tree, value) for value in rest):
                self.guards.setdefault(parent, []).append((call.line, (path or "").rstrip("*").rstrip("/"), names))

    @staticmethod
    def _option(call: E, name: str) -> str:
        for part in call.parts:
            if part.kind == "dict" and name in part.names:
                return literal(part.parts[part.names.index(name)]) or ""
        return ""

    def fronts(self, node: Node, depth: int = 0) -> list[tuple[str, list[str]]]:
        ways = self.mounts.get(node, [])
        if not ways or depth > 6:
            return [("", [])]
        out = []
        for path, parent, names in ways:
            for before, above in self.fronts(parent, depth + 1):
                whole = joined(before, path)
                held = [n for _, prefix, more in self.guards.get(parent, []) if path.startswith(prefix) for n in more]
                out.append((whole, [*above, *names, *held]))
        return out

    # -- routes

    def _routes(self, tree: FileTree, body: list) -> Iterator[Route]:
        for call in calls(body):
            last = call.text.rpartition(".")[2]
            method = {"del": "delete", "all": "get"}.get(last, last)
            if call.text.endswith(".route().all"):
                continue
            chain = self._chained(call)
            if chain is not None and method in METHODS:
                path, holder = chain
                handlers = call.parts
            elif method in METHODS and len(call.parts) > 1 and call.parts[0].kind in ("const", "dict"):
                if last == "all" and not any(p.kind == "func" for p in call.parts):
                    continue
                path, holder, handlers = call.parts[0], call, call.parts[1:]
            elif last == "route" and call.parts and call.parts[0].kind == "dict" and "url" in call.parts[0].names:
                yield from self._option_route(tree, call)
                continue
            else:
                if method in METHODS and len(call.parts) > 1 and self._front(tree, call) and call.parts[-1].kind == "func":
                    self.not_read += 1          # its path is no plain text
                continue
            front = holder.text.split("(")[0].rpartition(".")[0]
            node = (tree.path, front)
            if node not in self.routers and not _USUAL.match(front):
                continue
            for text in text_list(path):
                if text and not text.startswith(("/", "*", ":")) and node not in self.routers:
                    continue
                yield from self._made(tree, node, method.upper(), text, handlers, call.line)

    @staticmethod
    def _chained(call: E) -> tuple[E, E] | None:
        """`router.route('/x').get(a).post(b)`"""
        base = call.base
        while base is not None and base.kind == "call":
            if base.text.endswith(".route") and base.parts:
                return base.parts[0], base
            base = base.base
        return None

    def _option_route(self, tree: FileTree, call: E) -> Iterator[Route]:
        given = dict(zip(call.parts[0].names, call.parts[0].parts))
        hooks = [v for name in ("preHandler", "onRequest", "preValidation") if name in given for v in (given[name].parts if given[name].kind == "dict" else [given[name]])]
        for method in text_list(given.get("method")) or ["GET"]:
            for text in text_list(given["url"]):
                yield from self._made(tree, (tree.path, call.text.rpartition(".")[0]), method.upper(), text, [*hooks, given.get("handler", E("name", ""))], call.line)

    def _made(self, tree: FileTree, node: Node, method: str, path: str, handlers: list[E], line: int) -> Iterator[Route]:
        flat = [v for h in handlers for v in (h.parts if h.kind == "dict" and h.text == "list" else [h])]
        found = function_of(flat[-1], tree, self.project, self.required[tree.path]) if flat else None
        names = [self._shown(h) for h in flat[:-1]]
        for h in flat[:-1]:
            if h.kind == "dict":        # Fastify's options in front of the handler
                names += [v.text for name, part in zip(h.names, h.parts) if name in ("preHandler", "onRequest", "preValidation") for v in [part, *part.parts]]
        if flat and flat[-1].kind == "call":
            names.append(self._shown(flat[-1]))
        held = [n for at, prefix, more in self.guards.get(node, []) if at < line and path.startswith(prefix) for n in more]
        for before, above in self.fronts(node):
            whole = joined(before, path)
            handler = found.name if found is not None and not found.name.startswith("<") else self._shown(flat[-1]) if flat else ""
            route = Route(method, template(whole), found.file if found else tree.path, found.line if found else line, "Express", handler,
                          test=tree.test, function=found)
            if found is None:
                route.login = UNKNOWN
            route.params = [(rules.IN_PATH, name) for name, _ in placeholders(whole)]
            if found is not None:
                route.given = self.handler_values(found)
            yield route.guard([*above, *held, *names])

    @staticmethod
    def handler_values(made: Function) -> list[tuple[str, V]]:
        """What the parameters of `(req, res, next)` stand for, whatever they are called."""
        params = made.params[1:] if len(made.params) == 4 else made.params       # (err, req, res, next)
        out: list[tuple[str, V]] = []
        if not params:
            return out
        first = params[0]
        if first.name:
            out.append((first.name, V(made="ctx" if first.name in ("ctx", "context", "c") else "req")))
        for pick in first.picks:
            if pick in _REQUEST_PARTS:
                out.append((pick, V(made=f"req.{pick}")))
        if len(params) > 1 and params[1].name:
            out.append((params[1].name, V(made="res")))
        return out

    # -- Nest

    def _nest(self, tree: FileTree) -> Iterator[Route]:
        for one in tree.classes:
            head = note(one.notes, "Controller")
            if head is None:
                continue
            prefix = first_text(head, "path") or next((literal(argument(E("call", "", p.parts, p.names), -1, "path")) or "" for p in head.parts if p.kind == "dict"), "")
            above = [self._shown(p) for n in one.notes if n.text in ("UseGuards", "Roles", "Permissions") for p in n.parts] + [
                f"{n.text} {p.text}" for n in one.notes if n.text in ("Roles", "Permissions") for p in n.parts]
            for made in one.functions:
                for n in made.notes:
                    if n.text not in _NEST:
                        continue
                    open_to_all = note(made.notes, "Public", "SkipAuth", "AllowAnonymous") is not None
                    names = [self._shown(p) for m in made.notes if m.text == "UseGuards" for p in m.parts] + [
                        f"{m.text} {p.text}" for m in made.notes if m.text in ("Roles", "Permissions") for p in m.parts]
                    for path in text_list(n.parts[0]) if n.parts else [""]:
                        whole = joined(prefix, path)
                        route = Route(_NEST[n.text], template(whole), tree.path, made.line, "Nest", f"{one.name}.{made.name}", test=tree.test, function=made)
                        route.params = [(rules.IN_PATH, name) for name, _ in placeholders(whole)]
                        for param in made.params:
                            for m in param.notes:
                                if m.text in _NEST_PARAMS:
                                    number = bool(NUMBER_TYPES.match(param.type)) and m.text != "Body" and any(p.text.startswith("Parse") for p in m.parts)
                                    route.given.append((param.name, entry(_NEST_PARAMS[m.text], first_text(m), tree.path, made.line, "js", number=number)))
                                elif m.text in ("Req", "Request"):
                                    route.given.append((param.name, V(made="req")))
                                elif m.text in ("Res", "Response"):
                                    route.given.append((param.name, V(made="res")))
                        yield route.guard(names if open_to_all else [*above, *names])


__all__ = ["Script"]
