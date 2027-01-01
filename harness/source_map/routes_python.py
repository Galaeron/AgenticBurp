"""Routes of Flask, FastAPI (and Starlette's router), Django and Django REST framework."""
from __future__ import annotations

import re
from collections.abc import Iterator

from . import rules
from .flow import NOTHING, Project, V
from .routes import LOGIN, METHODS, UNKNOWN, Route, entry, function_of, is_guard, joined, note, placeholders, template, text_list
from .sign_reader import NUMBER_TYPES
from .tree import Class, E, FileTree, Function, argument, calls, expressions, literal

_BODY_NOTES = frozenset({"Body", "Form", "File"})
_VIEWSET = {"list": ("GET", ""), "create": ("POST", ""), "retrieve": ("GET", "{pk}"), "update": ("PUT", "{pk}"), "partial_update": ("PATCH", "{pk}"),
            "destroy": ("DELETE", "{pk}")}
_PLAIN = re.compile(r"^(?:str|bytes|list\[str\]|Any|EmailStr|)$")


def bodies(tree: FileTree) -> Iterator[list]:
    yield tree.main.body
    for made in tree.functions:
        yield made.body
    for one in tree.classes:
        yield one.body


class Python:
    def __init__(self, project: Project) -> None:
        self.project = project
        self.trees = [t for t in project.files if t.language == "python"]
        self.made: dict[tuple[str, str], tuple[str, str, list[str]]] = {}         # (file, name) -> (kind, prefix, guards)
        self.mounts: dict[tuple[str, str], list[tuple[str, tuple[str, str], list[str]]]] = {}   # child -> (prefix, parent, guards)
        self.hooks: dict[tuple[str, str], list[str]] = {}
        self.not_read = 0

    def read(self) -> list[Route]:
        for tree in self.trees:
            for body in bodies(tree):
                self._objects(tree, body)
        for tree in self.trees:
            for body in bodies(tree):
                self._registered(tree, body)
            for made in tree.functions:
                for n in made.notes:
                    front, _, last = n.text.rpartition(".")
                    if last in ("before_request", "before_app_request", "middleware") and (is_guard(made.name) or self._checks_login(made)):
                        self.hooks.setdefault(self._object(tree, front), []).append(made.name)
        out: list[Route] = []
        for tree in self.trees:
            out.extend(self._decorated(tree))
            for body in bodies(tree):
                out.extend(self._rules(tree, body))
        return out + self._django()

    @staticmethod
    def _checks_login(made: Function) -> bool:
        return any(e.kind in ("name", "call") and re.search(r"(?i)current_user|session|g\.user|authorization", e.text) for e in expressions(made.body))

    def _object(self, tree: FileTree, name: str) -> tuple[str, str]:
        """The file and name an app, a blueprint or a router was made under."""
        if (tree.path, name) in self.made:
            return tree.path, name
        first, _, rest = name.partition(".")
        origin = tree.imports.get(first)
        if origin:
            full = f"{origin}.{rest}" if rest else origin
            module, _, last = full.rpartition(".")
            parts = [p for p in module.split(".") if p]
            found = [t for t in self.project.by_stem.get(parts[-1] if parts else "", []) if (t.path, last) in self.made]
            if not found and not parts:         # from . import bp
                found = [t for t in self.trees if (t.path, last) in self.made]
            if found:
                return found[0].path, last
        return tree.path, name

    def _objects(self, tree: FileTree, body: list) -> None:
        for e in expressions(body):
            if e.kind != "assign" or not e.names or e.parts[0].kind != "call":
                continue
            call = e.parts[0]
            kind = call.text.rpartition(".")[2]
            if kind in ("Flask", "Blueprint", "FastAPI", "APIRouter", "Quart", "Bottle", "Sanic", "Starlette", "Api", "Namespace", "DefaultRouter", "SimpleRouter"):
                prefix = literal(argument(call, -1, "url_prefix", "prefix")) or ""
                if kind == "Namespace":
                    prefix = literal(argument(call, -1, "path")) or "/" + (literal(argument(call, 0)) or "")
                self.made[tree.path, e.names[0]] = kind, prefix, self._depends(argument(call, -1, "dependencies"))

    @staticmethod
    def _depends(value: E | None) -> list[str]:
        """The names in `[Depends(x), ...]`"""
        out = []
        for part in (value.parts if value is not None else ()):
            if part.kind == "call" and part.text.rpartition(".")[2] in ("Depends", "Security") and part.parts:
                out.append(part.parts[0].text)
        return out

    def _registered(self, tree: FileTree, body: list) -> None:
        for call in calls(body):
            front, _, last = call.text.rpartition(".")
            if last in ("register_blueprint", "include_router", "add_namespace") and call.parts and call.parts[0].kind == "name":
                child = self._object(tree, call.parts[0].text)
                if child not in self.made and "." in call.parts[0].text:        # include_router(users.router)
                    child = self._object(tree, call.parts[0].text)
                prefix = literal(argument(call, 1 if last == "add_namespace" else -1, "url_prefix", "prefix"))
                own = self.made.get(child, ("", "", []))[1]
                if last == "register_blueprint":
                    prefix = own if prefix is None else prefix
                    own = ""
                self.mounts.setdefault(child, []).append((joined(prefix or "", own), self._object(tree, front), self._depends(argument(call, -1, "dependencies"))))
            if last == "mount" and len(call.parts) > 1 and call.parts[1].kind == "name":
                self.mounts.setdefault(self._object(tree, call.parts[1].text), []).append((literal(call.parts[0]) or "", self._object(tree, front), []))

    def fronts(self, owner: tuple[str, str], depth: int = 0) -> list[tuple[str, list[str]]]:
        """(prefix, guards) of each way an app reaches this router; its own prefix where nothing registers it."""
        kind, prefix, guards = self.made.get(owner, ("", "", []))
        guards = [*guards, *self.hooks.get(owner, [])]
        ways = self.mounts.get(owner, [])
        if not ways or depth > 5:
            return [(prefix, guards)]
        return [(joined(before, front), [*above, *more, *guards]) for front, parent, more in ways for before, above in
                (self.fronts(parent, depth + 1) if parent != owner else [("", [])])]

    # -- decorators

    def _decorated(self, tree: FileTree) -> list[Route]:
        out = []
        for made in tree.functions:
            for n in made.notes:
                front, _, last = n.text.rpartition(".")
                if last not in (*METHODS, "route", "api_route", "websocket") or not n.parts and not n.names or n.kind != "call":
                    continue
                path = literal(argument(n, 0, "rule", "path"))
                if path is None:
                    self.not_read += 1
                    continue
                owner = self._object(tree, front)
                kind = self.made.get(owner, ("", "", []))[0]
                fast = kind in ("FastAPI", "APIRouter") or (not kind and last != "route" and any("fastapi" in o for o in tree.imports.values()))
                if not kind and not front and "bottle" not in " ".join(tree.imports.values()):
                    continue
                methods = [last.upper()] if last in METHODS else [m.upper() for m in text_list(argument(n, -1, "methods", "method"))] or ["GET"]
                for prefix, guards in self.fronts(owner):
                    for method in methods:
                        out.append(self._route(tree, made, method, joined(prefix, path) if path or prefix else "/", "FastAPI" if fast else "Flask",
                                               [*guards, *(d.text for d in made.notes if d is not n), *self._depends(argument(n, -1, "dependencies"))]))
            out.extend(self._resource_method(tree, made))
        return out

    def _resource_method(self, tree: FileTree, made: Function) -> Iterator[Route]:
        """`@ns.route("/x") class A(Resource): def get(self)`"""
        holder = self.project.find(made.owner, tree.path) if made.owner and made.name in METHODS else None
        named = note(holder[1].notes, "route") if holder is not None and holder[0] is tree else None
        if named is None:
            return
        for prefix, guards in self.fronts(self._object(tree, named.text.rpartition(".")[0])):
            for path in [p.text for p in named.parts if p.kind == "const"]:
                yield self._route(tree, made, made.name.upper(), joined(prefix, path), "Flask", [*guards, *(d.text for d in made.notes)])

    def _route(self, tree: FileTree, made: Function, method: str, path: str, framework: str, guards: list[str]) -> Route:
        route = Route(method, template(path), made.file, made.line, framework, made.name, test=tree.test, function=made,
                      returns_html=framework == "Flask")
        numbers = dict(placeholders(path))
        for param in made.params:
            name, kind = param.name.lstrip("*"), re.sub(r"^(?:Optional\[(.*)\]|(.*?) \| None)$", r"\1\2", param.type)
            kind = re.sub(r"^(?:typing\.)?Annotated\[(\w+).*", r"\1", kind)
            number = bool(NUMBER_TYPES.match(kind))
            default = param.default if param.default is not None and param.default.kind == "call" else None
            said = default.text.rpartition(".")[2] if default is not None else (m[1] if (m := re.search(r"\b(Depends|Security|Body|Form|Header|Cookie|File|Query|Path)\(", param.type)) else "")
            if name in ("self", "cls"):
                continue
            if name in numbers:
                route.given.append((name, entry(rules.IN_PATH, name, made.file, made.line, "python", number=number or numbers[name])))
            elif framework != "FastAPI":
                continue
            elif said in ("Depends", "Security"):
                asked = default.parts[0].text if default is not None and default.parts else param.type
                guards = [*guards, asked]
            elif kind.endswith("Request"):
                route.given.append((name, V(made="request")))
            elif said in ("Header", "Cookie"):
                route.given.append((name, entry(said.lower(), name, made.file, made.line, "python", number=number)))
            elif said in _BODY_NOTES:
                route.given.append((name, entry(rules.FILE if said == "File" else rules.BODY, name, made.file, made.line, "python", number=number)))
            elif kind.endswith("UploadFile"):
                route.given.append((name, entry(rules.FILE, name, made.file, made.line, "python")))
            elif _PLAIN.match(kind) or number:
                route.given.append((name, entry(rules.QUERY, name, made.file, made.line, "python", number=number)))
            elif kind.partition(".")[0] not in ("Response", "BackgroundTasks", "Session", "WebSocket", "AsyncSession"):
                route.given.append((name, entry(rules.BODY, "", made.file, made.line, "python")))
        route.params = [(rules.IN_PATH, name) for name in numbers]
        return route.guard(guards)

    # -- calls that register

    def _rules(self, tree: FileTree, body: list) -> Iterator[Route]:
        for call in calls(body):
            front, _, last = call.text.rpartition(".")
            if last == "add_url_rule" and call.parts:
                path = literal(argument(call, 0, "rule"))
                view = argument(call, 2, "view_func")
                if path is None or view is None:
                    self.not_read += 1
                    continue
                methods = [m.upper() for m in text_list(argument(call, -1, "methods"))]
                yield from self._viewed(tree, view, path, methods, self._object(tree, front))
            elif last == "add_resource" and len(call.parts) > 1 and call.parts[0].kind == "name":
                for path in [p.text for p in call.parts[1:] if p.kind == "const"]:
                    yield from self._viewed(tree, E("call", f"{call.parts[0].text}.as_view"), path, [], self._object(tree, front))

    def _viewed(self, tree: FileTree, view: E, path: str, methods: list[str], owner: tuple[str, str]) -> Iterator[Route]:
        for prefix, guards in self.fronts(owner):
            if view.kind == "call" and view.text.endswith(".as_view"):
                holder = self.project.find(view.text.split(".")[-2], tree.path)
                for made in holder[1].functions if holder else ():
                    if made.name in METHODS and (not methods or made.name.upper() in methods):
                        yield self._route(holder[0], made, made.name.upper(), joined(prefix, path), "Flask",      # type: ignore[index]
                                          [*guards, *(d.text for d in made.notes), *self._class_guards(holder[1])])     # type: ignore[index]
                continue
            found = function_of(view, tree, self.project, {})
            for method in methods or ["GET"]:
                if found is None:
                    yield Route(method, template(joined(prefix, path)), tree.path, view.line, "Flask", view.text, login=UNKNOWN, test=tree.test)
                else:
                    yield self._route(self.project.by_path[found.file], found, method, joined(prefix, path), "Flask", [*guards, *(d.text for d in found.notes)])

    @staticmethod
    def _class_guards(one: Class) -> list[str]:
        out = [n.text for n in one.notes] + one.bases
        for e in expressions(one.body):
            if e.kind == "assign" and e.names and e.names[0] in ("decorators", "permission_classes", "method_decorators", "authentication_classes"):
                out += [p.text for p in e.parts[0].parts if p.text and "AllowAny" not in p.text]
        return out

    # -- Django

    def _django(self) -> list[Route]:
        lists = {t.path: t for t in self.trees if any(e.kind == "assign" and "urlpatterns" in e.names for e in expressions(t.main.body))}
        inner: set[str] = set()
        for tree in lists.values():
            for call in self._patterns(tree):
                if (target := self._included(tree, call)) is not None:
                    inner.add(target.path)
        out: list[Route] = []
        for path, tree in lists.items():
            if path not in inner:
                out.extend(self._urls(tree, "", 0))
        return out

    @staticmethod
    def _patterns(tree: FileTree) -> Iterator[E]:
        for e in expressions(tree.main.body):
            if e.kind == "assign" and "urlpatterns" in e.names:
                waiting = list(e.parts)
                while waiting:
                    here = waiting.pop(0)
                    if here.kind == "call" and here.text.rpartition(".")[2] in ("path", "re_path", "url"):
                        yield here
                    elif here.kind in ("dict", "join") or here.kind == "call":
                        waiting[:0] = here.parts

    def _included(self, tree: FileTree, call: E) -> FileTree | None:
        view = argument(call, 1, "view")
        if view is None or view.kind != "call" or view.text.rpartition(".")[2] != "include" or not view.parts:
            return None
        where = view.parts[0]
        if where.kind == "dict" and where.parts:
            where = where.parts[0]
        module = where.text if where.kind == "const" else tree.imports.get(where.text.partition(".")[0], "")
        wanted = module.replace(".", "/") + ".py"
        return next((t for t in self.trees if t.path == wanted or t.path.endswith("/" + wanted)), None) if module else None

    def _urls(self, tree: FileTree, prefix: str, depth: int) -> Iterator[Route]:
        if depth > 6:
            return
        for call in self._patterns(tree):
            path = literal(argument(call, 0, "route", "regex"))
            view = argument(call, 1, "view")
            if path is None or view is None:
                self.not_read += 1
                continue
            full = f"{prefix}{path.lstrip('^')}"
            if view.kind == "call" and view.text.rpartition(".")[2] == "include":
                if (inner := self._included(tree, call)) is not None:
                    yield from self._urls(inner, full, depth + 1)
                elif view.parts and view.parts[0].text.endswith(".urls") and view.parts[0].kind == "name":
                    yield from self._rest_router(tree, view.parts[0].text.removesuffix(".urls"), full)
                else:
                    self.not_read += 1
                continue
            yield from self._view(tree, view, full)

    def _view(self, tree: FileTree, view: E, path: str) -> Iterator[Route]:
        guards: list[str] = []
        while view.kind == "call" and not view.text.endswith(".as_view") and view.parts:      # login_required(view)
            guards.append(view.text)
            view = view.parts[0]
        if view.kind == "call" and view.text.endswith(".as_view"):
            holder = self.project.find(view.text.split(".")[-2], tree.path)
            made = [f for f in holder[1].functions if f.name in METHODS] if holder else []
            if holder is None or not made:
                yield self._bare(tree, view, path, guards + (self._class_guards(holder[1]) if holder else []))
            for f in made:
                yield self._django_route(f, f.name.upper(), path, [*guards, *(d.text for d in f.notes), *self._class_guards(holder[1])])    # type: ignore[index]
            return
        found = function_of(view, tree, self.project, {})
        if found is None:
            yield self._bare(tree, view, path, guards)
            return
        for method in self._methods(found):
            yield self._django_route(found, method, path, [*guards, *(d.text for d in found.notes), *self._rest_permissions(found)])

    @staticmethod
    def _bare(tree: FileTree, view: E, path: str, guards: list[str]) -> Route:
        route = Route("GET", template(path), tree.path, view.line, "Django", view.text.removesuffix(".as_view"), login=UNKNOWN, test=tree.test)
        route.params = [(rules.IN_PATH, name) for name, _ in placeholders(path)]
        return route.guard(guards)

    @staticmethod
    def _rest_permissions(made: Function) -> list[str]:
        n = note(made.notes, "permission_classes")
        return [p.text for part in (n.parts if n is not None else ()) for p in part.parts if p.text and "AllowAny" not in p.text]

    @staticmethod
    def _methods(made: Function) -> list[str]:
        for n in made.notes:
            last = n.text.rpartition(".")[2]
            if last in ("api_view", "require_http_methods"):
                return [m.upper() for part in n.parts for m in text_list(part)] or ["GET"]
            if last in ("require_POST", "require_GET", "require_safe"):
                return ["POST" if last == "require_POST" else "GET"]
        asked = {right.text for e in expressions(made.body) if e.kind == "cond" and len(e.parts) == 2 and e.parts[0].text.endswith("request.method")
                 for right in [e.parts[1]] if right.kind == "const"}
        writes = sorted(m for m in asked if m in ("POST", "PUT", "PATCH", "DELETE"))
        return ["GET", *writes]

    def _django_route(self, made: Function, method: str, path: str, guards: list[str]) -> Route:
        tree = self.project.by_path[made.file]
        route = Route(method, template(path), made.file, made.line, "Django", f"{made.owner}.{made.name}" if made.owner else made.name, test=tree.test, function=made)
        places = placeholders(path)
        route.params = [(rules.IN_PATH, name) for name, _ in places]
        params = [p.name for p in made.params if p.name not in ("self", "cls")]
        if params and not params[0].startswith("*"):
            route.given.append((params[0], V(made="request")))
        numbers = dict(places)
        for i, name in enumerate(params[1:]):
            known = name if name in numbers else places[i][0] if i < len(places) and places[i][0].startswith("part") else ""
            if known:
                route.given.append((name, entry(rules.IN_PATH, name, made.file, made.line, "python", number=numbers[known])))
        return route.guard(guards)

    def _rest_router(self, tree: FileTree, name: str, prefix: str) -> Iterator[Route]:
        owner = self._object(tree, name)
        for holder in self.trees:
            for call in calls(holder.main.body):
                front, _, last = call.text.rpartition(".")
                if last != "register" or len(call.parts) < 2 or self._object(holder, front) != owner:
                    continue
                base = joined(prefix, literal(argument(call, 0, "prefix")) or "")
                view = argument(call, 1, "viewset")
                found = self.project.find(view.text, holder.path) if view is not None else None
                if found is None:
                    self.not_read += 1
                    continue
                guards = self._class_guards(found[1])
                own = {f.name: f for f in found[1].functions}
                whole = any(b.rpartition(".")[2] in ("ModelViewSet", "ReadOnlyModelViewSet") for b in found[1].bases)
                for action, (method, rest) in _VIEWSET.items():
                    path = joined(base, rest) + "/"
                    if action in own:
                        yield self._django_route(own[action], method, path, guards)
                    elif whole and (method == "GET" or "ModelViewSet" in [b.rpartition(".")[2] for b in found[1].bases]):
                        yield self._bare(found[0], E("name", found[1].name, line=found[1].line), path, guards) if method == "GET" else \
                            Route(method, template(path), found[0].path, found[1].line, "Django", found[1].name, login=UNKNOWN, test=found[0].test).guard(guards)
                for made in own.values():
                    n = note(made.notes, "action", "detail_route", "list_route")
                    if n is not None:
                        detail = argument(n, -1, "detail")
                        path = joined(base, "{pk}" if detail is not None and detail.text == "True" else "", literal(argument(n, -1, "url_path")) or made.name) + "/"
                        for method in text_list(argument(n, -1, "methods")) or ["get"]:
                            yield self._django_route(made, method.upper(), path, guards)


__all__ = ["LOGIN", "NOTHING", "Python", "bodies"]
