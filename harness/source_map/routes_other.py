"""Routes of Spring (with servlets and JAX-RS), ASP.NET, Laravel (and plain PHP pages), Rails (and Sinatra)."""
from __future__ import annotations

import re
from collections.abc import Iterator

from . import rules
from .flow import Project, V
from .routes import METHODS, UNKNOWN, Route, entry, first_text, function_of, joined, literal, note, placeholders, template, text_list
from .sign_reader import NUMBER_TYPES
from .tree import Class, E, FileTree, Function, S, argument, calls, expressions

_SPRING = {"GetMapping": ["GET"], "PostMapping": ["POST"], "PutMapping": ["PUT"], "PatchMapping": ["PATCH"], "DeleteMapping": ["DELETE"], "RequestMapping": []}
_SPRING_PARAMS = {"PathVariable": rules.IN_PATH, "RequestParam": rules.QUERY, "RequestBody": rules.BODY, "RequestHeader": rules.HEADER, "CookieValue": rules.COOKIE,
                  "RequestPart": rules.FILE, "ModelAttribute": rules.BODY, "PathParam": rules.IN_PATH, "QueryParam": rules.QUERY, "HeaderParam": rules.HEADER,
                  "FormParam": rules.BODY, "MatrixVariable": rules.IN_PATH}
_SPRING_OWN = re.compile(r"^(?:Model|ModelMap|ModelAndView|BindingResult|HttpServletResponse|HttpSession|Principal|Authentication|RedirectAttributes|Locale|Errors|SessionStatus|"
                         r"UriComponentsBuilder|Pageable|WebRequest|ServerHttpResponse)$")
_LOCKS = frozenset({"PreAuthorize", "Secured", "RolesAllowed", "Authorize", "RequiresPermissions", "RequiresRoles", "RequiresAuthentication"})
_NET = {"HttpGet": "GET", "HttpPost": "POST", "HttpPut": "PUT", "HttpPatch": "PATCH", "HttpDelete": "DELETE"}
_NET_PARAMS = {"FromRoute": rules.IN_PATH, "FromQuery": rules.QUERY, "FromBody": rules.BODY, "FromForm": rules.BODY, "FromHeader": rules.HEADER}
_NET_RESULT = re.compile(r"(?:ActionResult|IActionResult|ViewResult|JsonResult|ContentResult|string|HttpResponseMessage)")
_RESOURCE = {"index": ("GET", ""), "create": ("POST", ""), "new": ("GET", "new"), "show": ("GET", "{id}"), "edit": ("GET", "{id}/edit"), "update": ("PUT", "{id}"),
             "destroy": ("DELETE", "{id}")}
_LARAVEL_RESOURCE = {"index": ("GET", ""), "create": ("GET", "create"), "store": ("POST", ""), "show": ("GET", "{id}"), "edit": ("GET", "{id}/edit"),
                     "update": ("PUT", "{id}"), "destroy": ("DELETE", "{id}")}


def _lock_names(notes: list[E]) -> list[str]:
    return [f"{n.text} {' '.join(t for p in n.parts for t in (text_list(p) or [p.text]))}".strip() for n in notes if n.text in _LOCKS]


class Java:
    def __init__(self, project: Project) -> None:
        self.project, self.not_read = project, 0

    def read(self) -> list[Route]:
        return [r for tree in self.project.files if tree.language == "java" for one in tree.classes for r in self._class(tree, one)]

    def _class(self, tree: FileTree, one: Class) -> Iterator[Route]:
        servlet, base = note(one.notes, "WebServlet"), note(one.notes, "Path")
        if servlet is not None:
            for made in one.functions:
                if made.name in ("doGet", "doPost", "doPut", "doDelete", "service"):
                    for path in [t for p in servlet.parts for t in text_list(p) if t.startswith("/")]:
                        yield self._given(tree, made, "GET" if made.name == "service" else made.name[2:].upper(), path, "Servlet").guard(_lock_names([*one.notes, *made.notes]))
            return
        rest = note(one.notes, "RestController") is not None
        if not rest and base is None and note(one.notes, "Controller", "RequestMapping") is None:
            return
        head = note(one.notes, "RequestMapping") or base
        prefixes = [t for name, p in zip(head.names, head.parts) if name in ("", "value", "path") for t in text_list(p)] if head else []
        for made in one.functions:
            open_to_all = note(made.notes, "PermitAll") is not None
            locks = [] if open_to_all else _lock_names([*one.notes, *made.notes])
            for method, path in self._mapped(made, base is not None):
                for prefix in prefixes or [""]:
                    route = self._given(tree, made, method, joined(prefix, path), "Spring" if base is None else "JAX-RS")
                    text = re.sub(r"ResponseEntity<(.*)>", r"\1", made.returns) in ("String", "?")
                    route.returns_html = text and (rest or note(made.notes, "ResponseBody") is not None)
                    yield route.guard(locks)

    def _mapped(self, made: Function, jax: bool) -> Iterator[tuple[str, str]]:
        for n in made.notes:
            if n.text in _SPRING:
                paths = [t for name, p in zip(n.names, n.parts) if name in ("", "value", "path") for t in text_list(p)]
                if not paths and any(name in ("", "value", "path") for name in n.names):
                    self.not_read += 1
                    continue
                methods = _SPRING[n.text] or [m for p in [argument(n, -1, "method")] if p is not None for m in re.findall(
                    r"GET|POST|PUT|PATCH|DELETE", " ".join([p.text, *(q.text for q in p.parts)]))] or ["GET"]
                yield from ((method, path) for method in methods for path in paths or [""])
            elif jax and n.text in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                yield n.text, first_text(note(made.notes, "Path"))

    @staticmethod
    def _given(tree: FileTree, made: Function, method: str, path: str, framework: str) -> Route:
        route = Route(method, template(path), tree.path, made.line, framework, f"{made.owner}.{made.name}", test=tree.test, function=made)
        places = dict(placeholders(path))
        route.params = [(rules.IN_PATH, name) for name in places]
        for param in made.params:
            number = bool(NUMBER_TYPES.match(param.type))
            n = next((n for n in param.notes if n.text in _SPRING_PARAMS), None)
            if n is not None:
                plain = param.type in ("String", "Object") or number or n.text != "RequestBody"
                name = first_text(n, "value", "name") or (param.name if plain and n.text != "ModelAttribute" else "")
                route.given.append((param.name, entry(_SPRING_PARAMS[n.text], name, tree.path, made.line, "java", number=number)))
            elif param.type.endswith(("HttpServletRequest", "ServletRequest")):
                route.given.append((param.name, V(made="request")))
            elif framework == "Spring" and not param.notes and not _SPRING_OWN.match(param.type):
                simple = param.type == "String" or number
                route.given.append((param.name, entry(rules.QUERY if simple else rules.BODY, param.name if simple else "", tree.path, made.line, "java", number=number)))
        return route


class Net:
    def __init__(self, project: Project) -> None:
        self.project, self.not_read = project, 0

    def read(self) -> list[Route]:
        out: list[Route] = []
        for tree in self.project.files:
            if tree.language != "csharp":
                continue
            for one in tree.classes:
                if one.name.endswith("Controller") or note(one.notes, "ApiController") or any(b in ("Controller", "ControllerBase") for b in one.bases):
                    out.extend(self._controller(tree, one))
            for call in calls(tree.main.body):
                out.extend(self._minimal(tree, call))
            for made in tree.functions:
                for call in calls(made.body):
                    out.extend(self._minimal(tree, call))
        return out

    def _controller(self, tree: FileTree, one: Class) -> Iterator[Route]:
        short = one.name.removesuffix("Controller")
        heads = [first_text(n) for n in one.notes if n.text in ("Route", "RoutePrefix")]
        for made in one.functions:
            if made.name == one.name or note(made.notes, "NonAction"):
                continue
            mapped = [(verb, first_text(n)) for n in made.notes if (verb := _NET.get(n.text))]
            own = [first_text(n) for n in made.notes if n.text == "Route"]
            if not mapped and not own and not (not heads and _NET_RESULT.search(made.returns)):
                continue
            locks = [] if note(made.notes, "AllowAnonymous") else _lock_names([*one.notes, *made.notes])
            for method, path in mapped or [("GET", "")]:
                path = path or (own[0] if own else "")
                for head in heads or [""]:
                    whole = path[1:] if path.startswith("~") else path if path.startswith("/") else joined(head, path) if head or path else f"/{short}/{made.name}"
                    whole = re.sub(r"\[controller\]", short, whole, flags=re.IGNORECASE)
                    whole = re.sub(r"\[action\]", made.name, whole, flags=re.IGNORECASE)
                    yield self._given(tree, made, method, whole, f"{one.name}.{made.name}").guard(locks)

    @staticmethod
    def _given(tree: FileTree, made: Function, method: str, path: str, handler: str) -> Route:
        route = Route(method, template(path), tree.path, made.line, "ASP.NET", handler, test=tree.test, function=made)
        places = dict(placeholders(path))
        route.params = [(rules.IN_PATH, name) for name in places]
        for param in made.params:
            number = bool(NUMBER_TYPES.match(param.type))
            n = next((n for n in param.notes if n.text in _NET_PARAMS), None)
            simple = number or param.type.rstrip("?") in ("string", "String", "object")
            if param.type.endswith(("HttpContext", "HttpRequest")):
                route.given.append((param.name, V(made="Request" if param.type.endswith("HttpRequest") else "context")))
            elif n is None and not simple and re.search(r"^I[A-Z]|Context|Token|Service|Logger|Client|Manager$", param.type):
                continue
            else:
                where = _NET_PARAMS[n.text] if n is not None else rules.IN_PATH if param.name in places else rules.QUERY if simple else rules.BODY
                name = (first_text(n, "Name") if n is not None else "") or (param.name if simple else "")
                route.given.append((param.name, entry(where, name, tree.path, made.line, "csharp", number=number or places.get(param.name, False))))
        return route

    def _minimal(self, tree: FileTree, call: E) -> Iterator[Route]:
        chain = call
        locks: list[str] = []
        while chain.kind == "call" and chain.text.rpartition(".")[2] in ("RequireAuthorization", "WithName", "WithTags", "Produces", "WithOpenApi", "AllowAnonymous") and chain.base is not None:
            if chain.text.endswith("RequireAuthorization"):
                locks.append(f"RequireAuthorization {' '.join(p.text for p in chain.parts)}".strip())
            chain = chain.base
        last = chain.text.rpartition(".")[2] if chain.kind == "call" else ""
        if last not in ("MapGet", "MapPost", "MapPut", "MapPatch", "MapDelete") or len(chain.parts) < 2:
            return
        path = literal(chain.parts[0])
        found = function_of(chain.parts[1], tree, self.project, {})
        if path is None or found is None:
            self.not_read += 1
            return
        yield self._given(tree, found, last[3:].upper(), path, found.name if not found.name.startswith("<") else "").guard([*locks, *_lock_names(found.notes)])


class Php:
    def __init__(self, project: Project) -> None:
        self.project, self.not_read = project, 0

    def read(self) -> list[Route]:
        out: list[Route] = []
        for tree in self.project.files:
            if tree.language != "php":
                continue
            laravel = any(call.text.startswith(("Route.", "$router.", "$app.")) for call in calls(tree.main.body))
            if laravel:
                out.extend(self._body(tree, tree.main.body, "/api" if tree.path.endswith("routes/api.php") else "", [], ""))
            elif any(rx.match(e.text) for e in expressions(tree.main.body) if e.kind == "name" for lang, rx, _ in rules.SOURCE_OBJECTS if lang == "php"):
                out.append(self._page(tree))
        return out

    @staticmethod
    def _page(tree: FileTree) -> Route:
        path = "/" + re.sub(r"^(?:.*/)?(?:public|public_html|www|htdocs|webroot|web)/", "", tree.path)
        posts = any(e.kind == "name" and e.text == "$_POST" for e in expressions(tree.main.body))
        gets = any(e.kind == "name" and e.text in ("$_GET", "$_REQUEST") for e in expressions(tree.main.body))
        return Route("POST" if posts and not gets else "GET", template(path), tree.path, 1, "PHP page", tree.path, test=tree.test, function=tree.main)

    def _body(self, tree: FileTree, body: list[S], prefix: str, guards: list[str], holder: str) -> Iterator[Route]:
        for s in body:
            if s.value is not None and s.value.kind in ("call", "assign"):
                call = s.value if s.value.kind == "call" else s.value.parts[0]
                if call.kind == "call":
                    yield from self._chain(tree, call, prefix, guards, holder)
            yield from self._body(tree, [*s.body, *s.orelse], prefix, guards, holder)

    def _chain(self, tree: FileTree, call: E, prefix: str, guards: list[str], holder: str) -> Iterator[Route]:
        links = [call]
        while links[-1].base is not None and links[-1].base.kind == "call":
            links.append(links[-1].base)
        if not links[-1].text.startswith(("Route.", "$router.", "$app.", "$this.router.")):
            return
        guards = list(guards)
        inner = prefix
        for link in links:
            last = link.text.rpartition(".")[2]
            if last == "middleware":
                guards += [t for p in link.parts for t in text_list(p)]
            elif last == "prefix" and link.parts:
                inner = joined(prefix, literal(link.parts[0]) or "")
            elif last == "controller" and link.parts:
                holder = link.parts[0].text.removesuffix(".class")
        for link in links:
            last = link.text.rpartition(".")[2]
            if last == "group":
                yield from self._group(tree, link, inner, guards, holder)
            elif last in (*METHODS, "any", "match") and link.parts:
                yield from self._verb(tree, link, last, inner, guards, holder)
            elif last in ("resource", "apiResource") and len(link.parts) > 1:
                yield from self._resource(tree, link, last, inner, guards)

    def _group(self, tree: FileTree, link: E, inner: str, guards: list[str], holder: str) -> Iterator[Route]:
        more, front = list(guards), inner
        for p in link.parts:
            if p.kind == "dict" and p.text == "map":
                given = dict(zip(p.names, p.parts))
                more += text_list(given.get("middleware"))
                front = joined(front, literal(given.get("prefix")) or "")
            elif p.kind == "func" and p.func is not None:
                yield from self._body(tree, p.func.body, front, more, holder)

    def _verb(self, tree: FileTree, link: E, last: str, inner: str, guards: list[str], holder: str) -> Iterator[Route]:
        rest = link.parts[1:] if last == "match" else link.parts
        methods = [m.upper() for m in text_list(link.parts[0])] if last == "match" else ["GET" if last == "any" else last.upper()]
        path = literal(rest[0]) if rest else None
        if path is None or len(rest) < 2:
            self.not_read += 1
            return
        for method in methods:
            yield self._made(tree, method, joined(inner, path), rest[1], guards, holder, link.line)

    def _resource(self, tree: FileTree, link: E, last: str, inner: str, guards: list[str]) -> Iterator[Route]:
        name = literal(link.parts[0]) or ""
        for action, (method, tail) in _LARAVEL_RESOURCE.items():
            if last == "apiResource" and action in ("create", "edit"):
                continue
            made = self._method(link.parts[1].text.removesuffix(".class"), action)
            if made is not None:
                yield self._given(tree, made, method, joined(inner, name, tail), f"{made.owner}.{action}").guard(guards)

    def _method(self, holder: str, name: str) -> Function | None:
        return self.project.method(holder.replace("\\", ".").rpartition(".")[2], name)

    def _made(self, tree: FileTree, method: str, path: str, target: E, guards: list[str], holder: str, line: int) -> Route:
        shown, made = "", None
        if target.kind == "func":
            made = target.func
        elif target.kind == "const" and "@" in target.text:
            shown = target.text.replace("@", ".")
            made = self._method(*target.text.split("@", 1))    # type: ignore[arg-type]
        elif target.kind == "dict" and len(target.parts) == 2:
            shown = f"{target.parts[0].text.removesuffix('.class')}.{target.parts[1].text}"
            made = self._method(target.parts[0].text.removesuffix(".class"), target.parts[1].text)
        elif target.kind == "const" and holder:
            shown = f"{holder}.{target.text}"
            made = self._method(holder, target.text)
        elif target.kind == "name":
            shown = target.text.removesuffix(".class")
            made = self._method(shown, "__invoke")
        if made is None:
            route = Route(method, template(path), tree.path, line, "Laravel", shown, login=UNKNOWN, test=tree.test)
            route.params = [(rules.IN_PATH, name) for name, _ in placeholders(path)]
            return route.guard(guards)
        return self._given(tree, made, method, path, shown).guard(guards)

    def _given(self, tree: FileTree, made: Function, method: str, path: str, shown: str) -> Route:
        route = Route(method, template(path), made.file, made.line, "Laravel", shown, test=tree.test, function=made, returns_html=True)
        places = [name for name, _ in placeholders(path)]
        route.params = [(rules.IN_PATH, name) for name in places]
        for param in made.params:
            kind = param.type.rpartition("\\")[2]
            if kind.endswith("Request"):
                route.given.append((param.name, V(made="$request")))
            elif places and (not kind or kind.lower() in ("string", "int", "integer")):
                name = param.name.lstrip("$")
                name = name if name in places else places[0]
                places.remove(name)
                route.given.append((param.name, entry(rules.IN_PATH, name, made.file, made.line, "php", number=kind.lower().startswith("int"))))
        return route


class Ruby:
    def __init__(self, project: Project) -> None:
        self.project, self.not_read = project, 0

    def read(self) -> list[Route]:
        out: list[Route] = []
        for tree in self.project.files:
            if tree.language != "ruby":
                continue
            for body in (tree.main.body, *(c.body for c in tree.classes)):
                for call in calls(body):
                    if call.text.endswith("routes.draw") and call.parts and call.parts[-1].func is not None:
                        out.extend(self._drawn(tree, call.parts[-1].func.body, "", "", ""))
                    elif call.text in METHODS and len(call.parts) > 1 and call.parts[-1].kind == "func" and (path := literal(call.parts[0])):
                        made = call.parts[-1].func
                        out.append(Route(call.text.upper(), template(path), tree.path, call.line, "Sinatra", "", test=tree.test, function=made, returns_html=True,
                                         params=[(rules.IN_PATH, name) for name, _ in placeholders(path)]))
        return out

    def _drawn(self, tree: FileTree, body: list[S], prefix: str, module: str, resource: str) -> Iterator[Route]:
        for s in body:
            yield from self._drawn(tree, [*s.body, *s.orelse], prefix, module, resource)
            call = s.value
            if call is None or call.kind != "call":
                continue
            last = call.text.rpartition(".")[2]
            given = {n: p for n, p in zip(call.names, call.parts) if n}
            plain = [p for n, p in zip(call.names, call.parts) if not n and p.kind == "const"]
            inner = call.parts[-1].func.body if call.parts and call.parts[-1].func is not None else []
            if last in ("resources", "resource") and plain:
                for one in plain:
                    yield from self._resource(tree, one.text, given, inner, prefix, module, last == "resource", call.line)
            elif last == "namespace" and plain:
                yield from self._drawn(tree, inner, joined(prefix, literal(given.get("path")) or plain[0].text), f"{module}{plain[0].text}/", "")
            elif last == "scope":
                front = literal(given.get("path")) or (plain[0].text if plain else "")
                name = literal(given.get("module"))
                yield from self._drawn(tree, inner, joined(prefix, front), f"{module}{name}/" if name else module, resource)
            elif last in ("member", "collection", "constraints", "authenticate", "authenticated", "defaults", "concern", "devise_scope"):
                yield from self._drawn(tree, inner, prefix if last != "collection" else re.sub(r"/\{\w+\}$", "", prefix), module, resource)
            elif last in (*METHODS, "match", "root"):
                yield from self._line(tree, call, given, plain, prefix, module, resource, last)

    def _line(self, tree: FileTree, call: E, given: dict[str, E], plain: list[E], prefix: str, module: str, resource: str, last: str) -> Iterator[Route]:
        target = literal(given.get("to")) or literal(given.get("action")) or ""
        path = plain[0].text if plain else ""
        if last == "root":
            path, target = "", target or path
        elif not path or not target:
            pair = next(((n, p.text) for n, p in given.items() if p.kind == "const" and "#" in p.text), None)
            if pair is not None and pair[0] not in ("to", "as"):
                path, target = pair
        if not target and path:
            target = path.strip("/").replace("/", "#", 1) if "/" in path and not resource else f"{resource}#{path.strip('/')}"
        elif target and "#" not in target:
            target = f"{literal(given.get('controller')) or resource}#{target}"
        methods = [m.upper() for m in text_list(given.get("via"))] if last == "match" else ["GET" if last == "root" else last.upper()]
        for method in methods or ["GET"]:
            yield self._made(tree, method, joined(prefix, path), module + target.lstrip("/"), call.line)

    def _resource(self, tree: FileTree, name: str, given: dict[str, E], inner: list[S], prefix: str, module: str, single: bool, line: int) -> Iterator[Route]:
        path = joined(prefix, literal(given.get("path")) or name)
        controller = literal(given.get("controller")) or (name if not single or name.endswith("s") else name + "s")
        only, without = text_list(given.get("only")), text_list(given.get("except"))
        for action, (method, tail) in _RESOURCE.items():
            if (only and action not in only) or action in without or (single and action == "index"):
                continue
            tail = tail.replace("{id}", "").strip("/") if single else tail
            route = self._made(tree, method, joined(path, tail), f"{module}{controller}#{action}", line)
            if route.function is not None or only:
                yield route
        singular = re.sub(r"ies$", "y", name) if name.endswith("ies") else name.removesuffix("s")
        nested = path if single else joined(path, "{id}")
        for s in inner:     # what a resource holds: member lines have {id}, resources in it {name_id}
            own = s.value is not None and s.value.kind == "call" and s.value.text in ("resources", "resource")
            yield from self._drawn(tree, [s], joined(path, f"{{{singular}_id}}") if own and not single else nested, module, controller)

    def _made(self, tree: FileTree, method: str, path: str, target: str, line: int) -> Route:
        controller, _, action = target.partition("#")
        name = "".join(w[:1].upper() + w[1:] for w in controller.rpartition("/")[2].split("_")) + "Controller"
        made = self.project.method(name, action, f"app/controllers/{controller}_controller.rb")
        route = Route(method, template(path), made.file if made else tree.path, made.line if made else line, "Rails", target, test=tree.test, function=made)
        route.params = [(rules.IN_PATH, n) for n, _ in placeholders(path)]
        if made is None:
            route.login = UNKNOWN
        return route.guard(self._before(name, action, f"app/controllers/{controller}_controller.rb"))

    def _before(self, name: str, action: str, near: str) -> list[str]:
        """The `before_action` lines that hold for this action, those of the classes above too."""
        out: dict[str, None] = {}
        chain = []
        for _ in range(6):
            found = self.project.find(name, near)
            if found is None:
                break
            near = found[0].path
            chain.append(found[1])
            if not chain[-1].bases:
                break
            name = chain[-1].bases[0]
        for one in reversed(chain):
            for call in calls(one.body):
                if call.text not in ("before_action", "before_filter", "prepend_before_action", "skip_before_action", "authorize_resource", "load_and_authorize_resource"):
                    continue
                given = {n: p for n, p in zip(call.names, call.parts) if n}
                only, without = text_list(given.get("only")), text_list(given.get("except"))
                if (only and action not in only) or action in without:
                    continue
                for n, p in zip(call.names, call.parts):
                    if n or p.kind != "const":
                        continue
                    if call.text == "skip_before_action":
                        out.pop(p.text, None)
                    else:
                        out[p.text] = None
        return list(out)


__all__ = ["Java", "Net", "Php", "Ruby"]
