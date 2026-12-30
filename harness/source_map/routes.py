"""What a route is, and what the readers of the frameworks share."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import rules
from .flow import FOLLOWED, NOTHING, Project, Step, Taint, V
from .tree import E, FileTree, Function, literal

METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
_AUTH = re.compile(r"(?i)auth(?!or(?!i[sz]))|login|logged|jwt|passport|protect|guard|permission|\brole|roles?\b|admin|acl\b|secured|ensure|requires?_?(?!http|get|post|safe|params?|body|json)"
                   r"|verify_?token|check_?token|check_?session|is_?user|current_?user")
_NOT_AUTH = re.compile(r"(?i)csrf|ratelimit|rate_limit|validat|schema|content_?type|optional|anonymous|redirect_authenticated|authorize_url|exempt")
_ROLE = re.compile(r"(?i)admin|role|permission|superuser|staff|policy|scope|is_?owner|can_|has_?access")
_PLACE = re.compile(r"<(?:(?P<type>\w+)(?:\([^)]*\))?:)?(?P<flask>\w+)>|\{(?P<brace>\*{0,2}\w+)(?P<rest>[^{}]*)\}|[:*](?P<colon>[A-Za-z_]\w*)(?:\([^)]*\))?[?*+]?"
                    r"|\(\?P<(?P<re>\w+)>(?P<shape>(?:[^()]|\([^()]*\))*)\)|\((?P<bare>[^?()][^()]*)\)")
_NUMERIC = re.compile(r"^(?:int|integer|long|float|decimal|number|uuid|guid|bool|datetime|min|max|range|\\d\S*|\[0-9\]\S*|\[\\d\S*)$", re.IGNORECASE)
NO_LOGIN, LOGIN, UNKNOWN = "none seen", "yes", "not known"


@dataclass
class Route:
    method: str
    path: str                               # `/users/{id}`
    file: str
    line: int
    framework: str
    handler: str = ""
    login: str = NO_LOGIN
    role: str = ""
    guards: list[str] = field(default_factory=list)
    params: list[tuple[str, str]] = field(default_factory=list)      # (where, name)
    test: bool = False
    function: Function | None = None
    given: list[tuple[str, V]] = field(default_factory=list)
    returns_html: bool = False              # what the function gives back is sent as a page

    @property
    def key(self) -> tuple[str, str]:
        return self.method, self.path

    def guard(self, names: list[str]) -> Route:
        """Names that stand in front of the route; those that read like a login or a role say so."""
        for name in names:
            name = re.sub(r"[^\w.:|,' ()-]", "", name)[:80]
            if not name or name in self.guards or not is_guard(name):
                continue
            self.guards.append(name)
            self.login = LOGIN
            if _ROLE.search(name) and not self.role:
                self.role = name
        return self


def is_guard(name: str) -> bool:
    return bool(_AUTH.search(name)) and not _NOT_AUTH.search(name)


def placeholders(path: str) -> list[tuple[str, bool]]:
    """(name, whether only a number fits) of each open part."""
    out: list[tuple[str, bool]] = []
    for m in _PLACE.finditer(path):
        name = (m["flask"] or m["brace"] or m["colon"] or m["re"] or "").lstrip("*")
        kind = m["type"] or (m["rest"] or "").strip(": ?") or (m["shape"] or "")
        out.append((name or f"part{len(out) + 1}", bool(_NUMERIC.match(kind.partition(":")[0].partition("(")[0].partition("?")[0] or "-"))))
    return out


def template(path: str) -> str:
    """The path with `{name}` for each open part, whatever the framework writes."""
    count = [0]

    def one(m: re.Match[str]) -> str:
        count[0] += 1
        name = (m["flask"] or m["brace"] or m["colon"] or m["re"] or "").lstrip("*")
        return "{" + (name or f"part{count[0]}") + "}"
    out = _PLACE.sub(one, path.split("?")[0] if "(?" not in path and not path.endswith("?") else path)
    out = re.sub(r"\\(.)", r"\1", out).replace("^", "").replace("$", "").rstrip("?")
    out = re.sub(r"/{2,}", "/", "/" + out.strip())
    return re.sub(r"[^\w/{}.~@:+,=-]", "", out)[:300] if not re.search(r"[*\[\]()|]", out) else re.sub(r"[^\w/{}.~@:+,=*-]", "", out)[:300]


def joined(*parts: str) -> str:
    kept = [p.strip("/") for p in parts if p and p.strip("/")]
    slash = "/" if parts and parts[-1].endswith("/") and kept else ""
    return "/" + "/".join(kept) + slash


def entry(where: str, name: str, file: str, line: int, language: str, *, number: bool = False) -> V:
    return V((Taint(where, name, (Step(file, line, "the input"),), rules.ALL if number else frozenset(), FOLLOWED if language == "python" else FOLLOWED - 1),))


def function_of(value: E | None, tree: FileTree, project: Project, names: dict[str, str]) -> Function | None:
    """The function a route names: written there, by name, or through what the file imports; a wrapper's last argument."""
    for _ in range(4):
        if value is None:
            return None
        if value.kind == "func":
            return value.func
        if value.kind == "name":
            text = value.text
            if (found := project.in_file.get((tree.path, text))) is not None:
                return found
            front, _, last = text.rpartition(".")
            if front and (found := project.method(front.rpartition(".")[2], last, tree.path)) is not None:
                return found
            first, _, rest = text.partition(".")
            origin = names.get(first) or tree.imports.get(first)
            if origin and (found := project.imported(f"{origin}.{rest}" if rest else origin)) is not None:
                return found
            return project.unique(last) or _by_holder(front, last, project)
        if value.kind == "call" and value.parts:
            value = value.parts[-1]
            continue
        return None
    return None


def _by_holder(front: str, last: str, project: Project) -> Function | None:
    """`userController.show`: of several functions `show` the one in a file or class of that name."""
    wanted = re.sub(r"[^a-z]", "", front.rpartition(".")[2].lower())
    found = [f for f in project.functions.get(last, []) if wanted and wanted in re.sub(r"[^a-z]", "", (f.file.rpartition("/")[2] + f.owner).lower())]
    return found[0] if len(found) == 1 else None


def text_list(value: E | None) -> list[str]:
    if value is None:
        return []
    if value.kind == "const":
        return [value.text]
    return [p.text for p in value.parts if p.kind == "const"] if value.kind in ("dict", "join") else []


def note(notes: list[E], *names: str) -> E | None:
    return next((n for n in notes if n.text.rpartition(".")[2] in names), None)


def first_text(call: E | None, *names: str) -> str:
    """The first text among the arguments of an annotation, or of one of its keywords."""
    if call is None:
        return ""
    for name, part in zip(call.names, call.parts):
        if (not name or name in names) and (texts := text_list(part)):
            return texts[0]
    return ""


__all__ = ["LOGIN", "METHODS", "NOTHING", "NO_LOGIN", "Route", "UNKNOWN", "entry", "first_text", "function_of", "is_guard", "joined", "literal", "note",
           "placeholders", "template", "text_list"]
