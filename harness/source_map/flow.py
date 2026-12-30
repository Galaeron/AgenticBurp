"""From an input to a dangerous call: within a function, and through the project's own functions.

Values are followed, not run. A path ends at a known clean-up, at a look at the value that leaves no attack, and at a call this
map does not know (counted in `lost`). `sure` says how a path was read: 3 step by step, 2 by names or patterns, 1 a check stands
in it that was not understood. None of them is a finding."""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from posixpath import commonprefix

from . import rules
from .tree import Class, E, FileTree, Function, Param, S, argument, expressions, literal

FOLLOWED, LIKELY, DOUBTED = 3, 2, 1
_DEPTH = 8
_MOST_TAINTS = 12
_MOST_STEPS = 10
_LAST = re.compile(r"([\w$?!`@]+)\W*$")
_LEAVES = re.compile(r"(?:^|\.)(?:abort|halt|die|exit|sys\.exit|process\.exit|head|raise_404|badRequest|notFound)$")
_SHELL = re.compile(r"(?i)(?:^|\s)(?:(?:/bin/|/usr/bin/)?(?:ba|z|da)?sh|cmd(?:\.exe)?|powershell) (?:-\w*c|/c)\b")
_LOCATION = re.compile(r"(?i)^\s*(?:location|redirect|refresh)\s*:\s*")
_KEEP_PLAIN = re.compile(r"^/?\[\^(?:\\?[\w. -]|\\[wds])+\][+*]?/?[gimu]*$")
_COMMON = frozenset("get set find add create update delete save run call main init index list show all open close send read write load start "
                    "stop handle process execute query test new next log error info debug warn print exec filter map each on emit use "
                    "render end json status then catch push pop".split())


@dataclass(frozen=True, slots=True)
class Step:
    file: str
    line: int
    what: str


@dataclass(frozen=True, slots=True)
class Taint:
    """An input, as it goes on."""
    where: str
    name: str
    steps: tuple[Step, ...] = ()
    clean: frozenset[str] = frozenset()
    sure: int = FOLLOWED
    full: bool = False              # made into a full path: how it begins says where it is
    pending: frozenset[tuple[str, str]] = frozenset()   # (class, position): cleaned if it comes to stand there (rules.CLEAN)
    doubt: frozenset[str] = frozenset()                 # classes whose clean-up is of no use where the value stands

    @property
    def key(self) -> tuple:
        return self.where, self.name, self.clean, self.sure, self.full, self.pending, self.doubt

    def cleaned(self, kinds: frozenset[str], position: str) -> Taint:
        if not position:
            return replace(self, clean=self.clean | kinds)
        return replace(self, pending=self.pending | {(kind, position) for kind in kinds})

    def placed(self, front: str) -> Taint:
        """Behind this text, does the clean-up hold? Settled once, at the first text that says it."""
        if not self.pending or not front.strip("\0"):
            return self
        held = frozenset(kind for kind, position in self.pending if _stands(front, position))
        return replace(self, clean=self.clean | held, pending=frozenset(), doubt=self.doubt | {kind for kind, _ in self.pending} - held)

    def state(self, kind: str) -> tuple[bool, int]:
        """(whether the path to this kind of call is ended, how surely it was read)."""
        if kind in self.clean:
            return True, self.sure
        waiting = {position for k, position in self.pending if k == kind}
        if waiting & {"text", "body", "bare"}:
            return True, self.sure              # it is the whole value: nothing stands around it
        return False, DOUBTED if waiting or kind in self.doubt else self.sure


def _stands(front: str, position: str) -> bool:
    """Whether what follows this text stands where a clean-up of that position holds."""
    if position in ("quotes", "bare"):
        inside = any(len(re.findall(rf"(?<!\\){sign}", front)) % 2 for sign in "'\"")
        return inside == (position == "quotes")
    if position not in ("text", "body"):
        return False
    low = front.lower()
    if max(low.rfind("<script"), low.rfind("<style")) > max(low.rfind("</script"), low.rfind("</style")):
        return False
    opened = front.rfind("<")
    if opened <= front.rfind(">"):
        return True
    return position == "text" and bool(re.search(r"(?i)[\s\"'](?!on|href|src|style|action|formaction|data\b|srcdoc)[\w:-]+\s*=\s*(?:\"[^\"]*|'[^']*)$", front[opened:]))


@dataclass(slots=True)
class V:
    taints: tuple[Taint, ...] = ()
    text: str | None = None         # the whole text, when it is known
    lits: str = ""                  # the texts written in it
    made: str = ""                  # what it is: a module, `Class()`, another name
    kind: str = ""                  # str: built from texts | map | list
    items: dict[str, V] | None = None
    func: Function | None = None
    env: Env | None = None          # where a function written in place was written


NOTHING = V()


class Env:
    """Names and their values; an outer one for a file or the function around."""
    __slots__ = ("own", "outer", "types")

    def __init__(self, outer: Env | None = None) -> None:
        self.own: dict[str, V] = {}
        self.outer = outer
        self.types: dict[str, str] = {}

    def get(self, name: str) -> V | None:
        env: Env | None = self
        while env is not None:
            if name in env.own:
                return env.own[name]
            env = env.outer
        return None

    def type_of(self, name: str) -> str:
        env: Env | None = self
        while env is not None:
            if name in env.types:
                return env.types[name]
            env = env.outer
        return ""

    def copy(self) -> Env:
        made = Env(self.outer)
        made.own, made.types = dict(self.own), self.types
        return made


@dataclass(frozen=True, slots=True)
class Call:
    """A dangerous call."""
    kind: str
    file: str
    line: int
    callee: str
    function: str
    test: bool = False
    fixed: bool = False             # every dangerous argument is written in the source


@dataclass(frozen=True, slots=True)
class Trace:
    kind: str
    where: str
    name: str
    file: str
    line: int
    callee: str
    steps: tuple[Step, ...]
    sure: int
    route: int = -1                 # its place in the map's routes; -1: no route is known to reach it
    clean: bool = False
    test: bool = False

    @property
    def spot(self) -> tuple:
        return self.kind, self.where, self.name, self.file, self.line, self.route


def _slots(pattern: str, count: int) -> list[str] | None:
    """What stands in front of each place that "... %s ... {}" keeps for a value; None when their number is another one."""
    found = [pattern[:m.start()] for m in rules.SLOT.finditer(pattern)]
    return found if count and len(found) == count else None


def merged(*sets: Iterable[Taint]) -> tuple[Taint, ...]:
    found: dict[tuple, Taint] = {}
    for one in sets:
        for taint in one:
            found.setdefault(taint.key, taint)
    return tuple(list(found.values())[:_MOST_TAINTS])


def last_name(callee: str) -> str:
    """`new java.io.File` -> File, `a.b().c` -> c"""
    text = re.sub(r"<[^()]*>$", "", callee)
    found = _LAST.search(text[:-2] if text.endswith("()") else text)
    return found[1] if found else text


def leaves(body: list[S]) -> bool:
    """Whether these statements end the function (or this turn of the loop)."""
    for s in body:
        if s.kind in ("return", "exit"):
            return True
        if s.kind == "expr" and s.value is not None and s.value.kind == "call" and _LEAVES.search(s.value.text):
            return True
        if s.kind == "block" and leaves(s.body) or s.kind == "if" and s.orelse and leaves(s.body) and leaves(s.orelse):
            return True
    return False


class Project:
    """All functions and classes, by name."""

    def __init__(self, files: list[FileTree]) -> None:
        self.files = files
        self.by_path = {f.path: f for f in files}
        self.functions: dict[str, list[Function]] = {}
        self.in_file: dict[tuple[str, str], Function] = {}
        self.classes: dict[str, list[tuple[FileTree, Class]]] = {}
        self.by_stem: dict[str, list[FileTree]] = {}
        for tree in files:
            _name_functions(tree)
            stem = tree.path.rpartition("/")[2].partition(".")[0]
            self.by_stem.setdefault(tree.path.rpartition("/")[0].rpartition("/")[2] if stem in ("index", "__init__") else stem, []).append(tree)
            for made in tree.functions:
                if made.name.startswith("<"):
                    continue
                if not tree.test:
                    self.functions.setdefault(made.name, []).append(made)
                self.in_file.setdefault((tree.path, made.name), made)
            for one in tree.classes:
                self.classes.setdefault(one.name, []).append((tree, one))

    def find(self, name: str, near: str = "") -> tuple[FileTree, Class] | None:
        """The class of that name: of several the one in (or closest to) the file `near`, tests last."""
        found = self.classes.get(name.rpartition(".")[2], [])
        if len(found) < 2:
            return found[0] if found else None
        return min(found, key=lambda one: (one[0].path != near and not one[0].path.endswith("/" + near), one[0].test, -len(commonprefix((one[0].path, near))),
                                           one[0].path.count("/"), one[0].path))

    def method(self, owner: str, name: str, near: str = "") -> Function | None:
        for _ in range(6):
            found = self.find(owner, near)
            if found is None:
                return None
            for made in found[1].functions:
                if made.name == name:
                    return made
            if not found[1].bases:
                return None
            owner, near = found[1].bases[0], found[0].path
        return None

    def imported(self, origin: str) -> Function | None:
        """`app.helpers.run`, `./helpers.run`: the function of the file of that name."""
        module, _, name = origin.replace("/", ".").rpartition(".")
        parts = [p for p in module.split(".") if p]
        if not parts:
            return None
        trees = self.by_stem.get(parts[-1], [])
        if len(trees) > 1:
            trees = [t for t in trees if re.split(r"[/.]", t.path)[:-1][-len(parts):] == parts] or trees
        return self.in_file.get((trees[0].path, name)) if len(trees) == 1 else None

    def unique(self, name: str) -> Function | None:
        found = self.functions.get(name, [])
        return found[0] if len(found) == 1 and name not in _COMMON and name not in rules.PASSES else None


def _name_functions(tree: FileTree) -> None:
    """A function written in place has the name of what it is put into."""
    bodies = [tree.main.body, *(f.body for f in tree.functions), *(c.body for c in tree.classes)]
    for body in bodies:
        for e in expressions(body):
            if e.kind == "assign" and e.names and e.parts and e.parts[0].kind == "func":
                made = e.parts[0].func
                if made is not None and made.name.startswith("<"):
                    made.name = e.names[0].rpartition(".")[2]
            elif e.kind == "dict":
                for name, part in zip(e.names, e.parts):
                    if name and part.kind == "func" and part.func is not None and part.func.name.startswith("<"):
                        part.func.name = name


class Flow:
    def __init__(self, project: Project, raw_names: dict[str, dict[str, int]], tick: Callable[[], None], most_traces: int = 2000) -> None:
        self.project, self.raw_names, self.tick, self.most = project, raw_names, tick, most_traces
        self.found: dict[str, tuple] = {}
        self.calls: dict[tuple, Call] = {}
        self.traces: dict[tuple, Trace] = {}
        self.lost = 0
        self.route = -1
        self.count = 0
        self.globals: dict[str, Env] = {}
        self.memo: dict[tuple, V] = {}
        self.stack: list[tuple[Function, list[V]]] = []
        self.tree = FileTree("", "")
        self.visited: dict[int, dict[int, Function]] = {}           # route -> the functions it runs through
        self.inputs: dict[int, dict[tuple[str, str], None]] = {}     # route -> what it reads
        for language in {t.language for t in project.files}:
            self.found[language] = (
                [(rx, where) for lang, rx, where in rules.SOURCE_OBJECTS if lang == language],
                [(rx, where) for lang, rx, where in rules.SOURCE_CALLS if lang == language],
                [(rx, kinds, position) for lang, rx, kinds, position in rules.CLEAN if lang in ("", language)],
                [d for d in rules.DANGERS if d.language == language])

    # -- files and functions

    def file(self, tree: FileTree) -> Env:
        """The names of a file, after its own statements; its functions see them."""
        if tree.path in self.globals:
            return self.globals[tree.path]
        env = Env()
        self.globals[tree.path] = env
        for name, origin in tree.imports.items():
            env.own[name] = V(made=origin.removeprefix("node:") if tree.language == "js" else origin)
        before, self.tree = self.tree, tree
        self.stack.append((tree.main, []))
        try:
            self.body(tree.main.body, env)
        finally:
            self.stack.pop()
            self.tree = before
        return env

    def run(self, made: Function, given: list[tuple[str, V]], outer: Env | None = None) -> V:
        """The value a function gives back for these arguments."""
        tree = self.project.by_path.get(made.file)
        if tree is None or len(self.stack) >= _DEPTH or any(f is made for f, _ in self.stack):
            return NOTHING
        if self.route >= 0:
            self.visited.setdefault(self.route, {})[id(made)] = made
        key = (id(made), self.route, tuple((name, tuple(t.key for t in v.taints), v.text, v.kind, v.made) for name, v in given if v is not NOTHING))
        if outer is None and key in self.memo:
            return self.memo[key]
        env = Env(outer or self.file(tree))
        self._types(made, env)
        for param in made.params:
            env.own[param.name] = NOTHING
            for pick in param.picks:
                env.own[pick] = NOTHING
        for name, value in given:
            env.own[name] = value
        before, self.tree = self.tree, tree
        out: list[V] = []
        self.stack.append((made, out))
        try:
            self.body(made.body, env)
        finally:
            self.stack.pop()
            self.tree = before
        result = self.union(out)
        if outer is None:
            self.memo[key] = result
        return result

    def _types(self, made: Function, env: Env) -> None:
        for param in made.params:
            if param.type:
                env.types[param.name] = param.type
        holder = self.project.find(made.owner, made.file) if made.owner else None
        if holder is not None:
            for s in holder[1].body:
                if s.value is not None and s.value.kind == "name" and ":" in s.value.text:
                    name, _, kind = s.value.text.partition(":")
                    env.types[name] = env.types[f"this.{name}"] = kind
            for one in holder[1].functions:
                if one.name in ("constructor", made.owner, "__init__", "__construct"):
                    for param in one.params:
                        if param.type:
                            env.types.setdefault(f"this.{param.name}", param.type)
                            env.types.setdefault(f"this._{param.name}", param.type)
                            env.types.setdefault(f"self.{param.name}", param.type)
                            env.types.setdefault(f"_{param.name}", param.type)

    @staticmethod
    def union(values: list[V]) -> V:
        if len(values) == 1:
            return values[0]
        if not values:
            return NOTHING
        kinds = {v.kind for v in values if v.taints}
        return V(merged(*(v.taints for v in values)), lits=" ".join(v.lits for v in values if v.lits)[:400],
                 kind=kinds.pop() if len(kinds) == 1 else "", made=next((v.made for v in values if v.made), ""))

    # -- statements

    def body(self, body: list[S], env: Env) -> None:
        for s in body:
            self.count += 1
            if not self.count % 256:
                self.tick()
            if s.kind == "expr" and s.value is not None:
                if s.value.kind == "name" and ":" in s.value.text:
                    name, _, kind = s.value.text.partition(":")
                    env.types[name] = kind
                else:
                    self.eval(s.value, env)
            elif s.kind == "return":
                value = self.eval(s.value, env) if s.value is not None else NOTHING
                self.stack[-1][1].append(value)
            elif s.kind == "if":
                self._if(s, env)
            elif s.kind == "block":
                inside = env.copy()
                self.body(s.body, inside)
                if not leaves(s.body):
                    self._join(env, [env.copy(), inside])

    def _if(self, s: S, env: Env) -> None:
        if s.value is not None:
            self.eval(s.value, env)
        holds, fails = self.facts(s.value, env)
        first, second = env.copy(), env.copy()
        self._apply(first, holds)
        self._apply(second, fails)
        self.body(s.body, first)
        self.body(s.orelse, second)
        gone = leaves(s.body), bool(s.orelse) and leaves(s.orelse)
        if gone[0] != gone[1]:
            left = second if gone[0] else first
            env.own = left.own
            if gone[0] and not fails or gone[1] and not holds:
                self._doubt(s.value, env)
        else:
            self._join(env, [first, second])

    @staticmethod
    def _join(env: Env, ways: list[Env]) -> None:
        own: dict[str, V] = {}
        for name in dict.fromkeys(n for way in ways for n in way.own):
            values = [way.own[name] for way in ways if name in way.own]
            own[name] = values[0] if all(v is values[0] for v in values) else Flow.union(values)
        env.own = own

    # -- what a condition says

    def facts(self, cond: E | None, env: Env) -> tuple[list[tuple], list[tuple]]:
        """([what holds when it is true], [... when it is false]): (name, the classes it ends)."""
        if cond is None:
            return [], []
        if cond.kind == "cond" and cond.text == "not" and cond.parts:
            holds, fails = self.facts(cond.parts[-1], env)
            return fails, holds
        if cond.kind == "cond" and cond.text == "and":
            return [f for part in cond.parts for f in self.facts(part, env)[0]], []
        if cond.kind == "join" and cond.text == "either":
            return [], [f for part in cond.parts for f in self.facts(part, env)[1]]
        if cond.kind == "cond" and len(cond.parts) == 2:
            return self._compared(cond, env)
        return (self._call_facts(cond, env), []) if cond.kind == "call" else ([], [])

    def _compared(self, cond: E, env: Env) -> tuple[list[tuple], list[tuple]]:
        """What `a in b`, `a == "x"` and `list.indexOf(a) < 0` say."""
        left, right = cond.parts
        fixed = right.kind == "const"
        if cond.text in ("in", "not in", "==", "!=") and left.kind == "attr" and left.text in ("netloc", "hostname", "host", "origin") and (
                left.base is not None and left.base.kind == "call" and (name := self._named(argument(left.base, 0)))):
            fact = [(name, frozenset({rules.REDIRECT, rules.ADDRESS}))]        # its host is looked at
            return (fact, []) if cond.text in ("in", "==") else ([], fact)
        if cond.text in ("in", "not in", "==", "!=") and (name := self._named(left)):
            if cond.text in ("==", "!=") and not (fixed and right.text not in ("null", "None", "", "undefined", "nil")):
                return [], []
            fact = [(name, rules.ALL)]
            return (fact, []) if cond.text in ("in", "==") else ([], fact)
        if cond.text == "=~" and fixed and rules.PLAIN_PATTERN.match(right.text) and (name := self._named(left)):
            return [(name, rules.ALL)], []
        if fixed and left.kind == "call" and last_name(left.text) in ("indexOf", "preg_match", "strpos"):
            fact = self._call_facts(left, env, listed="indexOf" in left.text)
            missing = cond.text == "<" or (cond.text == "==" and right.text in ("0", "-1", "false"))
            return ([], fact) if missing else (fact, [])
        return [], []

    @staticmethod
    def _named(value: E | None) -> str:
        """The name a condition looks at; a part of a named object counts under its own name."""
        while value is not None and value.kind == "call" and last_name(value.text) in rules.PASSES and (value.base is not None or value.parts):
            value = value.base if value.base is not None else value.parts[0]
        if value is None:
            return ""
        if value.kind == "name":
            return value.text
        if value.kind == "index" and value.base is not None and value.base.kind == "name" and (key := literal(value.parts[0])) is not None:
            return f"{value.base.text}[{key}]"
        return ""

    def _call_facts(self, call: E, env: Env, listed: bool = False) -> list[tuple]:
        text = self.canon(call.text, env)
        names = [n for n in (self._named(p) for p in call.parts) if n]
        if listed or rules.LISTED.search(text) or rules.LISTED.search(call.text):
            return [(n, rules.ALL) for n in names[:1]]
        base = self._named(call.base)
        if rules.SHAPED.search(text):
            return [(n, rules.ALL) for n in (names[:1] or [base]) if n]
        if rules.MATCHES.search(text):
            return [(n, rules.ALL) for n in [*names, base] if n] if self._plain_pattern(call, text, env) else []
        if rules.SAFE_ADDRESS.search(text):
            return [(n, frozenset({rules.REDIRECT, rules.ADDRESS})) for n in names[:1]]
        return self._start_facts(call, names[0] if names and (not base or text == "str_starts_with") else base, env) if rules.STARTS.search(text) else []

    def _plain_pattern(self, call: E, text: str, env: Env) -> bool:
        """Whether the whole value must match a pattern of plain signs."""
        full = text.endswith("fullmatch") or self.tree.language == "java"
        for part in [*call.parts, *([call.base] if call.base else [])]:
            pattern = (self.eval(part, env).text or "").strip("/")
            if rules.PLAIN_PATTERN.match(pattern) and (full or pattern.endswith(("$", "\\z", "\\Z"))) and (
                    full or pattern.startswith(("^", "\\A")) or text.endswith("re.match")):
                return True
        return False

    def _start_facts(self, call: E, name: str, env: Env) -> list[tuple]:
        """A look at how a value begins: it holds a full path in its folder, and an address at its host."""
        start = next((v.text for v in (self.eval(p, env) for p in call.parts) if v.text), None)
        value = env.get(name)
        if value is not None and any(t.full for t in value.taints):
            return [(name, frozenset({rules.PATH}))]
        return [(name, frozenset({rules.REDIRECT, rules.ADDRESS}))] if start and rules.FIXED_ORIGIN.match(start) else []

    def _apply(self, env: Env, facts: list[tuple]) -> None:
        for name, kinds in facts:
            value = self._value_of(name, env)
            if value.taints:
                env.own[name] = replace(value, taints=tuple(replace(t, clean=t.clean | kinds) for t in value.taints))

    def _value_of(self, name: str, env: Env) -> V:
        if name.endswith("]") and "[" in name:
            base, _, key = name[:-1].partition("[")
            return self.eval(E("index", parts=[E("const", key)], base=E("name", base)), env)
        return self.eval(E("name", name), env)

    def _doubt(self, cond: E | None, env: Env) -> None:
        """A check with a telling name looked at the value and the function ended: not understood, so said."""
        waiting = [cond] if cond is not None else []
        while waiting:
            here = waiting.pop()
            waiting.extend(here.parts)
            if here.kind == "call" and rules.CHECKS.search(here.text) and not here.text.endswith("isset"):
                for name in (self._named(p) for p in here.parts):
                    value = self._value_of(name, env) if name else NOTHING
                    if value.taints:
                        env.own[name] = replace(value, taints=tuple(replace(t, sure=DOUBTED) for t in value.taints))

    # -- expressions

    def canon(self, text: str, env: Env) -> str:
        """The name with what its first parts stand for: `exec` -> child_process.exec, `st.run` -> Statement().run."""
        if text.startswith("new "):
            return text
        parts = text.split(".")
        for size in (2, 1):
            if len(parts) < size:
                continue
            front = ".".join(parts[:size])
            value = env.get(front)
            made = value.made if value is not None and not value.taints else ""
            if not made and (kind := env.type_of(front)):
                made = re.sub(r"<.*|\?$|\[\]", "", kind.removeprefix("Optional[")).rpartition(".")[2] + "()"
            if made and made != front:
                return ".".join([made, *parts[size:]])
        return text

    def step(self, line: int, what: str) -> Step:
        return Step(self.tree.path, line, what)

    def input(self, where: str, name: str, line: int) -> V:
        name = name if re.fullmatch(r"[\w.\[\]$ -]{0,80}", name) else ""
        if name and self.route >= 0:
            self.inputs.setdefault(self.route, {})[where, name] = None
        return V((Taint(where, name, (self.step(line, "the input"),), sure=FOLLOWED if self.tree.language == "python" else LIKELY),))

    def eval(self, e: E, env: Env) -> V:
        self.count += 1
        if not self.count % 256:
            self.tick()
        kind = e.kind
        if kind == "const":
            return V(text=e.text, lits=e.text[:400])
        if kind == "name":
            return self._name(e.text, e.line, env)
        if kind == "call":
            return self._call(e, env)
        if kind == "index":
            return self._index(e, env)
        if kind == "join":
            return self._join_values(e, env)
        if kind == "attr" and e.base is not None:
            return self._attribute(self.eval(e.base, env), e.text, e, env)
        if kind == "assign":
            return self._assign(e, env)
        if kind == "dict":
            values = [self.eval(p, env) for p in e.parts]
            return V(merged(*(v.taints for v in values)), lits=" ".join(v.lits for v in values if v.lits)[:400],
                     kind="map" if e.text == "map" else "list", items={n: v for n, v in zip(e.names, values) if n})
        if kind == "func":
            return V(func=e.func, env=env)
        values = [self.eval(p, env) for p in e.parts]
        return values[-1] if kind == "cond" and e.text == "and" and values else NOTHING

    def _source(self, name: str, line: int) -> V | None:
        """The value of a dotted name that is an input, or a part of one."""
        for shape, where in self.found[self.tree.language][0]:
            if (m := shape.match(name)) is not None:
                rest = [p for p in name[m.end():].split(".") if p]
                if rest and rest[0] in rules.NOT_INPUT:
                    return NOTHING
                return self.input(where, rest[0] if rest and rest[0] not in rules.PICKS else "", line)
        return None

    def _pick(self, value: V, key: str) -> V:
        if value.items is not None:
            return value.items.get(key, NOTHING)
        if not value.taints:
            return V(made=f"{value.made}.{key}") if value.made else NOTHING
        if key in rules.NOT_INPUT:
            return NOTHING
        if self.route >= 0 and re.fullmatch(r"[\w$-]{1,80}", key):
            for t in value.taints:
                if not t.name:
                    self.inputs.setdefault(self.route, {})[t.where, key] = None
        return V(merged(replace(t, name=key) if not t.name and re.fullmatch(r"[\w$-]{1,80}", key) else t for t in value.taints))

    def _name(self, text: str, line: int, env: Env) -> V:
        parts = text.split(".")
        for size in range(len(parts), 0, -1):
            value = env.get(".".join(parts[:size]))
            if value is None:
                continue
            if value.made and not value.taints:
                break
            for key in parts[size:]:
                value = self._pick(value, key)
            return value
        full = self.canon(text, env)
        return self._source(full, line) or (self._source(text, line) if full != text and not full.endswith("()") else None) or V(made=full)

    def _attribute(self, base: V, key: str, e: E, env: Env) -> V:
        if (found := self._danger(e, f"().{key}", f"().{key}", [], base, env)) is not None:
            return found
        if self.tree.language == "ruby" and key in rules.PASSES:
            return base
        if self.tree.language == "ruby":
            for shape, kinds, position in self.found["ruby"][2]:
                if shape.search(f".{key}"):
                    return self._cleaned(kinds, [], base, position)
        return self._pick(base, key)

    def _index(self, e: E, env: Env) -> V:
        key = self.eval(e.parts[0], env)
        name = self._named(e)
        if name and (kept := env.get(name)) is not None:
            return kept
        base = self.eval(e.base, env) if e.base is not None else NOTHING
        if e.base is not None and e.base.kind == "name" and key.text is not None and e.base.text == "$_SERVER":
            if key.text.startswith("HTTP_") or key.text in ("QUERY_STRING", "REQUEST_URI", "PHP_SELF", "PATH_INFO"):
                return self.input(rules.HEADER if key.text.startswith("HTTP_") else rules.QUERY, key.text, e.line)
        if e.base is not None and e.base.kind == "call" and e.base.text == "require":
            return V(made=f"{base.made}.{key.text}")
        if key.text is None:
            return replace(base, items=None, text=None) if base.taints else NOTHING
        return self._pick(base, key.text) if not (key.text.isdigit() and base.taints) else base

    def _join_values(self, e: E, env: Env) -> V:
        values = [self.eval(p, env) for p in e.parts]
        if e.text == "either":
            return self.union([v for p, v in zip(e.parts, values) if p.kind != "cond" or p.text == "and"])
        fronts = _slots(values[0].text, len(values) - 1) if values and values[0].text else None
        front, head = "", None          # what stands in front, and what stood in front of the first input
        known = True
        out: list[Taint] = []
        for place, value in enumerate(values):
            if value.taints:
                before = fronts[place - 1] if fronts else front
                head = before if head is None else head
                out.extend(self._behind(t.placed(before), head, known) for t in value.taints)
            if value.text is not None:
                front += value.text
            elif not value.taints:
                front += value.lits or "\0"
                known = known and bool(value.lits)
            else:
                front += value.lits
        text = "".join(v.text for v in values if v.text is not None) if all(v.text is not None for v in values) else None
        return V(merged(out), text=text, lits=(" ".join(v.lits for v in values if v.lits))[:400], kind="str" if e.text == "str" else "")

    @staticmethod
    def _behind(taint: Taint, front: str, known: bool) -> Taint:
        """An input behind a fixed beginning cannot choose the host, nor leave the site."""
        front = _LOCATION.sub("", front)
        if not front:
            return taint
        if rules.FIXED_ORIGIN.match(front) or (front.startswith("\0") and len(front) > 1) or not known:
            return replace(taint, clean=taint.clean | {rules.ADDRESS, rules.REDIRECT})
        if rules.FIXED_LOCAL.match(front):
            return replace(taint, clean=taint.clean | {rules.REDIRECT})
        return taint

    def _assign(self, e: E, env: Env) -> V:
        value = self.eval(e.parts[0], env)
        for name in e.names:
            if name.endswith((".CommandText", ".Arguments")):
                self._danger(e, f"={name}", f"={name}", [value], NOTHING, env)
            if value.taints:
                shown = tuple(replace(t, steps=(*t.steps, self.step(e.line, f"goes into {name[:60]}"))) if len(t.steps) < _MOST_STEPS else t for t in value.taints)
                value = replace(value, taints=shown)
            old = env.get(name) if e.text == "+=" else None
            if old is not None and old.lits:
                value = replace(value, taints=tuple(t.placed(old.lits) for t in value.taints))
            env.own[name] = value if old is None else V(merged(old.taints, value.taints), lits=f"{old.lits} {value.lits}"[:400],
                                                       kind=old.kind or value.kind, made=old.made)
        return value

    # -- calls

    def _call(self, e: E, env: Env) -> V:
        if e.text == "<sequence>":
            out = NOTHING
            for part in e.parts:
                out = self.eval(part, env)
            return out
        raw, text = e.text, self.canon(e.text, env)
        last = last_name(text)
        base = self.eval(e.base, env) if e.base is not None else NOTHING
        args = [self.eval(p, env) for p in e.parts]
        if text == "require" and args and args[0].text and self.tree.language == "js":
            return V(made=args[0].text.removeprefix("node:"))
        if (given := self._input_call(e, text, last, base, args)) is not None:
            return given
        strong = self._resolve(e, raw, text, env)
        if strong is None:
            if (clean := self._clean_up(e, text, last, args, base)) is not None:
                return clean
            if (found := self._danger(e, raw, text, args, base, env)) is not None:
                return found
        self._render(e, raw, args)
        if strong is not None:
            return self._follow(e, strong, args, base, FOLLOWED if self.tree.language == "python" else LIKELY)
        if last in rules.PASSES:
            return self._passed(e, text, last, args, base, env)
        if (weak := self.project.unique(last)) is not None and (base.taints or any(a.taints or a.func for a in args)):
            return self._follow(e, weak, args, base, LIKELY)
        out = self._closures(args, base, env)
        if base.taints or any(a.taints for a in args):
            self.lost += 1
        return V(merged(out.taints), made=f"{text.removeprefix('new ')}()")

    def _closures(self, args: list[V], base: V, env: Env) -> V:
        """Functions handed to a call are run: with what the call was made on, where that was an input."""
        out = []
        for a in args:
            if a.func is not None:
                given = [(p.name, V(base.taints)) for p in a.func.params[:1] if base.taints and p.name]
                out.append(self.run(a.func, given, a.env or env))
        return self.union(out)

    def _input_call(self, e: E, text: str, last: str, base: V, args: list[V]) -> V | None:
        name = args[0].text if args and args[0].text is not None and not e.names[0] else ""
        for shape, where in self.found[self.tree.language][1]:
            if shape.search(text) or shape.search(e.text):
                return self.input(where, name or "", e.line) if name or not args or args[0].text is not None else None
        if not base.taints:
            return None
        if last in rules.PICKS and base.kind == "" and any(not t.name for t in base.taints):
            kinds = {n: a for n, a in zip(e.names, args) if n}
            made = kinds.get("type")
            if made is not None and rules.CLEAN[0][1].search(made.made or ""):
                return self._cleaned(rules.ALL, [base], NOTHING)
            return self._pick(base, name) if name else base
        if self.tree.language == "java" and not args and re.fullmatch(r"(?:get|is)[A-Z]\w*", last) and base.kind == "" and last not in rules.PASSES:
            return self._pick(base, last[3:4].lower() + last[4:])
        return None

    def _clean_up(self, e: E, text: str, last: str, args: list[V], base: V) -> V | None:
        for shape, kinds, position in self.found[self.tree.language][2]:
            if not shape.search(text):
                continue
            if last in rules.FILLS_IN or text in rules.FILLS_IN:
                if args and args[0].taints and args[0].kind != "list":
                    return None         # the text it fills in holds the input already
            if last in ("quote", "urlquote") and any(n == "safe" and a.text == "" for n, a in zip(e.names, args)):
                kinds = kinds | {rules.PATH, rules.REDIRECT}
            return self._cleaned(kinds, args, base, position)
        return None

    @staticmethod
    def _cleaned(kinds: frozenset[str], args: list[V], base: V, position: str = "") -> V:
        values = [a for a in args if a.taints] or [base]
        return V(merged(*((t.cleaned(kinds, position) for t in v.taints) for v in values)),
                 lits=" ".join(a.lits for a in args if a.lits)[:400], kind="" if kinds == rules.ALL else "str")

    def _passed(self, e: E, text: str, last: str, args: list[V], base: V, env: Env) -> V:
        if last in ("sub", "gsub", "replace", "replaceAll", "Replace", "preg_replace") and args and args[0].text and _KEEP_PLAIN.match(args[0].text):
            if len(args) > 1 and args[1].text is not None and not rules.SQL_WORDS.search(args[1].text) and len(args[1].text) < 3:
                return self._cleaned(rules.ALL, args[2:], base)
        inner = self._closures(args, base, env)
        if last in rules.LOOKUPS and self._is_map(e, base) and args:
            return V(merged(*(a.taints for a in args[1:]), inner.taints))      # the key chooses a value and does not go on
        if last in ("sprintf", "format", "Format", "formatted") and args:
            args = self._filled_in(args)
        taints = merged(base.taints, *(a.taints for a in args), inner.taints)
        if last in rules.FILLS and e.base is not None and e.base.kind == "name" and taints:
            self._fill(e.base.text, args, base, env)
        if last in rules.RESOLVES:
            taints = tuple(replace(t, full=True) for t in taints)
        if last in ("join", "Join", "joinpath", "Combine", "resolve", "urljoin") and len(args) > 1 and not args[0].taints:
            taints = tuple(replace(t, clean=t.clean | {rules.ADDRESS, rules.REDIRECT}) for t in taints)
        whole = args[0].text if len(args) == 1 and base is NOTHING and last not in ("format",) else None
        return V(taints, text=whole, lits=" ".join(v.lits for v in (base, *args) if v.lits)[:400], kind=self._kind_of(last, args, base),
                 made=f"{text.removeprefix('new ')}()")

    @staticmethod
    def _is_map(e: E, base: V) -> bool:
        return not base.taints and e.base is not None and e.base.text not in rules.PATH_MAKERS

    @staticmethod
    def _filled_in(args: list[V]) -> list[V]:
        """The values of `sprintf(pattern, a, b)`, each behind the text in front of its place."""
        fronts = _slots(args[0].text or "", len(args) - 1)
        return args if fronts is None else [args[0], *(replace(a, taints=tuple(t.placed(front) for t in a.taints)) for a, front in zip(args[1:], fronts))]

    @staticmethod
    def _kind_of(last: str, args: list[V], base: V) -> str:
        """What a text or container call gives back: JSON counts as a map, for it is no text of a page or a query."""
        if last in ("dumps", "json_encode", "stringify", "toJSON", "to_json"):
            return "map"
        if base.kind == "str" or any(a.kind == "str" for a in args):
            return "str"
        return "list" if base.kind == "list" and last not in ("join", "Join", "implode") else ""

    @staticmethod
    def _fill(name: str, args: list[V], base: V, env: Env) -> None:
        """`words.append(x)`: the list, or the text that is being built, holds x from here on."""
        lits = " ".join(v.lits for v in (base, *args) if v.lits)[:400]
        env.own[name] = V(merged(base.taints, *(tuple(t.placed(base.lits) for t in a.taints) for a in args)), lits=lits, made=base.made,
                          kind="str" if "Buil" in base.made or "Buffer" in base.made else "list")

    # -- the project's own functions

    def _resolve(self, e: E, raw: str, text: str, env: Env) -> Function | None:
        """The function of the project that is called, when a name, an import or a type says which."""
        value = env.get(raw)
        if value is not None and value.func is not None:
            return value.func
        front, _, last = raw.rpartition(".")
        if front in ("self", "this", "$this", "cls", "super", "super()", "self.__class__"):
            made = self.project.method(self.stack[-1][0].owner, last, self.tree.path) if self.stack else None
            if made is not None:
                return made
        if not front and (made := self.project.in_file.get((self.tree.path, last))) is not None and made.name == raw:
            return made
        if text != raw or front:
            holder, _, name = text.rpartition(".")
            if holder.endswith("()") or holder in self.project.classes:
                made = self.project.method(holder.removesuffix("()").rpartition(".")[2], name, self.tree.path)
                if made is not None:
                    return made
            if text != raw and "()" not in text:
                return self.project.imported(text)
        return None

    def _follow(self, e: E, made: Function, args: list[V], base: V, sure: int) -> V:
        params = [p for p in made.params if p.name not in ("self", "cls", "this")]
        given: list[tuple[str, V]] = []
        plain = 0
        for name, value in zip(e.names, args):
            target: Param | None = None
            if name:
                target = next((p for p in params if p.name.lstrip("$*") == name), None)
            elif plain < len(params):
                target, plain = params[plain], plain + 1
            if target is None:
                continue
            if value.taints:
                step = self.step(e.line, f"given to {made.name}")
                value = replace(value, taints=tuple(replace(t, steps=(*t.steps, step) if len(t.steps) < _MOST_STEPS else t.steps, sure=min(t.sure, sure))
                                                    for t in value.taints))
            if target.picks:
                given.extend((pick, self._pick(value, pick)) for pick in target.picks)
            else:
                given.append((target.name, value))
        return self.run(made, given)

    # -- dangerous calls

    def _danger(self, e: E, raw: str, text: str, args: list[V], base: V, env: Env) -> V | None:
        """None when no rule names this call; else what it gives back."""
        named = False
        for rule in self.found[self.tree.language][3]:
            if not (rule.callee.search(text) or (raw != text and "()" not in text and rule.callee.search(raw))):
                continue
            values = self._places(e, rule, args, base)
            if not values or not any(self._needs(rule, v, e, args) for v in values):
                continue
            named = True
            values = [v for v in values if self._needs(rule, v, e, args)]
            self.note(rule.kind, e.line, raw, all(v.text is not None and not v.taints for v in values), [t for v in values for t in v.taints])
        if not named:
            return None
        last = last_name(text)
        return self._passed(e, text, last, args, base, env) if last in rules.PASSES else V(self._closures(args, NOTHING, env).taints, made=f"{text.removeprefix('new ')}()")

    @staticmethod
    def _places(e: E, rule: rules.Danger, args: list[V], base: V) -> list[V]:
        if "all" in rule.at:
            return args
        out = []
        plain = [a for n, a in zip(e.names, args) if not n] if e.kind == "call" else args
        for at in rule.at:
            if at == "base":
                out.append(base)
            elif isinstance(at, int) and at < len(plain):
                value = plain[at]
                if value.kind == "map" and value.items is not None and rule.needs != "shell":
                    out.extend(v for n, v in value.items.items() if n in rule.at)
                else:
                    out.append(value)
            elif isinstance(at, str) and e.kind == "call":
                out.extend(a for n, a in zip(e.names, args) if n == at)
        return out

    def _needs(self, rule: rules.Danger, value: V, e: E, args: list[V]) -> bool:
        """Whether this call, with this value, is the dangerous one the rule means (rules.Danger.needs)."""
        whole = value.kind not in ("map", "list")
        match rule.needs:
            case "":
                return True
            case "path":
                return bool(value.taints) or value.text is None
            case "sql":
                return whole and bool(rules.SQL_WORDS.search(value.lits))
            case "strung" | "built" | "direct":
                return whole
            case "html":
                return whole and "json" not in " ".join(a.lits for a in args if a is not value)
            case "shell":
                return self._in_a_shell(value, e, args)
            case "address":
                return whole and (not value.lits or value.lits.lower().startswith("http"))
            case "location":
                return bool(_LOCATION.match(value.lits))
        return self._needs_by_argument(rule.needs, value, e, args)

    @staticmethod
    def _needs_by_argument(needs: str, value: V, e: E, args: list[V]) -> bool:
        """The conditions that another argument decides."""
        if needs == "curl":
            return any("CURLOPT_URL" in (p.text or "") for p in e.parts[1:2])
        if needs == "unserialize":
            return not any(a.items is not None and "allowed_classes" in a.items for a in args[1:])
        if needs == "html type":
            return any("html" in a.lits for a in args[1:])
        if needs == "unsafe loader":
            loader = next((p for n, p in zip(e.names[1:], e.parts[1:]) if n in ("Loader", "")), None)
            return loader is None or "Safe" not in loader.text
        # code: `x.constantize` runs its object, `eval(x)` and `a.send(x)` their argument
        return not args or (value is args[0]) != (last_name(e.text) in ("constantize", "safe_constantize"))

    def _in_a_shell(self, value: V, e: E, args: list[V]) -> bool:
        """A list of arguments is no shell command, unless a shell is told to run one of them."""
        if any(n == "shell" and a.text in ("True", "true", "1") for n, a in zip(e.names, args)):
            return True
        if any(a.items is not None and "shell" in a.items and a.items["shell"].text not in ("false", "False") for a in args):
            return True
        if _SHELL.search(" ".join(a.lits for a in args)):
            return True
        return value.kind == "" and bool(value.taints) and self.tree.language != "python"

    def note(self, kind: str, line: int, callee: str, fixed: bool, taints: list[Taint]) -> None:
        tree = self.tree
        function = self.stack[-1][0].name if self.stack else ""
        key = kind, tree.path, line
        callee = re.sub(r"[^\w.()$` ?!=:-]", "", callee)[:80]
        old = self.calls.get(key)
        if old is None or old.fixed and not fixed:
            self.calls[key] = Call(kind, tree.path, line, callee, function, tree.test, fixed)
        for taint in taints:
            if len(self.traces) >= self.most:
                return
            if kind == rules.ADDRESS and taint.where == rules.FILE:
                continue            # an uploaded file is no address
            ended, sure = taint.state(kind)
            found = Trace(kind, taint.where, taint.name, tree.path, line, callee, (*taint.steps, self.step(line, f"reaches {callee}")), sure,
                          self.route, ended, tree.test)
            known = self.traces.get(found.spot)
            # Of two ways to one call the open one counts, then the one read best.
            if known is None or (known.clean, -known.sure) > (found.clean, -found.sure):
                self.traces[found.spot] = found

    def _render(self, e: E, raw: str, args: list[V]) -> None:
        """A template that puts one of the given values into the page unescaped."""
        if not self.raw_names or not rules.RENDERS.search(raw):
            return
        page = next((a.text for a in args if a.text), None)
        if not page:
            return
        page = page.replace(".", "/") if self.tree.language == "php" else page
        wanted = re.sub(r"\.\w+$", "", page).strip("/")
        for path, names in self.raw_names.items():
            stem = re.sub(r"(?:\.blade)?\.\w+$", "", path)
            if stem != wanted and not stem.endswith("/" + wanted):
                continue
            given = {n: a for n, a in zip(e.names, args) if n}
            for a in args:
                given.update(a.items or {})
            for name, line in names.items():
                value = given.get(name.partition(".")[0], NOTHING)
                if value.taints:
                    self.note(rules.HTML, e.line, f"{raw} with {name} unescaped in line {line} of the template", False, list(value.taints))


__all__ = ["Call", "DOUBTED", "Env", "FOLLOWED", "Flow", "LIKELY", "NOTHING", "Project", "Step", "Taint", "Trace", "V", "last_name"]
