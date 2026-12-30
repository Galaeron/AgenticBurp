"""What the run already knows, as a graph and as a short list of facts for an agent.

`build` links the engagement state's own records (engagement.EngagementState) when it is
asked: endpoint, parameter, role, object, kind of secret, finding. Nothing is stored; the
engagement store stays the one place. A fact is `observed` (this run saw it) or `remembered`
(client_memory: an earlier run of the same client). A remembered fact is a hint, and so is a
finding nothing proved.

`facts_for` is what an iterative agent reads about its endpoint (`engagement.knowledge.facts`,
off): the endpoint's own facts first, then those of the same object and the secrets found.
Names, the run's role labels and kinds only; no value and no body is in a graph.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from harness import access_matrix, client_memory
from harness.engagement import normalize_path

OBSERVED, REMEMBERED = "observed", "remembered"
_SECRET_CLASS = re.compile(r"secret|credential|api[ _-]?key|private[ _-]?key|token[ _-]?(leak|exposure|disclosure)", re.I)
_LINE_CHARS = 200


@dataclass(frozen=True)
class Edge:
    """`subject` -relation-> `target`; both are (kind, name) nodes."""
    subject: tuple[str, str]
    relation: str
    target: tuple[str, str]
    basis: str = OBSERVED
    note: str = ""

    def line(self) -> str:
        text = f"{self.subject[1]} {self.relation} {self.target[1]}" + (f" ({self.note})" if self.note else "")
        return ("earlier run: " if self.basis == REMEMBERED else "") + " ".join(text.split())[:_LINE_CHARS]


@dataclass
class FactGraph:
    edges: list[Edge] = field(default_factory=list)

    def link(self, subject: tuple[str, str], relation: str, target: tuple[str, str], *,
             basis: str = OBSERVED, note: str = "") -> None:
        edge = Edge(subject, relation, target, basis, note)
        if edge not in self._seen:
            self._seen.add(edge)
            self._by_subject.setdefault(subject, []).append(edge)
            self.edges.append(edge)

    def __post_init__(self) -> None:
        self._seen: set[Edge] = set(self.edges)
        self._by_subject: dict[tuple[str, str], list[Edge]] = {}
        for edge in self.edges:
            self._by_subject.setdefault(edge.subject, []).append(edge)

    def of(self, node: tuple[str, str], relation: str = "") -> list[Edge]:
        return [e for e in self._by_subject.get(node, ()) if not relation or e.relation == relation]

    def nodes(self, kind: str) -> list[str]:
        return list(dict.fromkeys(name for e in self.edges for k, name in (e.subject, e.target) if k == kind))

    def to_dict(self) -> dict[str, Any]:
        return {"facts": [{"subject": list(e.subject), "relation": e.relation, "target": list(e.target),
                           "basis": e.basis, "note": e.note} for e in self.edges]}


TAKES, REACHED, SERVES, HAS_FINDING, REVEALED, WAS_JUDGED, RUNS_ON = (
    "takes the parameter", "is reached by", "serves the object", "has the finding", "revealed",
    "was judged", "runs on")


def endpoint_name(method: str, path: str) -> str:
    return f"{(method or 'GET').upper()} {path or '/'}"


def build(state: Any, remembered: dict[str, Any] | None = None) -> FactGraph:
    """The graph of `state`, with the hints of client_memory.hints beside it."""
    graph = FactGraph()
    _observed(graph, state)
    _secrets(graph, state)
    if remembered:
        _remembered(graph, state, remembered)
    return graph


def _observed(graph: FactGraph, state: Any) -> None:
    for ep in state.endpoints.values():
        node = ("endpoint", endpoint_name(ep.method, ep.path))
        named = access_matrix.object_and_action(ep.method, ep.path)
        if named is not None:
            graph.link(node, SERVES, ("object", named[0]),
                       note="one object, named by an id" if ep.object_scoped else "")
        for role in ep.reachable_roles or []:
            graph.link(node, REACHED, ("role", str(role)))
        for name in ep.captured_parameters():
            graph.link(node, TAKES, ("parameter", name))
        for found in ep.findings or []:
            label = str(found.get("class") or found.get("vulnerability_class") or "")
            if not label:
                continue
            note = "proven" if found.get("confirmed") else "a claim, not proven"
            graph.link(node, HAS_FINDING, ("finding", label), note=note)
            if _SECRET_CLASS.search(label):
                graph.link(node, REVEALED, ("secret", label), note=note)


def _secrets(graph: FactGraph, state: Any) -> None:
    """The credentials the run found, as the kind of secret their endpoint gave away."""
    for identity in state.identities or []:
        origin = identity.get("obtained_from")
        if origin:
            kind = str(identity.get("name") or "").partition(":")[2].partition("@")[0] or "credential"
            path = normalize_path(urlsplit(str(origin)).path or "/")
            source = next((endpoint_name(ep.method, ep.path) for ep in state.endpoints.values() if ep.path == path),
                          endpoint_name("GET", path))
            graph.link(("endpoint", source), REVEALED, ("secret", kind), note="a credential that opens a session")


def _remembered(graph: FactGraph, state: Any, remembered: dict[str, Any]) -> None:
    # A remembered address has only its known words; it speaks of every endpoint of that form.
    forms: dict[str, list[str]] = {}
    for ep in state.endpoints.values():
        forms.setdefault(endpoint_name(ep.method, client_memory.address_form(ep.path)), []).append(
            endpoint_name(ep.method, ep.path))
    for node, facts in [(("endpoint", name), facts) for form, facts in (remembered.get("endpoints") or {}).items()
                        for name in forms.get(form, [form])]:
        for role in facts.get("roles") or []:
            graph.link(node, REACHED, ("role", role), basis=REMEMBERED)
        for judged in facts.get("judged") or []:
            graph.link(node, WAS_JUDGED, ("check", judged["check"]), basis=REMEMBERED,
                       note=f"{judged['verdict']} on {judged['on']}"
                            + (", with another version of the check" if judged.get("stale") else ""))
    for product in remembered.get("technologies") or []:
        graph.link(("target", "the target"), RUNS_ON, ("technology", product), basis=REMEMBERED)


def facts_for(graph: FactGraph, method: str, url: str, *, limit: int) -> list[str]:
    """At most `limit` lines on the endpoint `method url`: its own facts, those of the other
    endpoints of its object, the secrets found anywhere, the technologies."""
    node = ("endpoint", endpoint_name(method, normalize_path(urlsplit(url).path or "/")))
    own = graph.of(node)
    objects = {e.target for e in own if e.relation == SERVES}
    kin = {e.subject for e in graph.edges if e.relation == SERVES and e.target in objects} - {node}
    chosen = own + [e for e in graph.edges if e.subject in kin and e.relation in (REACHED, HAS_FINDING)]
    chosen += [e for e in graph.edges if e.relation in (REVEALED, RUNS_ON)]
    return [e.line() for e in dict.fromkeys(chosen)][:max(0, limit)]
