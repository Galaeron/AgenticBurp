"""The run's shared notebook: notes, to-dos and the coverage list.

Notes are the agents' own findings and facts, shared by every agent of the run.
To-dos belong to the agent that wrote them. The coverage list says which
endpoint was tested for which vulnerability class and how it ended, so agents do
not repeat each other and an untested surface stays visible.

A result the harness wrote (`by: harness`, from a coded check) outranks a model's
row; a model row is a claim about its own work and proves nothing. All of it is
model-written text: it never changes the scope, the phase, a budget or a lead.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

OUTCOMES = ("planned", "testing", "clean", "lead", "blocked")
TODO_STATES = ("open", "done", "dropped")
MAX_ROWS = 400
_TEXT = 1_500
_SHOWN_NOTES = 12
_SHOWN_COVERAGE = 40


def _text(value: Any, limit: int = _TEXT) -> str:
    return value.strip()[:limit] if isinstance(value, str) else ""


@dataclass
class Notebook:
    notes: list[dict] = field(default_factory=list)
    todos: list[dict] = field(default_factory=list)
    coverage: dict[str, dict] = field(default_factory=dict)

    # -- notes ---------------------------------------------------------------

    def note(self, args: dict, agent: str) -> dict:
        """{"text"} adds a note; {"search"} (or nothing) reads them."""
        text = _text(args.get("text"))
        if text:
            if len(self.notes) >= MAX_ROWS:
                return {"refused": f"refused: the notebook is full ({MAX_ROWS} notes)"}
            row = {"id": len(self.notes) + 1, "agent": agent, "text": text}
            self.notes.append(row)
            return {"note_id": row["id"]}
        wanted = _text(args.get("search"), 200).lower()
        rows = [n for n in self.notes if wanted in n["text"].lower()]
        return {"notes": rows[-50:], "total": len(self.notes)}

    # -- to-dos --------------------------------------------------------------

    def todo(self, args: dict, agent: str) -> dict:
        """{"add": [text, ...]} and/or {"done": [id, ...]}, {"dropped": [id, ...]};
        always answers with the agent's list."""
        for text in args.get("add") or [] if isinstance(args.get("add"), list) else []:
            if _text(text) and len(self.todos) < MAX_ROWS:
                self.todos.append({"id": len(self.todos) + 1, "agent": agent,
                                   "text": _text(text, 300), "state": "open"})
        for state in ("done", "dropped"):
            ids = args.get(state)
            for row in self.todos:
                if isinstance(ids, list) and row["id"] in ids and row["agent"] == agent:
                    row["state"] = state
        return {"todos": [{k: r[k] for k in ("id", "text", "state")}
                          for r in self.todos if r["agent"] == agent]}

    def open_todos(self, agent: str) -> list[dict]:
        return [{"id": r["id"], "text": r["text"]} for r in self.todos
                if r["agent"] == agent and r["state"] == "open"]

    # -- coverage ------------------------------------------------------------

    def cover(self, endpoint: str, vulnerability_class: str, outcome: str, *, by: str,
              detail: str = "") -> dict:
        key = f"{endpoint} | {vulnerability_class}"
        known = self.coverage.get(key)
        settled = known is not None and known["by"] == "harness" \
            and known["outcome"] in ("clean", "lead")
        if settled and by != "harness":
            return {"refused": "refused: a coded check already recorded this row",
                    "row": dict(known or {})}
        if known is None and len(self.coverage) >= MAX_ROWS * 5:
            return {"refused": "refused: the coverage list is full"}
        self.coverage[key] = {"endpoint": endpoint, "class": vulnerability_class,
                              "outcome": outcome, "by": by, "detail": detail[:300]}
        return {"row": dict(self.coverage[key])}

    def record_coverage(self, args: dict, agent: str) -> dict:
        """{"endpoint", "class", "outcome", "detail"?} records a row; without an
        endpoint, the list so far."""
        endpoint = _text(args.get("endpoint"), 300)
        if not endpoint:
            return {"coverage": list(self.coverage.values())[-_SHOWN_COVERAGE * 3:],
                    "total": len(self.coverage)}
        vclass, outcome = _text(args.get("class"), 80).lower(), _text(args.get("outcome"), 20)
        if not vclass or outcome not in OUTCOMES:
            return {"refused": "refused: coverage takes an endpoint, a class and an outcome of "
                               f"{list(OUTCOMES)}"}
        if outcome in ("clean", "blocked") and not _text(args.get("detail")):
            return {"refused": f"refused: {outcome!r} needs a detail: what you sent and what "
                               "came back"}
        return self.cover(endpoint, vclass, outcome, by=agent, detail=_text(args.get("detail")))

    def state(self, agent: str) -> dict:
        """The part of the notebook every turn shows."""
        return {"notes": [f"[{n['id']}] {n['agent']}: {n['text'][:300]}"
                          for n in self.notes[-_SHOWN_NOTES:]],
                "open_todos": self.open_todos(agent),
                "coverage": [f"{r['endpoint']} | {r['class']}: {r['outcome']}"
                             for r in list(self.coverage.values())[-_SHOWN_COVERAGE:]]}

    # -- pause and resume ------------------------------------------------------

    def to_dict(self) -> dict:
        return {"notes": self.notes, "todos": self.todos,
                "coverage": list(self.coverage.values())}

    @classmethod
    def from_dict(cls, raw: Any) -> "Notebook":
        """A saved notebook; anything that is not one gives an empty one."""
        raw = raw if isinstance(raw, dict) else {}

        def rows(key: str, needs: tuple[str, ...]) -> list[dict]:
            found = raw.get(key)
            return [dict(r) for r in found if isinstance(r, dict) and all(k in r for k in needs)] \
                if isinstance(found, list) else []
        cover = rows("coverage", ("endpoint", "class", "outcome", "by", "detail"))
        return cls(notes=rows("notes", ("id", "agent", "text")),
                   todos=rows("todos", ("id", "agent", "text", "state")),
                   coverage={f"{r['endpoint']} | {r['class']}": r for r in cover})
