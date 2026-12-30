"""What reading a file found: findings, routes, secrets, parts and what could not be read.

Every text of a report goes through `Report.shown`: one line, no control character, and none of the secret values the readers
met. A secret is kept as its kind, its place and a masked form (confidential_info_detector, the project's own).
"""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field, replace
from typing import Any

SHOWN = "shown by the file"         # the file alone proves it
LEAD = "lead"                       # needs the server, a device or a person
LOOKS_LIKE = "looks like an example"
MOST = 2_000                        # rows kept of each kind
_LONG = 300
_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


@dataclass(frozen=True)
class Note:
    """One finding. `kind` is a class of the project (categories.CANONICAL_CATEGORIES)."""
    kind: str
    cwe: str
    severity: str
    state: str
    title: str
    file: str
    place: str = ""
    evidence: str = ""
    advice: str = ""


@dataclass(frozen=True)
class Route:
    """An address the file names, for the crawl. `address` is a path, or a URL without login and values."""
    address: str
    method: str
    file: str
    place: str
    standing: str = ""      # in scope | out of scope | no host


@dataclass(frozen=True)
class Secret:
    kind: str
    masked: str
    file: str
    place: str
    severity: str
    state: str
    note: str = ""


@dataclass(frozen=True)
class Part:
    """A library or program the file holds, by the version it states itself."""
    name: str
    version: str
    ecosystem: str          # "" where the advisories have none for it
    file: str
    known: str = ""


def masked(value: str) -> str:
    """The project's mask for a long value. Of a short one nothing is shown but its length."""
    from harness.confidential_info_detector import _redact
    value = value.strip()
    return _redact(value) if len(value) >= 20 else f"({len(value)} chars)"


@dataclass
class Report:
    name: str
    size: int = 0
    kind: str = ""
    notes: list[Note] = field(default_factory=list)
    routes: list[Route] = field(default_factory=list)
    secrets: list[Secret] = field(default_factory=list)
    parts: list[Part] = field(default_factory=list)
    facts: list[str] = field(default_factory=list)
    incomplete: list[str] = field(default_factory=list)
    programs: int = 0                                   # programs whose protections were read
    lacks: dict[str, list[str]] = field(default_factory=dict)       # protection -> the programs without it
    alike: dict[tuple[str, str], tuple[Note, list[str]]] = field(default_factory=dict)      # one finding of several files of a program
    more: Counter = field(default_factory=Counter)      # rows past MOST, by kind
    _examples: int = field(default=0, repr=False)
    _hidden: set[str] = field(default_factory=set, repr=False)
    _seen: set[tuple] = field(default_factory=set, repr=False)

    def hide(self, value: str) -> None:
        if len(value) >= 6 and len(self._hidden) < 2 * MOST:
            self._hidden.add(value)

    def shown(self, text: str, limit: int = _LONG) -> str:
        """`text` as one printable line without a secret value."""
        text = text[:limit * 8]
        for value in self._hidden:
            if value in text:
                text = text.replace(value, masked(value))
        text = "".join(c if c.isprintable() else "?" for c in text[:limit + 1])
        return text if len(text) <= limit else text[:limit] + "..."

    def _add(self, name: str, row: Any, key: tuple) -> None:
        rows: list = getattr(self, name)
        key = (name, *key)
        if key in self._seen:
            return
        if len(rows) >= MOST:
            self.more[name] += 1
            return
        self._seen.add(key)
        rows.append(row)

    def note(self, note: Note, *, once: bool = False) -> None:
        """`once`: one row for all files that say the same."""
        self._add("notes", note, (note.kind, note.title, note.evidence) + (() if once else (note.file, note.place)))

    def route(self, route: Route) -> None:
        self._add("routes", route, (route.method, route.address))

    def secret(self, secret: Secret, value: str) -> None:
        self.hide(value)
        self._examples += secret.state == LOOKS_LIKE
        if secret.state == LOOKS_LIKE and self._examples > MOST // 10:      # they must not take the room of real ones
            self.more["secrets"] += 1
            return
        self._add("secrets", secret, (secret.kind, value, secret.file))

    def note_together(self, program: str, note: Note) -> None:
        """A finding that several files of one program may have: one row for all of them (`together`)."""
        self.alike.setdefault((program, note.title), (note, []))[1].append(note.file)

    def together(self) -> None:
        for (program, _), (note, files) in self.alike.items():
            if len(files) > 1:
                note = replace(note, file=program, evidence=f"{len(files)} files: {', '.join(files[:3])}" + (" ..." if len(files) > 3 else ""))
            self.note(note)
        self.alike.clear()

    def protections(self) -> None:
        """One finding a protection, for all programs together."""
        if self.programs:
            self.fact(f"{self.programs} programs and libraries were asked for their protections")
        for name, files in self.lacks.items():
            sure = name.split(",")[0] not in ("a stack canary",)
            self.note(Note("misconfig", "CWE-693", "low" if name.startswith("a stack that") else "info", SHOWN if sure else LEAD,
                           f"{len(files)} of {self.programs} without {name}", files[0], "", ", ".join(files[1:8]) + (" ..." if len(files) > 8 else "")))

    def part(self, part: Part) -> None:
        self._add("parts", part, (part.ecosystem, part.name, part.version))

    def fact(self, text: str) -> None:
        self._add("facts", text, (text,))

    def trouble(self, file: str, words: str) -> None:
        """Something that was not read, and why: a result without it would look complete."""
        text = f"{file}: {words}"
        self._add("incomplete", text, (text,))

    def _clean(self, row: Any) -> dict[str, Any]:
        return {k: self.shown(v) if isinstance(v, str) else v for k, v in asdict(row).items()}

    def rows(self) -> dict[str, Any]:
        """The report as data, worst first."""
        notes = sorted(self.notes, key=lambda n: (n.state != SHOWN, -_RANK.get(n.severity, 0)))
        secrets = sorted(self.secrets, key=lambda s: (s.state == LOOKS_LIKE, -_RANK.get(s.severity, 0)))
        routes = sorted(self.routes, key=lambda r: (("in scope", "no host", "").index(r.standing) if r.standing != "out of scope" else 3,
                                                    r.address))

        def table(rows: Iterable[Any]) -> list[dict[str, Any]]:
            return [self._clean(r) for r in rows]
        return {"file": self.shown(self.name), "size": self.size, "kind": self.kind, "findings": table(notes), "secrets": table(secrets),
                "routes": table(routes), "parts": table(self.parts), "facts": [self.shown(f) for f in self.facts],
                "incomplete": [self.shown(t) for t in self.incomplete], "rows_not_kept": dict(self.more)}


_CELL = re.compile(r"\s+")


def as_text(rows: dict[str, Any], most: int = 60) -> str:
    """The report for a person at a terminal."""
    lines = [f"{rows['file']}: {rows['kind'] or 'nothing known'}, {rows['size']} bytes"]

    def block(title: str, texts: list[str]) -> None:
        if texts:
            lines.append(f"{title} ({len(texts)}):")
            lines.extend("  " + _CELL.sub(" ", t) for t in texts[:most])
            if len(texts) > most:
                lines.append(f"  ... {len(texts) - most} more (--json FILE has all)")

    def at(row: dict[str, Any]) -> str:
        return row["file"] + (f", {row['place']}" if row.get("place") else "")
    for state, title in ((SHOWN, "Shown by the file"), (LEAD, "Leads: the server, a device or a person has to show it")):
        block(title, [f"[{r['severity']}] {r['title']} ({at(r)}) {r['kind']}, {r['cwe']}. {r['evidence']}"
                      for r in rows["findings"] if r["state"] == state])
    block("Secrets; none was tried", [f"[{r['severity']}] {r['kind']} {r['masked']} ({at(r)}); {r['state']}"
                                      + (f": {r['note']}" if r["note"] else "") for r in rows["secrets"]])
    for standing, title in (("in scope", "Routes in scope"), ("no host", "Routes without a host"),
                            ("out of scope", "Addresses out of scope, never contacted"), ("", "Addresses")):
        block(title, [f"{r['method']} {r['address']} ({at(r)})" for r in rows["routes"] if r["standing"] == standing])
    block("Parts", [f"{r['name']} {r['version']} ({r['file']})" + (f": {r['known']}" if r["known"] else "") for r in rows["parts"]])
    block("Facts", rows["facts"])
    block("Not read", rows["incomplete"])
    if rows["rows_not_kept"]:
        lines.append("Past the limit: " + ", ".join(f"{n} {name}" for name, n in rows["rows_not_kept"].items()))
    return "\n".join(lines)


__all__ = ["LEAD", "LOOKS_LIKE", "MOST", "Note", "Part", "Report", "Route", "SHOWN", "Secret", "as_text", "masked"]
