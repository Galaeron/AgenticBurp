"""A model writes the patch. Source text leaves this machine only when `source.text_to_outside_models` allows it, and redacted."""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from harness import cloud_redaction, prompts
from harness.source_map import rules
from harness.source_map.folder import shown

from .judge import Edit

_AROUND = 60
_MOST = 30_000
_MOST_EDITS = 12


class NotWritten(ValueError):
    """There is no patch; the message is safe to show."""


@dataclass(frozen=True)
class Finding:
    """What the patch is for: a confirmed finding whose place in the source is known."""
    kind: str
    route: str                      # "GET /search"
    where: str
    name: str
    places: tuple[tuple[str, int], ...]
    host: str = ""                  # the tested host; it stands in no text of ours
    url: str = ""

    @classmethod
    def of(cls, row: dict) -> Finding:
        if row.get("confirmed") is not True:
            raise NotWritten("only a finding that a live check confirmed is repaired; this one is a lead")
        places = tuple((p["file"], p["line"]) for p in row.get("source_places") or [] if isinstance(p, dict) and isinstance(p.get("file"), str) and isinstance(p.get("line"), int))
        if not places:
            raise NotWritten("the finding names no place in the source (run it with engagement.source)")
        from urllib.parse import urlsplit

        from harness.categories import canonicalize
        url = str(row.get("url") or "")
        path = urlsplit(url).path or "/"
        return cls(canonicalize(str(row.get("vulnerability_class") or "")) or "", str(row.get("source_route") or f"{row.get('method') or 'GET'} {path}"),
                   str(row.get("parameter_location") or "any"), str(row.get("parameter_name") or row.get("parameter") or ""), places, urlsplit(url).hostname or "", url)


def excerpt(files: dict[str, bytes], places: tuple[tuple[str, int], ...]) -> str:
    """The lines around each place, numbered; one block a file."""
    wanted: dict[str, set[int]] = {}
    for file, line in places:
        if file in files:
            wanted.setdefault(file, set()).update(range(max(1, line - _AROUND), line + _AROUND + 1))
    if not wanted:
        raise NotWritten("the places the finding names are not in this source folder")
    out = []
    for file, lines in wanted.items():
        text = files[file].decode("utf-8", "replace").splitlines()
        rows = [f"{n:5} {text[n - 1]}" for n in sorted(lines) if n <= len(text)]
        out.append(f"--- file {shown(file)} (line numbers are not part of it)\n" + "\n".join(rows) + f"\n--- end of {shown(file)}")
    whole = "\n\n".join(out)
    if len(whole) > _MOST:
        raise NotWritten("the parts of the source around the finding are too long for one question")
    return whole


def ask_for(finding: Finding, files: dict[str, bytes]) -> tuple[str, str]:
    """(system prompt, question)"""
    question = prompts.section("source_fix.md", "user")
    for name, value in (("kind", f"{finding.kind} ({rules.WORDS.get(finding.kind, 'see the class')})"), ("input", f"{finding.name or 'an input'} ({finding.where}) of {finding.route}"),
                        ("places", ", ".join(f"{file}:{line}" for file, line in finding.places)), ("source", excerpt(files, finding.places))):
        question = question.replace("{{" + name + "}}", value, 1)
    return prompts.section("source_fix.md", "system"), question


def edits_of(answer: Any, shown_files: set[str]) -> tuple[list[Edit], str]:
    """The edits of the model's answer. They stay in the files it was shown: a comment in the source could talk it into another one, such as
    a start script, and a reader can miss that. A placeholder of the redaction in one would destroy what stood there, so it is refused."""
    if isinstance(answer, str):
        try:
            answer = json.loads(answer)
        except ValueError:
            raise NotWritten("the model's answer is not JSON") from None
    rows = answer.get("edits") if isinstance(answer, dict) else None
    if not isinstance(rows, list) or not 0 < len(rows) <= _MOST_EDITS:
        raise NotWritten("the model gave no edits")
    out = []
    for row in rows:
        if not isinstance(row, dict) or not all(isinstance(row.get(k), str) for k in ("file", "old", "new")):
            raise NotWritten("an edit of the model is not what was asked for")
        if "[REDACTED" in row["old"] + row["new"]:
            raise NotWritten("the patch would write a placeholder over a secret of the source")
        if row["file"] not in shown_files:
            raise NotWritten(f"the patch changes a file that was not in the question: {shown(row['file'])}")
        out.append(Edit(row["file"], row["old"], row["new"]))
    return out, str(answer.get("why") or "")[:300]


async def write(finding: Finding, files: dict[str, bytes], client: Any, model: str, *, outside_allowed: bool) -> tuple[list[Edit], str]:
    system, question = ask_for(finding, files)
    if client.leaves_machine(model):
        if not outside_allowed:
            raise NotWritten("the model is not on this machine, and source.text_to_outside_models is off: no source text was sent")
        system, question, _ = cloud_redaction.redact_pair(system, question)
    try:
        answer = await client.chat_json(model, system, question)
    except Exception as exc:  # boundary: a model that fails gives no patch
        raise NotWritten(f"the model gave no answer ({type(exc).__name__})") from None
    return edits_of(answer, {file for file, _ in finding.places if file in files})


__all__ = ["Finding", "NotWritten", "ask_for", "edits_of", "excerpt", "write"]
