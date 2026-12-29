"""Does an export hand a stored value to the spreadsheet as a formula (CWE-1236)? validators.export_formula, off.

One captured export (CSV, or XLSX read as a file) and one captured request that makes an object of the same kind, which
the run can delete again. The run makes its own object, reads the export and deletes the object; only the six objects of
the proof stay until the last of them was read:

  survey   a random word and a sum as text in up to three text fields: which of them is a cell of the export
  ask      in such a field the sum behind `=`, `+`, `-`, then behind `@`, a tab and a carriage return
  prove    the sign that worked against the same sum as plain text, three times each in a secret random order

The value is a sum of two random numbers: no function, no link, no call. Proven when the cell stands in the file so that a
spreadsheet would compute it: a field that starts with `=`, `+` or `-` after the CSV quotes are undone, or a formula cell
of the XLSX. The export, a read, decides. A cell with a character in front, a text cell of an XLSX or a JSON download
is nothing. `@`, a tab and a carriage return in front work in some programs only: a lead.

What it is worth: low. Somebody has to open the file and believe it. It is reported as a finding only where another
identity's export holds the author's cell; where only the author was seen to export, it is an observation.
"""
from __future__ import annotations

import asyncio
import json
import re
import secrets
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

from harness import destructive_urls, run_changes
from harness.models import Finding, HttpExchange
from harness.run_context_requests import TypedRequest
from harness.run_context_scope import ScopePolicy
from . import effects as fx
from . import export_cells
from .base import ValidationResult
from .injection_targets import _name_words, current_value, mutate, param_targets, protected_fields, replay_headers
from .probe_inputs import captured, json_object, same_address, write_refusal, writes_left
from .probe_leg import ProbeLeg, Sender, Stopped, Tried
from .query_injection_grammar import id_value
from .random_order import follows, out_of_step
from .readiness import Ready, Refusal
from .value_probe import texts, word
from .write_integrity_support import _item_url, route_set

LEG = "export_formula"
FINDING_CLASS = "formula_injection"
CWE = "CWE-1236"
REPEATS = 3                                     # a side: every one is an object that is made
COMPUTED = ("=", "+", "-")
SOME_PROGRAMS = ("@", "\t=", "\r=")             # not every spreadsheet takes these for a formula
SIGNS = COMPUTED + SOME_PROGRAMS
# Writes: the survey and one object a sign, each made and deleted, and the objects of the proof. Those are deleted after the
# last of them, because the gate counts an undo as a write and lets it past the ceiling.
LEAST = 2 * (1 + len(SIGNS)) + 2 * REPEATS
_CAP = 60
_MAX_FIELDS = 3
_FREE_TEXT = re.compile(r"title|name|note|desc|comment|subject|text|message|body|label|remark|summary|content|reason|memo", re.I)
_SHOWN = {"\t=": "a tab and =", "\r=": "a carriage return and ="}


def is_export(exchange: HttpExchange) -> bool:
    """A captured GET that answered a CSV or an XLSX."""
    return (exchange.method or "GET").upper() == "GET" and exchange.response_status == 200 \
        and not destructive_urls.state_change(exchange.url) \
        and bool(export_cells.kind_of(exchange.url, exchange.response_headers))


@dataclass(frozen=True)
class Sum:
    """`sign` in front of the sum of two random numbers; "" is the twin, plain text."""
    sign: str
    a: int = field(default_factory=lambda: 10_000 + secrets.randbelow(90_000))
    b: int = field(default_factory=lambda: 10_000 + secrets.randbelow(90_000))

    @property
    def bare(self) -> str:
        return f"{self.a}+{self.b}"

    @property
    def value(self) -> str:
        return self.sign + self.bare

    def held(self, cells: export_cells.Cells) -> str:
        """formula | some (a formula in some programs) | text (the cell is there and is none) | "" (it is not there)."""
        if cells.kind == "xlsx":
            if any(f.strip() in (self.bare, *(s + self.bare for s in COMPUTED)) for f in cells.formulas):
                return "formula"
            return "text" if any(self.bare in t for t in cells.texts) else ""
        # An unquoted tab or carriage return ends the cell before it, and what follows starts a new one.
        if any(cell.rstrip() in [s + self.bare for s in COMPUTED] for cell in cells.texts):
            return "formula"
        if self.sign in SOME_PROGRAMS and any(cell.rstrip() == self.value for cell in cells.texts):
            return "some"
        return "text" if any(self.bare in cell for cell in cells.texts) else ""


@dataclass
class _Round:
    """What one object gave."""
    held: dict[tuple[str, str], str]
    made: Any
    export: Any


class _Exports:
    """The run's objects and the export they are read back from."""

    def __init__(self, sender: Sender, create: HttpExchange, readers: list[HttpExchange]):
        self.sender, self.create, self.readers = sender, create, readers
        self.reader = readers[0]
        self.made = 0
        self.left: list[str] = []
        self.kept: list[tuple[str, Any]] = []       # objects of the proof: (address, the answer that made it)

    async def _call(self, exchange: HttpExchange, method: str, url: str, body: str | None = None, undo: str = "") -> Any:
        ref, headers = self.sender.run.sessions.bind_headers(replay_headers(exchange))
        if method != "POST":
            headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
        return await self.sender.request(TypedRequest(method, url, headers=headers, body=body or None, restore_ref=undo),
                                         ref, counted=not undo, cleanup=bool(undo))

    async def read(self, exchange: HttpExchange) -> tuple[export_cells.Cells | None, Any]:
        out = await self._call(exchange, "GET", exchange.url)
        cells = export_cells.read(exchange.url, out.headers, out.body or "", out.body_bytes) if out.status == 200 else None
        return cells, out

    async def with_object(self, values: dict[tuple[str, str], str], marks: list[str], look: Callable,
                          keep: bool = False) -> Any:
        """Makes one object with `values`, awaits `look(answer)`, and deletes it whatever happens; with `keep`,
        `remove_kept` does."""
        changed = self.create
        for (loc, name), value in values.items():
            url, body = mutate(changed, loc, name, value)
            changed = changed.model_copy(update={"url": url, "request_body": body})
        before = self.sender.sent
        try:
            out = await self._call(changed, "POST", changed.url, changed.request_body)
        except Stopped:
            if self.sender.sent > before:       # sent, and its answer says nothing: it may have been made
                self.left.append(f"perhaps an object of POST {urlsplit(self.create.url).path}, which got no usable answer")
            raise
        if out.status >= 400:
            raise Refused(f"the application answered HTTP {out.status} to an object with this value")
        self.made += 1
        done = False
        try:
            item = await self._item(out, marks)
            if keep:
                self.kept.append((item, out))
                done = True
                return await look(out)
            try:
                return await look(out)
            finally:
                done = await self._delete(item, out)
        finally:
            if not done:
                self._stays(out)

    def _stays(self, made: Any) -> None:
        self.left.append(f"an object made by POST {urlsplit(self.create.url).path}")
        run_changes.mark_restore(self.sender.run, [made.artifact_id], ok=False, detail=f"{LEG}: not deleted")

    async def remove_kept(self) -> None:
        while self.kept:
            item, made = self.kept.pop()
            try:
                done = await self._delete(item, made)
            except Stopped:
                done = False
            if not done:
                self._stays(made)

    async def _item(self, out: Any, marks: list[str]) -> str:
        """The address of the object just made. It is only taken for ours when it holds what we sent."""
        doc = json_object(out.body)
        for inner in ("data", "result", "item"):
            if doc is not None and isinstance(doc.get(inner), dict):
                doc = doc[inner]
        place = next((str(v) for k, v in (out.headers or {}).items() if k.lower() == "location"), "")
        ident = id_value(doc) if doc else ""
        url = _item_url(self.create.url, ident) if ident else urljoin(self.create.url, place) if place else ""
        if not url or ScopePolicy.origin_of(url) != ScopePolicy.origin_of(self.create.url):
            raise Stopped("the answer does not name the object it made, so it cannot be deleted")
        if doc is not None and any(m in v for v in doc.values() if isinstance(v, str) for m in marks):
            return url
        shown = await self._call(self.create, "GET", url)
        if shown.status != 200 or not any(m in t for t in texts(shown.body) for m in marks):
            raise Stopped("the object it names does not show what was sent, so it is not deleted")
        return url

    async def _delete(self, url: str, made: Any) -> bool:
        gone = await self._call(self.create, "DELETE", url, undo=f"{LEG}_restore:{urlsplit(url).path}")
        ok = 200 <= gone.status < 300
        if ok:
            run_changes.mark_restore(self.sender.run, [made.artifact_id], ok=True, detail=f"{LEG}: deleted")
        return ok

    async def sums(self, values: dict[tuple[str, str], Sum], keep: bool = False) -> _Round:
        """One object with these values, and what the export holds of each."""
        async def look(made: Any) -> _Round:
            cells, out = await self.read(self.reader)
            if cells is None:
                raise Stopped(f"the export gave no table that can be read (HTTP {out.status})")
            return _Round({t: v.held(cells) for t, v in values.items()}, made, out)
        got: _Round = await self.with_object({t: v.value for t, v in values.items()}, [v.bare for v in values.values()], look,
                                             keep)
        if self.left:
            raise Stopped("an object could not be deleted, so no further one is made")
        return got


class Refused(Stopped):
    """The application did not take one value; the next may still go."""


class ExportFormulaValidator(ProbeLeg):
    name = LEG
    finding_classes = {FINDING_CLASS, "formula injection", "csv injection", "spreadsheet formula injection"}
    finding_class = FINDING_CLASS
    cwe = CWE
    takes_ownership = False
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
    mechanism_version = "1"

    def __init__(self, *, allowed_hosts=None, run_context=None, restore_routes: Iterable[str] = ()):
        super().__init__(allowed_hosts=allowed_hosts, run_context=run_context)
        self.restore_routes = tuple(restore_routes or ())

    @classmethod
    def readiness(cls, q):
        if not is_export(q.exchange):
            return Refusal("unsupported", "not_an_export", "needs a captured GET that answers a CSV or an XLSX")
        config = q.gate_config
        if config is None or not config.allow_mutating_replay or LEG not in (config.mutating_ceiling_by_check or {}) \
                or q.run_context.gate.mutating_headroom(None, LEG)[2] < LEAST:
            return Refusal("policy_denied", "mutating_policy_denied",
                           f"it makes objects and deletes them: needs allow_mutating_replay and mutating_ceiling_by_check.{LEG} "
                           f">= {LEAST}")
        q.mechanism = f"{LEG}.random_order"
        return Ready("an export and an object of the run in it")

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        return super().applies(finding, exchange) and is_export(exchange)

    # -- what the captures give -------------------------------------------------------------------------------

    def creates(self, exchange: HttpExchange) -> list[HttpExchange]:
        """The captured requests that make an object of the export's kind which the run can delete again."""
        from harness.engagement import normalize_path
        held, origin = captured(self.run_context), ScopePolicy.origin_of(exchange.url)
        routes = route_set([*self.restore_routes, *(
            f"DELETE {normalize_path(c.url)}" for c in held
            if (c.method or "").upper() == "DELETE" and ScopePolicy.origin_of(c.url) == origin)])
        words = {w.rstrip("s") for w in re.findall(r"[a-z]{3,}", urlsplit(exchange.url).path.lower() + " " + urlsplit(exchange.url).query.lower())}
        words -= {"api", "export", "download", "csv", "xlsx", "tsv", "report"}
        found: dict[str, HttpExchange] = {}
        for c in held:
            path = urlsplit(c.url).path
            if (c.method or "").upper() == "POST" and ScopePolicy.origin_of(c.url) == origin and self.run_context.scope.in_scope(c.url) \
                    and 200 <= (c.response_status or 0) < 400 and not destructive_urls.state_change(c.url) \
                    and ("DELETE", normalize_path(_item_url(c.url, "1")).rstrip("/").lower()) in routes \
                    and words & {w.rstrip("s") for w in re.findall(r"[a-z]{3,}", path.lower())} and self.fields(c):
                found[path] = c
        return list(found.values())

    @staticmethod
    def fields(create: HttpExchange) -> list[tuple[str, str]]:
        """The text fields a value may go into, free text first."""
        targets = [t for t in param_targets(create) if t[0] != "query"]
        kept = protected_fields([t[1] for t in targets])
        free = [t for t in targets if t[1] not in kept and isinstance(value := current_value(create, *t), str)
                and _FREE_TEXT.search(" ".join(_name_words(t[1]))) and not re.fullmatch(r"[-+\d., ]+", value)]
        return free[:_MAX_FIELDS]

    def readers(self, exchange: HttpExchange, create: HttpExchange) -> list[HttpExchange]:
        """The captured exports of this address, one an identity, those of others than the author first."""
        who = self.run_context.sessions.identity_principal
        author = who(create.request_headers)
        found: dict[str, HttpExchange] = {}
        for c in [exchange, *(c for c in captured(self.run_context) if same_address(c, exchange) and is_export(c))]:
            found.setdefault(who(c.request_headers), c)
        return sorted(found.values(), key=lambda c: not self._other(author, who(c.request_headers)))

    @staticmethod
    def _other(author: str, reader: str) -> bool:
        return bool(author and reader and author != reader)

    # -- the check --------------------------------------------------------------------------------------------

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        run = self.run_context
        if run is None:
            return self._skip("it needs the run's transport and its captures")
        if not is_export(exchange):
            return self._skip("no captured GET that answers a CSV or an XLSX")
        if not finding.finding_id:
            return self._skip("the finding has no id to count its writes against")
        if held := self._held_back(finding, exchange):
            return held
        why, guardrail = write_refusal(run, "POST", self.name, finding.finding_id, LEAST)
        if why:
            return self._skip(why, guardrail)
        creates = self.creates(exchange)
        if not creates:
            return self._skip("no captured request makes an object of this export's kind in a free text field and has a known DELETE "
                              "route (captured, or in validators.write_integrity.restore_routes)")
        async with run.probed_inputs.setdefault((LEG, "lock"), asyncio.Lock()):
            key = (LEG, urlsplit(exchange.url)[:3])
            if key in run.probed_inputs:
                return self._skip("this export already has its verdict in this run")
            sender = self._sender(finding, exchange)
            sender.cap = _CAP
            exports = _Exports(sender, creates[0], self.readers(exchange, creates[0]))
            tried = await self._fields(exports)
            if sender.sent and all(t.verdict != "incomplete" for t in tried):
                run.probed_inputs[key] = True
        result = self._judged(exchange, tried)
        if exports.made:
            result.summary += f". {exports.made} objects of the run were made" + (
                f". LEFT CHANGED: {'; '.join(exports.left)} could not be deleted" if exports.left else " and deleted again")
        if exports.left:
            result.limitation = "; ".join(filter(None, [result.limitation, "an object of the run is still there"]))
        return self._weighed(result, exports, creates[0])

    def _weighed(self, result: ValidationResult, exports: _Exports, create: HttpExchange) -> ValidationResult:
        """A finding only where somebody else's export held the author's cell."""
        if result.status != "confirmed":
            return result
        who = self.run_context.sessions.identity_principal
        if self._other(who(create.request_headers), who(exports.reader.request_headers)):
            result.severity = "low"
            return result
        text = ("only the author of the value was seen to export it, so this harms nobody else as far as the captures show. Capture the "
                "export of another identity that sees this object to have it judged")
        raw = json.loads(result.raw_output)
        return self._result("not_confirmed", f"OBSERVATION (not confirmed): {result.summary}. But {text}.", confidence=0.3,
                            raw={k: v for k, v in raw.items() if k not in ("class", "cwe")} | {"observation": True},
                            evidence=result.evidence, limitation="; ".join(filter(None, [text, result.limitation])),
                            control_outcome="inconclusive",
                            manual_verification="Check who else opens this export, with values other people wrote.")

    async def _fields(self, exports: _Exports) -> list[Tried]:
        targets = self.fields(exports.create)
        tried = {t: Tried(*t, "incomplete") for t in targets}
        try:
            seen = await self._survey(exports, targets)
            for target in targets:
                if target not in seen:
                    tried[target].verdict, tried[target].reason = "negative", "it is no cell of its own in the export"
            await self._signs(exports, {t: tried[t] for t in seen})
        except Stopped as stopped:
            for t in tried.values():
                if t.verdict in ("incomplete", "lead"):
                    t.reason = "; ".join(filter(None, [t.reason, stopped.reason]))
                    t.guardrail = stopped.guardrail
        return list(tried.values())

    async def _survey(self, exports: _Exports, targets: list) -> list:
        """The fields whose whole value is a cell of the export."""
        values = {t: f"{word()} {Sum('').bare}" for t in targets}

        async def look(_made: Any) -> list:
            for reader in exports.readers:
                cells, _ = await exports.read(reader)
                if cells is not None and (found := [t for t, v in values.items() if v in [c.strip() for c in cells.texts]]):
                    exports.reader = reader
                    return found
            return []
        found = await exports.with_object(values, list(values.values()), look)
        if exports.left:
            raise Stopped("an object could not be deleted, so no further one is made")
        if not found:
            raise Stopped("the run's own object is in no cell of the export")
        return found

    async def _signs(self, exports: _Exports, tried: dict[tuple[str, str], Tried]) -> None:
        """One object a sign, with a sum of its own in every field. A refused object is asked again field by field, and
        a field that is refused alone is left out from then on."""
        some: dict[tuple[str, str], str] = {}
        refused: set[tuple[str, str]] = set()
        for sign in SIGNS:
            groups = [asked] if (asked := [t for t in tried if t not in refused]) else []
            while groups:
                group = groups.pop(0)
                if writes_left(self.run_context, self.name, exports.sender.case_ref)[0] < 2:
                    raise Stopped("the write ceiling is used up")
                try:
                    got = await exports.sums({t: Sum(sign) for t in group})
                except Refused:
                    if len(group) > 1:
                        groups += [[t] for t in group]
                    else:
                        refused.add(group[0])
                    continue
                for target in group:
                    if got.held[target] == "formula":
                        await self._prove(exports, tried[target], target, sign)
                        for other, t in tried.items():
                            if other != target:
                                t.verdict, t.reason = "unavailable", "not asked to the end: another field gave a formula"
                        return
                    if got.held[target] == "some":
                        some.setdefault(target, _SHOWN.get(sign, sign))
        for target, t in tried.items():
            if target in some:
                t.verdict, t.reason = "lead", (f"a value that starts with {some[target]} is stored in the export as it is; some "
                                               "spreadsheet programs take that for a formula")
            else:
                t.verdict, t.reason = "negative", ("the application refuses such a value" if target in refused else
                                                   "the export keeps such values as text")

    async def _prove(self, exports: _Exports, t: Tried, target: tuple[str, str], sign: str) -> None:
        shown = _SHOWN.get(sign, sign)
        t.verdict, t.reason = "lead", f"a value that starts with {shown} was a formula in the export once"
        if (left := writes_left(self.run_context, self.name, exports.sender.case_ref)[0]) < 2 * REPEATS:
            t.reason += f"; its proof needs {2 * REPEATS} writes and {left} are left"
            return
        last: dict[str, _Round] = {}

        async def side(with_sign: str, wanted: str) -> bool:
            last[wanted] = got = await exports.sums({target: Sum(with_sign)}, keep=True)
            return got.held[target] == wanted
        try:
            proven = await follows(lambda: side(sign, "formula"), lambda: side("", "text"),
                                   order=out_of_step(REPEATS)) is True
        finally:
            await exports.remove_kept()
        if not proven:
            t.reason += ", but not every time"
            return
        t.verdict, t.reason = "confirmed", ""
        t.proof = {
            "summary": f"The export hands the {t.location} field {t.name!r} to a spreadsheet as a formula (it starts with {shown})",
            "evidence": f"Three of three objects with a harmless sum behind {shown} stood in the export as a cell a spreadsheet "
                        "computes; three of three with the same kind of sum as plain text stood there as text. Secret random order, "
                        "random numbers. The file was read, not opened in a spreadsheet, which may ask before it computes. Worth "
                        "little by itself: somebody has to open the file.",
            "baseline": last["text"].export, "attack": last["formula"].export, "controls": (last["text"].export,),
            "severity_cap": "low"}


__all__ = ["CWE", "ExportFormulaValidator", "FINDING_CLASS", "LEAST", "LEG", "Sum", "is_export"]
