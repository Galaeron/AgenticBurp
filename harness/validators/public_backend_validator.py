"""Hosted databases and file stores the browser talks to directly (WSTG-CONF-11, CWE-862).

Many pages read a hosted database or file store themselves, with a key every visitor gets;
only a rule on the server protects the data. This check asks, as such a visitor, for what the
run's own captures and scripts name, and tells a missing rule from data made to be public.

It runs once per engagement (the legs stage), never on one captured exchange. Reads only: GET
and HEAD, one row a table, the smallest page of a listing, no file's content.

Scope. These hosts are another company's. Nothing is sent, and no name is looked up, unless
the host itself is in `server.allowed_hosts`. On a host that serves every customer (Firestore,
Firebase Storage, storage.googleapis.com, path-style S3) that entry cannot say whose data is
meant, so `<service>/<name>` must also be in
`validators.public_backends.shared_projects`; each address sent is checked against it.

Confirmed only when the answer to nobody holds a row (or names a file) the run knows to be a
test identity's own, with one of its private values (public_backend_known.py), and the same
request for a made-up name does not, in a secret random order (random_order.follows).
Anything else a visitor can read is an observation. The rows of others are dropped as read:
an answer reaches no observer of the run, and evidence keeps its field names, its row count
and a keyed hash of the identity's own value (TypedRequest.answer_note).
"""
from __future__ import annotations

import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from harness import guardrails, scope_lock
from harness.models import Finding, HttpExchange
from harness.public_backend_settings import (
    DATABASES, FIRESTORE, LABEL, REALTIME, SUPABASE, Found, Project, Secret, Seen)
from . import effects as fx
from . import public_backend_services as services
from .base import ValidationResult, Validator, artifact_id_of
from .public_backend_known import Known, KnownObject, Knowledge, Match
from .random_order import follows

LEG = "public_backends"
FINDING_CLASS = "public_backend_exposure"
MAX_PROJECTS, MAX_NAMES, MAX_REQUESTS = 3, 12, 60
# Attack and control go out this often each, in random order: 1 in 70 for an answer by chance.
REPEATS = 4
_READABLE = ("Nobody could decide here whether that is intended. Check whether these fields are "
             "meant for every visitor; if not, add a rule (row level security, security rules, "
             "a bucket policy) that limits them to their owner.")


class ProjectEnded(Exception):
    """No further request for this project; the message says why."""


@dataclass
class Asked:
    """What came of one table, collection, path or file."""
    name: str
    status: str                     # confirmed | readable | own_row_public | refused | empty | absent | unreadable
    fields: list[str] = field(default_factory=list)
    note: str = ""

    def to_dict(self) -> dict:
        return {k: v for k, v in vars(self).items() if v}


@dataclass
class Proof:
    name: str
    match: Match
    baseline: str
    attack: str
    controls: list[str]


@dataclass
class ProjectReport:
    project: Project
    sources: list[str]
    status: str = "tested"          # tested | not_tested
    reason: str = ""
    asked: list[Asked] = field(default_factory=list)
    proofs: list[Proof] = field(default_factory=list)
    crossings: list[tuple[str, ValidationResult, HttpExchange]] = field(default_factory=list)
    guardrail: dict | None = None
    requests: int = 0

    def to_dict(self) -> dict:
        out = {"project": self.project.label, "host": self.project.host, "seen_in": self.sources,
               "status": self.status, "reason": self.reason, "requests": self.requests,
               "asked": [a.to_dict() for a in self.asked]}
        return {**out, **({"guardrail": self.guardrail} if self.guardrail else {})}


@dataclass
class Report:
    projects: list[ProjectReport] = field(default_factory=list)
    secrets: list[Secret] = field(default_factory=list)
    requests: int = 0
    reason: str = ""

    def to_dict(self) -> dict:
        return {"requests": self.requests, **({"reason": self.reason} if self.reason else {}),
                "projects": [p.to_dict() for p in self.projects],
                "secret_keys": [s.as_dict() for s in self.secrets]}


def _made_up() -> str:
    return "hx" + secrets.token_hex(6)


class _Visitor:
    """Sends one project's requests: the only way out of this check."""

    def __init__(self, run, seen: Seen, spent: list[int], case_ref: str):
        self.run, self.project, self.spent, self.case_ref = run, seen.project, spent, case_ref
        self.sent = 0
        self.ended: ProjectEnded | None = None      # once set, nothing more is sent
        self.refs: list[str] = []
        self.nobody = self._session("nobody", "anonymous", self.public_headers(seen))

    @staticmethod
    def public_headers(seen: Seen) -> dict:
        """What every visitor's browser sends: the public key, nothing of a login."""
        if seen.project.kind == FIRESTORE:
            return {"X-Goog-Api-Key": seen.key} if seen.key else {}
        if seen.project.kind != SUPABASE or not seen.key:
            return {}
        return {"apikey": seen.key, **({"Authorization": f"Bearer {seen.key}"} if seen.key.startswith("eyJ") else {})}

    def _session(self, label: str, principal_id: str, headers: dict, principal=None) -> str:
        """A session for this project's origin only; dropped when the project is done."""
        ref = f"{LEG}-{label}-{secrets.token_hex(4)}"
        self.run.sessions.register(ref, principal_id, headers=headers, allowed_origins=[self.project.origin],
                                   principal=principal, ephemeral=True)
        self.refs.append(ref)
        return ref

    def identity(self, who: str, token: str, principal) -> dict:
        """An identity as cross_identity reads one, with its own login at this project."""
        headers = {**{k: v for k, v in self.run.sessions.get(self.nobody).headers.items() if k != "Authorization"},
                   "Authorization": f"Bearer {token}"}
        return {"name": who, "role": getattr(principal, "role", "user"), "headers": headers, "principal_id": who,
                "session_ref": self._session("identity", who, headers, principal), "principal": principal}

    async def close(self) -> None:
        for ref in self.refs:
            await self.run.sessions.unregister(ref)

    async def ask(self, url: str, note: Callable[[int, str], str], *, method: str = "GET", ref: str = ""):
        """The answered outcome. Ends the project when the request may not or did not go out,
        and at a quota answer: neither says anything about a rule."""
        if self.ended is not None:
            raise self.ended
        if not self.project.admits(url):
            raise ProjectEnded("an address outside this project was not sent")
        try:
            return await self._send(url, note, method, ref)
        except ProjectEnded as ended:
            self.ended = ended
            raise

    async def _send(self, url: str, note: Callable[[int, str], str], method: str, ref: str):
        from harness.run_context import TypedRequest
        if self.spent[0] >= MAX_REQUESTS:
            raise ProjectEnded(f"this check's {MAX_REQUESTS} requests a run are spent")
        self.spent[0] += 1
        out = await self.run.target_transport().execute(
            TypedRequest(method, url, answer_note=note), capability=LEG, session_ref=ref or self.nobody,
            case_ref=self.case_ref, max_redirects=0)
        if not out.executed:
            self.spent[0] -= 1
            raise _Refused(f"a request was not sent ({out.error or out.outcome})", out.guardrail)
        self.sent += 1
        if not out.ok:
            raise ProjectEnded("the service did not answer")
        if services.is_quota(out.status, out.body):
            raise ProjectEnded(f"the service answered that its limit is reached (HTTP {out.status})")
        return out


class _Refused(ProjectEnded):
    def __init__(self, why: str, guardrail: dict | None):
        super().__init__(why)
        self.guardrail = guardrail


class _ProjectCheck:
    """One project: every name asked as nobody, then, for a refused row, as another identity."""

    def __init__(self, visitor: _Visitor, seen: Seen, known: Knowledge, ledger, report: ProjectReport):
        self.visitor, self.seen, self.known, self.ledger, self.report = visitor, seen, known, ledger, report
        self.project = seen.project
        self._last: Any = None      # the outcome of the latest listing

    async def run(self) -> None:
        if self.project.kind in DATABASES:
            for name in self.seen.names[:MAX_NAMES]:
                self.report.asked.append(await self.table(name))
            if left := len(self.seen.names) - MAX_NAMES:
                self.report.reason = f"{left} further names not asked ({MAX_NAMES} a project)" if left > 0 else ""
        await self.files()

    # -- rows -------------------------------------------------------------------------------
    async def rows(self, name: str, known: Known | None, compare: Known | None = None) -> tuple[Any, services.Rows, Match | None]:
        """One request for `known`'s row of `name` (any one row without it), judged at once."""
        row_id, id_field = (known.row_id, known.id_field) if known else ("", "id")
        against = compare or known
        seen: list = []

        def judge(status: int, body: str) -> str:
            rows = services.read_rows(self.project, status, body, row_id)
            match = next(filter(None, (self.known.match(against, at, row) for at, row in rows.rows)), None) if against else None
            names = rows.names
            rows.rows = []                       # nothing of the row is held past this line
            seen[:] = [rows, names, match]
            return services.note(rows.kind, rows.count, names, match.marks if match else ())
        out = await self.visitor.ask(services.row_url(self.project, name, row_id, id_field), judge)
        rows, names, match = seen
        out.body, out.body_bytes = "", None
        return out, services.Rows(rows.kind, [("", dict.fromkeys(names))] if names else [], rows.count), match

    async def table(self, name: str) -> Asked:
        own_row_public = False
        for known in self.known.candidates(name) + self._declared(name):
            if self._open_to_all(name, known):
                continue
            if self.project.kind == REALTIME and not await self._names_below(name, known.row_id):
                continue
            out, rows, match = await self.rows(name, known)
            if match is not None and await self._holds(name, known, match, out):
                return Asked(name, "confirmed", match.fields)
            own_row_public = own_row_public or rows.kind == services.ROWS
            if rows.kind in (services.EMPTY, services.REFUSED, services.ABSENT):
                await self._as_other(name, known)
        if self.project.kind == REALTIME and not await self._names_below(name):
            return Asked(name, "refused")
        _, rows, _ = await self.rows(name, None)
        if rows.kind == services.ROWS:
            note = "a test identity's own row is among them, with no value known to be private" if own_row_public else ""
            return Asked(name, "readable", rows.names, note)
        return Asked(name, "own_row_public" if own_row_public else rows.kind)

    async def _names_below(self, name: str, row_id: str = "") -> bool:
        """Realtime Database: whether a path answers at all, asked without its values."""
        kinds: list[str] = []

        def judge(status: int, body: str) -> str:
            rows = services.read_names(status, body)
            kinds[:] = [rows.kind]
            return services.note(rows.kind, rows.count)
        await self.visitor.ask(services.shallow_url(self.project, name, row_id), judge)
        return kinds == [services.ROWS]

    async def _holds(self, name: str, known: Known, match: Match, first) -> bool:
        """The same answer again and again, and never for a table with a made-up name."""
        sent: dict[bool, list[str]] = {True: [], False: []}

        async def attack() -> bool | None:
            out, _, again = await self.rows(name, known)
            sent[True].append(artifact_id_of(out))
            return again is not None and bool(set(again.marks) & set(match.marks))

        async def control() -> bool | None:
            out, rows, _ = await self.rows(_made_up(), known)
            sent[False].append(artifact_id_of(out))
            return rows.kind != services.ROWS
        return await self._prove(name, match, first, attack, control, sent)

    async def _prove(self, name: str, match: Match, first, attack: Callable[[], Awaitable[bool | None]],
                     control: Callable[[], Awaitable[bool | None]], sent: dict[bool, list[str]]) -> bool:
        if await follows(attack, control, REPEATS) is not True:
            return False
        self.report.proofs.append(Proof(name, match, artifact_id_of(first), sent[True][-1], sent[False][-2:]))
        return True

    # -- who owns a row -------------------------------------------------------------------------
    def object_address(self, name: str, row_id: str) -> str:
        """The address an owner is declared under for a row: <table address>/<id>."""
        if self.project.kind == SUPABASE:
            return f"{self.project.origin}/rest/v1/{name}/{row_id}"
        base = "/".join((*self.project.prefix, "databases", "(default)", "documents")) + "/" \
            if self.project.kind == FIRESTORE else ""
        return f"{self.project.origin}/{base}{name}/{row_id}"

    def _open_to_all(self, name: str, known: Known) -> bool:
        """The operator declared this row public, or another account's."""
        from harness.principals import declared_reference
        fact = self.ledger.lookup(declared_reference(self.object_address(name, known.row_id)))
        return fact is not None and (fact.public or bool(fact.owner_principal_id
                                                         and fact.owner_principal_id != known.owner))

    def _declared(self, name: str) -> list[Known]:
        """Rows of this table whose owner the operator declared (authz.owners)."""
        table = tuple(urlsplit(self.object_address(name, "")).path.strip("/").split("/"))
        return [Known(fact.owner_principal_id, segments[-1], "id", "", "declared in authz.owners", {}, True)
                for segments, fact in self.ledger.declared_objects()
                if tuple(segments[:-1]) == table and fact.owner_principal_id in self.known.roles
                and not fact.public][:2]

    # -- another identity's login ------------------------------------------------------------------
    async def _as_other(self, name: str, known: Known) -> None:
        """A row nobody gets, asked for with another identity's login: cross_identity's rules."""
        tokens = {who: token for (who, origin), token in self.known.bearers.items()
                  if origin == self.project.origin.lower()}
        if self.project.kind == REALTIME or known.owner not in tokens or len(tokens) < 2:
            return
        from .public_backend_cross import read_as_others
        crossing = await read_as_others(self, name, known, tokens)
        if crossing is not None:
            self.report.crossings.append((name, *crossing))

    # -- files ---------------------------------------------------------------------------------------
    async def files(self) -> None:
        own = [o for o in self.known.objects if o.project == self.project][:2]
        proven = False
        for known in own:
            for address in known.addresses:
                proven = proven or await self._file(known, address)
        if self.project.kind in DATABASES:
            return                 # Supabase lists a bucket by POST, which this check never sends
        kind, _ = await self._listing()
        self.report.asked.append(Asked("(listing)", "readable" if kind in (services.ROWS, services.EMPTY) else kind))
        if kind == services.ROWS and not proven:
            for known in own:
                await self._listed(known)

    def _file_match(self, known: KnownObject) -> Match:
        return Match(known.owner, "its address holds the identity's account id", ["(file)"], [self.known.mark(known.etag)])

    async def _head(self, address: str, known: KnownObject):
        def judge(status: int, _body: str) -> str:
            return services.note(services.ROWS if 200 <= status < 300 else services.REFUSED)
        out = await self.visitor.ask(address, judge, method="HEAD")
        etag = services.plain_etag(next((v for k, v in out.headers.items() if k.lower() == "etag"), ""))
        found = isinstance(out.status, int) and 200 <= out.status < 300
        return out, found, found and etag == known.etag

    async def _file(self, known: KnownObject, address: str) -> bool:
        first, found, same = await self._head(address, known)
        shown = known.key.rsplit(".", 1)[-1] if "." in known.key.rsplit("/", 1)[-1] else "file"
        name = f"a private .{shown} file of {known.owner}"
        self.report.asked.append(asked := Asked(name, "readable" if found else "refused"))
        if not same:
            return False
        path, query = (address.split("?", 1) + [""])[:2]
        sent: dict[bool, list[str]] = {True: [], False: []}

        async def attack() -> bool | None:
            out, _, again = await self._head(address, known)
            sent[True].append(artifact_id_of(out))
            return again

        async def control() -> bool | None:
            out, there, _ = await self._head(f"{path}{_made_up()}{'?' + query if query else ''}", known)
            sent[False].append(artifact_id_of(out))
            return not there
        if not await self._prove(name, self._file_match(known), first, attack, control, sent):
            return False
        asked.status = "confirmed"
        return True

    async def _listing(self, key: str = "") -> tuple[str, list[dict]]:
        listed: list = []

        def judge(status: int, body: str) -> str:
            kind, found = services.read_listing(self.project, status, body)
            # Names of other people's files are dropped here; a known one was asked for by name.
            listed[:] = [kind, [f for f in found if key and f["key"] == key]]
            return services.note(kind, len(found))
        self._last = await self.visitor.ask(services.listing_url(self.project, key), judge)
        self._last.body, self._last.body_bytes = "", None
        return listed[0], listed[1]

    async def _listed(self, known: KnownObject) -> bool:
        """A private file of a test identity in the listing itself."""
        def same(found: list[dict]) -> bool:
            return bool(found) and found[0]["etag"] in ("", known.etag)
        if not same((await self._listing(known.key))[1]):
            return False
        first = self._last
        sent: dict[bool, list[str]] = {True: [], False: []}

        async def attack() -> bool | None:
            _, found = await self._listing(known.key)
            sent[True].append(artifact_id_of(self._last))
            return same(found)

        async def control() -> bool | None:
            made_up = known.key + _made_up()
            kind, found = await self._listing(made_up)
            sent[False].append(artifact_id_of(self._last))
            return not found and kind != services.ROWS
        return await self._prove("(listing)", self._file_match(known), first, attack, control, sent)


# -- the run ---------------------------------------------------------------------------------------

def _not_allowed(run, project: Project, shared_projects: list[str]) -> tuple[str, dict | None]:
    """Why nothing may be sent to a project; ("", None) when it may. A host is a project's own
    only when that very host is listed: a wider entry says nothing about whose project it is."""
    setting = "validators.public_backends.shared_projects"
    if not run.scope.in_scope(project.origin + "/"):
        why = (f"{project.host} is another company's host and not in scope. If this {LABEL[project.kind]} is the "
               f"tested application's own, add {project.host} to server.allowed_hosts")
        if project.shared:
            why += f" and {project.entry} to {setting}"
        return why, guardrails.make("scope", reason=why).to_dict()
    entries = scope_lock.configured_entries(getattr(run.scope, "hosts", None) or run.scope.allowed_hosts)
    exact = any(e is not None and e.host == project.host for e in map(scope_lock.parse_scope_entry, filter(None, entries)))
    if (project.shared or not exact) and project.entry not in shared_projects:
        why = (f"{project.host} serves every customer of the provider, so its entry in server.allowed_hosts does not "
               f"say that {project.name} is the tested application's own" if project.shared else
               f"{project.host} is in scope only through a wider entry of server.allowed_hosts")
        why += f". If it is the application's own, add {project.entry} to {setting}"
        return why, guardrails.make("scope", reason=why).to_dict()
    return "", None


async def check_projects(run, found: Found, known: Knowledge, *, shared_projects: list[str],
                         ledger_for: Callable[[str], Any], case_for: Callable[[HttpExchange], str]) -> Report:
    """Every project the run's texts name, within the limits."""
    report, spent, tested = Report(secrets=list(found.secrets)), [0], 0
    for seen in found.settled():
        entry = ProjectReport(seen.project, list(seen.sources))
        report.projects.append(entry)
        entry.reason, entry.guardrail = _not_allowed(run, seen.project, shared_projects)
        if not entry.reason and seen.project.kind == SUPABASE and not seen.key:
            entry.reason = "no public key of this project was seen, and no other key is used"
        if not entry.reason and tested >= MAX_PROJECTS:
            entry.reason = f"{MAX_PROJECTS} projects a run are tested"
        if entry.reason:
            entry.status = "not_tested"
            continue
        tested += 1
        visitor = _Visitor(run, seen, spent, case_for(exchange_of(seen.project)))
        try:
            await _ProjectCheck(visitor, seen, known, ledger_for(seen.project.origin), entry).run()
        except ProjectEnded as ended:
            entry.status, entry.reason = "not_tested", str(ended)
            entry.guardrail = getattr(ended, "guardrail", None)
        finally:
            entry.requests = visitor.sent
            await visitor.close()
    report.requests = spent[0]
    return report


def exchange_of(project: Project) -> HttpExchange:
    return HttpExchange(url=project.origin + "/" + "/".join(project.prefix), method="GET")


# -- what is reported --------------------------------------------------------------------------------

def _finding(project: Project | None, summary: str, *, severity: str, confidence: float, evidence: str = "",
             cls: str = FINDING_CLASS, check: str = "", url: str = "") -> dict:
    return {"vulnerability_class": cls, "severity": severity, "confidence": confidence, "confirmed": False,
            "summary": summary, "evidence": evidence, "basis": "derived", "validator": LEG, "method": "GET",
            "url": url or (exchange_of(project).url if project else ""),
            "suggested_test": check, **({"manual_verification": check} if check else {})}


def _confirmed(entry: ProjectReport) -> tuple[dict, ValidationResult, HttpExchange]:
    project, first = entry.project, entry.proofs[0]
    what = "; ".join(f"{p.name} (fields {', '.join(p.match.fields)} of {p.match.owner}'s own row)"
                     if p.match.fields != ["(file)"] else p.name for p in entry.proofs)
    summary = f"Readable without a login in {project.label}: {what}"
    lines = [f"{p.name}: the answer to a visitor held what the run knows to be {p.match.owner}'s, because "
             f"{p.match.how}. Keyed hashes of the agreeing values: {', '.join(p.match.marks)}." for p in entry.proofs]
    evidence = (" ".join(lines) + f" Asked {REPEATS} times more, in a random order with as many requests for made-up "
                "names, which never answered so. Only what every visitor gets was sent. No answer was stored.")
    result = ValidationResult(LEG, "confirmed", FINDING_CLASS, confidence=0.93, summary=summary, evidence=evidence,
                              mechanism_classes=(FINDING_CLASS,), impact_facts={"data_read": True},
                              ).with_artifacts(baseline=first.baseline, attack=first.attack, controls=first.controls)
    return (_finding(project, summary, severity="high", confidence=0.93, evidence=evidence), result,
            exchange_of(project))


def _observed(entry: ProjectReport) -> dict | None:
    """One observation for what anybody can read and nobody could judge."""
    parts = [f"{'the listing of its files' if a.name == '(listing)' else a.name}"
             + (f", fields {', '.join(a.fields)}" if a.fields else "") + (f" ({a.note})" if a.note else "")
             for a in entry.asked if a.status in ("readable", "own_row_public")]
    if parts:
        return _finding(entry.project, f"Observation, not confirmed: {entry.project.label} is readable without a login: "
                        + "; ".join(parts), severity="info", confidence=0.3, check=_READABLE)
    if entry.status == "not_tested":
        return _finding(entry.project, f"Observation: {entry.project.label} was not tested: {entry.reason}",
                        severity="info", confidence=0.1, check=entry.reason)
    return None


def _secret(secret: Secret) -> dict:
    owner = f" of project {secret.project}" if secret.project else ""
    return _finding(None, f"{secret.what[0].upper()}{secret.what[1:]}{owner} is in a text the browser gets",
                    severity="high", confidence=0.8, cls="info_disclosure", url=secret.source,
                    evidence=f"Seen in {secret.source} (masked: {secret.shown}). It was not used.",
                    check="Check that the key is still valid, replace it, and keep it on the server only.")


def finding_records(report: Report):
    """(finding, ValidationResult or None, HttpExchange or None) for everything to report."""
    for entry in report.projects:
        if entry.proofs:
            yield _confirmed(entry)
        for name, result, exchange in entry.crossings:
            confirmed = result.status == "confirmed"
            finding = _finding(entry.project, result.summary, severity="high" if confirmed else "medium",
                               confidence=result.confidence, evidence=result.evidence, cls="idor", url=exchange.url)
            yield finding, result, exchange
        if (seen := _observed(entry)) is not None:
            yield seen, None, None
    for secret in report.secrets:
        yield _secret(secret), None, None


class PublicBackendValidator(Validator):
    """Registry entry for the check. It runs once per engagement from the legs stage
    (public_backend_run.py), never on a captured exchange."""
    name = LEG
    finding_classes = {FINDING_CLASS}
    active = True
    effects = frozenset({fx.READS, fx.USES_CREDENTIALS})
    mechanism_version = "1"

    def __init__(self, *, allowed_hosts=None, shared_projects=(), run_context=None):
        self.allowed_hosts = list(allowed_hosts or [])
        self.shared_projects = [str(p) for p in shared_projects or ()]
        self.run_context = run_context

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        return False

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        why = f"{LEG}: runs once per engagement, not on a captured request; nothing was sent"
        return ValidationResult(LEG, "skipped", finding.vulnerability_class, summary=why, limitation=why)


__all__ = ["FINDING_CLASS", "LEG", "PublicBackendValidator", "Report", "check_projects", "exchange_of",
           "finding_records"]
