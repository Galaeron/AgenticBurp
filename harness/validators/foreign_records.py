"""Whose data an answer holds, for the checks that make a server read one value two ways.

A value the caller may not have is *wanted* when the run can tell what it would give: the id of
an object that `authz.owners` or the ownership ledger gives to somebody else; a value another
identity of the run was served on the same address; or a value the address was seen refusing,
where records carry the value itself. `Wanted.gives(answer)` then says whether an answer holds
exactly that. An answer that only repeats the value, beside the caller's own data or beside
an error, does not.

Nothing is sent here.
"""
from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from functools import partial
from typing import Any
from urllib.parse import urlsplit

from harness import principals, read_bodies
from harness.access_shown import _REFUSES, access_shown, refusal
from harness.models import HttpExchange
from harness.naming import object_key
from harness.security import is_identity_credential_header
from . import query_injection_grammar as g
from .injection_targets import _name_words
from .idor_read_validator import _OWNER_FIELD
from .probe_inputs import captured, same_address

MAX_WANTED = 2
_ID_NAME = re.compile(r"^(?:id|uuid|guid|key|ref|no|number)$|(?:_id|Id|ID|_ref|Ref|_no|_uuid|Uuid)$")
_ID_TAIL = re.compile(r"(?:[_-]?(?:id|uuid|ref|no))$", re.I)
# Keys that say what state something is in: a stand-in for a withheld record has them too.
_STATE = frozenset("status state access visibility visible result code available availability outcome phase permission "
                   "kind type success ok found exists deleted archived hidden locked note info hint".split())
_EMPTY = re.compile(r"[-+]?0*(?:[.,]0*)?|(?:n/?a|none|null|nil|undefined|unknown|unavailable|not (?:available|found|allowed|"
                    r"visible|shown)|hidden|private|restricted|withheld|removed|deleted|redacted|forbidden|denied|"
                    r"no access|access denied|empty|false|no|tbd)\.?|\W+", re.I)
# Keys of a record that says why it is not shown.
_SAYS_NO = re.compile(r"^(?:error|errors|denied|forbidden|reason|message|status_?code)$", re.I)


def succeeded(out) -> bool:
    return out is not None and out.status is not None and 200 <= out.status < 300


def refused(out, granted) -> bool:
    """Whether the application itself turned this request down, where it granted `granted`. A
    server error or a throttled answer says nothing."""
    if out is None or out.status is None or out.status in (429,) or out.status >= 500:
        return False
    return bool(refusal(out.status, out.body or "", granted.body or ""))


def answer_records(text: str | None) -> list[dict]:
    """The records of an answer: a collection's, or the one object it is."""
    found = g.records(text)
    if found is not None:
        return found
    try:
        one = read_bodies.read_object(json.loads(text or ""))
    except (TypeError, ValueError, RecursionError):
        return []
    return [one] if one else []


def _stable(record: dict) -> dict:
    """A record without the values a server rewrites by itself."""
    return {k: v for k, v in record.items() if not read_bodies._VOLATILE_KEY.match(read_bodies._norm(k))}


def _data(record: dict, echoes: Iterable[Any] = ()) -> dict[str, str]:
    """What a record says beyond its id: no state or code, no time, no empty or stand-in value, and
    nothing that only repeats one of `echoes`, the values that were asked for."""
    ident = g.identity(record).split("=", 1)[0]
    asked = [str(e) for e in (record.get(ident, ""), *echoes) if str(e)]
    found = {}
    for key, value in record.items():
        name = str(key)
        if key == ident or _STATE & set(_name_words(name)) or read_bodies._VOLATILE_KEY.match(read_bodies._norm(name)) \
                or read_bodies._TIMESTAMP_KEY.search(name) or isinstance(value, (bool, dict, list)) or value is None:
            continue
        text = str(value).strip()
        for echo in asked:          # "Order 42" and "/orders/42" repeat the id
            text = re.sub(rf"(?<![^\W_]){re.escape(echo)}(?![^\W_])", "", text).strip()
        if text and not _EMPTY.fullmatch(text) and not (len(text) < 80 and _REFUSES.search(text)):
            found[name] = text
    return found


def is_other_record(record: dict, own: dict | None, echoes: Iterable[Any] = ()) -> bool:
    """Whether `record` holds data of its own: not an error, a mask or a stand-in for what is
    withheld, and not the caller's record `own` under another id."""
    if any(_SAYS_NO.match(str(k)) and v not in (None, "", [], {}) for k, v in record.items()):
        return False
    if read_bodies._masked_paths(record):
        return False
    data = _data(record, echoes)
    if own is None:
        return len(data) >= 2
    mine = _data(own)
    shared = [k for k in data if k in mine]
    if any(_OWNER_FIELD.match(k) and mine[k] == data[k] for k in shared):
        return False
    return any(mine[k] != data[k] for k in shared)


@dataclass(frozen=True)
class Wanted:
    """A value the caller is refused, and how to see what it would give."""
    value: Any
    why: str
    account: str                        # the run identity or declared owner it belongs to, "" unknown
    # (answer, the answers to requests that must not be granted) -> whether it holds the value's data
    gives: Callable[[Any, list], bool]
    must_be_refused: bool = True        # its request alone has to be turned down, not only answered without the data


def _either(first: Callable[[Any, list], bool], second: Callable[[Any, list], bool], out: Any, refusals: list) -> bool:
    return first(out, refusals) or second(out, refusals)


class Records:
    """One input of one captured request: who asks, and who owns what comes back."""

    def __init__(self, run, ownership, exchange: HttpExchange, name: str, value: Any):
        self.run, self.exchange, self.name, self.value = run, exchange, name, value
        self.in_path = False                # the input is a part of the path: `value_in` compares the addresses itself
        self.own: dict | None = None        # the first record of the captured request's answer
        self.base: list[dict] = []
        self.ledger = self._ledger(ownership)
        self.caller, self.known = self._caller()
        self._bases = self._addresses()

    # -- who asks ----------------------------------------------------------------------------
    def _ledger(self, ownership):
        ledger = ownership or getattr(self.run, "ownership", None)
        observed = getattr(self.run, "self_ownership", None)
        if ledger is None and observed is not None:
            ledger = principals.OwnershipLedger()
            ledger.self_observed = observed
        return ledger

    def _caller(self) -> tuple[list[principals.Principal], bool]:
        """(the caller under each of its names, whether the run knows whose capture this is)."""
        creds = {k: v for k, v in (self.exchange.request_headers or {}).items() if is_identity_credential_header(k)}
        if not creds:
            return [principals.Principal.anonymous()], True
        session = self.run.sessions.get(self.run.sessions.bind_headers(creds)[0])
        if session is None:
            return [principals.Principal(id="captured", provisional=True)], False
        known = not session.ephemeral and session.session_id != "captured"
        names = dict.fromkeys(n for n in (session.principal_id, session.name) if n)
        role = session.role or "user"
        return [session.principal or principals.Principal(id=n, role=role, provisional=not known) for n in names], known

    @property
    def is_run_identity(self) -> bool:
        return self.known and not self.caller[0].is_anonymous

    def run_identity(self, account: str) -> bool:
        return any(account in (s.principal_id, s.name) for s in self.run.sessions.identities()
                   if s.principal_id != principals.ANON)

    # -- who owns ----------------------------------------------------------------------------
    def _addresses(self) -> list[str]:
        """The addresses an object this request names may be declared under, without its id."""
        parts = urlsplit(self.exchange.url)
        origin, path = f"{parts.scheme}://{parts.netloc}", (parts.path or "/").rstrip("/")
        parent = path.rsplit("/", 1)[0]
        stem = object_key(_ID_TAIL.sub("", self.name))
        kinds = {object_key(s) for s in path.split("/") if s} | ({stem} if stem else set())
        found = [path, parent] + ([f"{parent}/{stem}s", f"/{stem}s"] if stem else [])
        for segments, _fact in self.ledger.declared_objects() if self.ledger is not None else ():
            if len(segments) >= 2 and object_key(segments[-2]) in kinds:
                found.append("/" + "/".join(segments[:-1]))
        return list(dict.fromkeys(origin + p for p in found if p))

    def owner_of(self, object_id: str) -> str:
        """Who somebody else is that this object belongs to, or "" (the caller's own, shared,
        public, or unknown)."""
        if self.ledger is None or not object_id or "/" in object_id:
            return ""
        owner = ""
        for base in self._bases:
            ref = principals.object_reference(f"{base}/{object_id}", run_id=getattr(self.run, "run_id", "") or "")
            for me in self.caller:
                decision, _source, provenance = self.ledger.authorization_source(me, ref, "GET")
                if decision == principals.AuthzDecision.AUTHORIZED:
                    return ""
                if decision == principals.AuthzDecision.UNAUTHORIZED and not owner:
                    fact = self.ledger.lookup(ref, "GET")
                    owner = (fact.owner_principal_id if fact is not None else "") or provenance or "another account"
        return owner

    def owned_by_caller(self, object_id: str) -> bool:
        """Whether this object is the caller's and nobody else's: declared or seen to be created by
        this run identity, not public, not shared."""
        if self.ledger is None or not self.is_run_identity or not object_id or "/" in object_id:
            return False
        for base in self._bases:
            ref = principals.object_reference(f"{base}/{object_id}", run_id=getattr(self.run, "run_id", "") or "")
            fact = self.ledger.lookup(ref, "GET")
            if fact is not None and (fact.public or fact.authenticated or fact.shared_with
                                     or fact.owner_principal_id not in {p.id for p in self.caller}):
                return False        # a permission over it is not ownership
            for me in self.caller:
                if self.ledger.authorization_source(me, ref, "GET")[0] == principals.AuthzDecision.AUTHORIZED:
                    return True
        return False

    def learn(self, answer) -> None:
        """The captured request's own answer: what the caller gets anyway."""
        self.base = answer_records(answer.body)
        self.own = self.base[0] if self.base else None

    def foreign(self, answer) -> dict[str, str]:
        """object id -> owner for the records of an answer that are somebody else's."""
        found = {}
        for record in answer_records(answer.body)[:200] if succeeded(answer) else ():
            ident = g.id_value(record)
            if ident and (owner := self.owner_of(ident)) and is_other_record(record, self.own):
                found[ident] = owner
        return found

    # -- what the caller may not have -----------------------------------------------------------
    def wanted(self, value_in: Callable[[HttpExchange], Any], *, run_accounts: bool = False) -> list[Wanted]:
        """At most MAX_WANTED values to ask for; `value_in` reads this input of another capture.
        `run_accounts`: only what belongs to another identity of the run."""
        found: dict[str, Wanted] = {}
        for want in (*self._by_owner(), *self._by_capture(value_in)):
            if run_accounts and not self.run_identity(want.account):
                continue
            known = found.get(str(want.value))
            found[str(want.value)] = want if known is None else replace(
                known, gives=partial(_either, known.gives, want.gives))
        return list(found.values())[:MAX_WANTED]

    def _names_an_object(self) -> bool:
        return bool(_ID_NAME.search(self.name)) or any(g.id_value(r) == str(self.value) for r in self.base[:1])

    def _by_owner(self) -> Iterable[Wanted]:
        if self.ledger is None or not self._names_an_object():
            return
        declared = self.ledger.declared_objects()
        ids = [str(segments[-1]) for segments, _fact in declared]
        observed = getattr(self.ledger, "self_observed", None)
        for session in self.run.sessions.identities():
            if observed is None:
                break
            ids += [oid for _kind, oid in observed.owned_objects(session.principal_id)]
        numeric, related = str(self.value).isdigit(), False
        for oid in dict.fromkeys(ids):
            if oid == str(self.value) or oid.isdigit() != numeric or not (owner := self.owner_of(oid)):
                continue
            related = True
            yield Wanted(int(oid) if isinstance(self.value, int) else oid, f"object {oid} belongs to {owner}", owner,
                         partial(self._holds_object, oid), must_be_refused=False)
        # Declared under an address this request does not name: only a refusal ties the two together.
        for segments, fact in declared if not related else ():
            oid, owner = str(segments[-1]), fact.owner_principal_id
            allowed = {owner, *fact.shared_with}
            if self.known and owner and not allowed & {p.id for p in self.caller} \
                    and not (fact.public or fact.authenticated) and oid != str(self.value) and oid.isdigit() == numeric:
                yield Wanted(int(oid) if isinstance(self.value, int) else oid, f"object {oid} belongs to {owner}", owner,
                             partial(self._holds_id, oid))

    def _by_capture(self, value_in: Callable[[HttpExchange], Any]) -> Iterable[Wanted]:
        mine = self._credentials(self.exchange)
        prop, _how = g.map_property(self.name, str(self.value), self.base) if self.base else ("", "")
        for other in captured(self.run):
            value = value_in(other) if self.in_path or same_address(other, self.exchange) else None
            if value is None or type(value) is not type(self.value) or str(value) in ("", str(self.value)):
                continue
            status = other.response_status or 0
            if 200 <= status < 300 and (theirs := self._credentials(other)) and theirs != mine:
                account = self.run.sessions.identity_principal(other.request_headers)
                if account and account not in {p.id for p in self.caller}:
                    yield Wanted(value, f"{account} was served {value!r} on this address", account,
                                 partial(self._holds_answer, other.response_body or ""))
            elif status in (401, 403) and prop:
                yield Wanted(value, f"this address was seen refusing {value!r}", "",
                             partial(self._holds_value, prop, str(value).lower()))

    def _holds_object(self, object_id: str, out: Any, _refusals: list) -> bool:
        return object_id in self.foreign(out)

    def _holds_id(self, object_id: str, out: Any, _refusals: list) -> bool:
        return succeeded(out) and any(g.id_value(record) == object_id and is_other_record(record, self.own)
                                      for record in answer_records(out.body))

    def _holds_answer(self, served: str, out: Any, refusals: list) -> bool:
        """The answer another identity was served. Of records, one that identity had and nobody else
        does must be there with every value it had; a page must show what sets it apart."""
        theirs = answer_records(served)
        if not theirs:
            return bool(access_shown((out.status, out.body or ""), (200, served),
                                     [(n.status, n.body or "") for n in refusals]))
        if not succeeded(out):
            return False
        common = [_stable(r) for n in refusals for r in answer_records(n.body)]
        got = [_stable(r) for r in answer_records(out.body)]
        return any(len(want) > 1 and want in got and want not in common for want in map(_stable, theirs))

    def _holds_value(self, prop: str, value: str, out: Any, _refusals: list) -> bool:
        return succeeded(out) and any(str(record.get(prop)).lower() == value
                                      and is_other_record(record, self.own, (value, record.get(prop)))
                                      for record in answer_records(out.body))

    @staticmethod
    def _credentials(exchange: HttpExchange) -> dict[str, str]:
        return {k.lower(): v for k, v in (exchange.request_headers or {}).items() if is_identity_credential_header(k)}
