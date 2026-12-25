"""Field names a GraphQL server gives away in its error texts, for the graphql leg.

Runs only after an endpoint that answers as GraphQL refused introspection, and only with
validators.graphql.suggestions on. Many servers answer an unknown field with the names it
resembles. This module asks for misspelt names of a short fixed list, reads the names in the
answers, and asks the leg's credential-field question with them. Every query is a read-only
`{...}` document; there is no text here that could be a mutation or carry an argument.

The wordings read (copied as patterns, no code):
- graphql-js 16.9.0, src/jsutils/didYouMean.ts and src/validation/rules/FieldsOnCorrectTypeRule.ts;
  14.0.0 words it the same. Apollo Server 4.11.2 (packages/server/package.json) runs graphql-js.
- graphql-core 3.2.6, src/graphql/pyutils/did_you_mean.py and validation/rules/fields_on_correct_type.py.
- graphql-php 15.18.1, src/Validator/Rules/FieldsOnCorrectType.php.
- gqlparser 2.5.20 (gqlgen), validator/rules/fields_on_correct_type.go.
- GraphQL.NET 8.2.1, src/GraphQL/Validation/Errors/FieldsOnCorrectTypeError.cs.
- Sangria 4.2.5, modules/core/src/main/scala/sangria/validation/Violation.scala.
- Absinthe 1.7.8, lib/absinthe/phase/document/validation/fields_on_correct_type.ex.
- graphql-ruby 2.4.8, lib/graphql/static_validation/rules/fields_are_defined_on_type.rb and
  validation_context.rb.
graphql-java 22.3 (i18n/Validation.properties) and Hot Chocolate 15.1.3 (Validation/Properties/
Resources.resx) suggest nothing, so there is nothing to read from them.

A page that repeats what it is sent proves nothing: a made-up name that resembles no field goes
out first and again in every probe, and a suggestion for it, or one that repeats a sent word,
discards everything.
"""
from __future__ import annotations

import json
import re
import secrets
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from harness import destructive_urls, guardrails
from .graphql_credentials import Judged

DEFAULT_SENDS = 30
HARD_MAX_SENDS = 60
MAX_LISTED = 20
_MAX_ROOTS = 5          # recovered root fields asked for an object, as many as the schema path asks
_MAX_CREDENTIALS = 6    # credential names per root field, as there
_BATCH = 8              # misspelt names per query: servers report every unknown field of one

ROOT_WORDS = (
    "users", "user", "me", "viewer", "currentUser", "accounts", "account", "customers",
    "customer", "admins", "admin", "members", "employees", "profile", "sessions", "session",
    "allUsers", "getUsers", "listUsers", "userList", "clients", "settings", "config", "orders")
FIELD_WORDS = (
    "password", "passwordHash", "hashedPassword", "secret", "clientSecret", "apiKey", "privateKey",
    "accessToken", "refreshToken", "resetToken", "authToken", "token", "otpSecret", "totpSecret",
    "username", "email")

_NAME = r"[_A-Za-z][_0-9A-Za-z]{0,79}"
_IS_NAME = re.compile(_NAME)
_WORD = re.compile(r"[_0-9A-Za-z]+")
_QUOTED = re.compile(r"([\"'`])(.+?)\1")


def _listed(quote: str) -> str:
    item = f"{quote}[^{quote}]{{1,100}}{quote}"
    return rf"(?P<names>{item}(?:(?:, or |, | or ){item}){{0,9}})"


def _cannot_query(quote: str) -> re.Pattern[str]:
    return re.compile(rf"Cannot query field {quote}(?P<field>{_NAME}){quote} on type {quote}{_NAME}{quote}\."
                      rf"(?: Did you mean {_listed(quote)}\?)?")


# An unknown-field error, with the names it suggests when it suggests any. A suggestion of
# type names ("Did you mean to use an inline fragment on ...") is not read.
_UNKNOWN_FIELD = (
    _cannot_query('"'),     # graphql-js, graphql-php, gqlparser, Absinthe
    _cannot_query("'"),     # graphql-core, GraphQL.NET, Sangria
    re.compile(rf"Field '(?P<field>{_NAME})' doesn't exist on type '{_NAME}'"      # graphql-ruby
               rf"(?: \(Did you mean {_listed('`')}\?\))?"),
)
_LOGIN_NEEDED = re.compile(
    r"unauthenticated|unauthori[sz]ed|not (?:authenticated|logged ?in|signed ?in)|"
    r"authentication (?:is )?(?:required|needed|failed)|(?:please|must|need to) (?:be )?(?:log|sign)(?:ged|ned)? ?in|"
    r"(?:log|sign) ?in (?:is )?(?:required|again|first)|"
    r"(?:session|token|jwt|credentials?) (?:has |have |is |are )?(?:expired|invalid)|"
    r"(?:expired|invalid|missing) (?:session|token|jwt|credentials?)", re.IGNORECASE)


def send_limit(value: Any) -> int:
    """validators.graphql.max_suggestion_sends within 0 and the hard cap."""
    return max(0, min(int(value), HARD_MAX_SENDS))


def misspelt(word: str) -> str:
    """`word` with one letter too many: near enough for a suggestion, and no field's name."""
    return word + "q"


def _made_up() -> str:
    return "zqx" + "".join(secrets.choice("jkqvwxz") for _ in range(15))


def _errors(doc: dict) -> list[dict]:
    raw = doc.get("errors")
    return [e for e in raw[:100] if isinstance(e, dict)] if isinstance(raw, list) else []


def _message(error: dict) -> str:
    text = error.get("message")
    return text[:2000] if isinstance(text, str) else ""


def _unknown_field(error: dict) -> tuple[str, list[str]] | None:
    """(the field the server does not know, the names it suggests), or None for another error."""
    for pattern in _UNKNOWN_FIELD:
        found = pattern.match(_message(error))
        if found:
            return found["field"], [name for _, name in _QUOTED.findall(found["names"] or "")]
    return None


class Echo(Exception):
    """The answers repeat or invent names: nothing read from them counts."""


def suggested(doc: dict, query: str, made_up: str) -> list[str]:
    """The field names a GraphQL error answer to `query` suggests; Echo when the page repeats
    what was sent or suggests something for the made-up name."""
    sent, names = set(_WORD.findall(query)), []
    for error in _errors(doc):
        unknown = _unknown_field(error)
        if unknown is None or unknown[0] not in sent:
            continue
        if unknown[1] and unknown[0] == made_up:
            raise Echo("it suggests names for a made-up field that resembles nothing")
        for name in unknown[1]:
            if name in sent:
                raise Echo("a suggested name repeats the text that was sent")
            if _IS_NAME.fullmatch(name) and not name.startswith("__") and name not in names:
                names.append(name)
    return names


class _Held(Exception):
    """A query that decided nothing. `final`: the next one would fare no better."""

    def __init__(self, why: str, *, final: bool, guardrail: dict | None = None):
        super().__init__(why)
        self.why, self.final, self.guardrail = why, final, guardrail


def usable(answer) -> bool:
    """An answered `{__typename}` that shows this method reaches the GraphQL server."""
    try:
        data = _graphql(answer).get("data")
    except _Held:
        return False
    return isinstance(data, dict) and isinstance(data.get("__typename"), str)


def refuses_introspection(answer) -> bool:
    """A GraphQL answer to the introspection query that is an error, or a null schema."""
    try:
        doc = json.loads(answer.body or "") if answer.ok else None
    except ValueError:
        return False
    return isinstance(doc, dict) and (bool(_errors(doc)) or (
        isinstance(doc.get("data"), dict) and "__schema" in doc["data"]))


def _graphql(answer) -> dict:
    """The GraphQL document of an answer; _Held for one that is none: unsent, throttled,
    denied, or sent to a login page."""
    if not answer.ok:
        raise _Held(f"a query was not answered ({answer.outcome})", final=True,
                    guardrail=guardrails.from_outcome(answer) if not answer.executed else None)
    status = answer.status or 0
    if status in (401, 403) or status >= 500:
        raise _Held(f"a query was answered HTTP {status}", final=False)
    try:
        doc = json.loads(answer.body or "")
    except ValueError:
        doc = None
    if status == 429 or 300 <= status < 400 or not isinstance(doc, dict) or not ("errors" in doc or "data" in doc):
        raise _Held(f"a query was answered HTTP {status}, not by the GraphQL server", final=True)
    return doc


def _needs_login(doc: dict) -> None:
    """_Held when a GraphQL error asks for a login: an expired one is not a negative."""
    for error in _errors(doc):
        extensions = error.get("extensions")
        code = extensions.get("code") if isinstance(extensions, dict) else ""
        if _unknown_field(error) is None and _LOGIN_NEEDED.search(f"{_message(error)} {code}"):
            raise _Held("the server asks for a login", final=False)


def undecided(answer) -> str:
    """Why an answer says nothing about the endpoint (denied, throttled, failing, or it asks
    for a login), or "" for an ordinary one. An unsent query is the caller's to judge."""
    status = answer.status or 0
    if status in (401, 403, 429) or status >= 500:
        return f"HTTP {status}"
    try:
        doc = json.loads(answer.body or "")
        if isinstance(doc, dict):
            _needs_login(doc)
    except ValueError:
        pass
    except _Held as held:
        return held.why
    return ""


@dataclass
class Recovered:
    """What the suggestions gave, and what the credential question with them returned."""
    roots: list[str] = field(default_factory=list)
    fields: dict[str, list[str]] = field(default_factory=dict)     # root field -> its object's fields
    leaked: list[str] = field(default_factory=list)                # "users{passwordHash}"
    checked: int = 0            # credential queries answered
    sent: int = 0
    held: list[str] = field(default_factory=list)                  # what was not decided, and why
    notes: list[str] = field(default_factory=list)                 # filled fields that do not count, and why
    guardrail: dict | None = None
    echo: str = ""              # why nothing the page suggested counts
    unknown_accepted: bool = False
    control: Any = None         # the made-up name's answer
    baseline: Any = None        # the accepted query of the leaking root field
    attack: Any = None          # the answer that holds the credential

    def names(self) -> list[str]:
        return self.roots + [f"{root}.{name}" for root in self.roots for name in self.fields.get(root, ())]

    def listed(self) -> str:
        names = self.names()
        more = len(names) - MAX_LISTED
        return ", ".join(names[:MAX_LISTED]) + (f" and {more} more" if more > 0 else "")

    def text(self) -> str:
        """The evidence sentence; names only, never a value."""
        if self.echo:
            out = f"The page's suggestions do not count: {self.echo}; nothing was recovered."
        elif self.unknown_accepted:
            out = "A made-up field drew no error, so the page does not check names; nothing was recovered."
        elif self.names():
            out = f"The server's error texts suggest field names although introspection is refused: {self.listed()}."
        else:
            out = "The server's error texts suggested no field name."
        out += f" {self.sent} read-only suggestion quer{'y' if self.sent == 1 else 'ies'} sent"
        if self.leaked:
            out += f"; values returned by {'; '.join(self.leaked)} (withheld)"
        elif self.checked:
            out += f"; {self.checked} asked for credential fields and none returned a value"
            out += " that counts" if self.notes else ""
        if self.notes:
            out += f"; not counted: {'; '.join(self.notes[:6])}"
        if self.held:
            out += f"; not decided: {'; '.join(self.held[:4])}"
        return out + "."


class SuggestionProbe:
    """One endpoint's suggestion queries. `ask(query)` sends one through the run's transport."""

    def __init__(self, ask: Callable[[str], Awaitable[Any]], limit: int,
                 is_credential: Callable[[str], Any], judge: Callable[[str, Any, tuple[str, ...]], Judged]):
        self._ask, self.limit = ask, send_limit(limit)
        self._is_credential, self._judge = is_credential, judge
        self.made_up = _made_up()
        self.found = Recovered()

    async def _query(self, query: str) -> tuple[Any, dict]:
        if self.found.sent >= self.limit:
            raise _Held(f"validators.graphql.max_suggestion_sends ({self.limit}) is spent", final=True)
        self.found.sent += 1
        answer = await self._ask(query)
        return answer, _graphql(answer)

    async def _suggestions(self, words: Iterable[str], wrap: str) -> list[str]:
        """The names suggested for the misspelt `words`; `wrap` is the query around them."""
        words, names = list(words), []
        for at in range(0, len(words), _BATCH):
            query = wrap % " ".join([*map(misspelt, words[at:at + _BATCH]), self.made_up])
            _, doc = await self._query(query)
            _needs_login(doc)
            names += [n for n in suggested(doc, query, self.made_up) if n not in names]
        return names

    async def run(self) -> Recovered:
        found = self.found
        try:
            query = "{%s}" % self.made_up
            found.control, doc = await self._query(query)
            _needs_login(doc)
            suggested(doc, query, self.made_up)
            if not _errors(doc):
                found.unknown_accepted = True
                return found
            found.roots = await self._suggestions(ROOT_WORDS, "{%s}")
            # A recovered name is the harness's guess: one that reads as an action is listed, not asked.
            for root in [r for r in found.roots
                         if destructive_urls.state_change(f"/{r}", guessed=True) is None][:_MAX_ROOTS]:
                try:
                    await self._root(root)
                except _Held as held:
                    self._hold(held)
                    if held.final:
                        break
        except _Held as held:
            self._hold(held)
        except Echo as echo:
            # Whatever was read before is the same page's word.
            self.found = Recovered(sent=found.sent, echo=str(echo), control=found.control)
        return self.found

    def _hold(self, held: _Held) -> None:
        if held.why not in self.found.held:
            self.found.held.append(held.why)
        self.found.guardrail = self.found.guardrail or held.guardrail

    async def _root(self, root: str) -> None:
        """One recovered root field: accepted without an argument and answered with an object, then
        its fields' names, then the credential fields among them."""
        accepted, doc = await self._query("{%s{__typename}}" % root)
        if not self._answers_object(doc, root):
            _needs_login(doc)
            return
        names = await self._suggestions(FIELD_WORDS, "{%s{%%s}}" % root)
        self.found.fields[root] = names
        wanted = tuple(n for n in names if self._is_credential(n))[:_MAX_CREDENTIALS]
        if not wanted:
            return
        # Together; one name the server will not take bare (it needs an argument or a
        # selection) refuses the whole query, so they are then asked one by one.
        if not await self._credentials(root, wanted, accepted) and len(wanted) > 1:
            for name in wanted:
                await self._credentials(root, (name,), accepted)

    @staticmethod
    def _answers_object(doc: dict, root: str) -> bool:
        value = (doc.get("data") or {}).get(root) if isinstance(doc.get("data"), dict) else None
        items = value[:200] if isinstance(value, list) else [value]
        return any(isinstance(v, dict) and isinstance(v.get("__typename"), str) for v in items)

    async def _credentials(self, root: str, names: tuple[str, ...], accepted) -> bool:
        """Ask for the credential fields; False when the server refused the query itself."""
        answer, doc = await self._query("{%s{%s}}" % (root, " ".join(names)))
        data = doc.get("data")
        read = self._judge(root, data.get(root) if isinstance(data, dict) else None, names)
        hit = read.proved
        self.found.notes += read.notes
        if not hit:
            _needs_login(doc)
        if not isinstance(data, dict) or root not in data:
            return False
        self.found.checked += 1
        if hit:
            self.found.leaked.append(f"{root}{{{', '.join(sorted(hit))}}}")
            if self.found.attack is None:
                self.found.baseline, self.found.attack = accepted, answer
        return True
