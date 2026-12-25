"""GraphQL endpoint checks (WSTG-APIT-99): introspection, credential fields, batching.

Only the model prompt covered GraphQL. This leg asks the endpoint for its schema and
reads the answer. Queries go as GET first (`?query=`), which any gate admits; a server
that takes only POST is asked that way when the run may send writes, because the gate
counts every POST as one. The leg never sends a mutation.

Confirmed when the endpoint returns its own `__schema` with object types. That is low
severity on its own. It is raised to high when a read-only query with no required
argument, chosen from that schema, returns a non-empty value of a field whose name is a
credential (password, secret, token, api key, private key). Values are never quoted. A
placeholder, a token that may be the caller's own and a value the request carried do not
count (graphql_credentials.py).
Accepting several operations in one request is reported as evidence, not as a flaw.

When introspection is refused, `validators.graphql.suggestions` (off as shipped) recovers field
names from the server's "Did you mean ..." error texts and asks the same credential question
with them (graphql_suggestions.py). Recovered names alone are an observation.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from harness import global_throttle, security
from harness.control_outcome import INCONCLUSIVE, PARTIAL_COVERAGE
from harness.models import Finding, HttpExchange
from harness.path_keys import GRAPHQL_PATH
from . import effects as fx, graphql_credentials as gc, graphql_suggestions as gs
from .base import ValidationResult, Validator
from .injection_targets import replay_headers
from .readiness import Refusal
from .routing import LabelRule

INTROSPECTION = (
    "{__schema{queryType{name}mutationType{name}types{kind name fields{name "
    "args{name type{kind}defaultValue}type{kind name ofType{kind name ofType{kind name "
    "ofType{kind name}}}}}}}}")
_OPERATION = re.compile(r"^\s*(?:(?:query|mutation|subscription|fragment)\b[^{]*)?\{")
_MAX_FIELD_QUERIES = 5


def names_graphql(vulnerability_class: str | None) -> bool:
    """A class about the GraphQL endpoint itself. "GraphQL SQL injection" and "GraphQL
    IDOR" name another flaw on that endpoint, and belong to that flaw's own check."""
    from harness.categories import canonicalize
    low = (vulnerability_class or "").lower()
    return canonicalize(low) == "graphql" or ("graphql" in low and "introspection" in low)


def is_graphql_request(exchange: HttpExchange) -> bool:
    """A GraphQL-named path, or a captured `query` that is GraphQL syntax."""
    parts = urlsplit(exchange.url or "")
    if GRAPHQL_PATH.search(parts.path):
        return True
    query = dict(parse_qsl(parts.query)).get("query", "")
    if not query:
        try:
            doc = json.loads(exchange.request_body or "")
        except (TypeError, ValueError):
            return False
        doc = doc[0] if isinstance(doc, list) and doc else doc
        query = str(doc.get("query") or "") if isinstance(doc, dict) else ""
    return bool(_OPERATION.match(query)) and query.rstrip().endswith("}")


def _document(body: str | None):
    try:
        return json.loads(body or "")
    except (TypeError, ValueError):
        return None


def schema_of(body: str | None) -> dict | None:
    doc = _document(body)
    data = doc.get("data") if isinstance(doc, dict) else None
    schema = data.get("__schema") if isinstance(data, dict) else None
    types = schema.get("types") if isinstance(schema, dict) else None
    if not isinstance(types, list) or not any(
            isinstance(t, dict) and t.get("kind") == "OBJECT" and t.get("fields") for t in types):
        return None
    return schema


def _named_type(ref) -> tuple[str, str]:
    while isinstance(ref, dict) and ref.get("ofType"):
        ref = ref["ofType"]
    return ((ref.get("kind") or "", ref.get("name") or "") if isinstance(ref, dict) else ("", ""))


def _fields(schema: dict, name: str) -> list[dict]:
    for t in schema.get("types") or []:
        if isinstance(t, dict) and t.get("name") == name:
            return [f for f in t.get("fields") or [] if isinstance(f, dict) and f.get("name")]
    return []


def credential_queries(schema: dict) -> list[tuple[str, tuple[str, ...]]]:
    """(root query field, credential field names of the type it returns), for root
    fields callable without a required argument."""
    out = []
    for f in _fields(schema, (schema.get("queryType") or {}).get("name") or "Query"):
        required = [a for a in f.get("args") or [] if isinstance(a, dict)
                    and (a.get("type") or {}).get("kind") == "NON_NULL" and a.get("defaultValue") is None]
        kind, returned = _named_type(f.get("type"))
        if required or kind != "OBJECT":
            continue
        # A field that itself needs an argument, or returns an object, cannot be
        # selected bare; names only, so nothing else is fetched.
        names = tuple(sub["name"] for sub in _fields(schema, returned)
                      if gc.CREDENTIAL.match(sub["name"]) and _named_type(sub.get("type"))[0] == "SCALAR"
                      and not sub.get("args"))
        if names:
            out.append((f["name"], names[:6]))
    return out[:_MAX_FIELD_QUERIES]


@dataclass
class _Asked:
    """What the credential-field queries built from the schema returned."""
    tried: int = 0
    leaked: list[str] = field(default_factory=list)
    attack: Any = None
    notes: list[str] = field(default_factory=list)      # filled fields that do not count, and why

    held: list[str] = field(default_factory=list)       # queries that decided nothing, and why

    def text(self) -> str:
        if not self.tried:
            return ""
        out = (f" {self.tried} read-only credential-field quer{'y' if self.tried == 1 else 'ies'} sent; "
               + (f"values returned by {'; '.join(self.leaked)} (withheld)" if self.leaked
                  else "none returned a value that counts" if self.notes else "none returned a value"))
        out += f"; not counted: {'; '.join(self.notes[:6])}" if self.notes else ""
        return out + (f"; not decided: {'; '.join(self.held)}" if self.held else "") + "."


class GraphqlValidator(Validator):
    name = "graphql"
    finding_classes = {"graphql", "graphql introspection", "graphql_introspection",
                       "graphql-introspection", "graphql security"}
    mechanism_class = "graphql"
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})

    # The GraphQL endpoint itself (introspection); another flaw on it goes to that flaw's leg.
    engagement_labels = LabelRule(extra=lambda label: names_graphql(label))

    @classmethod
    def readiness(cls, q):
        if not is_graphql_request(q.exchange):
            return Refusal("unsupported", "not_graphql", "the capture is not a GraphQL request")
        q.mechanism = "graphql.introspection"
        return None

    def __init__(self, allowed_hosts=None, timeout: float = 10.0, run_context=None,
                 suggestions: bool = False, max_suggestion_sends: int = gs.DEFAULT_SENDS):
        self.suggestions = suggestions is True
        self.max_suggestion_sends = gs.send_limit(max_suggestion_sends)
        self.allowed_hosts = allowed_hosts or []
        self.timeout = timeout
        self.run_context = run_context

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        return names_graphql(finding.vulnerability_class)

    def _result(self, status, summary, **extra) -> ValidationResult:
        return ValidationResult(self.name, status, "graphql", summary=summary,
                                mechanism_classes=("graphql", "graphql_introspection", "api_security"),
                                **extra)

    def _no_schema(self, endpoint, answer, posted) -> ValidationResult:
        """The result when neither GET nor POST introspection returned a schema."""
        if not posted.executed:
            return self._result(
                "skipped", f"GET introspection returned no schema (HTTP {answer.status}) and a POST "
                           f"was refused by the run ({posted.outcome}); a server that takes only POST "
                           f"needs validators.allow_mutating_replay")
        why = gs.undecided(answer) if answer.ok else ""
        if why:
            return self._unanswered(endpoint, why)
        doc = _document(answer.body)
        speaks = isinstance(doc, dict) and ("errors" in doc or "data" in doc)
        if not answer.ok or not speaks:
            return self._result("skipped", f"the endpoint did not answer as GraphQL (HTTP {answer.status})")
        return self._result("not_confirmed", f"introspection is refused at {endpoint} "
                                             f"(HTTP {answer.status}, no __schema).", confidence=0.7)

    def _unanswered(self, endpoint: str, why: str) -> ValidationResult:
        return self._result("inconclusive", f"the introspection query at {endpoint} was not decided ({why}); "
                                            f"not a negative result.", control_outcome=INCONCLUSIVE)

    async def _credential_fields(self, schema, ask, judge) -> _Asked:
        """Ask the schema's credential-named fields that need no argument."""
        asked = _Asked()
        for root, names in credential_queries(schema):
            asked.tried += 1
            out = await ask("{%s{%s}}" % (root, " ".join(names)))
            doc = _document(out.body) if out.ok else None
            data = doc.get("data") if isinstance(doc, dict) else None
            read = judge(root, data.get(root) if isinstance(data, dict) else None, names)
            asked.notes += read.notes
            if not read.proved:
                why = gs.undecided(out) if out.ok else f"not answered ({out.outcome})"
                asked.held += [f"{root}: {why}"] if why else []
            else:
                asked.leaked.append(f"{root}{{{', '.join(sorted(read.proved))}}}")
                asked.attack = out
        return asked

    async def _from_suggestions(self, finding, endpoint, refused, ask, judge, control, read, posted) -> ValidationResult:
        """The credential-field question with the names the server's error texts suggest
        (graphql_suggestions). `refused` is the result without them; `read` and `posted` are the
        GET and POST answers to the introspection query. Names alone never confirm."""
        # The first method the endpoint already answered as GraphQL in this run.
        method = next((name for name, answered in (
            ("GET", gs.usable(control) and gs.refuses_introspection(read)),
            ("POST", gs.refuses_introspection(posted))) if answered), "")
        if not method:
            return refused if refused.status == "skipped" else self._undecided(
                refused, "the endpoint answered no ordinary query, so no field name was asked for")
        if method == "GET" and not posted.executed:
            why = gs.undecided(read)
            refused = self._unanswered(endpoint, why) if why else self._result(
                "not_confirmed", f"introspection is refused at {endpoint} over GET (HTTP {read.status}, no "
                                 f"__schema); not asked over POST, which the run refused ({posted.outcome}).",
                confidence=0.7, control_outcome=PARTIAL_COVERAGE)
        probe = gs.SuggestionProbe(lambda query: ask(query, method), self.max_suggestion_sends,
                                   gc.CREDENTIAL.match, judge)
        found = await probe.run()
        if found.leaked:
            result = self._result("confirmed", f"GraphQL returns stored credentials at {endpoint}: "
                                               f"{'; '.join(found.leaked)}", confidence=0.95, severity="high",
                                  evidence=found.text())
            # Not proof of introspection: a finding that claims it keeps its own verdict, and
            # this one is filed under the class graphql.
            result.mechanism_classes = ("graphql", "api_security")
            result.own_subject = "introspection" in (finding.vulnerability_class or "").lower()
            return result.with_artifacts(baseline=found.baseline, attack=found.attack, controls=(found.control,))
        refused.evidence = found.text()
        if found.names():
            refused.observation = True
            refused.summary += f" Observation: its error texts name fields: {found.listed()}."
        elif found.echo:
            refused.summary += f" Its suggestions do not count: {found.echo}."
        if found.held:
            return self._undecided(refused, f"credential fields by suggested names: {'; '.join(found.held[:4])}",
                                   found.guardrail)
        return refused

    @staticmethod
    def _undecided(refused: ValidationResult, why: str, guardrail: dict | None = None) -> ValidationResult:
        """`refused` as not tested: something was held back, so it is no negative."""
        if refused.status == "not_confirmed":
            refused.status, refused.confidence, refused.control_outcome = "inconclusive", 0.0, INCONCLUSIVE
        refused.summary = f"{refused.summary.rstrip()} Not tested: {why}."
        refused.guardrail = refused.guardrail or guardrail
        return refused

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        ctx = self.run_context
        if ctx is None:
            return self._result("skipped", "GraphQL queries need a run context")
        if not is_graphql_request(exchange):
            return self._result("skipped", "the captured request is not a GraphQL operation")
        from harness.run_context import TypedRequest
        from .transport import bind_session
        session_ref, headers = bind_session(ctx, replay_headers(exchange))
        headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
        parts = urlsplit(exchange.url)
        endpoint = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        case_ref = getattr(finding, "finding_id", "") or ""

        async def execute(request):
            await global_throttle.acquire(self.run_context)
            return await ctx.target_transport().execute(
                request, capability=self.name, session_ref=session_ref, case_ref=case_ref,
                max_redirects=0)

        async def ask(payload, method):
            if method == "GET":
                return await execute(TypedRequest(
                    "GET", f"{endpoint}?{urlencode({'query': payload})}", headers=headers))
            body = json.dumps(payload if isinstance(payload, list) else {"query": payload})
            return await execute(TypedRequest(
                "POST", endpoint, headers={**headers, "Content-Type": "application/json"}, body=body))

        session = ctx.sessions.get(session_ref)
        carried = gc.Carried([*map(str, (exchange.request_headers or {}).values()), exchange.url or "",
                              exchange.request_body or "",
                              *map(str, (session.headers if session else {}).values())])

        # What the leg sends carries no credential: no session, no credential header, no login in
        # the address, no session id in the path. The captured query and body are not sent.
        anonymous = (session_ref is None and not any(security.is_credential_header(name) for name in headers)
                     and "@" not in parts.netloc and ";" not in parts.path)

        def judge(root, value, names):
            return gc.judge(root, value, names, carried, anonymous=anonymous)

        control = await ask("{__typename}", "GET")
        method, answer = "GET", await ask(INTROSPECTION, "GET")
        schema = schema_of(answer.body) if answer.ok else None
        if schema is None:
            posted = await ask(INTROSPECTION, "POST")
            read = answer
            if posted.executed and posted.ok:
                method, answer = "POST", posted
                schema = schema_of(posted.body)
        if schema is None:
            refused = self._no_schema(endpoint, answer, posted)
            if not self.suggestions:
                return refused
            return await self._from_suggestions(finding, endpoint, refused, ask, judge, control, read, posted)

        objects = [t for t in schema["types"] if isinstance(t, dict) and t.get("kind") == "OBJECT"
                   and not str(t.get("name")).startswith("__")]
        mutations = _fields(schema, (schema.get("mutationType") or {}).get("name") or "")
        asked = await self._credential_fields(schema, lambda query: ask(query, method), judge)
        leaked, attack = asked.leaked, asked.attack or answer
        evidence = (f"{method} introspection returned {len(objects)} object types and "
                    f"{len(mutations)} mutations"
                    + (f" ({', '.join(m['name'] for m in mutations[:8])})" if mutations else "") + "."
                    + asked.text())
        if method == "POST":
            batch = await ask([{"query": "{__typename}"}] * 2, "POST")
            batched = _document(batch.body) if batch.ok else None
            if isinstance(batched, list) and len(batched) == 2:
                evidence += " Batched operations are accepted, so a per-request rate limit does not count them."
        summary = (f"GraphQL returns stored credentials at {endpoint}: {'; '.join(leaked)}" if leaked else
                   f"GraphQL introspection is enabled at {endpoint}: the whole schema is readable")
        result = self._result("confirmed", summary, confidence=0.95,
                              severity="high" if leaked else "low", evidence=evidence)
        result.attack_artifact_id = attack.artifact_id or ""
        if attack is not answer:
            result.baseline_artifact_id = answer.artifact_id or ""
            result.control_artifact_ids = (control.artifact_id,) if control.artifact_id else ()
        else:
            result.baseline_artifact_id = control.artifact_id or ""
        return result
