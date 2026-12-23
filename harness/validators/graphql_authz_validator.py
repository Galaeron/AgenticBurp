"""GraphQL object-level authorization (graphql-authz-20261201, WSTG-APIT-99).

`cross_identity` replays GET reads only and `idor_read` swaps ids in a URL only, so a
GraphQL query sent by POST was never replayed as another identity and an id argument
inside a GraphQL document was never swapped. This leg does both, on a captured GraphQL
request made by a run identity A (POST JSON {query, variables, operationName}, POST
application/graphql, or GET ?query=), parsed by harness/graphql_document.py -- never
guessed. Query operations only: a mutation or subscription is never sent, and every
document the leg builds is checked query-only before it goes out.

Target: the first top-level field of the selected operation with an id-like argument
(`id`, `*Id`, `*_id`, `uuid`, or any argument whose variable is declared `ID`), with a
literal or variable value; failing that (owner question 27), the first id-like key inside
an input object (`order(input: {orderId: 7})`, literal, a variable inside it, or a
variable holding the object), swapped the same way. A relay node id (base64 `Type:id`) is decoded; a swapped id
is re-encoded the same way. Its object reference for the ownership ledger is
`<endpoint>/<field>/<id>` (`<endpoint>/<Type>/<raw id>` for a relay id), e.g.
`http://host/graphql/order/7`: declare owners there (authz.owners), or let
self_ownership's observed objects answer. With self_ownership on, its GraphQL rule
(owner question 25) binds each identity from a captured `me` / `viewer` / `currentUser`
`{ id }` answer and an object to the account its owner field names; the leg feeds it
the GraphQL captures it holds, and only when they bind nobody (and the own answer
names an owner) does it send one viewer query per identity (graphql_authz_checks).

GraphQL answers a denial with HTTP 200: a field whose `data.<key>` is null next to an
authorization-looking error (or HTTP 401/403) is a denial; a 200 with data is not
proof by itself. Sends, in order (each check runs only if the earlier ones confirmed
nothing, and `checks` can switch one off):

  baseline      A's query as A (must return A's object at the target key), and the same
                query with no credential (the anonymous control).
  replay        B replays A's query unchanged, for each other run identity B (up to
                max_identities). cross_identity's rules: B's data matches A's object
                (identity_compare.evaluate on the field's value), the anonymous replay
                is a denial, and the ledger says B is not entitled to A's object.
                Without ownership it is a lead (supported), never a confirmation.
  id swap       A's query with the id set to another account's object id (from the
                ledger's objects of another identity, B's own captured responses of the
                same field, or validators.graphql_authz.candidate_ids). idor_read's
                rules: the foreign object differs from A's own and from a made-up
                absent id's answer, its anonymous replay is a denial, and the ledger
                places it with another account (else an inconclusive candidate).
  alias batch   one request asking the field twice, as two aliases: A's own id and the
                foreign id (one send). Confirmed only when the own alias returns A's
                object and the foreign alias the foreign one, under the id swap's
                controls (the absent-id answer and the foreign id's anonymous replay).
  function level  (check `function_level`, off unless listed; owner question 27) an
                admin identity's query field that no lower-privilege identity's capture
                asks for, sent as each lower-privilege identity: class bfla, confirmed
                when one gets data and a held control holds (the anonymous replay is
                denied, or the same document with an unknown field name is refused).

Never another account's object contents in a finding: ids, field and argument names
only. Gated: registered only with `validators.graphql_authz.enabled` (off by default);
needs `validators.active_enabled`; scope-gated; every send through the run's transport
and counted against `max_sends_per_operation` per operation per run. A POSTed query is
MUTATING to the safety gate unless `validators.graphql_authz.query_as_read` is true
(safety_gate._graphql_query_read, the open owner decision); while it is MUTATING the
leg needs `allow_mutating_replay` and a per-case ceiling
(`mutating_ceiling_by_check.graphql_authz`), and sends nothing without them.
"""
from __future__ import annotations

import copy
import json
import re
import secrets
import uuid
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from harness import graphql_document as gql
from harness import guardrails, identity_compare, scope_lock
from harness.models import Finding, HttpExchange
from . import effects as fx
from .authz_id_variants import SendBudget
from .base import ValidationResult, Validator
from .send_failures import attach_guardrail, ceiling_guardrail

NAME = "graphql_authz"
CHECKS = ("replay", "id_swap", "alias_batch", "function_level")
DEFAULT_CHECKS = ("replay", "id_swap", "alias_batch")   # function_level ships off
DEFAULTS = {"enabled": False, "query_as_read": False, "checks": list(DEFAULT_CHECKS),
            "max_sends_per_operation": 20, "max_identities": 2, "max_foreign_ids": 3,
            "candidate_ids": [], "timeout": 10.0}
# Read once per operation and run; the cap's measured worst case is in HANDOFF.md.
MIN_MUTATING_SENDS = 2       # the baseline and its anonymous control
_ID_ARG = re.compile(r"^(?:id|uuid|.+Id|.+_id|.+Uuid|.+_uuid)$")
_AUTH_ERROR = re.compile(
    r"unauthori[sz]ed|forbidden|not authori[sz]ed|access denied|permission|not allowed|"
    r"unauthenticated|not authenticated|authentication required|log ?in|sign ?in|"
    r"insufficient (?:scope|privilege)", re.IGNORECASE)
_DROP = frozenset({"host", "content-length", "transfer-encoding", "connection"})
_OWN_ALIAS, _FOREIGN_ALIAS, _FOREIGN_VAR = "agbOwn", "agbForeign", "agbForeignId"


def settings(validators_cfg: dict | None) -> dict:
    """`validators.graphql_authz` merged over the defaults."""
    raw = (validators_cfg or {}).get(NAME, {}) or {}
    out = dict(DEFAULTS)
    if isinstance(raw, dict):
        out.update(raw)
    for key in ("max_sends_per_operation", "max_identities", "max_foreign_ids"):
        out[key] = max(0, int(out.get(key) or 0))
    checks = out.get("checks")
    out["checks"] = [c for c in CHECKS if isinstance(checks, (list, tuple)) and c in checks]
    if not isinstance(out.get("candidate_ids"), (list, tuple)):
        out["candidate_ids"] = []
    return out


def _content_type(exchange: HttpExchange) -> str:
    return next((v for k, v in (exchange.request_headers or {}).items()
                 if k.lower() == "content-type"), "")


def captured_request(exchange: HttpExchange):
    """(GraphQLRequest, "") for a captured GraphQL request, else (None, why)."""
    return gql.parse_request(exchange.method, exchange.url, exchange.request_body,
                             _content_type(exchange))


@dataclass
class Target:
    index: int               # position of the field in the operation's selections
    field: str
    key: str                 # response key (alias or name)
    arg: str                 # the argument, or "input.orderId" for an id in an input object
    value: object            # the id value sent (int or str)
    var: str | None          # the variable carrying it, or None for a literal
    relay: tuple | None      # (type, raw id, style) for a relay node id
    collection: str          # the ledger's object segment: field name, or relay type
    top: str = ""            # the top-level argument holding the id ("" = arg)
    path: tuple = ()         # keys inside that argument's literal object down to the id
    var_path: tuple = ()     # keys inside the variable's JSON value down to the id

    def __post_init__(self):
        self.top = self.top or self.arg

    @property
    def raw_id(self) -> str:
        return self.relay[1] if self.relay else str(self.value)


def _leaf(req, op, index, sel, top, path, key, value, var_path=()) -> "Target | None":
    """A Target when the value under `key` (an argument, or a key inside one) is an id."""
    var = value.name if isinstance(value, gql.Variable) else None
    declared = op.variable(var) if var and not var_path else None
    if not (_ID_ARG.match(key) or (declared is not None and declared.type.base() == "ID")):
        return None
    if var is not None and not var_path:
        if var not in req.variables:
            if not (declared and declared.has_default):
                return None
            value = declared.default
        else:
            value = req.variables[var]
    if isinstance(value, bool) or not isinstance(value, (int, str)) or value == "":
        return None
    relay = gql.decode_relay_id(value) if isinstance(value, str) else None
    label = ".".join((top,) + tuple(path) + tuple(var_path))
    return Target(index, sel.name, sel.response_key, label, value, var, relay,
                  relay[0] if relay else sel.name, top, tuple(path), tuple(var_path))


def _nested(req, op, index, sel, top, value, path=(), depth=3):
    """Targets for the id-like keys inside an input object argument (owner question
    27): a literal object, a variable inside one, or a variable holding the object."""
    if depth <= 0:
        return
    if isinstance(value, gql.ObjectValue):
        for key, sub in value.fields:
            if isinstance(sub, gql.ObjectValue) or (isinstance(sub, gql.Variable)
                                                   and isinstance(req.variables.get(sub.name), dict)):
                yield from _nested(req, op, index, sel, top, sub, path + (key,), depth - 1)
            else:
                hit = _leaf(req, op, index, sel, top, path + (key,), key, sub)
                if hit is not None:
                    yield hit
    elif isinstance(value, gql.Variable) and isinstance(req.variables.get(value.name), dict):
        def walk(obj, var_path, left):
            for key, sub in obj.items():
                if isinstance(sub, dict) and left > 1:
                    yield from walk(sub, var_path + (key,), left - 1)
                elif not isinstance(sub, (dict, list)):
                    hit = _leaf(req, op, index, sel, top, path, key, sub, var_path + (key,))
                    if hit is not None:
                        hit.var = value.name
                        yield hit
        yield from walk(req.variables[value.name], (), depth)


def find_target(req) -> "Target | None":
    """The first top-level field of the selected operation with an id-like argument;
    failing that, the first id-like key inside an input object argument."""
    op = req.operation()
    fields = [(i, s) for i, s in enumerate(op.selections)
              if isinstance(s, gql.Field) and not s.name.startswith("__")]
    for index, sel in fields:
        for arg, value in sel.arguments:
            hit = _leaf(req, op, index, sel, arg, (), arg, value)
            if hit is not None:
                return hit
    for index, sel in fields:
        for arg, value in sel.arguments:
            for hit in _nested(req, op, index, sel, arg, value):
                return hit
    return None


def candidate_shape(exchange: HttpExchange, checks=None) -> str:
    """"" when the capture is a GraphQL query this leg can test, else why not. With
    `function_level` in `checks`, a query with no id-like argument is a candidate too
    (its fields are the function-level check's input)."""
    req, why = captured_request(exchange)
    if req is None:
        return why
    if req.operation().type != "query":
        return f"the selected operation is a {req.operation().type}; only queries are sent"
    if find_target(req) is None and not ("function_level" in (checks or ())
                                         and query_fields(req)):
        return "no top-level field of the query takes an id-like argument"
    return ""


def query_fields(req) -> list:
    """(index, Field) of the selected query's top-level data fields: not introspection
    and not a self-scoped viewer field."""
    from harness.self_ownership import GRAPHQL_VIEWER_FIELDS
    return [(i, s) for i, s in enumerate(req.operation().selections)
            if isinstance(s, gql.Field) and not s.name.startswith("__")
            and s.name not in GRAPHQL_VIEWER_FIELDS]


def _set_json(obj, path: tuple, value):
    if not path:
        return value
    out = copy.deepcopy(obj) if isinstance(obj, dict) else {}
    out[path[0]] = _set_json(out.get(path[0]), path[1:], value)
    return out


def _set_ast(node, path: tuple, value):
    if not path:
        return value
    return gql.ObjectValue([(k, _set_ast(v, path[1:], value) if k == path[0] else v)
                            for k, v in node.fields])


def _coerce(target: Target, raw: str):
    """A foreign/absent raw id in the captured value's form (relay re-encoded, an
    integer kept an integer)."""
    if target.relay:
        return gql.encode_relay_id(target.relay[0], raw, target.relay[2])
    if isinstance(target.value, int) and str(raw).lstrip("-").isdigit():
        return int(raw)
    return str(raw)


def _made_up(target: Target) -> str:
    raw = target.raw_id
    if raw.isdigit():
        return str(10 ** max(len(raw), 6) + 987654)
    if len(raw) == 36 and raw.count("-") == 4:
        return str(uuid.uuid4())
    return "agb-absent-" + secrets.token_hex(3)


def _with_value(req, target: Target, value) -> tuple[str, dict]:
    """(document text, variables) with the target's id set to `value`."""
    variables = copy.deepcopy(dict(req.variables))
    if target.var is not None:
        variables[target.var] = _set_json(variables.get(target.var), target.var_path, value)
        return req.query, variables
    doc = copy.deepcopy(req.document)
    field = doc.operation(req.operation_name).selections[target.index]
    field.arguments = [(k, _set_ast(v, target.path, value) if k == target.top else v)
                       for k, v in field.arguments]
    return gql.print_document(doc), variables


def _alias_batch(req, target: Target, foreign) -> tuple[str, dict, str, str]:
    """(document text, variables, own key, foreign key): the target field asked twice."""
    doc = copy.deepcopy(req.document)
    op = doc.operation(req.operation_name)
    keys = {s.response_key for s in op.selections if isinstance(s, gql.Field)}
    own = op.selections[target.index]
    if own.alias is None and _OWN_ALIAS not in keys:
        own.alias = _OWN_ALIAS
    other = copy.deepcopy(own)
    other.alias = _FOREIGN_ALIAS if _FOREIGN_ALIAS not in keys else _FOREIGN_ALIAS + "2"
    variables = copy.deepcopy(dict(req.variables))
    if target.var is not None:
        declared = op.variable(target.var)
        op.variables.append(gql.VariableDefinition(_FOREIGN_VAR, copy.deepcopy(declared.type)))
        variables[_FOREIGN_VAR] = _set_json(variables.get(target.var), target.var_path, foreign)
        new_value = gql.Variable(_FOREIGN_VAR)
    else:
        new_value = foreign
    other.arguments = [(k, _set_ast(v, target.path, new_value) if k == target.top else v)
                       for k, v in other.arguments]
    op.selections.insert(target.index + 1, other)
    return gql.print_document(doc), variables, own.response_key, other.alias


def field_outcome(out, key: str) -> tuple[str, object]:
    """("object", value) | ("denied", why) | ("null", why) | ("error", why) | ("unsent",
    why) for one send's answer at `data.<key>`. An authorization-looking error next to a
    null field, or HTTP 401/403, is a denial; a null with no such error is not."""
    if out is None:
        return "unsent", "not sent"
    status = out.status
    if status in (401, 403):
        return "denied", f"HTTP {status}"
    if status is None or not 200 <= status < 300:
        return "error", f"HTTP {status}"
    try:
        doc = json.loads(out.body or "")
    except ValueError:
        return "error", f"HTTP {status}, not a JSON body"
    if not isinstance(doc, dict):
        return "error", f"HTTP {status}, not a GraphQL response"
    data = doc.get("data")
    value = data.get(key) if isinstance(data, dict) else None
    if value is not None and value != [] and value != {}:
        return "object", value
    errors = doc.get("errors") if isinstance(doc.get("errors"), list) else []
    mine = [e for e in errors if isinstance(e, dict)
            and (not e.get("path") or (isinstance(e.get("path"), list) and e["path"][:1] == [key]))]
    for err in mine:
        text = json.dumps({"m": err.get("message"), "x": err.get("extensions")}, default=str)
        if _AUTH_ERROR.search(text):
            return "denied", f"HTTP {status}, data.{key} null with an authorization error"
    return "null", f"HTTP {status}, data.{key} null" + (" with a non-authorization error"
                                                       if mine else "")


def _canon(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _probe(outcome, out) -> identity_compare.Probe:
    kind, value = outcome
    artifact = getattr(out, "artifact_id", "") or ""
    if kind == "object":
        return identity_compare.Probe(200, _canon(value), artifact_id=artifact)
    return identity_compare.Probe(403 if kind == "denied" else 404 if kind == "null"
                                  else (getattr(out, "status", 0) or 0), kind,
                                  artifact_id=artifact)


class GraphQLAuthzValidator(Validator):
    name = NAME
    mechanism_class = "idor"
    finding_classes = {"idor", "bola", "broken_object_level_authorization",
                       "insecure_direct_object_reference", "graphql idor", "graphql_idor",
                       "graphql bola", "graphql_bola"}
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})

    def __init__(self, *, allowed_hosts=None, timeout: float = 10.0, config: dict | None = None,
                 ownership=None, run_context=None):
        self.allowed_hosts = list(allowed_hosts or [])
        self.timeout = timeout
        self.settings = dict(config or settings({}))
        self.ownership = ownership
        self.run_context = run_context
        # Other run identities' captured exchanges (the chain sets them): B's own reads
        # of the same field name B's object ids. Never a model's text.
        self.captured: list = []
        self._attempted: set = set()

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        from harness import access_control_gate
        cls = finding.vulnerability_class or ""
        if not (Validator.applies(self, finding, exchange) or cls.lower() == "graphql"
                or access_control_gate._is_access_control_class(cls)):
            return False
        return not candidate_shape(exchange, self.settings.get("checks"))

    def claims_class(self, finding: Finding, exchange: HttpExchange | None = None) -> bool:
        return Validator.applies(self, finding, exchange)

    # -- results -------------------------------------------------------------------
    def _result(self, status, summary, *, evidence="", raw=None, confidence=0.0,
                control="", limitation="", guardrail=None, cls="idor"):
        return ValidationResult(
            self.name, status, cls, confidence=confidence, confirmed=status == "confirmed",
            summary=summary, evidence=evidence, raw_output=json.dumps(raw or {}, sort_keys=True),
            control_outcome=control, limitation=limitation,
            guardrail=guardrail.to_dict() if guardrail else None,
            mechanism_classes=(cls,) if status == "confirmed" else ())

    def _skip(self, why: str, guardrail=None) -> ValidationResult:
        return self._result("skipped", why + "; nothing was sent", limitation=why, guardrail=guardrail)

    # -- sends ---------------------------------------------------------------------
    def _request(self, text: str, variables: dict, op_name=False) -> tuple[str, str, str | None]:
        """(method, url, body) for a document in the captured request's own form;
        `op_name` names the operation when it is not the captured one."""
        req, url = self._req, self._exchange.url
        op_name = req.operation_name if op_name is False else op_name
        if req.transport == "get":
            parts = urlsplit(url)
            pairs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
                     if k not in ("query", "variables")]
            pairs.append(("query", text))
            if variables:
                pairs.append(("variables", json.dumps(variables)))
            if op_name != req.operation_name:
                pairs = [(k, v) for k, v in pairs if k != "operationName"]
                pairs += [("operationName", op_name)] if op_name else []
            return "GET", urlunsplit(parts._replace(query=urlencode(pairs))), None
        if req.transport == "raw":
            return "POST", url, text
        obj = {"query": text}
        if variables or "variables" in self._captured_keys:
            obj["variables"] = variables
        if op_name:
            obj["operationName"] = op_name
        return "POST", url, json.dumps(obj)

    async def _send(self, text: str, variables: dict, creds: dict, *, bound: bool,
                    op_name=False):
        """One send of a query document through the run's transport, or None when it was
        not sent (budget spent, not query-only, refused). `creds` are identity credential
        headers: bound to their run session with `bound`, else a one-check ephemeral
        session, so self_ownership never binds an identity to what a probe returned."""
        from harness.run_context import is_identity_credential_header
        run = self.run_context
        method, url, body = self._request(text, variables, op_name)
        ok, why = (gql.query_only_body(body, url) if method == "POST"
                   else gql.document_is_query_only(
                       text, self._req.operation_name if op_name is False else op_name))
        if not ok:   # never reached: the leg builds queries only (defence in depth)
            self._refused.append(why)
            return None
        if not self._budget.take(1):
            self._spent = True
            return None
        merged = {**self._base_headers, **dict(creds or {})}
        cred = {k: v for k, v in merged.items() if is_identity_credential_header(k)}
        plain = {k: v for k, v in merged.items() if not is_identity_credential_header(k)}
        ref = None
        if cred:
            if bound:
                ref, _ = run.sessions.bind_headers(cred)
            if ref is None:
                key = frozenset(cred.items())
                ref = self._ephemeral.get(key)
                if ref is None:
                    ref = f"graphql-authz-ephemeral-{uuid.uuid4().hex[:8]}"
                    run.sessions.register(ref, ref, headers=cred, allowed_origins=[url],
                                          ephemeral=True)
                    self._ephemeral[key] = ref
        else:
            ref = self._anon_ref
        self.sends += 1
        out = await run.target_transport().send(
            method, url, capability=self.name, session_ref=ref, headers=plain, body=body,
            case_ref=self._case, max_redirects=0)
        if not out.executed:
            self._refused.append(out.error or out.outcome)
            self._held = self._held or guardrails.from_outcome(out)   # G2a: the first guardrail met
            return None
        return out

    # -- dispatch ------------------------------------------------------------------
    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        from harness.run_context import is_identity_credential_header
        from harness.safety_gate import ActionRiskTier
        run = self.run_context
        if run is None:
            return self._skip("the GraphQL authorization checks need a run context")
        if self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            return self._skip(f"host {urlsplit(exchange.url).hostname!r} out of scope", guardrails.make("scope"))
        if self.settings.get("enabled") is not True:
            return self._skip("validators.graphql_authz.enabled is off",
                              guardrails.make("check_disabled", check=self.name))
        if not run.gate.config.active_enabled:
            return self._skip("the GraphQL authorization checks need validators.active_enabled",
                              guardrails.make("active_disabled"))
        req, why = captured_request(exchange)
        if req is None:
            return self._skip(f"not a GraphQL request this leg replays: {why}")
        why = candidate_shape(exchange, self.settings["checks"])
        if why:
            return self._skip(why)
        if not self.settings["checks"]:
            return self._skip("every graphql_authz check is switched off")
        headers = {k: v for k, v in (exchange.request_headers or {}).items()
                   if k.lower() not in _DROP}
        a_creds = {k: v for k, v in headers.items() if is_identity_credential_header(k)}
        if not a_creds:
            return self._skip("the capture carries no credential, so there is no principal A "
                              "whose query could be replayed")
        self._req, self._exchange = req, exchange
        try:
            self._captured_keys = set(json.loads(exchange.request_body or "{}")) \
                if req.transport == "json" else set()
        except ValueError:
            self._captured_keys = set()
        if req.transport != "get":
            method, url, body = self._request(req.query, req.variables)
            tier = run.gate.classify(method, body=body, url=url, validator_name=self.name)
            if tier == ActionRiskTier.HARD_DENIED:
                return self._skip("the captured query matches a hard-denied pattern", guardrails.make("hard_deny"))
            if tier != ActionRiskTier.SAFE:
                gate = run.gate.config
                if not gate.allow_mutating_replay:
                    return self._skip(
                        "a POSTed GraphQL query is MUTATING to the safety gate: it needs "
                        "validators.graphql_authz.query_as_read (owner decision, off) or "
                        "validators.allow_mutating_replay",
                        guardrails.make("owner_flag", setting=guardrails.OWNER_FLAGS[self.name][0],
                                        consequence=guardrails.OWNER_FLAGS[self.name][1] + "; or set "
                                        "validators.allow_mutating_replay, which sends it as a write"))
                if run.gate.mutating_headroom(None, self.name)[2] < MIN_MUTATING_SENDS:
                    return self._skip(
                        "a POSTed GraphQL query is MUTATING to the safety gate and "
                        f"mutating_ceiling_by_check.{self.name} is below {MIN_MUTATING_SENDS}",
                        ceiling_guardrail(run.gate, None, self.name, MIN_MUTATING_SENDS))
        target = find_target(req)
        # No id-like argument: only the function-level check has an input.
        checks = list(self.settings["checks"]) if target else ["function_level"]
        parts = urlsplit(exchange.url)
        op = req.operation()
        op_key = (getattr(run, "run_id", ""), parts.netloc, parts.path, op.name or "",
                  target.field if target else "", target.arg if target else "function_level")
        if op_key in self._attempted:
            return self._skip("this operation was already tested in this run")
        self._attempted.add(op_key)
        self._base_headers = {k: v for k, v in headers.items()
                              if not is_identity_credential_header(k)}
        if req.transport != "get" and not any(k.lower() == "content-type"
                                              for k in self._base_headers):
            self._base_headers["Content-Type"] = ("application/graphql" if req.transport == "raw"
                                                  else "application/json")
        table = getattr(run, "_graphql_authz_budgets", None)
        if table is None:
            table = {}
            try:
                run._graphql_authz_budgets = table
            except Exception:
                pass
        budget_key = (parts.scheme, parts.netloc, parts.path, op.name or "",
                      target.field if target else "")
        self._budget = table.setdefault(budget_key,
                                        SendBudget(self.settings["max_sends_per_operation"]))
        self._spent, self._ephemeral, self._refused, self.sends = False, {}, [], 0
        self._held, self._binding = None, ""
        self._case = f"{self.name}:{secrets.token_hex(4)}"
        self._anon_ref = next((s.session_id for s in run.sessions.identities()
                               if s.principal_id == "anonymous"), None)
        try:
            return await self._run(target, a_creds, checks)
        finally:
            for ref in self._ephemeral.values():
                try:
                    await run.sessions.unregister(ref)
                except Exception:
                    pass

    # -- identities and ownership --------------------------------------------------
    def _principal(self, session):
        from harness import principals
        if session is None:
            return None
        return session.principal or principals.Principal(
            id=session.principal_id, role=session.role or "user", provisional=True)

    def _ledger(self):
        ledger = self.ownership or getattr(self.run_context, "ownership", None)
        so = getattr(self.run_context, "self_ownership", None)
        if ledger is None and so is not None:
            from harness.principals import OwnershipLedger
            ledger = OwnershipLedger()
            ledger.self_observed = so
        return ledger

    def _object_url(self, target: Target, raw_id: str) -> str:
        parts = urlsplit(self._exchange.url)
        return f"{parts.scheme}://{parts.netloc}{parts.path.rstrip('/')}/{target.collection}/{raw_id}"

    def _decide(self, principal, target: Target, raw_id: str):
        """(AuthzDecision, provenance) for `principal` reading the object at raw_id."""
        from harness import principals
        unknown = (principals.AuthzDecision.UNKNOWN, "")
        ledger = self._ledger()
        if ledger is None or principal is None or not hasattr(ledger, "authorization_source"):
            return unknown
        ref = principals.object_reference(self._object_url(target, raw_id),
                                          run_id=getattr(self.run_context, "run_id", "") or "")
        decision, source, provenance = ledger.authorization_source(principal, ref, "GET")
        if decision == principals.AuthzDecision.UNAUTHORIZED and principal.provisional \
                and source != "self_observed":
            return unknown    # a credential alias cannot be compared with a declared owner
        kind = "self-observed" if source == "self_observed" else "declared"
        return decision, f"{kind} ownership ({provenance})" if provenance else kind

    def _foreign_ids(self, target: Target, a_session, others) -> list[str]:
        """Raw ids of another identity's objects of the target's collection: the
        ledger's declared or self-observed objects, B's own captured reads of the same
        field, then validators.graphql_authz.candidate_ids."""
        from harness.self_ownership import _stem
        out: list[str] = []
        want = _stem(target.collection)

        def add(raw):
            raw = str(raw or "").strip()
            if raw and raw != target.raw_id and raw not in out:
                out.append(raw)

        ledger = self._ledger()
        for s in others:
            for src in (ledger, getattr(ledger, "self_observed", None)):
                try:
                    owned = src.owned_objects(s.principal_id) if src is not None else []
                except Exception:
                    owned = []
                for seg, oid in owned:
                    if _stem(seg) == want:
                        add(oid)
        other_refs = {s.session_id for s in others}
        for ex in self.captured or []:
            try:
                ref, _ = self.run_context.sessions.bind_headers(ex.request_headers or {})
                if ref not in other_refs or urlsplit(ex.url).path != urlsplit(self._exchange.url).path:
                    continue
                req, _why = captured_request(ex)
                theirs = find_target(req) if req is not None else None
                if theirs is None or theirs.field != target.field:
                    continue
                if field_outcome(_Answer(ex), theirs.key)[0] != "object":
                    continue
                if bool(theirs.relay) != bool(target.relay) or (
                        target.relay and theirs.relay[0] != target.relay[0]):
                    continue
                add(theirs.raw_id)
            except Exception:
                continue
        for raw in self.settings.get("candidate_ids") or ():
            add(raw)
        return out[:self.settings["max_foreign_ids"]]

    # -- the checks ----------------------------------------------------------------
    async def _run(self, target: "Target | None", a_creds: dict, checks: list) -> ValidationResult:
        from . import graphql_authz_checks as more
        run, req = self.run_context, self._req
        ref, _ = run.sessions.bind_headers(a_creds)
        a_session = run.sessions.get(ref)
        a = self._principal(a_session)
        a_pid = a_session.principal_id if a_session is not None else ""
        others = [s for s in run.sessions.identities()
                  if s.principal_id not in (a_pid, "anonymous") and s.headers
                  and frozenset(s.headers.items()) != frozenset(a_creds.items())]
        lines: dict[str, str] = {}
        own_out = await self._send(req.query, req.variables, a_creds, bound=True)
        own = field_outcome(own_out, target.key) if target else None
        if own is not None and own[0] != "object":
            for c in checks:
                if c != "function_level":
                    lines[c] = (f"unavailable: A's own query did not return an object at "
                                f"data.{target.key} ({own[1]})")
            if "function_level" not in checks:
                return attach_guardrail(self._finish(target, lines, None), self._held,
                                        "the refused sends")
        anon_out = await self._send(req.query, req.variables, {}, bound=False)
        anon = field_outcome(anon_out, target.key) if target else None
        ctx = {"own": own, "own_out": own_out, "anon": anon, "anon_out": anon_out, "a": a,
               "absent": None, "foreign_anon": {}}
        if target is not None and own[0] == "object":
            await more.bind_accounts(self, target, ctx, a_creds, others)   # owner question 25
        found, rank = None, {"confirmed": 3, "supported": 2, "inconclusive": 1}
        for check in checks:
            if check in lines:
                continue
            if check == "replay":
                got, lines[check] = await self._replay(target, ctx, others)
            elif check == "id_swap":
                got, lines[check] = await self._id_swap(target, ctx, a_creds, a_session, others)
            elif check == "alias_batch":
                got, lines[check] = await self._alias(target, ctx, a_creds, a_session, others)
            else:
                got, lines[check] = await more.function_level(self, ctx, a_session, others)
            # The strongest result stands: a confirmation, then a lead, then a candidate.
            if got is not None and (found is None or rank[got[0]] > rank[found[0]]):
                found = got
            if found is not None and found[0] == "confirmed":
                break
        return attach_guardrail(self._finish(target, lines, found, own_out), self._held, "the refused sends")

    async def _replay(self, target, ctx, others):
        from harness.principals import AuthzDecision
        if ctx["anon"][0] == "object":
            return None, ("inconclusive: the anonymous replay returned an object, so the "
                          "query is not shown to be access-controlled")
        if ctx["anon"][0] != "denied":
            return None, (f"inconclusive: the anonymous replay was not a denial "
                          f"({ctx['anon'][1]})")
        if not others:
            return None, "unavailable: the run has no second identity"
        candidate = _probe(ctx["own"], ctx["own_out"])
        anon = _probe(ctx["anon"], ctx["anon_out"])
        held, lead = [], None
        for b in others[:self.settings["max_identities"]]:
            out = await self._send(self._req.query, self._req.variables,
                                   {k: v for k, v in b.headers.items()}, bound=True)
            got = field_outcome(out, target.key)
            who = b.name or b.principal_id
            if got[0] == "unsent":
                return None, f"incomplete: the replay as {who} was not sent"
            if got[0] != "object":
                held.append(f"{who} ({got[1]})")
                continue
            attempt = _probe(got, out)
            ev = identity_compare.evaluate("authorization_boundary_compare", False, candidate,
                                           candidate, attempt, anon)
            if ev.verdict != identity_compare.Verdict.CONFIRMED:
                held.append(f"{who} (its data.{target.key} is not A's object)")
                continue
            decision, provenance = self._decide(self._principal(b), target, target.raw_id)
            if decision == AuthzDecision.UNAUTHORIZED:
                op = self._req.operation()
                summary = (f"IDOR confirmed (GraphQL cross-identity replay): identity {who} "
                           f"replayed {ctx['a'].id if ctx['a'] else 'A'}'s query "
                           f"{op.name or '(anonymous)'} and data.{target.key} returned the "
                           f"protected {target.collection} {target.raw_id} while the "
                           f"anonymous replay was denied")
                evidence = (f"{provenance} does not entitle {who} to {target.collection} "
                            f"{target.raw_id}. As {who}, the captured query (field "
                            f"{target.field}, argument {target.arg}) returned an object "
                            f"matching the owner's own answer; with no credential it was "
                            f"refused ({ctx['anon'][1]}). {ev.detail}. Object contents redacted; "
                            f"query operations only.")
                return ("confirmed", summary, evidence, out, [ctx["anon_out"]],
                        {"identity": who}), "confirmed"
            if decision == AuthzDecision.AUTHORIZED:
                held.append(f"{who} (entitled by {provenance})")
                continue
            lead = lead or (who, ev.detail)
        if lead is not None:
            who, detail = lead
            return ("supported", f"LEAD (not confirmed): {who} replayed the GraphQL query and "
                    f"data.{target.key} matched the owner's object with the anonymous replay "
                    f"denied, but ownership of {target.collection} {target.raw_id} is not "
                    f"declared or observed", f"Declare the owner of "
                    f"{self._object_url(target, target.raw_id)} (authz.owners) to decide. "
                    f"{detail}", None, [], {}), f"lead: {who} matched, ownership unknown"
        return None, "held: " + "; ".join(held)

    async def _absent(self, target, ctx, a_creds):
        if ctx["absent"] is None:
            text, variables = _with_value(self._req, target, _coerce(target, _made_up(target)))
            out = await self._send(text, variables, a_creds, bound=False)
            ctx["absent"] = (field_outcome(out, target.key), out)
        return ctx["absent"]

    async def _foreign_anon(self, target, ctx, raw):
        if raw not in ctx["foreign_anon"]:
            text, variables = _with_value(self._req, target, _coerce(target, raw))
            out = await self._send(text, variables, {}, bound=False)
            ctx["foreign_anon"][raw] = (field_outcome(out, target.key), out)
        return ctx["foreign_anon"][raw]

    async def _judge_foreign(self, target, ctx, a_creds, raw, got):
        """idor_read's rules for a foreign object `got` = (outcome, out): (verdict, line)
        with verdict "confirmed" / "candidate" / "held"."""
        from harness.principals import AuthzDecision
        if got[0][0] == "unsent":
            return "candidate", f"{raw}: not sent"
        if got[0][0] != "object":
            return "held", f"{raw}: {got[0][1]}"
        if _canon(got[0][1]) == _canon(ctx["own"][1]):
            return "held", f"{raw}: returned A's own object"
        absent = await self._absent(target, ctx, a_creds)
        if absent[0][0] in ("unsent", "error"):
            return "candidate", f"{raw}: the absent-id control failed ({absent[0][1]})"
        if absent[0][0] == "object" and _canon(absent[0][1]) == _canon(got[0][1]):
            return "held", f"{raw}: the same answer as a made-up id (no real object)"
        anon = await self._foreign_anon(target, ctx, raw)
        if anon[0][0] == "object":
            return "candidate", f"{raw}: also served without credentials (public)"
        if anon[0][0] != "denied":
            return "candidate", f"{raw}: the anonymous replay was not a denial ({anon[0][1]})"
        decision, provenance = self._decide(ctx["a"], target, raw)
        if decision == AuthzDecision.UNAUTHORIZED:
            return "confirmed", provenance
        if decision == AuthzDecision.AUTHORIZED:
            return "held", f"{raw}: A's own object by {provenance}"
        return "candidate", (f"{raw}: a protected foreign object, but its owner is not "
                             f"declared or observed")

    def _crossing(self, check, target, raw, provenance, attack, ctx, absent_out, anon_out,
                  how):
        label = {"id_swap": "GraphQL id swap", "alias_batch": "GraphQL alias batch"}[check]
        summary = (f"IDOR confirmed ({label}): {how} returned another account's protected "
                   f"{target.collection} {raw} to this session")
        evidence = (f"As the captured principal, field {target.field} with argument "
                    f"{target.arg} set to {target.collection} {raw}"
                    f"{' (relay id, re-encoded)' if target.relay else ''} returned an object "
                    f"that differs from this principal's own {target.raw_id} and from a "
                    f"made-up id's answer ({ctx['absent'][0][1]}); the same query without "
                    f"credentials was refused ({ctx['foreign_anon'][raw][0][1]}). {provenance} "
                    f"places it with another account. Object contents redacted; query "
                    f"operations only.")
        return ("confirmed", summary, evidence, attack, [absent_out, anon_out],
                {"foreign_id": raw})

    async def _id_swap(self, target, ctx, a_creds, a_session, others):
        foreigns = self._foreign_ids(target, a_session, others)
        if not foreigns:
            return None, ("unavailable: no foreign id (the ledger lists no other identity's "
                          f"{target.collection}, no other identity's captured read of "
                          f"{target.field}, no candidate_ids)")
        held, cands = [], []
        for raw in foreigns:
            text, variables = _with_value(self._req, target, _coerce(target, raw))
            out = await self._send(text, variables, a_creds, bound=False)
            verdict, line = await self._judge_foreign(
                target, ctx, a_creds, raw, (field_outcome(out, target.key), out))
            if verdict == "confirmed":
                return self._crossing(
                    "id_swap", target, raw, line, out, ctx, ctx["absent"][1],
                    ctx["foreign_anon"][raw][1],
                    f"the {target.arg} argument of {target.field} set to another account's "
                    f"id"), "confirmed"
            (cands if verdict == "candidate" else held).append(line)
        if cands:
            return ("inconclusive", f"IDOR candidate (unconfirmed, GraphQL id swap): "
                    f"{cands[0]}", "; ".join(cands + held), None, [], {}), \
                "candidate: " + "; ".join(cands)
        return None, "held: " + "; ".join(held)

    async def _alias(self, target, ctx, a_creds, a_session, others):
        foreigns = self._foreign_ids(target, a_session, others)
        if not foreigns:
            return None, "unavailable: no foreign id"
        held, cands = [], []
        for raw in foreigns:
            text, variables, own_key, foreign_key = _alias_batch(
                self._req, target, _coerce(target, raw))
            out = await self._send(text, variables, a_creds, bound=False)
            mine = field_outcome(out, own_key)
            if mine[0] == "unsent":
                cands.append(f"{raw}: not sent")
                continue
            if mine[0] != "object" or _canon(mine[1]) != _canon(ctx["own"][1]):
                held.append(f"{raw}: the own alias did not return A's object ({mine[1]})"
                            if mine[0] != "object" else f"{raw}: the own alias changed")
                continue
            verdict, line = await self._judge_foreign(
                target, ctx, a_creds, raw, (field_outcome(out, foreign_key), out))
            if verdict == "confirmed":
                return self._crossing(
                    "alias_batch", target, raw, line, out, ctx, ctx["absent"][1],
                    ctx["foreign_anon"][raw][1],
                    f"one request asking {target.field} for this session's own id and "
                    f"another account's id as two aliases"), "confirmed"
            (cands if verdict == "candidate" else held).append(line)
        if cands:
            return ("inconclusive", f"IDOR candidate (unconfirmed, GraphQL alias batch): "
                    f"{cands[0]}", "; ".join(cands + held), None, [], {}), \
                "candidate: " + "; ".join(cands)
        return None, "held: " + "; ".join(held)

    def _finish(self, target, lines, found, baseline=None) -> ValidationResult:
        op = self._req.operation()
        where = (f"{'GET' if self._req.transport == 'get' else 'POST'} "
                 f"{urlsplit(self._exchange.url).path} {op.name or '(anonymous query)'}")
        raw = {"operation": where, "field": target.field if target else None,
               "argument": target.arg if target else None,
               "relay": bool(target and target.relay), "checks": lines, "sends": self.sends,
               "max_sends_per_operation": self.settings["max_sends_per_operation"]}
        if self._refused:
            raw["not_sent"] = self._refused[:5]
        if self._binding:
            raw["ownership_binding"] = self._binding
        if found is not None:
            status, summary, evidence, attack, controls, extra = found
            extra = dict(extra)
            cls = extra.pop("finding_class", "idor")
            raw.update(extra)
            conf = {"confirmed": 0.9, "supported": 0.55}.get(status, 0.4)
            res = self._result(status, summary, evidence=evidence, raw=raw, confidence=conf,
                               control="inconclusive" if status != "confirmed" else "", cls=cls)
            return res.with_artifacts(baseline=baseline, attack=attack, controls=controls)
        text = "; ".join(f"{c}: {v}" for c, v in lines.items()) or "no check ran"
        ran = [v for v in lines.values() if not v.startswith("unavailable")]
        if ran and all(v.startswith("held") for v in ran) and not self._spent:
            return self._result(
                "not_confirmed", f"GraphQL object authorization held on {where}: {text}",
                raw=raw, confidence=0.7, control="control_held")
        if self._spent:
            text += f"; max_sends_per_operation ({self.settings['max_sends_per_operation']}) spent"
        return self._result("inconclusive", f"GraphQL object authorization not decided on "
                                            f"{where}: {text}", raw=raw, control="inconclusive",
                            limitation=text)


class _Answer:
    """A captured exchange's response in the shape field_outcome reads."""

    def __init__(self, exchange: HttpExchange):
        self.status = exchange.response_status
        self.body = exchange.response_body or ""
