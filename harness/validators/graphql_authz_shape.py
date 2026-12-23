"""What a captured GraphQL query offers the graphql_authz leg: its settings, the operation
and object id it targets, the documents the leg builds from it, and how one answer reads.
Pure: no sends."""
from __future__ import annotations

import copy
import json
import re
import secrets
import uuid
from dataclasses import dataclass

from harness import graphql_document as gql
from harness import identity_compare
from harness.models import HttpExchange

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
    out: dict = dict(DEFAULTS)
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
    raw_errors = doc.get("errors")
    errors = raw_errors if isinstance(raw_errors, list) else []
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
