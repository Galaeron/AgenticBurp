"""graphql_authz helpers (owner answers O5, 2026-12-02): GraphQL account binding for
self_ownership (owner question 25) and the function-level field check (question 27).

Both send only through the leg's own `_send` (the run's transport, the safety gate, the
per-operation budget and, while a POSTed query is MUTATING, the leg's mutating ceiling),
and every document they build is checked query-only there before it goes out.

Account binding. self_ownership's GraphQL rule binds an identity from a `me` / `viewer`
/ `currentUser` `{ id }` answer and makes the account an object's owner field names own
it. The leg first feeds the rule the GraphQL captures it holds (passive: the capture under
test and the other identities' captured reads of the same endpoint). Only when that binds
nobody, the own answer names an owner, nothing is declared for the object, and the run
records self-observed ownership at all (authz.self_observed_ownership) does it send one
viewer query per identity: `me`, `viewer`, `currentUser` in turn for A (stopping at the
first that answers, or the one a capture already used), then that field for each other
identity. Worst case 3 + max_identities sends.

Function level. An admin identity's captured query (role trust 3, principals.
TRUST_BY_ROLE) whose top-level field no lower-privilege identity's capture asks for is
sent unchanged as each lower-privilege identity (up to max_identities). Class bfla,
confirmed only when one of them gets data at that field and a held control holds: the
anonymous replay is denied, or (when it is not a denial) the same document with that
field renamed to an unknown name is refused as the low identity. A field served without
credentials is public and holds. Worst case max_identities + 1 sends (the anonymous
replay is the leg's baseline control, already sent).
"""
from __future__ import annotations

import copy
import secrets
from urllib.parse import urlsplit

from harness import graphql_document as gql

ADMIN_TRUST = 3


def _same_endpoint(v, exchange) -> bool:
    try:
        return urlsplit(exchange.url).path == urlsplit(v._exchange.url).path
    except Exception:  # boundary: an unparsable capture is another endpoint
        return False


def _session_of(v, exchange):
    ref, _ = v.run_context.sessions.bind_headers(exchange.request_headers or {})
    return v.run_context.sessions.get(ref) if ref else None


def _graphql_captures(v):
    """(exchange, GraphQLRequest, session) for the leg's GraphQL captures of this endpoint
    made by a run identity: the capture under test first."""
    from .graphql_authz_shape import captured_request
    for ex in [v._exchange, *(v.captured or [])]:
        try:
            if not _same_endpoint(v, ex):
                continue
            req, _why = captured_request(ex)
            session = _session_of(v, ex) if req is not None else None
        except Exception:  # boundary: an unparsable capture is skipped
            continue
        if session is not None:
            yield ex, req, session


def _bound(so, principal_id: str) -> bool:
    from harness.self_ownership import GRAPHQL_ACCOUNT
    return any(k.startswith(GRAPHQL_ACCOUNT + ":") for k in so.account_keys(principal_id))


async def bind_accounts(v, target, ctx, a_creds, others) -> None:
    """Bind A and the other identities to their GraphQL accounts in self_ownership:
    from the captures, else (when needed) by one viewer query per identity."""
    from harness import principals
    from harness.self_ownership import GRAPHQL_VIEWER_FIELDS, graphql_owner
    from .graphql_authz_shape import field_outcome
    run = v.run_context
    so = getattr(run, "self_ownership", None)
    if so is None:
        return
    known = ""
    for ex, req, session in _graphql_captures(v):
        so.observe(source="capture", principal_id=session.principal_id, method=ex.method,
                   url=ex.url, status=ex.response_status, response_body=ex.response_body or "",
                   request_body=ex.request_body)
        known = known or next((s.name for s in req.operation().selections
                               if isinstance(s, gql.Field) and s.name in GRAPHQL_VIEWER_FIELDS
                               and not s.arguments), "")
    a_session = run.sessions.get(run.sessions.bind_headers(a_creds)[0])
    need = [(a_creds, getattr(a_session, "principal_id", ""))] + [
        (dict(b.headers), b.principal_id) for b in others[:v.settings["max_identities"]]]
    unbound = [(c, p) for c, p in need if p and not _bound(so, p)]
    if not unbound:
        v._binding = "every identity bound to its GraphQL account from the captures"
        return
    if not graphql_owner(ctx["own"][1])[0]:
        return    # the own answer names no owner: an account binding decides nothing
    ledger = v._ledger()
    ref = principals.object_reference(v._object_url(target, target.raw_id),
                                      run_id=getattr(run, "run_id", "") or "")
    if ledger is not None and hasattr(ledger, "has_declaration") and ledger.has_declaration(ref, "GET"):
        return    # declared ownership decides; no probe
    names = [known] if known else list(GRAPHQL_VIEWER_FIELDS)
    probed: list = []
    for creds, pid in unbound:
        hit = ""
        for name in names:
            out = await v._send(f"query AgbViewer {{ {name} {{ id }} }}", {}, creds, bound=True,
                                op_name="AgbViewer")
            if out is None:
                v._binding = "; ".join(probed + [f"{pid}: the viewer query was not sent"])
                return
            if field_outcome(out, name)[0] == "object" and _bound(so, pid):
                hit = name
                break
        probed.append(f"{pid}: bound by a {hit} {{ id }} query" if hit
                      else f"{pid}: no viewer field answered")
        if hit:
            names = [hit]
        elif pid == need[0][1]:
            break    # A's schema answers no viewer field: the others' would not either
    v._binding = "; ".join(probed)


def _trust(session) -> int:
    from harness.principals import TRUST_BY_ROLE
    roles = {(getattr(session, "role", "") or "").lower(),
             (getattr(getattr(session, "principal", None), "role", "") or "").lower()}
    return max(TRUST_BY_ROLE.get(r, 1 if r else 0) for r in roles)


def _unknown_field(req, index: int):
    """The captured document with field `index` renamed to a name no schema has, its
    response key kept."""
    doc = copy.deepcopy(req.document)
    sel = doc.operation(req.operation_name).selections[index]
    sel.alias = sel.response_key
    sel.name = "agbNoSuchField" + secrets.token_hex(3)
    return gql.print_document(doc)


async def function_level(v, ctx, a_session, others):
    """(result tuple | None, line) for the function-level field check."""
    from .graphql_authz_shape import _canon, field_outcome, query_fields
    req = v._req
    a_trust = _trust(a_session)
    if a_session is None or a_trust < ADMIN_TRUST:
        return None, ("unavailable: the captured identity is not an admin identity "
                      "(role trust below 3)")
    low = [s for s in others if 0 < _trust(s) < a_trust][:v.settings["max_identities"]]
    if not low:
        return None, "unavailable: the run has no lower-privilege identity"
    asked = set()
    for _ex, theirs, session in _graphql_captures(v):
        if _trust(session) < a_trust:
            asked |= {s.name for s in theirs.operation().selections if isinstance(s, gql.Field)}
    pick = next(((i, f) for i, f in query_fields(req) if f.name not in asked
                 and field_outcome(ctx["own_out"], f.response_key)[0] == "object"), None)
    if pick is None:
        return None, ("unavailable: no field of the admin identity's query is both answered "
                      "and absent from every lower-privilege identity's captures")
    index, field = pick
    key = field.response_key
    anon = field_outcome(ctx["anon_out"], key)
    if anon[0] == "object":
        return None, f"held: {field.name} is served without credentials (public)"
    held, hit = [], None
    for s in low:
        out = await v._send(req.query, req.variables, dict(s.headers), bound=True)
        got = field_outcome(out, key)
        who = s.name or s.principal_id
        if got[0] == "unsent":
            return None, f"incomplete: the send of {field.name} as {who} was not sent"
        if got[0] != "object":
            held.append(f"{who} ({got[1]})")
            continue
        hit = (s, who, out, got)
        break
    if hit is None:
        return None, f"held: {field.name} refused to " + "; ".join(held)
    s, who, out, got = hit
    controls = [ctx["anon_out"]]
    if anon[0] == "denied":
        control = f"the anonymous replay was refused ({anon[1]})"
    else:
        u_out = await v._send(_unknown_field(req, index), req.variables, dict(s.headers),
                              bound=False)
        unknown = field_outcome(u_out, key)
        if unknown[0] in ("unsent", "object"):
            why = ("the unknown-field control was not sent" if unknown[0] == "unsent" else
                   "the same document with an unknown field name was answered with data too")
            return ("inconclusive", f"BFLA candidate (unconfirmed, GraphQL function-level "
                    f"field): {who} got data at {field.name}, but {why}", why, None, [],
                    {"finding_class": "bfla"}), f"candidate: {who} got data; {why}"
        controls.append(u_out)
        control = (f"the same document with an unknown field name was refused ({unknown[1]}) "
                   f"and the anonymous replay was not served ({anon[1]})")
    admin = getattr(a_session, "name", "") or a_session.principal_id
    same = _canon(got[1]) == _canon(field_outcome(ctx["own_out"], key)[1])
    summary = (f"BFLA confirmed (GraphQL function-level field): identity {who} (a "
               f"lower-privilege role) read the field {field.name} that only the admin "
               f"identity {admin}'s captures ask for, while {control}")
    evidence = (f"Field {field.name} of the captured query {req.operation().name or '(anonymous)'} "
                f"appears in no capture of a lower-privilege identity. Sent unchanged as {who}, "
                f"data.{key} returned {'the same answer as the admin identity' if same else 'data'} "
                f"(contents redacted); {control}. Query operations only.")
    return ("confirmed", summary, evidence, out, controls,
            {"finding_class": "bfla", "function_field": field.name, "identity": who}), "confirmed"
