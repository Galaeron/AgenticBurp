"""
self_ownership.py -- ownership the harness observed for its OWN test principals.

The ownership ledger (principals.py) decides a cross-principal read only from
operator declarations, so a run whose operator declared nothing never confirms an
IDOR -- even when the harness itself logged two accounts in and saw which objects
the application handed each of them. This module records those observations as
`self_observed` ownership facts and answers the same AUTHORIZED / UNAUTHORIZED /
UNKNOWN question, one priority BELOW any operator declaration (the ledger only
consults it when nothing is declared for the object).

What counts as an observation (an exchange the harness itself sent or captured --
`observe()` refuses any other source, so a model's claim can never become one):

  - a self-scoped read (`/whoami`, `/me`, `/userinfo` ...) answered 2xx with an
    account `id` / `email`: binds the requesting principal to that account, and the
    account owns the `users/{id}` object;
  - a login answered 2xx with a basket id next to the account's email (`bid` /
    `basketId` ...): the account owns `basket/{bid}`;
  - an authenticated POST answered 2xx with a JSON `id`: the creating principal
    owns `<collection>/{id}`;
  - a GraphQL query (owner question 25, 2026-12-02): a `me` / `viewer` / `currentUser`
    field without arguments answered `{ id }` binds the requesting principal to that
    account (key `id@graphql:<id>`), and a top-level field answered with an object
    whose owner field (`userId`, `ownerId`, `authorId`, `owner { id }`, `user { id }`)
    names an account makes that account own `<endpoint>/<field>/{id}` (a relay id's
    type and raw id), the reference graphql_authz decides on.

On top of those rules, an agent (the local model) may classify an unknown route
as self-scoped, naming only a kind and a JSON pointer; the harness uses it only
after its own exchanges corroborate it (see `classify_pending`). The model never
names an owner or an id, so no fact comes from its claim.

A decision needs more than a differing credential: two credentials can be two
sessions of ONE account. UNAUTHORIZED therefore needs the owner and the reader to
be shown to be DIFFERENT accounts -- both bound to an account of the same kind
(id or email) that differs, or two distinct operator-named (non-provisional)
principals. An object two different accounts were both served is ambiguous and
stays UNKNOWN. Emails are kept only as a hash.

Pure/deterministic and in-memory; persistence to `ownership_facts` is an audit
copy that nothing loads back as a declaration.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from harness import prompts
from harness.path_keys import SELF_SEGMENT
from harness.principals import ANON, AuthzDecision, OwnershipFact

log = logging.getLogger(__name__)

SELF_OBSERVED = "self_observed"
# The only producers of an observation: the run's transport (a send the harness
# made under a registered session) and an analysed capture (an exchange the proxy
# or capture driver recorded). Anything else -- a model, an agent's text -- is refused.
HARNESS_SOURCES = frozenset({"transport", "capture"})

_LOGIN = re.compile(r"(log[-_]?in|sign[-_]?in|authenticate|oauth2?/token|sessions?)$", re.IGNORECASE)
_ID_SEGMENT = re.compile(r"^(\d+|[0-9a-fA-F]{8,}|[0-9a-fA-F]{8}-[0-9a-fA-F-]{4,})$")
_COLLECTION = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,40}$")
_BASKET_KEYS = ("bid", "basketid", "basket_id")
MAX_CANDIDATE_ROUTES = 50
MAX_SAMPLES = 4
MAX_AGENT_CALLS = 20

ROUTE_CLASSIFIER_PROMPT = prompts.section("self_ownership.md", "route_classifier")
_EMAIL_KEYS = ("email", "umail", "mail")
# GraphQL rule (owner question 25): the self-scoped fields and an object's owner fields.
GRAPHQL_VIEWER_FIELDS = ("me", "viewer", "currentUser")
_GQL_OWNER_KEYS = ("userId", "ownerId", "authorId", "user_id", "owner_id", "author_id")
_GQL_OWNER_OBJECTS = ("owner", "user", "author")
GRAPHQL_ACCOUNT = "id@graphql"
_LISTED_PER_ANSWER, _LISTED_CAP = 200, 2000   # informational list owners kept


def _stem(segment: str) -> str:
    """The object-type key of a collection segment: the shared harness.naming
    rule, so a fact keys the same type the business objects and the access
    matrix name ("statuses" and "status" agree; "address" is never "addres")."""
    from harness.naming import object_key
    return object_key(segment)


def _scalar(value) -> str:
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, (int, str)) and str(value).strip():
        return str(value).strip()
    return ""


def _email_key(value) -> str:
    v = _scalar(value).lower()
    return "email:" + hashlib.sha256(v.encode()).hexdigest()[:16] if "@" in v else ""


def _json(body: str):
    try:
        return json.loads(body or "")
    except (ValueError, TypeError):
        return None


def _dicts(doc, depth: int = 3):
    """`doc` and its nested mappings (not lists: a list is a collection, whose
    members are not the requester's own object)."""
    if not isinstance(doc, dict) or depth < 0:
        return
    yield doc
    for v in doc.values():
        yield from _dicts(v, depth - 1)


def _find(doc, keys) -> str:
    for d in _dicts(doc):
        for k, v in d.items():
            if k.lower() in keys and _scalar(v):
                return _scalar(v)
    return ""


def _at(doc, pointer) -> str | None:
    """The non-empty scalar at a JSON pointer, else None."""
    if not isinstance(pointer, str) or not pointer.startswith("/"):
        return None
    cur = doc
    try:
        for token in pointer[1:].split("/"):
            token = token.replace("~1", "/").replace("~0", "~")
            cur = cur[int(token)] if isinstance(cur, list) else cur[token]
    except (ValueError, TypeError, KeyError, IndexError):
        return None
    return _scalar(cur) or None


def _skeleton(doc, depth: int = 4):
    """Keys and value types of a JSON document, no values (what the agent may see)."""
    if isinstance(doc, dict) and depth > 0:
        return {str(k)[:60]: _skeleton(v, depth - 1) for k, v in list(doc.items())[:40]}
    if isinstance(doc, list) and depth > 0:
        return [_skeleton(doc[0], depth - 1)] if doc else []
    return type(doc).__name__


# The classifier's input cap, in characters of JSON text.
CLASSIFIER_INPUT_CHARS = 6000
# (depth, keys per object) tried in order until the shape fits the cap.
_SHAPE_STEPS = ((4, 20), (3, 20), (3, 10), (2, 10), (2, 5), (1, 5), (0, 0))


def _prune(shape, depth: int, width: int):
    """A key skeleton cut to `depth` levels and `width` keys per object."""
    if isinstance(shape, dict):
        if depth <= 0:
            return "dict"
        return {k: _prune(v, depth - 1, width) for k, v in list(shape.items())[:width]}
    if isinstance(shape, list):
        if depth <= 0:
            return "list"
        return [_prune(shape[0], depth - 1, width)] if shape else []
    return shape


def fit_classifier_payload(payload: dict, limit: int = CLASSIFIER_INPUT_CHARS) -> str:
    """The classifier payload as JSON text of at most `limit` characters.

    Cut structurally, never mid-token (a `[:limit]` slice of the JSON
    text left the model an unterminated document). An oversized response shape
    is pruned shallower and narrower, then the route is shortened, and
    `response_shape_truncated` says the shape is incomplete."""
    text = json.dumps(payload)
    if len(text) <= limit:
        return text
    shape = payload.get("response_shape")
    for depth, width in _SHAPE_STEPS:
        text = json.dumps(dict(payload, response_shape=_prune(shape, depth, width),
                               response_shape_truncated=True))
        if len(text) <= limit:
            return text
    route = str(payload.get("route") or "")
    while route:
        route = route[:len(route) // 2]
        text = json.dumps(dict(payload, route=route, response_shape=_prune(shape, 0, 0),
                               response_shape_truncated=True, route_truncated=True))
        if len(text) <= limit:
            return text
    return json.dumps({"method": str(payload.get("method") or "")[:16], "route": "",
                       "response_shape": "dict", "response_shape_truncated": True,
                       "route_truncated": True})


def ollama_route_classifier(ollama, model: str, run=None):
    """The production classifier: the run's local agent model asked for JSON."""
    async def classify(payload: dict) -> dict:
        from harness.ollama_client import staged
        return await staged(ollama, "self_ownership", run=run).chat_json(model, ROUTE_CLASSIFIER_PROMPT,
                                      fit_classifier_payload(payload), temperature=0.0)
    return classify


@dataclass(frozen=True)
class _Owner:
    principal: str = ""             # a run principal id, or "" for an account-owned object
    account: frozenset = frozenset()  # account keys ("id:23", "email:<hash>")

    @property
    def label(self) -> str:
        return self.principal or "account:" + ",".join(sorted(self.account))


class SelfOwnership:
    """The run's self-observed facts: per-principal account bindings and owned
    objects keyed by (collection stem, id)."""

    def __init__(self, *, run_id: str = "", persist: bool = True) -> None:
        self.run_id = run_id
        self.persist = persist
        self._accounts: dict[str, set] = {}
        self._objects: dict[tuple, tuple] = {}   # (stem, id) -> (_Owner | None, provenance)
        # (stem, id) -> account id: who a GraphQL LIST answer names as an item's owner.
        # Informational only (owner answer 2026-12-24, 8): never read by a decision.
        self._listed: dict[tuple, str] = {}
        self.rejected = 0
        # Agent-classified routes: (origin, method, template) -> verified rule, or
        # None once refused; samples wait in memory only (never logged or persisted).
        self._routes: dict[tuple, dict | None] = {}
        self._samples: dict[tuple, list] = {}
        self._agent_calls = 0
        # Object-type key -> how a principal of this run CREATED one (method, path,
        # id pointer, the redacted request body it sent): mechanics an experiment
        # can replay when nobody declared an access expectation for the type.
        self._creates: dict[str, dict] = {}

    # -- recording ---------------------------------------------------------------

    def observe(self, *, source: str, principal_id: str, method: str, url: str,
                status, response_body: str, request_body: str | None = None) -> list[str]:
        """Record what one harness-observed exchange says about ownership. Returns
        the facts recorded (provenance strings); [] when it says nothing."""
        if source not in HARNESS_SOURCES:
            self.rejected += 1
            log.warning("self_ownership: refused an observation from %r (only harness exchanges count)",
                        source)
            return []
        if not isinstance(status, int) or not 200 <= status < 300:
            return []
        method = (method or "GET").upper()
        parts = urlsplit(url or "")
        segments = [s for s in parts.path.split("/") if s]
        if not segments:
            return []
        doc = _json(response_body)
        if not isinstance(doc, dict):
            return []
        principal = principal_id if principal_id and principal_id != ANON else ""
        origin = f"{parts.scheme}://{parts.netloc}"
        recorded = []
        last = segments[-1]
        if method == "GET" and SELF_SEGMENT.match(last) and principal:
            uid = _find(doc, ("id",))
            email = _email_key(_find(doc, _EMAIL_KEYS))
            account = {k for k in (f"id:{uid}" if uid else "", email) if k}
            if account:
                self._accounts.setdefault(principal, set()).update(account)
                recorded.append(f"{SELF_OBSERVED}; principal={principal}; account bound via GET {parts.path}")
                if uid:
                    recorded += self._own(origin, "users", uid, _Owner(account=frozenset(account)),
                                          f"served as own account via GET {parts.path}")
        elif (gq_req := _graphql_query(method, url, request_body)) is not None:
            recorded += self._graphql(origin, parts.path, method, principal, gq_req, doc)
        elif method == "POST" and _LOGIN.search(parts.path):
            bid, email = _find(doc, _BASKET_KEYS), _email_key(_find(doc, _EMAIL_KEYS))
            if bid and email:
                recorded += self._own(origin, "basket", bid, _Owner(account=frozenset({email})),
                                      f"basket id returned at login via POST {parts.path}")
        elif method == "POST" and principal and not _ID_SEGMENT.match(last):
            top = doc.get("data") if isinstance(doc.get("data"), dict) else doc
            oid = _scalar(top.get("id"))
            if oid:
                owned = self._own(origin, last, oid, _Owner(principal=principal),
                                  f"id returned by POST {parts.path} as {principal}",
                                  route=f"{parts.path.rstrip('/')}/{{id}}")
                recorded += owned
                if owned and not any(_ID_SEGMENT.match(s) for s in segments):
                    self._record_create(last, parts.path, "/data/id" if top is not doc else "/id",
                                        request_body)
        if not recorded and method in ("GET", "POST"):
            recorded = self._agent_route(origin, method, segments, principal, doc)
        return recorded

    def _graphql(self, origin: str, path: str, method: str, principal: str, req, doc) -> list[str]:
        """The GraphQL rule: a viewer field binds the principal; an object's owner field
        names the account that owns it. Only top-level fields of the selected query."""
        from harness import graphql_document as gqld
        data = doc.get("data")
        if not isinstance(data, dict):
            return []
        recorded = []
        for sel in req.operation().selections:
            if not isinstance(sel, gqld.Field):
                continue
            value = data.get(sel.response_key)
            self._note_listed(sel.name, value)
            if not isinstance(value, dict):
                continue
            if sel.name in GRAPHQL_VIEWER_FIELDS and not sel.arguments:
                uid = graphql_raw_id(value.get("id"))
                if uid and principal:
                    self._accounts.setdefault(principal, set()).add(f"{GRAPHQL_ACCOUNT}:{uid}")
                    recorded.append(f"{SELF_OBSERVED}; principal={principal}; account bound via "
                                    f"GraphQL {sel.name} {{ id }} ({method} {path})")
                continue
            owner, how = graphql_owner(value)
            oid = _scalar(value.get("id"))
            if not owner or not oid:
                continue
            relay = gqld.decode_relay_id(oid)
            collection, raw = (relay[0], relay[1]) if relay else (sel.name, oid)
            if not _COLLECTION.match(collection):
                continue
            recorded += self._own(
                origin, collection, raw, _Owner(account=frozenset({f"{GRAPHQL_ACCOUNT}:{owner}"})),
                f"owner field {how} of GraphQL {sel.name} via {method} {path}",
                route=f"{path.rstrip('/')}/{collection}/{{id}}")
        return recorded

    def _note_listed(self, name: str, value) -> None:
        """Remember who a list answer (a list, or a connection's nodes/edges) names as each
        item's owner. A list says what the server showed this caller, not who may read an
        item, so this owns nothing: `listed_owner` is a hint for a person."""
        from harness import graphql_document as gqld
        for item in _graphql_items(value)[:_LISTED_PER_ANSWER]:
            owner, _how = graphql_owner(item)
            oid = _scalar(item.get("id"))
            if not owner or not oid or len(self._listed) >= _LISTED_CAP:
                continue
            relay = gqld.decode_relay_id(oid)
            collection, raw = (relay[0], relay[1]) if relay else (name, oid)
            if _COLLECTION.match(collection):
                self._listed[(_stem(collection), raw)] = owner

    def listed_owner(self, collection: str, raw_id: str) -> str:
        """"" or a sentence naming the owner a GraphQL list answer gave this object:
        information for a person, never an ownership fact."""
        owner = self._listed.get((_stem(collection), str(raw_id)))
        if not owner:
            return ""
        who = next((p for p, keys in sorted(self._accounts.items())
                    if f"{GRAPHQL_ACCOUNT}:{owner}" in keys), "")
        return (f"Informational: a GraphQL list answer names "
                f"{f'run identity {who}' if who else f'account {owner}'} as the owner of "
                f"{collection} {raw_id}; list answers decide nothing.")

    def _record_create(self, collection: str, path: str, pointer: str, request_body) -> None:
        key = _stem(collection)
        if key in self._creates:
            return
        spec = {"method": "POST", "path": path, "id_pointer": pointer}
        if isinstance(request_body, str) and request_body.strip():
            from harness import security
            body = security.redact_secrets_in_body(request_body)
            try:
                spec["body"] = json.loads(body)
            except (TypeError, ValueError):
                spec["body"] = body[:4096]
        self._creates[key] = spec

    def owned_type(self, name: str) -> dict | None:
        """What this run observed about objects of type `name` being owned per
        principal, or None when it observed nothing usable.

        Usable means: at least one object of the type owned by a run principal
        (created by it, or served as its own account's object), and NO object of
        the type that two different accounts were both served -- that one may be
        shared, so nothing is inferred for the type. Returns {"principals":
        [ids], "objects": count, "create": {...} or None}; `create` is how a
        principal created one (no ids in its path), when that was observed."""
        key = _stem(name or "")
        principals: set = set()
        objects = 0
        for (stem, _oid), (owner, _prov) in self._objects.items():
            if stem != key:
                continue
            if owner is None:
                return None
            owners = ({owner.principal} if owner.principal else
                      {p for p, acc in self._accounts.items() if acc & set(owner.account)})
            if owners:
                principals |= owners
                objects += 1
        if not principals:
            return None
        create = self._creates.get(key)
        return {"principals": sorted(principals), "objects": objects,
                "create": dict(create) if create else None}

    # -- agent-classified routes ---------------------------------------------------
    #
    # On top of the deterministic rules above, an agent may classify a route the
    # rules do not know as self-scoped. It names only a KIND and a JSON POINTER for
    # a route template; it never names an owner or an id. The harness accepts the
    # classification only when its own exchanges corroborate it: the pointer
    # resolves to a scalar in every sample, at least two distinct authenticated
    # principals were served the route with DIFFERENT values there (the route
    # answers per principal), and no anonymous request was served the route. Facts
    # then come from the observed bodies, as with the deterministic rules.

    def _agent_route(self, origin: str, method: str, segments: list, principal: str, doc) -> list[str]:
        key = (origin, method, "/" + "/".join("{id}" if _ID_SEGMENT.match(s) else s for s in segments))
        rule = self._routes.get(key)
        if rule is not None:
            return self._apply_rule(key, rule, principal, doc) if rule and principal else []
        samples = self._samples.get(key)
        if samples is None:
            if len(self._samples) >= MAX_CANDIDATE_ROUTES:
                return []
            samples = self._samples[key] = []
        if not principal:
            samples.append(("", doc))      # an anonymous answer is kept only to refuse the route
        elif len(samples) < MAX_SAMPLES and not any(p == principal for p, _ in samples):
            samples.append((principal, doc))
        return []

    def pending_routes(self) -> list:
        """Route keys the agent has not classified yet and the harness could verify:
        at least two distinct authenticated principals were served them."""
        return [k for k, s in self._samples.items()
                if k not in self._routes and len({p for p, _ in s if p}) >= 2]

    async def classify_pending(self, classify_fn, *, limit: int = 3) -> list[str]:
        """Ask `classify_fn` (async, payload -> dict) about up to `limit` pending
        routes; verify and apply what it proposes. The payload carries the route
        template and the JSON key skeleton only -- never a value from a body."""
        recorded = []
        for key in self.pending_routes()[:limit]:
            if self._agent_calls >= MAX_AGENT_CALLS:
                break
            self._agent_calls += 1
            origin, method, template = key
            payload = {"method": method, "route": template,
                       "response_shape": _skeleton(self._samples[key][0][1])}
            try:
                proposal = await classify_fn(payload)
            except Exception as exc:  # boundary: a model failure classifies nothing
                log.info("self_ownership: route classifier failed for %s %s: %s", method, template,
                         type(exc).__name__)
                self._routes[key] = None
                continue
            rule, why = self._verify(key, proposal)
            self._routes[key] = rule
            if rule is None:
                log.info("self_ownership: agent route proposal for %s %s refused: %s", method, template, why)
                continue
            for principal, doc in self._samples.pop(key, []):
                if principal:
                    recorded += self._apply_rule(key, rule, principal, doc)
        return recorded

    def _verify(self, key, proposal) -> tuple[dict | None, str]:
        if not isinstance(proposal, dict) or proposal.get("self_scoped") is not True:
            return None, "not proposed as self-scoped"
        kind, pointer = proposal.get("kind"), proposal.get("id_pointer")
        collection = proposal.get("collection")
        if kind not in ("account", "own_object"):
            return None, "unknown kind"
        if not isinstance(collection, str) or not _COLLECTION.match(collection):
            return None, "collection is not a plain path segment"
        samples = self._samples.get(key, [])
        if any(not p for p, _ in samples):
            return None, "an anonymous request was served this route"
        values = {}
        for principal, doc in samples:
            value = _at(doc, pointer)
            if value is None:
                return None, "the pointer does not resolve to a scalar in every observed response"
            values.setdefault(principal, set()).add(value)
        if len(values) < 2:
            return None, "fewer than two principals observed"
        seen = [v for vals in values.values() for v in vals]
        if len(seen) != len(set(seen)):
            return None, "two principals were served the same value (not per-principal)"
        return {"kind": kind, "pointer": pointer, "collection": collection,
                "corroboration": f"{len(values)} principals, distinct values"}, ""

    def _apply_rule(self, key, rule: dict, principal: str, doc) -> list[str]:
        origin, method, template = key
        value = _at(doc, rule["pointer"])
        if value is None:
            return []
        how = (f"agent-classified route {method} {template} (pointer {rule['pointer']}; harness-verified: "
               f"{rule['corroboration']})")
        if rule["kind"] == "account":
            # An account id is an account key only within its route's collection.
            account = f"id@{_stem(rule['collection'])}:{value}"
            self._accounts.setdefault(principal, set()).add(account)
            return self._own(origin, rule["collection"], value,
                             _Owner(account=frozenset({account})), how)
        return self._own(origin, rule["collection"], value, _Owner(principal=principal), how)

    def _own(self, origin: str, collection: str, oid: str, owner: _Owner, how: str,
             *, route: str = "") -> list[str]:
        key = (_stem(collection), oid)
        route = route or f"*/{collection}/{{id}}"
        provenance = f"{SELF_OBSERVED}; owner={owner.label}; object={collection}/{oid}; route={route}; {how}"
        prior = self._objects.get(key)
        if prior is not None:
            if prior[0] is not None and (prior[0] == owner or self._same_owner(prior[0], owner) is True):
                return []
            if prior[0] is not None:
                # Two owners for one object: shared, or the observation is wrong. Unknown.
                self._objects[key] = (None, f"{SELF_OBSERVED}; ambiguous: {prior[1]} | {provenance}")
            return []
        self._objects[key] = (owner, provenance)
        self._persist(origin, route.replace("{id}", oid), owner, provenance)
        return [provenance]

    def _persist(self, origin: str, resource: str, owner: _Owner, provenance: str) -> None:
        if not self.persist:
            return
        try:
            from harness import store
            store.save_ownership_fact(OwnershipFact(
                object_ref=f"run:{self.run_id or 'legacy'}|app:{origin}|tenant:?|resource:{resource}",
                owner_principal_id=owner.label, provenance=provenance))
        except Exception as exc:  # boundary: an audit copy; never fail a send over it
            log.debug("self_ownership: audit persist failed: %s", exc)

    # -- deciding ----------------------------------------------------------------

    def fact_for(self, url: str):
        """(owner, provenance) for the object a URL addresses, or None."""
        segments = [s for s in urlsplit(url or "").path.split("/") if s]
        for i in range(len(segments) - 1, 0, -1):
            hit = self._objects.get((_stem(segments[i - 1]), segments[i]))
            if hit is not None:
                return hit
        return None

    def account_keys(self, principal_id: str) -> frozenset:
        """Every account key ("id:<x>", "email:<hash>", "id@<collection>:<x>") this run
        observed `principal_id` bound to; empty when it observed none."""
        return frozenset(self._accounts.get(principal_id or "", ()))

    def account_ids(self, principal_id: str) -> list[str]:
        """The account ids ("id:<x>" bindings) this run observed `principal_id` holding."""
        return sorted(k.split(":", 1)[1] for k in self._accounts.get(principal_id or "", ())
                      if k.startswith("id:"))

    def owned_objects(self, principal_id: str) -> list[tuple[str, str]]:
        """(object type key, id) of every object observed as owned by `principal_id`:
        created by that principal, or owned by an account it is bound to."""
        if not principal_id:
            return []
        mine = _Owner(principal=principal_id)
        return [key for key, (owner, _prov) in list(self._objects.items())
                if owner is not None and self._same_owner(owner, mine) is True]

    def _account(self, principal) -> set:
        return set(self._accounts.get(getattr(principal, "id", ""), ()))

    def _same_owner(self, owner: _Owner, other: _Owner):
        """True same account, False shown different, None unknown."""
        if owner.principal and owner.principal == other.principal:
            return True
        a = set(owner.account) | (self._accounts.get(owner.principal, set()) if owner.principal else set())
        b = set(other.account) | (self._accounts.get(other.principal, set()) if other.principal else set())
        if a & b:
            return True
        # Keys of one kind ("id", "email", or an agent route's "id@<collection>")
        # on both sides and none shared: different accounts.
        if {k.split(":", 1)[0] for k in a} & {k.split(":", 1)[0] for k in b}:
            return False
        return None

    def authorization(self, principal, url: str) -> tuple[AuthzDecision, str]:
        """What self-observed ownership says about `principal` reading the object at
        `url`, with its provenance. UNKNOWN unless the owner and the reader are shown
        to be the same account (AUTHORIZED) or different accounts (UNAUTHORIZED)."""
        hit = self.fact_for(url)
        if hit is None or hit[0] is None:
            return AuthzDecision.UNKNOWN, (hit[1] if hit else "")
        owner, provenance = hit
        pid = getattr(principal, "id", "") or ""
        if not pid or getattr(principal, "is_anonymous", pid == ANON):
            return AuthzDecision.UNKNOWN, provenance
        same = self._same_owner(owner, _Owner(principal=pid))
        if same is None and owner.principal and owner.principal != pid:
            # Two distinct operator-NAMED principals are distinct accounts by
            # declaration; credential-alias ids (provisional) are not.
            owner_alias = bool(re.search(r"(?:#[0-9a-fA-F]{8}$|^captured:|ephemeral)", owner.principal))
            if not owner_alias and not getattr(principal, "provisional", True):
                same = False
        if same is True:
            return AuthzDecision.AUTHORIZED, provenance
        if same is False:
            return AuthzDecision.UNAUTHORIZED, provenance
        return AuthzDecision.UNKNOWN, provenance


def _graphql_query(method: str, url: str, request_body):
    """The GraphQLRequest of a harness exchange whose selected operation is a query,
    else None (a REST body never parses as a GraphQL request object)."""
    from harness import graphql_document as gqld
    try:
        req, _why = gqld.parse_request(method, url, request_body)
    except Exception:  # boundary: not a GraphQL request
        return None
    if req is None or req.operation().type != "query":
        return None
    return req


def graphql_raw_id(value) -> str:
    """A GraphQL id as an account key value: a relay node id's raw id, else the scalar."""
    from harness import graphql_document as gqld
    raw = _scalar(value)
    relay = gqld.decode_relay_id(raw) if raw else None
    return relay[1] if relay else raw


def _graphql_items(value) -> list[dict]:
    """The items of a GraphQL list answer: a list, or a connection's `nodes` / `edges.node`."""
    if isinstance(value, dict):
        nodes, edges = value.get("nodes"), value.get("edges")
        value = nodes if isinstance(nodes, list) else [
            e.get("node") for e in edges if isinstance(e, dict)] if isinstance(edges, list) else []
    return [i for i in value if isinstance(i, dict)] if isinstance(value, list) else []


def graphql_owner(obj) -> tuple[str, str]:
    """(account id, owner field) an answered GraphQL object names as its owner, else ("", "")."""
    if not isinstance(obj, dict):
        return "", ""
    for key in _GQL_OWNER_KEYS:
        raw = graphql_raw_id(obj.get(key))
        if raw:
            return raw, key
    for key in _GQL_OWNER_OBJECTS:
        sub = obj.get(key)
        raw = graphql_raw_id(sub.get("id")) if isinstance(sub, dict) else ""
        if raw:
            return raw, f"{key} {{ id }}"
    return "", ""


def response_account_keys(body: str) -> frozenset:
    """The account keys a self-scoped read's JSON body names, by the same rule
    `observe` binds a principal with: its first `id`, and its email as a hash."""
    doc = _json(body)
    if not isinstance(doc, dict):
        return frozenset()
    uid = _find(doc, ("id",))
    return frozenset(k for k in (f"id:{uid}" if uid else "",
                                 _email_key(_find(doc, _EMAIL_KEYS))) if k)


def enabled(config) -> bool:
    """`authz.self_observed_ownership` (off by default). `config` is typed
    settings, a LoadedConfig or a config dict. From a dict only the authz
    section is parsed (strictly: a misspelt or wrong-typed key raises
    ConfigError) -- a run's config snapshot carries derived keys besides the
    operator's config."""
    from harness import config_model
    if config is None or isinstance(config, dict):
        return config_model.section_from(
            "authz", (config or {}).get("authz")).self_observed_ownership
    return config_model.settings_from(config).authz.self_observed_ownership
