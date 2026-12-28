"""What a run knows to be its own test identities' data, for the public_backends check. Pure.

A row an identity saw while logged in is not yet its row: everybody sees a catalogue logged
in. A row is known as an identity's own only when something shows it:

- it is the identity's account (its id is the account id the run observed), or a field that
  names an owner holds that id, or it carries the identity's own address;
- the identity created it (harness/self_ownership.py's rule);
- the operator declared its owner (`authz.owners`).

And a value of it counts as private only when nothing says that others may see it: not a
field made to be shown (a display name, a title), not a value an answer without a login, a
page, a script or another identity's answer also holds, and not a word many rows share.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from urllib.parse import quote, urlsplit

from harness import security
from harness.models import HttpExchange
from harness.naming import object_key as stem
from harness.public_backend_settings import FIRESTORE, REALTIME, SUPABASE, Project, key_kind, project_at
from harness.self_ownership import SelfOwnership
from harness.token_text import cookie_pairs, jwt_claims
from harness.validators.public_backend_services import object_key, object_url, plain_etag

ANONYMOUS = "anonymous"
_ADMIN = re.compile(r"admin|staff|manager|support|root|owner", re.I)
_ID_FIELDS = ("id", "uuid", "uid", "_id", "guid")
_OWNER_FIELDS = frozenset({
    "userid", "ownerid", "owner", "uid", "useruid", "owneruid", "createdby", "accountid", "account",
    "customerid", "customer", "profileid", "user", "memberid", "patientid", "buyerid", "belongsto", "createdbyid"})
# Fields made to be shown: their values prove nothing about a missing rule.
_SHOWN_FIELDS = re.compile(
    r"^(?:name|displayname|username|userhandle|handle|login|nick(?:name)?|title|headline|slug|label|type|kind|category|tags?|"
    r"status|state|role|plan|locale|language|lang|currency|country|timezone|theme|color|colour|"
    r"description|summary|excerpt|bio|about|body|content|text|caption|comment|review|rating|"
    r"price|stock|sku|quantity|count|likes|views|followers|following|version|"
    r"avatar.*|.*(?:avatar|image|photo|picture|thumbnail|logo|icon|banner|cover)(?:url)?|"
    r"website|homepage|url|link|github|twitter|instagram|linkedin|facebook|mastodon|social|"
    r"location|city|region|company|organi[sz]ation|jobtitle|position|occupation|profession|skills?|languages|pronouns|"
    r"points|score|rank|level|xp|karma|reputation|badges?|"
    r".*id)$")                               # a key to another row is no private value
_MOMENT = re.compile(r"(?:_at|At|_on|On|_?[dD]ate|_?[tT]ime|_?[tT]imestamp)$")
_SIGNED = re.compile(r"[?&](?:X-Amz-Signature|X-Goog-Signature|Signature|sig|token|sv)=", re.I)
_PUBLISHED = frozenset({"public", "ispublic", "published", "ispublished", "visibility", "shared", "isshared"})
_WITHHELD = frozenset({"private", "isprivate", "hidden", "ishidden", "secret", "issecret", "confidential"})
_ACCOUNT_TABLES = frozenset(map(stem, ("users", "user", "profiles", "profile", "accounts", "account",
                                       "customers", "members", "people", "persons")))
_TEXT_CAP = 3_000_000
_OBJECTS_CAP = 500


def plain(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


def scalar(value) -> str:
    if isinstance(value, bool) or value is None or isinstance(value, (dict, list)):
        return ""
    return str(value).strip()


def flat(row, depth: int = 3) -> list[tuple[str, str]]:
    """(field name, value) of every plain value in a row, nested ones included."""
    out: list[tuple[str, str]] = []
    items = row.items() if isinstance(row, dict) else enumerate(row) if isinstance(row, list) else ()
    for name, value in items:
        if text := scalar(value):
            out.append((str(name), text))
        elif depth > 1 and isinstance(value, (dict, list)):
            out.extend((inner if not inner.isdigit() else str(name), text) for inner, text in flat(value, depth - 1))
    return out


def telling(value: str) -> bool:
    """Whether a value is one few rows share. A state word, a flag or a small number is not."""
    if re.fullmatch(r"-?\d+(?:\.\d+)?", value):
        return len(value.strip("-0").replace(".", "")) >= 4
    if len(value) < 6 or re.fullmatch(r"\d{4}-\d\d-\d\d.*", value):
        return False
    return len(value) >= 16 or re.search(r"[\d@\s]", value) is not None


def shown_by_name(name: str) -> bool:
    return _SHOWN_FIELDS.match(plain(name)) is not None or _MOMENT.search(str(name)) is not None


def published(row: dict) -> bool:
    """A row that says about itself that it is meant for everybody."""
    return any(plain(k) in _PUBLISHED and str(v).strip().lower() in ("true", "1", "public", "yes", "published")
               or plain(k) in ("status", "state") and str(v).strip().lower() in ("public", "published")
               or plain(k) in _WITHHELD and str(v).strip().lower() in ("false", "0", "no")
               for k, v in row.items() if not isinstance(v, (dict, list)))


@dataclass
class Known:
    """One row of a test identity. `private` maps a value to its field name; it is compared
    in memory and never written anywhere."""
    owner: str
    row_id: str
    id_field: str
    table: str                                  # object-type stem of where it was seen; "" unknown
    how: str                                    # why the run knows whose it is
    private: dict[str, str] = field(default_factory=dict, repr=False)
    declared: bool = False


@dataclass
class KnownObject:
    """One stored file an identity's own request reached with a login or a signed link."""
    owner: str
    project: Project
    key: str
    etag: str
    addresses: tuple[str, ...]   # where a visitor would ask for it, without a signature


@dataclass
class Match:
    owner: str
    how: str
    fields: list[str]            # the fields whose private values agreed
    marks: list[str]             # keyed hashes of those values


class Capture:
    """One held exchange and whose it is: an identity's id, ANONYMOUS, or "" (nobody can say)."""

    def __init__(self, exchange: HttpExchange, who: str):
        self.exchange, self.who = exchange, who

    @property
    def ok(self) -> bool:
        return isinstance(self.exchange.response_status, int) and 200 <= self.exchange.response_status < 300

    def document(self):
        text = (self.exchange.response_body or "")[:_TEXT_CAP]
        if text.lstrip()[:1] not in ("{", "["):
            return None
        try:
            return json.loads(text)
        except (ValueError, RecursionError):
            return None


def _bearer(headers: dict | None) -> str:
    value = next((v for k, v in (headers or {}).items() if k.lower() == "authorization"), "") or ""
    return value[7:].strip() if value[:7].lower() == "bearer " else ""


def visitor_headers(headers: dict | None) -> bool:
    """Whether a request carries only what every visitor gets: no cookie, and no credential
    but a public key."""
    for name, value in (headers or {}).items():
        low = name.lower()
        if low == "cookie" and cookie_pairs(value or ""):
            return False
        if low == "authorization" and key_kind(_bearer({name: value})) != "public":
            return False
        if low not in ("cookie", "authorization", "apikey", "x-goog-api-key") and security.is_identity_credential_header(name):
            return False
    return True


class Knowledge:
    """The run's test identities, their rows and files, and what anybody can see."""

    def __init__(self, roles, owns: Callable[[dict, dict], bool], *, run_id: str = ""):
        """`owns(role headers, capture headers)` is the engagement's own rule for whose a capture is."""
        self.roles = {r.principal_id(): r for r in roles or () if r.headers}
        self._owns = owns
        self._observed = SelfOwnership(run_id=run_id, persist=False)
        self._key = secrets.token_bytes(32)     # of this run only: a hash says nothing elsewhere
        self.accounts: dict[str, set[str]] = {who: set() for who in self.roles}
        self.addresses: dict[str, set[str]] = {who: set() for who in self.roles}
        self.captures: list[Capture] = []
        self.bearers: dict[tuple[str, str], str] = {}     # (identity, origin) -> its own token there
        self._public_text: list[str] = []
        self._seen_by: dict[str, set[str]] = {}           # value -> who was shown it
        self.rows: list[Known] = []
        self.objects: list[KnownObject] = []

    def mark(self, value: str) -> str:
        """A keyed hash of an identity's own value, the only form of it that leaves here."""
        return hmac.new(self._key, value.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:16]

    # -- whose a capture is --------------------------------------------------------------
    def _claims(self, headers: dict | None) -> list[dict]:
        values = [_bearer(headers)]
        for name, value in (headers or {}).items():
            values += [v for _, v in cookie_pairs(value or "")] if name.lower() == "cookie" else []
        return [c for c in map(jwt_claims, filter(None, values)) if c]

    def _bind_account(self, who: str, account_id: str, address: str) -> None:
        if account_id:
            self.accounts[who].add(account_id)
        if "@" in address:
            self.addresses[who].add(address.lower())

    def _whose(self, exchange: HttpExchange) -> str:
        headers = exchange.request_headers or {}
        if visitor_headers(headers):
            return "" if _SIGNED.search(exchange.url or "") else ANONYMOUS   # a signed link is somebody's
        owners = [who for who, role in self.roles.items() if self._owns(role.headers, headers)]
        if len(owners) == 1:
            return owners[0]
        # The page's token for its database is another one than its login here: the account
        # it names decides, when exactly one identity has that account.
        subjects = {scalar(c.get("sub")) for c in self._claims(headers)} - {""}
        owners = [who for who, ids in self.accounts.items() if ids & subjects]
        return owners[0] if len(owners) == 1 and len(subjects) == 1 else ""

    def learn(self, exchanges: Iterable[HttpExchange], answered: Iterable[dict] = ()) -> None:
        """Read the held exchanges. `answered` are the crawl's identity probes: they tell which
        other identity was sent the very same answer, which the captures do not repeat."""
        held = list(exchanges)
        for who, role in self.roles.items():
            for claims in self._claims(role.headers):
                self._bind_account(who, scalar(claims.get("sub") or claims.get("user_id")), scalar(claims.get("email")))
        for exchange in held:                      # accounts first: a later capture may need them
            self._learn_account(Capture(exchange, self._whose(exchange)))
        shared = [i for i in set().union(*self.accounts.values()) if sum(i in ids for ids in self.accounts.values()) > 1] \
            if self.accounts else []
        for ids in self.accounts.values():
            ids.difference_update(shared)          # two identities with one account id: it tells nothing
        self.captures = [Capture(e, self._whose(e)) for e in held]
        same_answer: dict[str, set[str]] = {}
        for probe in answered or ():
            same_answer.setdefault(probe.get("response_body_sha256", ""), set()).add(probe.get("principal_id", ""))
        for capture in self.captures:
            self._learn_seen(capture, same_answer)
        for capture in self.captures:
            if not capture.ok:
                continue
            self._learn_object(capture)
            if capture.who in self.roles:
                self._learn_rows(capture)
                if token := _bearer(capture.exchange.request_headers):
                    parts = urlsplit(capture.exchange.url)
                    self.bearers[(capture.who, f"{parts.scheme}://{parts.netloc}".lower())] = token

    def _learn_account(self, capture: Capture) -> None:
        exchange, who = capture.exchange, capture.who
        if who not in self.roles or not capture.ok:
            return
        path = urlsplit(exchange.url).path
        self._observed.observe(source="capture", principal_id=who, method=exchange.method, url=exchange.url,
                               status=exchange.response_status, response_body=exchange.response_body or "",
                               request_body=exchange.request_body)
        for account_id in self._observed.account_ids(who):
            self._bind_account(who, account_id, "")
        doc = capture.document()
        if path.rstrip("/").endswith(("/auth/v1/user", "/me", "/whoami", "/userinfo")) and isinstance(doc, dict):
            inner = next((doc[k] for k in ("user", "data") if isinstance(doc.get(k), dict)), doc)
            self._bind_account(who, scalar(inner.get("id") or inner.get("sub")), scalar(inner.get("email")))

    def _learn_seen(self, capture: Capture, same_answer: dict[str, set[str]]) -> None:
        if not capture.ok:
            return
        body = (capture.exchange.response_body or "")[:_TEXT_CAP]
        digest = hashlib.sha256((capture.exchange.response_body or "").encode("utf-8", errors="replace")).hexdigest()
        viewers = {capture.who} | same_answer.get(digest, set())
        if ANONYMOUS in viewers:
            self.show_to_all(body)
            self.show_to_all(capture.exchange.url.split("?", 1)[0])    # a file anybody may fetch
        document = capture.document()
        if document is not None:
            for _, value in flat({"": document}, 7):
                self._seen_by.setdefault(value, set()).update(viewers - {""})

    def show_to_all(self, text: str) -> None:
        """A page, script or answer anybody can fetch."""
        if text and sum(map(len, self._public_text)) < 20 * _TEXT_CAP:
            self._public_text.append(text[:_TEXT_CAP])

    def seen_by_others(self, value: str, owner: str) -> bool:
        others = {w for w in self._seen_by.get(value, set()) - {owner}
                  if w == ANONYMOUS or not _ADMIN.search(str(getattr(self.roles.get(w), "role", "") or ""))}
        if others:
            return True
        escaped = json.dumps(value)[1:-1]
        return any(value in text or escaped in text for text in self._public_text)

    # -- the identities' own rows ---------------------------------------------------------
    def _shows_owner(self, who: str, row: dict, row_id: str) -> str:
        ids, addresses = self.accounts[who], self.addresses[who]
        if row_id in ids:
            return "it is the identity's own account"
        for name, value in row.items():
            named = value if not isinstance(value, dict) else next((value[k] for k in _ID_FIELDS if k in value), None)
            if plain(name) in _OWNER_FIELDS and (scalar(named) in ids or scalar(named).lower() in addresses):
                return f"its field {name} names the identity's account"
            if plain(name) in ("email", "mail", "emailaddress") and scalar(value).lower() in addresses:
                return f"its field {name} is the identity's own address"
        return ""

    def private_values(self, who: str, row: dict, row_id: str) -> dict[str, str]:
        ids = self.accounts.get(who, set())
        return {value: name for name, value in flat(row)
                if value != row_id and value not in ids and plain(name) not in _OWNER_FIELDS | set(_ID_FIELDS)
                and not shown_by_name(name) and telling(value) and not self.seen_by_others(value, who)}

    def _learn_rows(self, capture: Capture) -> None:
        exchange, who = capture.exchange, capture.who
        segments = [s for s in urlsplit(exchange.url).path.split("/") if s]
        created = set(self._observed.owned_objects(who))
        for place, row in _rows_in(capture.document()):
            found = next(((k, scalar(row[k])) for k in _ID_FIELDS if scalar(row.get(k))), None)
            if found is None or len(self.rows) >= _OBJECTS_CAP:
                continue
            id_field, row_id = found
            at = [s for s in segments if s != row_id]
            table = stem(place or (at[-1] if at else ""))
            how = self._shows_owner(who, row, row_id)
            if not how and (table, row_id) in created:
                how = "the identity created it"
            if not how or published(row):
                continue
            self.rows.append(Known(who, row_id, id_field, table, how, self.private_values(who, row, row_id)))

    def complete(self) -> None:
        """An account's own row may hold what the run saw elsewhere of the same identity."""
        for who, ids in self.accounts.items():
            every: dict[str, str] = {}
            for known in self.rows:
                if known.owner == who:
                    every.update(known.private)
            for account_id in sorted(ids):
                self.rows.append(Known(who, account_id, "id", "user", "it is the identity's own account", dict(every)))

    def _learn_object(self, capture: Capture) -> None:
        """A stored file reached by an identity's login or by a signed link, whose address
        holds that identity's account id. An address made for everybody is not one."""
        exchange = capture.exchange
        project = project_at(exchange.url)
        if project is None or project.kind in (FIRESTORE, REALTIME) \
                or (exchange.method or "GET").upper() not in ("GET", "HEAD"):
            return
        key, addresses = _object_addresses(project, exchange.url)
        etag = plain_etag(next((v for k, v in (exchange.response_headers or {}).items() if k.lower() == "etag"), ""))
        owners = [who for who, ids in self.accounts.items() if ids & set(key.split("/"))]
        if not key or not etag or len(owners) != 1 or capture.who not in ("", owners[0]):
            return
        address = exchange.url.split("?", 1)[0]
        if self.seen_by_others(address, owners[0]) or any(o.addresses == addresses for o in self.objects):
            return
        self.objects.append(KnownObject(owners[0], project, key, etag, addresses))

    # -- asking ----------------------------------------------------------------------------
    def candidates(self, table: str, limit: int = 2) -> list[Known]:
        """The identities' rows worth asking `table` for: those seen under its name, then the
        account's own row in a table of accounts."""
        want = stem(table.rsplit("/", 1)[-1])
        out: list[Known] = []
        for known in self.rows:
            fits = known.table == want or (want in _ACCOUNT_TABLES and known.row_id in self.accounts.get(known.owner, ()))
            if fits and (known.private or known.declared) and not any(
                    (k.owner, k.row_id) == (known.owner, known.row_id) for k in out):
                out.append(known)
        out.sort(key=lambda k: (not k.declared, k.table != want))
        return out[:limit]

    def match(self, known: Known, address_id: str, row: dict) -> Match | None:
        """Whether a row handed to nobody is this identity's, with one of its private values
        in it. For a declared owner any value that nothing shows to be public will do."""
        row_id = scalar(row.get(known.id_field)) or address_id
        if row_id != known.row_id or published(row):
            return None
        agreed = {v: n for n, v in flat(row) if v in known.private and not shown_by_name(n)}
        if not agreed and known.declared:
            agreed = self.private_values(known.owner, row, row_id)
        if not agreed:
            return None
        fields = sorted(set(agreed.values()))
        return Match(known.owner, known.how, fields[:10], [self.mark(v) for v in sorted(agreed)][:5])


def _object_addresses(project: Project, url: str) -> tuple[str, tuple[str, ...]]:
    """(the file's name in its bucket, the addresses a visitor would ask for it)."""
    if project.kind != SUPABASE:
        key = object_key(project, url)
        return key, (object_url(project, key),) if key else ()
    parts = object_key(project, url).split("/")
    if parts[:3] != ["storage", "v1", "object"] or len(parts) < 6 or parts[3] not in ("authenticated", "sign"):
        return "", ()
    key = "/".join(parts[5:])
    path = "/".join(quote(p, safe="") for p in parts[4:])
    return key, tuple(f"{project.origin}/storage/v1/object/{way}/{path}" for way in ("public", "authenticated"))


def _rows_in(document, place: str = "", depth: int = 4) -> list[tuple[str, dict]]:
    """Every object of an answer with the name of the list or field it sits under."""
    out: list[tuple[str, dict]] = []
    if isinstance(document, list):
        for item in document[:_OBJECTS_CAP]:
            out.extend(_rows_in(item, place, depth - 1) if depth > 0 else [])
    elif isinstance(document, dict):
        out.append(("" if place in ("data", "items", "results", "rows", "result", "records") else place, document))
        for name, value in document.items():
            if depth > 0 and isinstance(value, (dict, list)):
                out.extend(_rows_in(value, str(name), depth - 1))
    return out
