"""Who sent which request of a recorded session: grouping by the credentials each one carries.

A request's credentials are its session-like cookies, Authorization and its other credential
headers. Requests with the same login credential are one identity. Two values of one cookie or
header are the same login only when the recording shows it: the target's answer to a request
with the old value set the new one, outside a sign-in, sign-out or change of user, or both are
JWTs that name the same user. Otherwise they stay two identities and a note says so. Nothing is
said about who is privileged, and a request without credentials stays anonymous.

A credential shown to a person is its kind and a short keyed mark: enough to tell two apart,
useless to look a value up, and different in every process.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import secrets
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from harness.engagement_builder import _SESSION_LIKE_COOKIE
from harness.models import HttpExchange
from harness.security import is_identity_credential_header, is_session_id_param

Slot = tuple[str, str]              # ("cookie", name) or ("header", lower-case name)
Atom = tuple[Slot, str]             # a slot with one value

MAX_CREDENTIALS = 20                # credentials one request may carry
_MARK_KEY = secrets.token_bytes(32)

# Names that hold one request's or one page's token, not a login.
_PASSING = re.compile(r"csrf|xsrf|nonce|verifier|pkce|captcha|(?:^|[-_.])(?:state|challenge|flash|attempts?)(?:$|[-_.])",
                      re.I)
_PASSING_HEADER = re.compile(r"timestamp|signature|request[-_]?id|idempot", re.I)
# Credentials an application or a device sends whoever is logged in.
_WEAK = re.compile(r"api[-_]?key|subscription|(?:^|[-_.])(?:app|application|client|device|visitor|tenant)"
                   r"[-_.]?(?:id|key|token|secret|auth)", re.I)
# Authorization schemes whose value is made for one request: they cannot be sent again.
_PER_REQUEST = frozenset({"digest", "ntlm", "negotiate", "hawk", "aws4-hmac-sha256", "oauth", "dpop", "signature"})
_SCHEMES = frozenset({"basic", "bearer", "token", "apikey", "jwt"})
_URL_CREDENTIAL = re.compile(r"^(?:x[-_])?(?:api[-_]?key|access[-_]?token|auth[-_]?token|id[-_]?token|jwt)$", re.I)

_USER_CHANGE = frozenset("logout logoff signout signoff callback saml sso switch impersonate become su sudo assume "
                         "magic magiclink invite invitation activate delegate delegation".split())
_SIGN_IN = _USER_CHANGE | frozenset("login logon signin signon oauth oauth2 oidc authorize authenticate register "
                                    "signup session sessions".split())
_WORD = re.compile(r"[A-Z]?[a-z0-9]+|[A-Z]+")
_PASSWORD_FIELD = re.compile(r"(?:^|[\"'&?\s;])(?:[\w.\-\[]{0,40}(?:passw(?:or)?d|passphrase|passcode|pwd)[\w\]]{0,20}"
                             r"|(?:\w{0,30}[_\-])?(?:t?otp|pin|mfa)(?:[_\-]\w{0,20})?)[\"']?\s{0,8}[=:]", re.I)
_USER_FIELD = re.compile(r"(?:^|[\"'&?\s;])(?:user|user_?name|user_?id|uid|email|e-?mail|login|account|account_?id|phone|as)"
                         r"[\"']?\s{0,8}[=:]", re.I)
_SCANNED = 65_536

# JWT claims that change with every token of one login, and those that name no user.
_TIME_CLAIMS = frozenset({"exp", "iat", "nbf", "jti", "auth_time"})
_GENERAL_CLAIMS = frozenset({"iss", "aud", "typ", "type", "scope", "scp", "azp", "client_id", "ver", "version"})


@dataclass
class Capture:
    """One request the import takes: the exchange, and the cookies its answer set."""
    exchange: HttpExchange
    set_cookies: list[str] = field(default_factory=list)
    body_known: bool = True
    credentials: dict[Slot, str] = field(default_factory=dict)
    owner: "Identity | None" = None     # None: sent without credentials
    left_out: str = ""


@dataclass
class Identity:
    """One login of the recording. `values` are its latest credentials: never shown."""
    key: str
    values: dict[Slot, str] = field(default_factory=dict, repr=False)
    cookies: dict[str, str] = field(default_factory=dict, repr=False)   # the browser's other cookies, latest values
    captures: list[Capture] = field(default_factory=list, repr=False)
    expired: str = ""                   # which credential has ended and when; "" when none is known to
    notes: list[str] = field(default_factory=list)

    def headers(self) -> dict[str, str]:
        """The headers a role of a run declares for it: its credentials, and with them every
        other cookie it had, since a run knows a login by its whole Cookie header."""
        jar = {name: v for (kind, name), v in self.values.items() if kind == "cookie"} | self.cookies
        cookies = "; ".join(f"{name}={v}" for name, v in jar.items())
        out = {_spelled(name): v for (kind, name), v in self.values.items() if kind == "header"}
        return {**({"Cookie": cookies} if cookies else {}), **out}

    def shown(self) -> list[dict[str, str]]:
        return [{"kind": kind_of(slot, value), "mark": mark(value)} for slot, value in self.values.items()]


def _spelled(name: str) -> str:
    return "-".join(part.capitalize() for part in name.split("-"))


def plain(text: str, limit: int = 80) -> str:
    """Text of a file as one printable line: a terminal or a log gets no control character."""
    text = "".join(c if c.isprintable() else "?" for c in text[:limit + 1])
    return text if len(text) <= limit else text[:limit] + "..."


def mark(value: str) -> str:
    return hmac.new(_MARK_KEY, value.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()[:8]


def kind_of(slot: Slot, value: str) -> str:
    kind, name = slot
    jwt = ", JWT" if jwt_claims(value) is not None else ""
    if kind == "cookie":
        return f"cookie {plain(name)}{jwt}"
    scheme = value.partition(" ")[0]
    known = f" ({scheme}{jwt})" if " " in value and scheme.lower() in _SCHEMES else jwt
    return f"header {plain(_spelled(name))}{known}"


# --- credentials ----------------------------------------------------------------

def jwt_claims(value: str) -> dict | None:
    """The claims of a JWT, read without checking its signature; None for anything else."""
    token = value.partition(" ")[2].strip() if value[:7].lower() == "bearer " else value
    parts = token.split(".")
    if len(parts) != 3 or not token.startswith("eyJ") or len(token) > 16_384:
        return None
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (binascii.Error, ValueError, RecursionError):
        return None
    return claims if isinstance(claims, dict) else None


def _user_of(value: str) -> str | None:
    """What a JWT says about its login, its times and serial number left out; None when it is
    no JWT or names no user."""
    claims = jwt_claims(value)
    kept = {k: v for k, v in (claims or {}).items() if k not in _TIME_CLAIMS}
    if not set(kept) - _GENERAL_CLAIMS:
        return None
    return json.dumps(kept, sort_keys=True)


def cookie_pairs(header: str) -> list[tuple[str, str]]:
    found = []
    for part in header.split(";"):
        name, sep, value = part.strip().partition("=")
        if sep and name.strip():
            found.append((name.strip(), value.strip()))
    return found


def _session_cookie(name: str, login_cookies: frozenset[str]) -> bool:
    return (name in login_cookies or _SESSION_LIKE_COOKIE.search(name) is not None) and not _PASSING.search(name)


def credentials_of(headers: dict[str, str], login_cookies: frozenset[str]) -> dict[Slot, str]:
    found: dict[Slot, str] = {}
    for name, value in headers.items():
        lower = name.lower()
        if lower == "cookie":
            for cookie, text in cookie_pairs(value):
                if text and _session_cookie(cookie, login_cookies):
                    found.setdefault(("cookie", cookie), text)
        elif value.strip() and is_identity_credential_header(lower) and not (
                _PASSING.search(lower) or _PASSING_HEADER.search(lower)):
            found[("header", lower)] = value
    return found


def per_request_scheme(headers: dict[str, str]) -> str:
    """The Authorization scheme of `headers` when its value is good for one request only."""
    value = next((v for k, v in headers.items() if k.lower() == "authorization"), "")
    scheme = value.partition(" ")[0].lower()
    return scheme if scheme in _PER_REQUEST else ""


def credential_in_url(url: str) -> bool:
    """Whether the address itself carries a login (a session id, an API key, an access token)."""
    parts = urlsplit(url)
    names = [n for n, v in parse_qsl(parts.query, max_num_fields=None) if v]
    names += [p.partition("=")[0] for p in parts.path.split(";")[1:]]
    return any(is_session_id_param(n) or _URL_CREDENTIAL.match(n) for n in names)


# --- cookies an answer sets ---------------------------------------------------------

@dataclass(frozen=True)
class _SetCookie:
    name: str
    value: str
    expires: float | None       # epoch seconds; None: no date, or one that cannot be known
    http_only: bool
    ended: bool                 # the answer takes the cookie back


def _set_cookie(line: str, at: float | None) -> _SetCookie | None:
    first, _, rest = line.partition(";")
    name, sep, value = first.strip().partition("=")
    if not sep or not name.strip():
        return None
    expires, http_only, ended, max_age = None, False, not value.strip(), None
    for part in rest.split(";")[:20]:
        key, _, text = part.strip().partition("=")
        key, text = key.strip().lower(), text.strip()
        if key == "httponly":
            http_only = True
        elif key == "max-age" and re.fullmatch(r"-?\d{1,12}", text):
            max_age = int(text)
        elif key == "expires":
            try:
                expires = parsedate_to_datetime(text[:64]).timestamp()
            except (ValueError, TypeError, OverflowError, IndexError, OSError):
                expires = None
            ended = ended or (expires is not None and at is not None and expires <= at) or (
                expires is not None and expires < 86_400 * 366 * 10)     # 1970 to 1979 is how one is deleted
    if max_age is not None:         # counts before Expires (RFC 6265)
        ended = not value.strip() or max_age <= 0
        expires = at + max_age if at is not None else None
    return _SetCookie(name.strip(), value.strip(), expires, http_only, ended)


# --- what a request does to the login -------------------------------------------------

def _words(ex: HttpExchange) -> set[str]:
    words: set[str] = set()
    for segment in urlsplit(ex.url).path.split("/")[:40]:
        found = [w.lower() for w in _WORD.findall(segment[:200])]
        words.update(found)
        words.update(a + b for a, b in zip(found, found[1:]))
    return words


def _gives_password(ex: HttpExchange) -> bool:
    return bool(_PASSWORD_FIELD.search(ex.request_body[:_SCANNED]) or _PASSWORD_FIELD.search(urlsplit(ex.url).query))


def _changes_user(ex: HttpExchange) -> bool:
    """A request after which somebody else may be logged in: a sign-in, a sign-out, a switch."""
    words = _words(ex)
    if words & _USER_CHANGE or _gives_password(ex):
        return True
    return ex.method not in ("GET", "HEAD", "OPTIONS") and bool(words & _SIGN_IN)


def _keeps_login(capture: Capture, old: str, new: str) -> bool:
    """Whether the answer to a request with cookie value `old` that sets `new` renews the same
    login, as far as the recording can show it."""
    before, after = _user_of(old), _user_of(new)
    if before is not None and after is not None:
        return before == after
    ex = capture.exchange
    text = ex.request_body[:_SCANNED] + "&" + urlsplit(ex.url).query
    return bool(capture.body_known and not _changes_user(ex) and not _words(ex) & _SIGN_IN
                and not _USER_FIELD.search(text))


# --- grouping ----------------------------------------------------------------------

class _Joined:
    """Union-find over any hashable keys."""

    def __init__(self) -> None:
        self.parent: dict[Any, Any] = {}

    def find(self, key: Any) -> Any:
        root = key
        while self.parent.setdefault(root, root) != root:
            root = self.parent[root]
        while self.parent[key] != root:
            self.parent[key], key = root, self.parent[key]
        return root

    def join(self, a: Any, b: Any) -> None:
        self.parent[self.find(a)] = self.find(b)


@dataclass
class _Trace:
    """What the recording shows about each credential value, in its order."""
    same: _Joined = field(default_factory=_Joined)              # values that are one login's
    last: dict[Atom, int] = field(default_factory=dict)         # where a value was last sent or set
    replaced: set[Atom] = field(default_factory=set)            # values an answer replaced
    expires: dict[Atom, float | None] = field(default_factory=dict)
    ended: dict[Atom, int] = field(default_factory=dict)        # where an answer took one back
    segment: list[int] = field(default_factory=list)            # changes of user before each request
    renewed: Counter[Slot] = field(default_factory=Counter)     # values taken as one login, without a JWT to say so


def _trace(captures: list[Capture]) -> _Trace:
    trace, segment = _Trace(), 0
    users: dict[tuple[Slot, str], Atom] = {}
    for index, capture in enumerate(captures):
        trace.segment.append(segment)
        segment += _changes_user(capture.exchange)
        for slot, value in capture.credentials.items():
            trace.last[(slot, value)] = index
        for line in capture.set_cookies:
            found = _set_cookie(line, capture.exchange.captured_at)
            slot = ("cookie", found.name) if found else ("", "")
            old = capture.credentials.get(slot)
            if found is None:
                continue
            if found.ended:
                if old is not None:
                    trace.ended[(slot, old)] = index
                continue
            atom = (slot, found.value)
            trace.expires[atom] = found.expires
            trace.last[atom] = index
            trace.replaced.discard(atom)
            if old is not None and old != found.value and _keeps_login(capture, old, found.value):
                trace.same.join((slot, old), atom)
                trace.renewed[slot] += _user_of(old) is None or _user_of(found.value) is None
                trace.replaced.add((slot, old))
    for atom in list(trace.last):       # tokens that name the same user are one login's
        user = _user_of(atom[1])
        if user is not None:
            trace.same.join(users.setdefault((atom[0], user), atom), atom)
    return trace


def _groups(captures: list[Capture], trace: _Trace) -> list[list[int]]:
    """The requests of each identity, by index. A login credential joins all its requests; one
    that was seen next to two values of another credential joins none, because it does not say
    whose request it is. A request with only such a credential, or only one an application or a
    device sends, joins the one login that used it between the same two changes of user, or
    stays apart."""
    sent: dict[int, frozenset[Any]] = {
        i: frozenset(trace.same.find(a) for a in c.credentials.items()) for i, c in enumerate(captures) if c.credentials}
    beside: dict[Any, dict[Slot, set[Any]]] = defaultdict(lambda: defaultdict(set))
    for signature in set(sent.values()):
        for one in signature:
            for other in signature:
                if other != one:
                    beside[one][other[0]].add(other)
    shared = {atom for atom, slots in beside.items() if any(len(values) > 1 for values in slots.values())}

    def decides(atom: Atom) -> bool:
        return atom not in shared and not _WEAK.search(atom[0][1])
    joined = _Joined()
    for signature in set(sent.values()):
        for atom in signature:
            if decides(atom):
                joined.join(signature, atom)
    joined = _without_conflicts(set(sent.values()), joined)
    strong = {s for s in sent.values() if any(map(decides, s))}
    users_of: dict[tuple[Any, int], set[Any]] = defaultdict(set)    # (credential, segment) -> logins that sent it
    for index, signature in sent.items():
        if signature in strong:
            for atom in signature:
                users_of[(atom, trace.segment[index])].add(joined.find(signature))
    groups: dict[Any, list[int]] = defaultdict(list)
    for index, signature in sent.items():
        home = joined.find(signature)
        if signature not in strong:
            near = [users_of.get((atom, trace.segment[index]), set()) for atom in signature]
            common = set.intersection(*near)
            home = next(iter(common)) if len(common) == 1 and len(set().union(*near)) == 1 else signature
        groups[home].append(index)
    return sorted(groups.values())


def _without_conflicts(signatures: set[frozenset[Any]], joined: _Joined) -> _Joined:
    """`joined`, with every group that holds two values of one credential taken apart again."""
    values: dict[Any, dict[Slot, set[Any]]] = defaultdict(lambda: defaultdict(set))
    for signature in signatures:
        for atom in signature:
            values[joined.find(signature)][atom[0]].add(atom)
    out = _Joined()
    for signature in signatures:
        home = joined.find(signature)
        if all(len(v) == 1 for v in values[home].values()):
            out.join(signature, ("group", home))
    return out


def _members(trace: _Trace) -> dict[Atom, list[Atom]]:
    members: dict[Atom, list[Atom]] = defaultdict(list)
    for atom in trace.last:
        members[trace.same.find(atom)].append(atom)
    return members


def _latest(indices: list[int], captures: list[Capture], trace: _Trace,
            members: dict[Atom, list[Atom]]) -> dict[Slot, str]:
    """The newest value of each credential of one identity."""
    atoms: dict[Slot, set[Atom]] = defaultdict(set)
    for index in indices:
        for atom in captures[index].credentials.items():
            atoms[atom[0]].add(trace.same.find(atom))
    out = {}
    for slot, roots in atoms.items():
        known = [a for root in roots for a in members[root]]
        out[slot] = max(known, key=lambda a: (a not in trace.replaced, trace.last[a]))[1]
    return out


def _ending(slot: Slot, value: str, trace: _Trace, now: float) -> str:
    """Why this credential no longer works, or "": only what the recording itself states."""
    atom = (slot, value)
    if trace.ended.get(atom, -1) >= trace.last[atom]:
        return f"{kind_of(slot, value)}: the recording ends with the target taking it back"
    dates = [trace.expires.get(atom)]
    expiry = (jwt_claims(value) or {}).get("exp")
    if isinstance(expiry, (int, float)) and not isinstance(expiry, bool):
        dates.append(float(expiry))
    past = [d for d in dates if d is not None and d <= now]
    if not past:
        return ""
    try:
        when = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(min(past)))
    except (ValueError, OverflowError, OSError):
        when = "an impossible date"
    return f"{kind_of(slot, value)}: expired {when}"


def _drop_before_sign_in(indices: list[int], captures: list[Capture]) -> None:
    """A session id can stay the same when somebody signs in with it. What it was used for
    before then may be another user's, and the id now belongs to the last one."""
    signed_in = -1
    for index in indices:
        ex = captures[index].exchange
        if (_gives_password(ex) and (_words(ex) & _SIGN_IN or _USER_FIELD.search(ex.request_body[:_SCANNED]))
                and not (ex.response_status or 200) >= 400):
            signed_in = index
    if signed_in != indices[-1]:        # else nothing was sent as whoever signed in
        for index in indices:
            if index < signed_in:
                captures[index].left_out = "before_sign_in"


def _separate_notes(identities: list[Identity]) -> list[str]:
    count = Counter(slot for identity in identities for slot in identity.values)
    return [f"{kind} {plain(name)} has {n} values that the recording does not show to be one login: "
            "they are separate identities. Drop or name each."
            for (kind, name), n in count.items() if n > 1]


def _renewed_notes(trace: _Trace) -> list[str]:
    return [f"{kind} {plain(name)} got a new value {n} time(s) and is taken as one login that was renewed. If you became "
            "another user there without a password, record each user on its own."
            for (kind, name), n in trace.renewed.items() if n]


def group(captures: list[Capture], now: float) -> tuple[list[Identity], list[str]]:
    """Give every capture its owner; (the identities in order of appearance, notes)."""
    login_cookies = frozenset(
        found.name for c in captures if _gives_password(c.exchange) for line in c.set_cookies
        if (found := _set_cookie(line, None)) and found.http_only and not found.ended)
    for capture in captures:
        capture.credentials = credentials_of(capture.exchange.request_headers, login_cookies)
        if len(capture.credentials) > MAX_CREDENTIALS:
            capture.left_out = "over_limit"
        elif not capture.credentials and credential_in_url(capture.exchange.url):
            capture.left_out = "credential_in_url"
    captures = [c for c in captures if not c.left_out]
    trace, identities = _trace(captures), []
    members = _members(trace)
    for number, indices in enumerate(_groups(captures, trace), 1):
        identity = Identity(f"identity-{number}", _latest(indices, captures, trace, members))
        if any(slot[0] == "cookie" for slot in identity.values):
            _drop_before_sign_in(indices, captures)
        for index in indices:
            captures[index].owner = identity
            if not captures[index].left_out:
                identity.captures.append(captures[index])
                identity.cookies.update(cookie_pairs(_cookie_header(captures[index].exchange)))
        for kind, name in identity.values:
            if kind == "cookie":
                identity.cookies.pop(name, None)
        identity.expired = next(filter(None, (_ending(s, v, trace, now) for s, v in identity.values.items())), "")
        identities.append(identity)
    return identities, _separate_notes(identities) + _renewed_notes(trace)


# --- the request a run gets ------------------------------------------------------------

_VALUE = re.compile(r"[^\s\"'<>,;&=]{6,}")


def hands_out(capture: Capture, values: set[str]) -> bool:
    """Whether the recorded answer gave the browser one of these credential values: the sign-in
    of the identity that has it."""
    if any(found.value in values for line in capture.set_cookies if (found := _set_cookie(line, None))):
        return True
    return _gives_password(capture.exchange) and any(
        m[0] in values for m in _VALUE.finditer(capture.exchange.response_body))


def _cookie_header(ex: HttpExchange) -> str:
    return next((v for k, v in ex.request_headers.items() if k.lower() == "cookie"), "")


def bound(capture: Capture) -> HttpExchange:
    """The capture as a run can send it again: with exactly the headers its identity's role
    declares (the run sends a request whose Cookie header differs from every login's as nobody),
    or, without a login, with no cookie at all. An answer that refused a request which lacked one
    of the credentials says nothing about the identity and is left out."""
    ex, owner = capture.exchange, capture.owner
    own = owner.headers() if owner is not None else {}
    names = {name.lower() for name in own} | {"cookie"}
    headers = {k: v for k, v in ex.request_headers.items()
               if k.lower() not in names and (v.strip() or not is_identity_credential_header(k))}
    changes: dict[str, Any] = {"request_headers": {**headers, **own}}
    if owner is not None and set(owner.values) - set(capture.credentials) and ex.response_status in (401, 403):
        changes.update(response_status=None, response_headers={}, response_body="", completeness="unknown")
    return ex.model_copy(update=changes)
