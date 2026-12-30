"""Check model: the applicability predicates, ExternalRef and the Check row type.

Split out of harness.coverage_model. Import these names from
harness.coverage_model, the facade, not from this module.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Callable
from urllib.parse import parse_qsl, urlsplit

from harness.categories import canonicalize
from harness.path_keys import GRAPHQL_PATH, is_self_read
from harness.route_templates import (CLIENT_ROUTE_LEGS, route_params_of_template,
                                     route_segments_of_template)
from harness.coverage_model_cells import Phase, captured_parameter_names
from harness.wstg_ids import WSTG_RELEASE_LABEL


def _has_params(endpoint: dict) -> tuple[bool, str]:
    path = endpoint.get("path", "")
    if "?" in path or "{" in path or re.search(r"/\d+(?:/|$)", path):
        return True, "endpoint has parameters or path variables"
    # The endpoint key's path is normalized without its query, so a GET whose
    # captures carry `?q=` (even blank) was never read as taking input: r7's search
    # endpoint got no injection cell at all. The captured request decides.
    captured = captured_parameter_names(endpoint)
    if captured:
        return True, f"a captured request carries parameter(s) {', '.join(captured[:3])}"
    methods = endpoint.get("methods", ())
    if any(m in ("POST", "PUT", "PATCH") for m in methods):
        return True, "endpoint accepts body-bearing methods"
    return False, "no parameters or body-bearing methods detected"

def _accepts_input(endpoint: dict) -> tuple[bool, str]:
    has, reason = _has_params(endpoint)
    if has:
        return True, reason
    return False, "endpoint does not accept user-controllable input"

def _is_authed(endpoint: dict) -> tuple[bool, str]:
    access = endpoint.get("access", {})
    reachable = endpoint.get("reachable_roles", [])
    if access or reachable:
        return True, "endpoint has role/access data"
    return False, "no role/access information available"

def _is_object_scoped(endpoint: dict) -> tuple[bool, str]:
    if endpoint.get("object_scoped"):
        return True, "endpoint is object-scoped (e.g. /resource/{id})"
    path = endpoint.get("path", "")
    if re.search(r"/\{?id\}?|/\d+(?:/|$)", path):
        return True, "path contains an object identifier"
    return False, "not object-scoped"

def _accepts_xml(endpoint: dict) -> tuple[bool, str]:
    methods = endpoint.get("methods", ())
    if any(m in ("POST", "PUT", "PATCH") for m in methods):
        path = (endpoint.get("path", "") or "").lower()
        if any(k in path for k in ("import", "xml", "upload", "feed", "rss", "soap")):
            return True, "body-bearing method on an XML-associated path"
    return False, "no XML-accepting indicators"

def _has_url_param(endpoint: dict) -> tuple[bool, str]:
    path = endpoint.get("path", "")
    if "?" in path:
        return True, "endpoint has query parameters"
    lower = (path or "").lower()
    if any(k in lower for k in ("redirect", "url", "next", "return", "goto", "link",
                                 "forward", "continue", "callback", "proxy", "fetch")):
        return True, "path suggests URL/redirect parameter"
    return False, "no URL parameter indicators"

def _has_auth_endpoint(endpoint: dict) -> tuple[bool, str]:
    path = (endpoint.get("path", "") or "").lower()
    if any(k in path for k in ("login", "auth", "signin", "sign-in", "session",
                                "token", "oauth", "register", "signup", "sign-up",
                                "password", "reset", "mfa", "2fa", "verify")):
        return True, "authentication-related endpoint"
    return False, "not an authentication endpoint"

_LOOKUP_IDENTIFIERS = ("username", "user", "email", "login", "userid", "user_name")


def _has_auth_endpoint_or_lookup(endpoint: dict) -> tuple[bool, str]:
    """An auth endpoint, or a GET whose capture names an account in its query (a
    recovery lookup such as ?email=). r11 never opened the enumeration
    cell on a lookup whose path names no auth word."""
    hit, reason = _has_auth_endpoint(endpoint)
    if hit:
        return hit, reason
    if "GET" in (endpoint.get("methods") or ("GET",)) and any(
            name.lower() in {f"query:{k}" for k in _LOOKUP_IDENTIFIERS}
            for name in captured_parameter_names(endpoint)):
        return True, "a captured GET names an account identifier in its query"
    return False, reason


def _is_registration(endpoint: dict) -> tuple[bool, str]:
    """WSTG-IDNT-02: a captured account registration -- a POST/PUT to a registration-like
    path, or a POST to a users/accounts collection whose capture carried an email and a
    password field. The leg re-checks the capture itself (validators/identity_drift)."""
    path = (endpoint.get("path", "") or "").lower()
    methods = {str(m).upper() for m in (endpoint.get("methods") or ())}
    if not methods & {"POST", "PUT"}:
        return False, "registration is a captured POST/PUT"
    if re.search(r"log[-_]?in|sign[-_]?in|session|token|password|reset|forgot", path):
        return False, "a login, session or password endpoint, not a registration"
    if re.search(r"regist|sign[-_]?up|create[-_]?account|/join\b|enrol", path):
        return True, "registration-like path"
    names = {n.split(":", 1)[-1].lower() for n in captured_parameter_names(endpoint)
             if n.startswith("body_")}
    if ("POST" in methods and re.search(r"/(users?|accounts?|members?)/?$", path)
            and any("mail" in n for n in names) and any("pass" in n for n in names)):
        return True, "a POST to an accounts collection with an email and a password field"
    return False, "not a registration endpoint"


def _has_file_path_segment(endpoint: dict) -> tuple[bool, str]:
    path = endpoint.get("path", "")
    if re.search(r"/(upload|file|download|media|attachment|avatar|image|doc|asset)s?(/|$)", path, re.I):
        return True, "path suggests file handling"
    if re.search(r"/\d+(?:/|$)", path) and any(
            k in (path or "").lower() for k in ("upload", "file", "attachment", "media")):
        return True, "object-scoped file endpoint"
    return False, "no file-handling indicators"

def _always_applicable(_endpoint: dict) -> tuple[bool, str]:
    return True, "domain-level check (applies to all endpoints)"

def _any_request(_endpoint: dict) -> tuple[bool, str]:
    # jndi-oob: per-endpoint (not domain-level), as a logged header rides every request.
    return True, "every request carries headers a server may log"

def _has_cookie_or_session(endpoint: dict) -> tuple[bool, str]:
    if _has_auth_endpoint(endpoint)[0]:
        return True, "authentication endpoint likely involves sessions"
    access = endpoint.get("access", {})
    if access:
        return True, "endpoint has access-control data suggesting session use"
    return False, "no session/cookie indicators"

def _accepts_body(endpoint: dict) -> tuple[bool, str]:
    methods = endpoint.get("methods", ())
    if any(m in ("POST", "PUT", "PATCH") for m in methods):
        return True, "endpoint accepts body-bearing methods"
    return False, "endpoint does not accept request bodies"


def _accepts_create(endpoint: dict) -> tuple[bool, str]:
    methods = endpoint.get("methods", ())
    if "POST" in methods:
        return True, "endpoint accepts POST (a create)"
    return False, "endpoint accepts no POST create"


# --- Narrow predicates for the rows of already-registered validators. Each
# fires only where the exchange shape fits the validator's own oracle, so a new row
# does not add coverage-drive work on endpoints its leg would decline anyway.

def _query_and_body_keys(endpoint: dict) -> set[str]:
    """Lower-cased parameter names visible on the endpoint: the path's own query
    string plus the captured template's query and (form or JSON top-level) body."""
    template = endpoint.get("template") or {}
    path = endpoint.get("path", "") or ""
    keys = {k.lower() for k, _ in parse_qsl(urlsplit(path).query, keep_blank_values=True)}
    keys |= {k.lower() for k, _ in parse_qsl(template.get("query", "") or "",
                                             keep_blank_values=True)}
    body = template.get("body", "") or ""
    if body:
        try:
            parsed = json.loads(body)
        except (ValueError, TypeError):
            keys |= {k.lower() for k, _ in parse_qsl(body, keep_blank_values=True)}
        else:
            if isinstance(parsed, dict):
                keys |= {str(k).lower() for k in parsed}
    return keys

def _issues_session_cookie(endpoint: dict) -> tuple[bool, str]:
    headers = endpoint.get("response_headers") or {}
    if endpoint.get("sets_cookie") or any((k or "").lower() == "set-cookie" for k in headers):
        return True, "response sets a cookie"
    path = (endpoint.get("path", "") or "").lower()
    if any(k in path for k in ("login", "signin", "sign-in", "logon", "session")):
        return True, "login/session endpoint issues the session cookie"
    return False, "no Set-Cookie response or login/session endpoint"

def _carries_url_session_id(endpoint: dict) -> tuple[bool, str]:
    """WSTG-SESS-04 (owner answer 5): a capture whose URL, or whose response's redirect,
    carries a session id (`;jsessionid=` path parameter or `?PHPSESSID=` style query)."""
    from harness.security import is_session_id_param

    def in_url(url: str) -> bool:
        parts = urlsplit(url or "")
        return (any(is_session_id_param(m.group(1))
                    for m in re.finditer(r";([^=;/?#]+)=[^;/?#]", parts.path))
                or any(is_session_id_param(k) for k, v in parse_qsl(parts.query) if v))
    if in_url(endpoint.get("path", "") or ""):
        return True, "the captured URL carries a session id"
    if any(name.startswith("query:") and is_session_id_param(name[6:])
           for name in captured_parameter_names(endpoint)):
        return True, "a captured query parameter is a session id"
    headers = endpoint.get("response_headers") or {}
    if in_url(next((str(v) for k, v in headers.items() if (k or "").lower() == "location"), "")):
        return True, "the response redirects with a session id in the URL"
    return False, "no session id in the captured URL or its redirect"

def _is_websocket_endpoint(endpoint: dict) -> tuple[bool, str]:
    if endpoint.get("websocket") or (endpoint.get("upgrade") or "").lower() == "websocket":
        return True, "endpoint performs a WebSocket upgrade"
    path = (endpoint.get("path", "") or "").lower()
    if re.search(r"(^|/)(ws|wss|websockets?|socket\.io|sockjs|cable)(/|$|\?)", path):
        return True, "path is a WebSocket handshake endpoint"
    return False, "no WebSocket upgrade indicators"

_OAUTH_PARAMS = frozenset({"redirect_uri", "response_type", "client_id"})

def _has_oauth_params(endpoint: dict) -> tuple[bool, str]:
    if _query_and_body_keys(endpoint) & _OAUTH_PARAMS:
        return True, "request carries OAuth parameters (redirect_uri/response_type/client_id)"
    path = (endpoint.get("path", "") or "").lower()
    if "oauth" in path or re.search(r"/authorize(/|$|\?)", path):
        return True, "OAuth authorization endpoint"
    return False, "no OAuth parameters or authorization endpoint"

def _is_saml_acs(endpoint: dict) -> tuple[bool, str]:
    """WSTG-ATHN-12: a captured AssertionConsumerService POST carrying a SAMLResponse.
    An SSO redirect (SAMLRequest) or a metadata document is recognised but named as
    such: the signature leg needs the ACS post with the captured assertion."""
    from harness.saml_surface import endpoint_saml_shape
    shape = endpoint_saml_shape(endpoint)
    if shape == "acs":
        return True, "captured SAML AssertionConsumerService POST (SAMLResponse)"
    if shape:
        return False, f"SAML {shape.replace('_', ' ')} endpoint; the signature check needs the ACS post"
    return False, "no SAML assertion consumer post"

def _seen_statuses(endpoint: dict) -> set[str]:
    """Every status the access matrix holds: a role whose accounts got different answers has the list of them."""
    return {str(v) for value in (endpoint.get("access") or {}).values()
            for v in (value if isinstance(value, (list, tuple)) else [value])}

def _has_denied_role(endpoint: dict) -> tuple[bool, str]:
    if _seen_statuses(endpoint) & {"401", "403", "405"}:
        return True, "a role is denied (401/403/405), so a verb alternate can be tested"
    return False, "no denied role recorded (verb tampering needs a denial to bypass)"

_CLIENT_VALUE_FIELD = re.compile(
    r"price|amount|total|cost|discount|quantity|qty|subtotal|fee|balance")
_CLIENT_VALUE_PATH = ("cart", "checkout", "basket", "order", "payment", "purchase")

def _flow_shape(kind: str):
    """A predicate: the endpoint's captured write has the business-flow shape `kind`."""
    def predicate(endpoint: dict) -> tuple[bool, str]:
        from harness.flow_kinds import endpoint_flow_kind
        got = endpoint_flow_kind(endpoint)
        if got == kind:
            return True, f"captured write has the {kind} flow shape"
        return False, f"no captured write with the {kind} flow shape"
    predicate.__name__ = f"_flow_shape_{kind}"
    return predicate


def _declared_workflow_only(_endpoint: dict) -> tuple[bool, str]:
    """workflow_misuse runs from engagement.declared_workflows misuse blocks, never on a
    captured endpoint, so no endpoint cell applies (its findings carry their own step)."""
    return False, "runs only from a declared workflow's misuse block, not per endpoint"


def _outside_application_only(_endpoint: dict) -> tuple[bool, str]:
    """service_exposure, leaked_key and setting_audit run once per engagement: on the host's ports, at the
    keys' issuers, at the provider of an account."""
    return False, "runs once per engagement on the host's ports or at a key's issuer, not per endpoint"


def _assistant_only(_endpoint: dict) -> tuple[bool, str]:
    """The checks of applications with a language model run once per engagement (ai_applications_run)."""
    return False, "runs once per engagement on the target's assistant or MCP server, not per endpoint"


def _platform_only(_endpoint: dict) -> tuple[bool, str]:
    """platform_packs runs once per engagement on the application's origin: no endpoint has a cell for it."""
    return False, "runs once per engagement on the application's origin, not per endpoint"


def _public_backend_only(_endpoint: dict) -> tuple[bool, str]:
    """public_backends runs once per engagement on the hosted back ends the run's texts name,
    so no endpoint of the application has a cell for it."""
    return False, "runs once per engagement on the page's hosted back ends, not per endpoint"


def _is_oauth_flow(endpoint: dict) -> tuple[bool, str]:
    """oauth_flow: a request that shows a flow (oauth_known.oauth_shape reads the capture itself)."""
    keys, path = _query_and_body_keys(endpoint), (endpoint.get("path") or "").lower()
    if {"client_id", "response_type"} <= keys or {"grant_type", "code"} <= keys:
        return True, "an authorization request or a token request"
    if "/.well-known/openid-configuration" in path or "/.well-known/oauth-authorization-server" in path:
        return True, "a discovery document"
    return False, "no authorization request, token request or discovery document"


def _is_reset_flow(endpoint: dict) -> tuple[bool, str]:
    """reset_flow: a write that asks for a reset mail or sets a password with its token (reset_known.reset_shape
    reads the capture itself)."""
    path = (endpoint.get("path") or "").lower()
    if "POST" in endpoint.get("methods", ()) and re.search(r"reset|forgot|recover|lost[-_]?pass", path) \
            and _query_and_body_keys(endpoint):
        return True, "a step of a password-reset flow"
    return False, "no step of a password-reset flow"


def _sends_a_mail(endpoint: dict) -> tuple[bool, str]:
    """mail_header: a write whose address or fields speak of a mail to somebody (mail_form reads the capture itself)."""
    keys = _query_and_body_keys(endpoint)
    if "POST" in endpoint.get("methods", ()) and keys and (
            re.search(r"invit|share|contact|feedback|refer|recommend|mail|send", (endpoint.get("path") or "").lower())
            or keys & {"to", "cc", "bcc", "recipient", "recipients", "invitee", "email_to", "to_email"}):
        return True, "a form that sends a mail"
    return False, "no form that sends a mail"


def _is_webmail(endpoint: dict) -> tuple[bool, str]:
    """mail_command: an address or a name of a webmail (webmail_inputs reads the capture itself)."""
    keys = _query_and_body_keys(endpoint)
    if keys and (re.search(r"mail|imap|inbox|roundcube|horde|squirrel", (endpoint.get("path") or "").lower())
                 or keys & {"mailbox", "mbox", "_mbox", "folder"}):
        return True, "a webmail read"
    return False, "no webmail"


def _is_table_export(endpoint: dict) -> tuple[bool, str]:
    """export_formula: a GET whose address or answer is a table (is_export reads the capture itself)."""
    seen = f"{endpoint.get('path') or ''} {endpoint.get('response_headers') or ''} {(endpoint.get('template') or {}).get('query') or ''}"
    if "GET" in endpoint.get("methods", ()) and re.search(r"csv|xlsx|tsv|spreadsheet|export|download", seen.lower()):
        return True, "a table to download"
    return False, "no table to download"


def _has_unique_create(endpoint: dict) -> tuple[bool, str]:
    """A POST create whose captured body names a unique-looking
    field (email, username, login, handle); the leg re-checks the capture itself."""
    if not _accepts_create(endpoint)[0]:
        return False, "endpoint accepts no POST create"
    unique = {"email", "mail", "emailaddress", "username", "login", "handle", "nick", "nickname"}
    if not {k.replace("_", "").replace("-", "") for k in _query_and_body_keys(endpoint)} & unique:
        return False, "the captured create carries no unique-looking field"
    return True, "a create with a unique-looking field: concurrent duplicates can be tested"


def _is_second_factor_submit(endpoint: dict) -> tuple[bool, str]:
    """race-unique-otc (R3a): a POST to a 2fa/mfa/totp/otp path carrying a code field."""
    path = (endpoint.get("path", "") or "").lower()
    if "POST" not in endpoint.get("methods", ()) or not re.search(
            r"(?:^|/|[-_])(?:2fa|two[-_]?factor|mfa|totp|otp)(?:/|$|[-_.])", path):
        return False, "not a POST second-factor submission"
    codes = {"totp", "otp", "code", "token", "totptoken", "otptoken", "totpcode", "otpcode",
             "verificationcode", "mfacode", "pin"}
    if not {k.replace("_", "").replace("-", "") for k in _query_and_body_keys(endpoint)} & codes:
        return False, "the captured submission carries no one-time code field"
    return True, "a second-factor submission: one code can be submitted twice"


def _is_refresh_grant(endpoint: dict) -> tuple[bool, str]:
    """race-unique-otc (R3b): a POST carrying refresh_token (or grant_type=refresh_token)."""
    if "POST" not in endpoint.get("methods", ()):
        return False, "not a POST"
    keys = {k.replace("_", "").replace("-", "") for k in _query_and_body_keys(endpoint)}
    body = str((endpoint.get("template") or {}).get("body") or "")
    if "refreshtoken" not in keys and "refresh_token" not in body:
        return False, "the capture carries no refresh token"
    return True, "a refresh request: a rotated refresh token can be presented again"


_NOT_A_PAGE = re.compile(r"\.(?:js|mjs|css|map|json|xml|txt|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|pdf|zip)$|/graphql$", re.I)


def _is_page_read(endpoint: dict) -> tuple[bool, str]:
    """browser_messages: a GET that may be a page. Whether the captured answer is one a browser
    runs scripts in is decided at readiness from the capture itself."""
    if "GET" not in (endpoint.get("methods") or ()):
        return False, "no GET a browser opens as a page"
    if _NOT_A_PAGE.search((endpoint.get("path") or "").split("?", 1)[0]):
        return False, "a file or an API address, not a page"
    return True, "a GET that may be a page with script (its type is checked at readiness)"


def _is_object_update(endpoint: dict) -> tuple[bool, str]:
    """optimistic_lock: a PUT or PATCH of one object. Whether the capture carries a
    version token (If-Match or a version field) is decided at readiness from the capture
    itself: none marks the cell not applicable (protocol_inapplicable)."""
    if not any(m in ("PUT", "PATCH") for m in endpoint.get("methods", ())):
        return False, "no PUT or PATCH update"
    if not _is_object_scoped(endpoint)[0]:
        return False, "the update does not name one object"
    return True, "PUT/PATCH of one object (a version token is checked at readiness)"


def _has_client_value_field(endpoint: dict) -> tuple[bool, str]:
    if not _accepts_body(endpoint)[0]:
        return False, "no body-bearing write to tamper"
    if any(_CLIENT_VALUE_FIELD.search(k) for k in _query_and_body_keys(endpoint)):
        return True, "write carries a client-supplied value field (price/amount/total)"
    body = (endpoint.get("template") or {}).get("body") or ""
    if body:
        # The leg's own recogniser (payment source, plan/tier, currency, coupon,
        # role/status flag), so the row applies wherever the leg has a field to tamper.
        from harness.trust_fields import body_trust_fields
        found = body_trust_fields(body)
        if found:
            return True, f"write carries a server-owned {found[0].family} field ({found[0].key})"
    path = (endpoint.get("path", "") or "").lower()
    if any(k in path for k in _CLIENT_VALUE_PATH):
        return True, "write on a cart/checkout/order/payment path"
    return False, "no client-supplied value field on this write"

def _is_file_upload_write(endpoint: dict) -> tuple[bool, str]:
    # The file_upload leg skips any non-POST/PUT/PATCH exchange, so a file-handling
    # path alone (a GET /download/...) gives it nothing to run.
    if not _accepts_body(endpoint)[0]:
        return False, "no body-bearing write to upload through"
    has, reason = _has_file_path_segment(endpoint)
    if has:
        return True, f"body-bearing write; {reason}"
    return False, reason

def _is_get(endpoint: dict) -> tuple[bool, str]:
    if any(m in ("GET", "HEAD") for m in endpoint.get("methods", ())):
        return True, "GET response can be cached"
    return False, "not a GET/HEAD endpoint (not cached)"

def _is_authed_self_read(endpoint: dict) -> tuple[bool, str]:
    """An authenticated GET whose last path segment is a self-scoped read (/me,
    /whoami, /userinfo ...): the identity-from-header check's input."""
    if not any(m == "GET" for m in endpoint.get("methods", ())):
        return False, "not a GET endpoint"
    if not is_self_read("http://endpoint" + str(endpoint.get("path") or "")):
        return False, "not a self-scoped read (/me, /whoami, /userinfo ...)"
    if not _is_authed(endpoint)[0]:
        return False, "no role/access information available"
    return True, "an authenticated self-scoped read: where its identity comes from can be tested"


def _is_authed_collection_read(endpoint: dict) -> tuple[bool, str]:
    """An authenticated GET of a collection (its last path segment is a name, not an
    object id or a self-scoped read): the hidden owner-filter check's input."""
    if not any(m == "GET" for m in endpoint.get("methods", ())):
        return False, "not a GET endpoint"
    path = str(endpoint.get("path") or "").split("?")[0]
    segments = [s for s in path.split("/") if s]
    if not segments or re.fullmatch(r"\{[^}]*\}|\d+|[0-9a-fA-F-]{16,}", segments[-1]):
        return False, "not a collection read (the path ends in an object id)"
    if is_self_read("http://endpoint" + path):
        return False, "a self-scoped read, not a collection"
    if not _is_authed(endpoint)[0]:
        return False, "no role/access information available"
    return True, "an authenticated collection read: a hidden owner filter can be tested"


def _is_authed_read(endpoint: dict) -> tuple[bool, str]:
    """An authenticated GET: the expansion-parameter check's input (it needs a JSON
    answer, which the leg checks on the capture)."""
    if not any(m == "GET" for m in endpoint.get("methods", ())):
        return False, "not a GET endpoint"
    if not _is_authed(endpoint)[0]:
        return False, "no role/access information available"
    return True, "an authenticated read: expansion parameters can be tested"


def _is_graphql_endpoint(endpoint: dict) -> tuple[bool, str]:
    """A GET or POST endpoint whose last path segment is graphql / gql: the GraphQL
    authorization leg's input (graphql_authz_validator; it parses the capture itself)."""
    if not any(m in ("GET", "POST") for m in endpoint.get("methods", ())):
        return False, "not a GET or POST endpoint"
    segments = [s for s in str(endpoint.get("path") or "").split("?")[0].split("/") if s]
    if not segments or segments[-1].lower() not in ("graphql", "gql"):
        return False, "not a GraphQL endpoint (/graphql, /gql)"
    return True, "a GraphQL endpoint: its queries' object authorization can be tested"

def _is_denied_get(endpoint: dict) -> tuple[bool, str]:
    if not _is_get(endpoint)[0]:
        return False, "not a GET endpoint"
    if _seen_statuses(endpoint) & {"401", "403"}:
        return True, "a role is denied (401/403) a read, so another spelling can be tested"
    return False, "no role is denied (401/403) this read"

def _read_twice(endpoint: dict) -> tuple[bool, str]:
    """A body, or an object id in the path."""
    body = _accepts_body(endpoint)
    return body if body[0] else _is_object_scoped(endpoint)


def _is_graphql(endpoint: dict) -> tuple[bool, str]:
    if GRAPHQL_PATH.search(endpoint.get("path") or ""):
        return True, "GraphQL-named path"
    return False, "not a GraphQL endpoint"

def _is_authed_get(endpoint: dict) -> tuple[bool, str]:
    if not _is_get(endpoint)[0]:
        return False, "not a GET/HEAD endpoint (not cached)"
    if _is_authed(endpoint)[0]:
        return True, "authenticated GET content could be cached for another user"
    return False, "no role/access information (no per-user content to deceive a cache with)"


# Predicate type: endpoint dict → (applicable: bool, reason: str)
ApplicabilityPredicate = Callable[[dict], tuple[bool, str]]


# ---------------------------------------------------------------------------
# Check — one entry in the catalog
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ExternalRef:
    """An independently-verified external reference for a check.

    Kept structured (not a bare string) so a report can distinguish a genuine WSTG
    test id from an OWASP-API entry or an Academy topic, and so we never encode a
    catalog id we cannot stand behind. `catalog` names the source (e.g. "WSTG",
    "OWASP API Security Top 10 2023", "PortSwigger Academy"); `ref` is the id within
    it (e.g. "WSTG-INJT-05", "API3:2023") or "" for a URL-only reference."""
    catalog: str
    ref: str = ""
    url: str = ""
    title: str = ""
    version: str = ""


@dataclass(frozen=True)
class Check:
    """A single security check in the catalog.

    The `id` is the check's PRIMARY identifier. For checks that map cleanly onto a
    WSTG test it is the current WSTG id (checked against the vendored list in
    `harness/wstg_ids.py`; `wstg_version` names the release it is anchored to). For a
    scenario with NO clean WSTG mapping it is an INTERNAL `AV-*` id, and the real
    external sources live in `external_refs` -- so the catalog never falsely labels a
    scenario with a WSTG id that means something else. The catalog's older check
    IDs resolve through `LEGACY_CHECK_ID_ALIASES`. WSTG and Academy are *reference
    catalogs* here, not an exploitation runner.
    """
    id: str                              # e.g. "WSTG-INJT-05" or an internal "AV-*" id
    name: str                            # human-readable
    phase: Phase
    vulnerability_class: str             # maps to categories.canonicalize
    applicability: ApplicabilityPredicate
    confirmation: str                    # "sqlmap" | "cross_identity" | "agent" | "manual" | ...
    description: str = ""
    academy_ref: str = ""                # PortSwigger Academy topic name if applicable
    academy_url: str = ""                # optional full Academy topic URL (scenario reference)
    wstg_version: str = WSTG_RELEASE_LABEL   # the WSTG release a genuine WSTG id is anchored to
    external_refs: tuple[ExternalRef, ...] = ()   # independently-verified external sources
    origin_scoped: bool = False  # A transport/deployment fact, not a response policy.
    # Finding-class tokens (lower-case; space and snake forms) that pick out
    # THIS row among the rows sharing its canonical class, so one finding is attributed
    # to the one cell it names, not to every sibling. Required on every row of a shared
    # class (`shared_class_specificity_problems`); no token may sit on two rows.
    specific_classes: tuple[str, ...] = ()
    # The class the coverage driver hands the leg. Empty = vulnerability_class.
    # Lets a shared-class row route to its own sub-check (e.g. auth_sequence's enum leg).
    leg_class: str = ""
    # True when the check's verdict on an endpoint does not depend on who
    # sends the request (injection, error handling, client policy headers ...). Then
    # one identity's run of the check on an endpoint stands for every identity's
    # cell there, and an identity with no capture of that endpoint is not a gap
    # (CoverageTracker.credit_caller_independent). False (the default) keeps the cell
    # identity-bound: access control, sessions, authentication, exposure, and any
    # row where the caller's account or privilege can change the verdict. Set in
    # one place, `_CALLER_INDEPENDENT_CHECKS` below the catalog.
    caller_independent: bool = False
    # True when the check tests a REFUSAL, so the identity to send as is one the access
    # matrix shows denied. Without it the driver would skip exactly those identities as
    # "did not reach this endpoint" and the check could never run.
    needs_denied_identity: bool = False

    def applies(self, endpoint: dict) -> tuple[bool, str]:
        """Deterministic applicability + the rationale for WHY it applies or doesn't.

        A client-side route input (client_routes.py) is loaded in a browser, so it
        applies to the browser XSS legs only. A route the run knows only from the
        page (no captured request of its own) is that leg's endpoint alone."""
        location, names = route_params_of_template(endpoint.get("template"))
        names = names + [":" + s for s in route_segments_of_template(endpoint.get("template"))]
        if endpoint.get("client_route_only"):
            if self.confirmation in CLIENT_ROUTE_LEGS and names:
                return True, (f"client-side route reads {location} parameter(s) "
                              f"{', '.join(names[:3])}")
            return False, "client-side route: only the browser XSS legs load it"
        applicable, reason = self.applicability(endpoint)
        if not applicable and self.confirmation in CLIENT_ROUTE_LEGS and names:
            return True, (f"client-side route reads {location} parameter(s) "
                          f"{', '.join(names[:3])}")
        return applicable, reason

    def canonical_class(self) -> str | None:
        return canonicalize(self.vulnerability_class)

    def is_wstg(self) -> bool:
        """Whether the primary id is a genuine WSTG test id."""
        return self.id.startswith("WSTG-")

    def reference_label(self) -> str:
        """A human label for the primary id: versioned for a genuine WSTG id, else the
        internal id marked as such (external sources are in `external_refs`)."""
        if self.is_wstg():
            # A numbered release reads "WSTG v4.2"; the unnumbered master set reads
            # "WSTG latest" (never "vlatest").
            version = self.wstg_version
            prefix = "v" if version[:1].isdigit() else ""
            return f"{self.id} (WSTG {prefix}{version})"
        return f"{self.id} (internal scenario)"

    # Back-compat alias; only meaningful for genuine WSTG ids.
