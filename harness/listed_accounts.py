"""The accounts of engagement_terms.password_accounts belong to validators.password_checks alone.

Every transport of the run asks `refusal` before it sends: a request to the address of a listed login that names
a listed account goes out for that check only, whoever else asks. So an account's tries are the ones
password_tries counts. The declared login of a run identity, with its own password, still goes out.
"""
from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Iterator
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urljoin, urlsplit

from harness.run_context_scope import ScopePolicy

CAPABILITY = "password_checks"
USER_KEYS = ("username", "user", "email", "login", "userid", "user_name")
PASS_KEYS = ("password", "pass", "passwd", "pwd")
_PASSWORD_NAME = re.compile(r"passw|passphrase|\bpass\b|pwd|secret", re.I)
_FORM = re.compile(r"[^\s=&{<]+=[^\r\n]*")
FORM_TYPE = "application/x-www-form-urlencoded"


def account_name(name: str) -> str:
    """One form for the spellings most logins take as the same account."""
    return unicodedata.normalize("NFKC", name).strip().casefold()


def address(url: str) -> tuple[str, str]:
    """The origin and path of a login, in one form for the spellings a server takes as the same."""
    path = unquote(urlsplit(url).path).partition(";")[0]
    return ScopePolicy.origin_of(url), "/" + "/".join(p for p in path.casefold().split("/") if p not in ("", "."))


def login_fields(body: Any, content_type: str) -> tuple[dict, str]:
    """The fields of a login body and how it is sent ("json" or "form"). A mapping is sent as its content type says."""
    if body is None:
        return {}, "json"
    if isinstance(body, dict):
        return dict(body), "form" if FORM_TYPE in content_type.lower() else "json"
    text = str(body)
    if "json" in content_type.lower() or text.strip().startswith("{"):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                return dict(obj), "json"
        except ValueError:
            pass
    return (dict(parse_qsl(text, keep_blank_values=True)) if "=" in text else {}), "form"


def login_body(body: Any, content_type: str) -> str | None:
    """A declared login's body as it is sent."""
    if body is None or isinstance(body, str):
        return body
    return urlencode(body) if isinstance(body, dict) and FORM_TYPE in content_type.lower() else json.dumps(body)


def key_of(fields: dict, keys: tuple[str, ...]) -> str | None:
    low = {k.lower(): k for k in fields}
    return next((low[k] for k in keys if k in low), None)


def _pairs(url: str, body: str) -> Iterator[tuple[str, str]]:
    """Every named value of a request; a body of another kind is one value without a name."""
    yield from parse_qsl(urlsplit(url).query, keep_blank_values=True)
    if not body.strip():
        return
    try:
        doc = json.loads(body, object_pairs_hook=lambda pairs: pairs)
    except (ValueError, RecursionError):
        if _FORM.fullmatch(body.strip()):
            yield from parse_qsl(body, keep_blank_values=True)
        else:
            yield "", body
        return
    left: list[tuple[str, Any]] = [("", doc)]
    while left:
        name, value = left.pop()
        if isinstance(value, tuple) and len(value) == 2:
            left.append((str(value[0]), value[1]))
        elif isinstance(value, list):
            left += [(name, v) for v in value]
        elif value is not None:
            yield name, str(value)


def _names(value: str, named: bool, account: str) -> bool:
    if named:
        return account_name(value) == account
    return re.search(rf"(?<!\w){re.escape(account)}(?!\w)", account_name(value)) is not None


def refusal(run: Any, capability: str, url: str, body: str | bytes | None) -> str:
    """Why this request may not be sent, or ""."""
    terms = getattr(run.target_policy, "terms", None)
    listed = getattr(terms, "password_accounts", ()) if capability != CAPABILITY else ()
    if not listed:
        return ""
    here = address(url)
    accounts = [{account_name(n) for n in names} for login, names in listed if address(login) == here]
    if not accounts:
        return ""
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body or "")
    pairs = list(_pairs(url, text))
    passwords = {v for k, v in pairs if _PASSWORD_NAME.search(k)}
    for names in accounts:
        if any(_names(v, bool(k), n) for k, v in pairs if not _PASSWORD_NAME.search(k) for n in names) \
                and not (passwords and passwords <= _own_passwords(run, here, names)):
            return "the password check alone may sign in to an account of engagement_terms.password_accounts"
    return ""


def _own_passwords(run: Any, here: tuple[str, str], names: set[str]) -> set[str]:
    """The passwords the run's identities declare for this account at this login."""
    out = set()
    for session in run.sessions.identities():
        login = getattr(session, "login", None)
        if not login or address(urljoin(session.login_base or "", str(login.get("path") or "/"))) != here:
            continue
        fields, _ = login_fields(login.get("body"), str(login.get("content_type") or "application/json"))
        user, password = key_of(fields, USER_KEYS), key_of(fields, PASS_KEYS)
        if user and password and account_name(str(fields[user])) in names and str(fields[password] or ""):
            out.add(str(fields[password]))
    return out


__all__ = ["CAPABILITY", "PASS_KEYS", "USER_KEYS", "account_name", "address", "key_of", "login_body", "login_fields", "refusal"]
