"""Session-fixation probes for the auth-sequence validator.

`_FixationProbesMixin` holds the fixation probes `AuthSequenceValidator._check_session_fixation`
runs after its login: the unrotated pre-login id, the old id after a rotation (F1), a
client-chosen id presented at login (F2, session adoption) and a session id carried in the URL.
The probes hold no send, gate, scope or control-outcome code, and never read the captured
method (the validator passes the login method it already replays): every request goes through the
validator's `_send_alone` / `_fixed_id_authenticates` (the gated client + global_throttle), and
every verdict through its `_fixation_outcome`, which alone may mark a control as held.

Session id values and passwords never reach a summary or evidence: they name cookie and
parameter names, and every URL they print passes `redact_session_ids_in_url`.

Owner answer 5 (2026-12-02): a URL session id the login does not adopt is no fixation lead and
no longer blocks the fixation check's held control (URL_NOT_ADOPTED marks that probe result).
The exposure itself is its own class, `session_id_in_url` (WSTG-SESS-04, CWE-598, low):
`_probe_url_exposure` confirms it only when the URL id alone reads as the logged-in user and the
same read with a made-up URL id is denied; anything else is an observation, never a negative.
"""
from __future__ import annotations

import re
import secrets
import string
from typing import TYPE_CHECKING, Any, NamedTuple
from urllib.parse import unquote_plus, urljoin, urlsplit, urlunsplit, quote

import httpx

from harness.security import is_session_id_param, redact_session_ids_in_url
from .auth_sequence_support import (_anonymous_denial, _authenticated_signal, _find_key,
                                    _parse_body, _session_cookies, _USER_KEYS)

_LOWER_HEX = "0123456789abcdef"
_UPPER_HEX = "0123456789ABCDEF"
_ALNUM = string.ascii_letters + string.digits
_B64URL = _ALNUM + "-_"
_PATH_PARAM = re.compile(r";([^=;/?#]+)=([^;/?#]*)")
SESSION_ID_IN_URL = "session_id_in_url"
# The raw_output of a URL probe whose made-up id the login replaced with its own: it neither
# confirms nor refutes fixation, so `_combine_fixation` leaves it out of the held-control rule.
URL_NOT_ADOPTED = '{"fixation_probe": "url_id_not_adopted"}'


class UrlSessionId(NamedTuple):
    """A session id the URL carries: as a `;name=` path parameter or a `?name=` query one."""
    kind: str   # "path" | "query"
    name: str
    value: str


def _made_up_id(like: str, issued=()) -> str:
    """A fresh random id shaped like `like` (same length, same alphabet: hex, alphanumeric or
    base64url), never one of the `issued` values the server handed out."""
    if like and all(c in _LOWER_HEX for c in like):
        alphabet = _LOWER_HEX
    elif like and all(c in _UPPER_HEX for c in like):
        alphabet = _UPPER_HEX
    elif like and all(c in _ALNUM for c in like):
        alphabet = _ALNUM
    else:
        alphabet = _B64URL
    length = len(like or "") or 16
    while True:
        value = "".join(secrets.choice(alphabet) for _ in range(length))
        if value != like and value not in issued:
            return value


def _url_session_id(url: str) -> UrlSessionId | None:
    """The first session id `url` carries, or None."""
    parts = urlsplit(url or "")
    for m in _PATH_PARAM.finditer(parts.path):
        if m.group(2) and is_session_id_param(m.group(1)):
            return UrlSessionId("path", m.group(1), m.group(2))
    for pair in parts.query.split("&"):
        key, sep, value = pair.partition("=")
        if sep and value and is_session_id_param(unquote_plus(key)):
            return UrlSessionId("query", unquote_plus(key), unquote_plus(value))
    return None


def _observed_url_session_id(*urls: str) -> UrlSessionId | None:
    """The first URL session id among the captured login URL and the login's redirects."""
    for url in urls:
        found = _url_session_id(url) if url else None
        if found is not None:
            return found
    return None


def _without_url_session_id(url: str, sid: UrlSessionId) -> str:
    """`url` with every `sid.name` path or query parameter removed."""
    parts = urlsplit(url)
    path = _PATH_PARAM.sub(lambda m: "" if m.group(1).lower() == sid.name.lower() else m.group(0),
                           parts.path)
    query = "&".join(p for p in parts.query.split("&")
                     if p and unquote_plus(p.partition("=")[0]).lower() != sid.name.lower())
    return urlunsplit((parts.scheme, parts.netloc, path or "/", query, parts.fragment))


def _with_url_session_id(url: str, sid: UrlSessionId, value: str) -> str:
    """`url` carrying `value` as its session id, where the server carries it (path or query)."""
    parts = urlsplit(_without_url_session_id(url, sid))
    if sid.kind == "path":
        return urlunsplit((parts.scheme, parts.netloc, f"{parts.path or '/'};{sid.name}={value}",
                           parts.query, parts.fragment))
    query = (parts.query + "&" if parts.query else "") + f"{quote(sid.name)}={quote(value, safe='')}"
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def _cookie(values: dict) -> str:
    return "; ".join(f"{n}={v}" for n, v in values.items())


def _login_username(exchange) -> str:
    fields, _ = _parse_body(exchange)
    ukey = _find_key(fields, _USER_KEYS)
    return str(fields.get(ukey) or "").strip().lower() if ukey else ""


def _where(sid: UrlSessionId) -> str:
    return f"{sid.name} ({'a path parameter' if sid.kind == 'path' else 'a query parameter'})"


class _FixationProbesMixin:
    """The fixation probes. Each returns one result through `self._fixation_outcome`."""

    if TYPE_CHECKING:   # AuthSequenceValidator's own methods
        _candidate: Any
        _fixation_outcome: Any
        _fixed_id_authenticates: Any
        _headers: Any
        _page_headers: Any
        _send_alone: Any
        _url_exposure_outcome: Any

    async def _unrotated_id_result(self, exchange, resp, fixed: dict):
        """Pre-login cookie(s) the successful login kept. Confirmed only when the fixed id
        alone reaches an authenticated page that an anonymous request is denied (E3)."""
        names = ", ".join(sorted(fixed))
        proof, failed_control = await self._fixed_id_authenticates(exchange, resp, fixed)
        if proof is None and failed_control:
            return self._candidate(
                f"pre-login session cookie ({names}) survived login and alone reached an authenticated "
                f"page, but the anonymous control was not a healthy denial",
                f"Login answered HTTP {resp.status_code}. Presenting only the fixed {names} reached a page "
                f"showing an authenticated session, but {failed_control}, so the page was not shown to "
                f"need the session. A 5xx, a timeout or a transport error is not an authorization "
                f"denial; retry when the target answers normally.")
        if proof is None:
            return self._candidate(
                f"pre-login session cookie ({names}) was not rotated across login, but that id alone "
                f"never reached an authenticated page",
                f"Login answered HTTP {resp.status_code}. Presenting only the fixed {names} reached no "
                f"page showing an authenticated session (a logout control or the account's username) "
                f"that an anonymous request is denied, so the fixed id is not shown to carry the login.")
        url, status, denial, fixed_read, anon_read = proof
        return self._fixation_outcome(
            "confirmed",
            f"Session fixation confirmed: the pre-login {names} survived login and alone "
            f"reaches the authenticated {urlsplit(url).path}.",
            f"Pre-auth {names} was not rotated by a successful login (HTTP {resp.status_code}). "
            f"GET {redact_session_ids_in_url(url)} with only that cookie returned an authenticated page "
            f"(HTTP {status}, a logout control or the account's username), while the same request with "
            f"no session was denied ({denial}): an attacker-planted id becomes a logged-in session.",
            # Ticket 6: the login that kept the id (baseline), the fixed id alone reaching
            # the page (attack), and the same page denied with no session (control).
            artifacts=dict(baseline=resp, attack=fixed_read, controls=[anon_read]))

    async def _probe_old_id(self, exchange, login, old: dict, new: dict):
        """F1: the login replaced every pre-login id. The OLD id alone must be refused on a page
        the NEW id alone is shown to reach (the positive control); only then is it held."""
        names = ", ".join(sorted(old))
        username = _login_username(exchange)
        proof, _failed = await self._fixed_id_authenticates(exchange, login, new)
        if proof is None:
            # No positive control: still try the old id on every page, which can confirm.
            proof_old, failed_old = await self._fixed_id_authenticates(exchange, login, old)
            if proof_old is not None:
                url, status, denial, old_read, anon_read = proof_old
                return self._old_id_confirmed(login, names, url, status, denial, old_read, anon_read,
                                              None)
            if failed_old:
                return self._candidate(
                    f"the login rotated {names}, but the OLD pre-login id alone still reached an "
                    f"authenticated page and the anonymous control was not a healthy denial",
                    f"Login answered HTTP {login.status_code} with a new {names}; {failed_old}, so the "
                    f"page was not shown to need the session. Cookie values redacted.")
            return self._fixation_outcome(
                "not_confirmed",
                f"session id rotated on login ({names}), but whether the old id was invalidated could "
                f"not be shown: the new id alone reached no authenticated page",
                f"Login answered HTTP {login.status_code} and replaced every pre-login {names}. Neither "
                f"the new nor the old id alone reached a page showing an authenticated session that an "
                f"anonymous request is denied, so the probe pages did not work as a positive control "
                f"and the old id's refusal proves nothing. Cookie values redacted.")
        url, status, denial, new_read, anon_read = proof
        path = urlsplit(url).path
        why = ""
        try:
            old_read = await self._send_alone("GET", url, dict(self._page_headers(exchange),
                                                               Cookie=_cookie(old)))
        except httpx.HTTPError as e:
            old_read, why = None, f"the old-id GET {path} failed ({type(e).__name__})"
        if old_read is not None and _authenticated_signal(old_read.status_code, old_read.text or "",
                                                          username):
            return self._old_id_confirmed(login, names, url, old_read.status_code, denial, old_read,
                                          anon_read, new_read)
        old_denial = "" if old_read is None else _anonymous_denial(
            old_read.status_code, old_read.text or "", old_read.headers.get("location") or "")
        if old_denial:
            return self._fixation_outcome(
                "not_confirmed",
                f"session id rotated on login and the old {names} is invalidated: the new id alone "
                f"reaches {path} while the old id alone is denied ({old_denial})",
                f"Login answered HTTP {login.status_code} and replaced every pre-login {names}. GET "
                f"{redact_session_ids_in_url(url)} with only the new id returned an authenticated page "
                f"(HTTP {status}); with only the old id it was denied ({old_denial}), as was the request "
                f"with no session ({denial}). Cookie values redacted.",
                held=True, artifacts=dict(baseline=login, attack=old_read, controls=[new_read, anon_read]))
        why = why or (f"the old-id GET {path} answered HTTP {old_read.status_code}, which is neither the "
                      f"authenticated page nor an authorization denial")
        return self._fixation_outcome(
            "not_confirmed",
            f"session id rotated on login ({names}), but whether the old id was invalidated could not "
            f"be shown: {why}",
            f"Login answered HTTP {login.status_code}; the new {names} alone reached {path} (HTTP "
            f"{status}), but {why}. A 5xx, a timeout or a transport error is not a denial; retry when "
            f"the target answers normally. Cookie values redacted.")

    def _old_id_confirmed(self, login, names, url, status, denial, old_read, anon_read, new_read):
        path = urlsplit(url).path
        seen_new = "the new id alone reached it too, " if new_read is not None else ""
        return self._fixation_outcome(
            "confirmed",
            f"Session fixation confirmed: the login rotated {names}, but the old pre-login id was not "
            f"invalidated and alone still reaches the authenticated {path}.",
            f"A successful login (HTTP {login.status_code}) issued a new {names}. GET "
            f"{redact_session_ids_in_url(url)} with only the OLD pre-login id returned an authenticated "
            f"page (HTTP {status}, a logout control or the account's username); {seen_new}while the same "
            f"request with no session was denied ({denial}). The id was rotated but the old one was not "
            f"invalidated, so an attacker-planted pre-login id is a logged-in session. Cookie values "
            f"redacted.",
            artifacts=dict(baseline=login, attack=old_read,
                           controls=[c for c in (anon_read, new_read) if c is not None]))

    async def _probe_adoption(self, exchange, method: str, post_cookies: dict, issued: set):
        """F2: log in presenting only made-up ids (one per session cookie name the login sets).
        Confirmed when the login keeps a made-up id and that id alone reaches an authenticated
        page; held when the login replaces every made-up id with a fresh one that reaches the
        page while the made-up id alone is denied there."""
        made = {n: _made_up_id(v, issued) for n, v in post_cookies.items()}
        listed = ", ".join(sorted(made))
        try:
            resp = await self._send_alone(method, exchange.url,
                                          self._headers(exchange, {"Cookie": _cookie(made)}),
                                          exchange.request_body)
        except httpx.HTTPError as e:
            return self._fixation_outcome(
                "not_confirmed",
                f"session adoption not tested: the login presenting a made-up {listed} failed "
                f"({type(e).__name__})")
        if resp.status_code >= 400:
            return self._fixation_outcome(
                "not_confirmed",
                f"session adoption not tested: the login presenting a made-up {listed} answered HTTP "
                f"{resp.status_code}")
        got = _session_cookies(resp.headers.get_list("set-cookie"))
        kept = {n: v for n, v in made.items() if got.get(n, v) == v}
        if kept:
            k = ", ".join(sorted(kept))
            proof, failed = await self._fixed_id_authenticates(exchange, resp, kept)
            if proof is not None:
                url, status, denial, made_read, anon_read = proof
                return self._adopted(resp, k, "cookie", url, status, denial, made_read, anon_read)
            return self._candidate(
                f"the login kept a client-chosen {k} (a made-up id the server never issued), but "
                + ("that id alone reached an authenticated page whose anonymous control was not a "
                   "healthy denial" if failed else "that id alone never reached an authenticated page"),
                f"Login presenting only a made-up {listed} answered HTTP {resp.status_code} and "
                f"{'re-issued' if any(n in got for n in kept) else 'set no new value for'} {k}. "
                + (f"{failed[0].upper()}{failed[1:]}." if failed else
                   "Presenting only that id reached no page showing an authenticated session that an "
                   "anonymous request is denied, so the adopted id is not shown to carry the login.")
                + " Cookie values redacted.")
        proof, _failed = await self._fixed_id_authenticates(exchange, resp, got)
        if proof is None:
            return self._fixation_outcome(
                "not_confirmed",
                f"the login replaced a client-chosen {listed} with a fresh id, but the fresh id alone "
                f"reached no authenticated page, so the made-up id's refusal was not shown",
                f"Login presenting only a made-up {listed} answered HTTP {resp.status_code} with new "
                f"values; no probe page showed the fresh session authenticated, so the probe pages did "
                f"not work as a positive control. Cookie values redacted.")
        url, status, denial, fresh_read, anon_read = proof
        path = urlsplit(url).path
        try:
            made_read = await self._send_alone("GET", url, dict(self._page_headers(exchange),
                                                                Cookie=_cookie(made)))
        except httpx.HTTPError as e:
            return self._fixation_outcome(
                "not_confirmed",
                f"the login replaced a client-chosen {listed} with a fresh id, but the made-up id's GET "
                f"{path} failed ({type(e).__name__}), so its refusal was not shown")
        if _authenticated_signal(made_read.status_code, made_read.text or "", _login_username(exchange)):
            return self._adopted(resp, listed, "cookie", url, made_read.status_code, denial, made_read,
                                 anon_read)
        made_denial = _anonymous_denial(made_read.status_code, made_read.text or "",
                                        made_read.headers.get("location") or "")
        if not made_denial:
            return self._fixation_outcome(
                "not_confirmed",
                f"the login replaced a client-chosen {listed} with a fresh id, but the made-up id's GET "
                f"{path} answered HTTP {made_read.status_code}, which is neither the authenticated page "
                f"nor an authorization denial")
        return self._fixation_outcome(
            "not_confirmed",
            f"no session adoption: the login replaces a client-chosen {listed} with a fresh id, which "
            f"reaches {path} while the made-up id alone is denied ({made_denial})",
            f"Login presenting only a made-up {listed} answered HTTP {resp.status_code} with new values. "
            f"GET {redact_session_ids_in_url(url)} with only the fresh id returned an authenticated page "
            f"(HTTP {status}); with only the made-up id it was denied ({made_denial}), as was the request "
            f"with no session ({denial}). Cookie values redacted.",
            held=True, artifacts=dict(baseline=resp, attack=made_read, controls=[fresh_read, anon_read]))

    def _adopted(self, resp, names, carrier, url, status, denial, made_read, anon_read):
        path = urlsplit(url).path
        return self._fixation_outcome(
            "confirmed",
            f"Session fixation confirmed: the server adopted a client-chosen session id ({names}, in "
            f"the {carrier}) at login, and that made-up id alone reaches the authenticated {path}.",
            f"A login presenting only a made-up {names} that the server never issued answered HTTP "
            f"{resp.status_code} and kept it. GET {redact_session_ids_in_url(url)} with only that id "
            f"returned an authenticated page (HTTP {status}, a logout control or the account's "
            f"username), while the same request with no session was denied ({denial}): an attacker "
            f"can pick a session id, plant it, and share the victim's login without first obtaining "
            f"a real id. Session id values redacted.",
            artifacts=dict(baseline=resp, attack=made_read, controls=[anon_read]))

    async def _probe_url_adoption(self, exchange, method: str, sid: UrlSessionId):
        """A session id carried in the URL. Logs in with a made-up id in the URL; confirmed only
        when the login keeps it and it alone (in the URL) reaches an authenticated page. Anything
        else is a labelled lead: a URL session id is never a held control."""
        made = _made_up_id(sid.value, {sid.value})
        where = _where(sid)
        lead = (f"the session id travels in the URL as {where}, where Referer headers, logs and "
                f"shared links expose it (a lead)")
        try:
            resp = await self._send_alone(method, _with_url_session_id(exchange.url, sid, made),
                                          self._headers(exchange), exchange.request_body)
        except httpx.HTTPError as e:
            return self._candidate(f"{lead}; the login presenting a made-up URL id failed "
                                   f"({type(e).__name__})", "Session id values redacted.")
        loc = resp.headers.get("location") or ""
        issued = _url_session_id(urljoin(exchange.url, loc)) if loc else None
        if resp.status_code < 400 and issued is not None and issued.value != made:
            # Owner answer 5: not adopted. No fixation lead; the exposure is its own finding.
            return self._fixation_outcome(
                "not_confirmed",
                f"the session id carried in the URL as {where} was not adopted at login: the login "
                f"issued an id of its own (the id's exposure in the URL is its own finding, "
                f"WSTG-SESS-04 {SESSION_ID_IN_URL})",
                f"Login with a made-up {sid.name} in the URL answered HTTP {resp.status_code} and "
                f"redirected with an id of its own. A URL-carried id alone is not fixation. Session "
                f"id values redacted.", raw_output=URL_NOT_ADOPTED)
        if resp.status_code >= 400:
            return self._candidate(
                f"{lead}; a made-up id presented in the URL at login was not adopted",
                f"Login with a made-up {sid.name} in the URL answered HTTP {resp.status_code}"
                + ". Not confirmed: a URL-carried id alone is not fixation. Session id values redacted.")
        proof, failed = await self._fixed_id_authenticates(exchange, resp, {}, url_id=(sid, made))
        if proof is not None:
            url, status, denial, made_read, anon_read = proof
            return self._adopted(resp, sid.name, f"URL as {where}", url, status, denial, made_read,
                                 anon_read)
        return self._candidate(
            f"{lead}; the login kept a made-up URL id, but that id alone "
            + ("reached an authenticated page whose anonymous control was not a healthy denial"
               if failed else "never reached an authenticated page"),
            f"Login with a made-up {sid.name} in the URL answered HTTP {resp.status_code} without "
            f"issuing a different id. Session id values redacted.")

    async def _probe_url_exposure(self, exchange, sid: UrlSessionId, login_resp, via: str):
        """WSTG-SESS-04: the session id `sid` travels in the URL. Confirmed only when the URL id
        alone (no cookie, no credential header) reads as the logged-in user on a page an
        anonymous request is denied, AND the same read with a made-up id in the URL is denied
        (the held control). Anything else is an observation, never a negative."""
        where = _where(sid)
        seen = (f"the session id travels in the URL as {where} ({via}), where Referer headers, "
                f"logs and shared links expose it")
        proof, failed = await self._fixed_id_authenticates(exchange, login_resp, {},
                                                           url_id=(sid, sid.value))
        if proof is None:
            return self._url_exposure_outcome(
                "inconclusive",
                f"Observation, not confirmed: {seen}; the URL id alone was not shown to be the live "
                f"session",
                "Presenting only the URL id " + (f"reached an authenticated page, but {failed}"
                                                 if failed else "reached no page showing an "
                                                 "authenticated session that an anonymous request "
                                                 "is denied") + ". Session id values redacted.")
        url, status, denial, id_read, anon_read = proof
        path = urlsplit(url).path
        made = _made_up_id(sid.value, {sid.value})
        try:
            made_read = await self._send_alone("GET", _with_url_session_id(url, sid, made),
                                               dict(self._page_headers(exchange)))
        except httpx.HTTPError as e:
            made_read, made_denial, why = None, "", f"its GET failed ({type(e).__name__})"
        else:
            made_denial = _anonymous_denial(made_read.status_code, made_read.text or "",
                                            made_read.headers.get("location") or "")
            why = (f"it answered HTTP {made_read.status_code}, which is not an authorization "
                   f"denial") if not made_denial else ""
            if _authenticated_signal(made_read.status_code, made_read.text or "",
                                     _login_username(exchange)):
                why = "it reached the authenticated page too, so the page is not bound to the URL id"
        if not made_denial or why:
            return self._url_exposure_outcome(
                "inconclusive",
                f"Observation, not confirmed: {seen}; the URL id alone reaches the authenticated "
                f"{path}, but the control with a made-up URL id did not hold: {why}",
                f"GET {redact_session_ids_in_url(url)} with only the URL id returned an "
                f"authenticated page (HTTP {status}); with no session it was denied ({denial}); with "
                f"a made-up {sid.name} in the URL {why}. Session id values redacted.",
                artifacts=dict(baseline=anon_read, attack=id_read,
                               controls=[c for c in (made_read,) if c is not None]))
        return self._url_exposure_outcome(
            "confirmed",
            f"Session id exposed in the URL: the live session id travels as {where}, and that URL "
            f"id alone reads the authenticated {path} as the logged-in user.",
            f"GET {redact_session_ids_in_url(url)} carrying only the URL id ({via}) returned an "
            f"authenticated page (HTTP {status}, a logout control or the account's username); the "
            f"same read with a made-up {sid.name} in the URL was denied ({made_denial}), as was the "
            f"read with no session ({denial}). The URL carries the live session, so browser "
            f"history, Referer headers, proxy and server logs and shared links leak it. Session id "
            f"values redacted.",
            artifacts=dict(baseline=anon_read, attack=id_read, controls=[made_read]))
