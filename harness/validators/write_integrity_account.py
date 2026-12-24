"""write_integrity: reading a self-service sign-up back as the account it created (BN-7).

A create is judged by what a later read shows. A new account is often readable only by
itself, so the anonymous read-back of a sign-up is refused, the positive control counts as
unread and no verdict follows. This module logs in once with the credentials the sign-up
submitted, through a login route the run observed (never a guessed path), and reads:

  - the created object, with the session that login issued;
  - the account data the login answer holds, and the claims of a JWT it issued.

Both are the server's own statement about the stored account: the login request carries only
the identifier and the password, never the extra field, so neither can be an echo. The judges
compare the attack account with the control account read the same way.
"""
from __future__ import annotations

import secrets
from types import SimpleNamespace

from .api_security_exposure import _jwt_claims
from .auth_sequence_support import _login_token
from .sequence_validator import _AUTHORITY_RE, _walk
from .write_integrity_support import (_Case, _json_object, _LOGIN_SENDS, _Made, MASS_ASSIGNMENT_CREATE,
                                      _object_of, _ok2xx, _Plan)

# Keys the login's own data is filed under in `_Made.obj`: nested, so that only a check that
# walks the object (a privileged field by its exact name) reads them.
LOGIN_ANSWER, SESSION_CLAIMS = "login answer", "session claims"


def _names_authority(obj) -> bool:
    """Some field of a login answer or token says what the account may do: without one, the
    absence of the privileged value says nothing about what was stored."""
    return any(isinstance(k, str) and _AUTHORITY_RE.search(k) for k, _v in _walk(obj))


class _AccountReadMixin:
    """The read-back as the created account; sends go through the validator's `_login`/`_send`."""

    def _account_read_wanted(self, case: _Case, plan: _Plan, made: _Made) -> bool:
        """A sign-up nobody could read: the control, and then the attack of a mass-assignment
        case whose control was read (a create-validation case's attacks have their own login
        read-back, _login_after)."""
        return (made.obj is None and _ok2xx(made.sent) and self._self_service(case)
                and (made is plan.control
                     or (case.kind == MASS_ASSIGNMENT_CREATE and plan.control.obj is not None)))

    def _account_read_needs(self, case: _Case, plan: _Plan, made: _Made) -> int:
        """Mutating sends this login needs with everything the case still has to send."""
        per_create = 1 if case.unrestorable else 2
        waiting = [m for m in plan.attacks if m.sent is None and m is not made]
        logins = len(waiting) if case.kind == MASS_ASSIGNMENT_CREATE else _LOGIN_SENDS * sum(
            m.login is not None for m in waiting)
        return 1 + (0 if case.unrestorable else 1) + per_create * len(waiting) + logins

    async def _read_as_account(self, case: _Case, plan: _Plan, made: _Made) -> None:
        """Fill `made.obj` from a login as the account `made` created, or say in
        `made.unread_why` why it stays unread."""
        if not self._account_read_wanted(case, plan, made):
            return
        url, template, source = self._login_target(case)
        id_key, pw_key = self._login_keys(case.body)
        if not url or not id_key or not pw_key:
            made.unread_why = ("no login as the new account: " + (
                "the run observed no login route" if not url else "the sign-up has no identifier and password pair"))
            return
        headroom, _, ceiling = self.run_context.gate.mutating_headroom(case.case_ref, self.name)
        need = self._account_read_needs(case, plan, made)
        if headroom < need:
            made.unread_why = (f"no login as the new account: it and the sends still due need {need} more mutating "
                               f"sends (validators.mutating_ceiling_by_check.write_integrity; ceiling is {ceiling})")
            return
        plan.login_url, plan.login_source = url, source
        t_id, t_pw = self._login_keys(template) if template else (id_key, pw_key)
        session = "wi-account-" + secrets.token_hex(6)
        login = await self._login(case, plan, {**(template or {}), t_id: made.body[id_key],
                                               t_pw: made.body[pw_key]}, session=session)
        made.logins["as_account"] = login
        if not _ok2xx(login):
            made.unread_why = f"the login as the new account answered HTTP {getattr(login, 'status', None)}"
            return
        minted = _login_token(SimpleNamespace(
            text=login.body or "", headers={str(k).lower(): v for k, v in (login.headers or {}).items()}))
        if minted is not None:      # beside the cookies the login put in this session's jar
            self.run_context.sessions.get(session).headers["Authorization"] = "Bearer " + minted[1]
        stored = None
        if made.item:
            made.read = await self._send(case, "GET", made.item, ident={"session_ref": session})
            stored = _object_of(made.read)
        said = {LOGIN_ANSWER: _json_object(login.body) or {},
                SESSION_CLAIMS: (_jwt_claims(minted[1]) if minted else None) or {}}
        if stored is None:
            made.read = login
        made.silent = stored is None and not _names_authority(said)
        made.obj = {**(stored or {}), **said}
        made.login_result = "read"
