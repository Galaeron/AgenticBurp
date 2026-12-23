"""What a role crawl's access matrix says: auth-bypass, function-level and IDOR candidates.

Moved verbatim out of role_crawl.py. Pure functions over the finished matrix; nothing here sends.
"""
from __future__ import annotations

from typing import Any


# Trust ordering for the built-in identity roles (identity.IdentityRole). A role
# reaching something a STRICTLY higher-trust role also reaches is normal; a
# lower-trust role reaching something a higher one can't is the interesting
# (privilege) direction. Unknown/custom role labels sort as mid-trust.
_TRUST = {"anonymous": 0, "user": 1, "service": 2, "admin": 3}


def _trust(role: str) -> int:
    return _TRUST.get((role or "").lower(), 1)


def _principal_label(principal_id: str, role: str) -> str:
    """A principal as shown in a lead: its id, plus the role when the id does
    not already carry it (alice [user]; user#1a2b3c4d stays as is)."""
    if not role or principal_id == role or principal_id.startswith(f"{role}#"):
        return principal_id
    return f"{principal_id} [{role}]"


def _principal_summary(e: Any, principal_ids) -> dict:
    """principal_id -> {role, status} for a candidate row."""
    return {pid: {"role": (e.by_principal.get(pid) or {}).get("role"),
                  "status": (e.by_principal.get(pid) or {}).get("status")}
            for pid in principal_ids}


def _derive_candidates(result: Any, roles: list) -> None:
    """Auth-bypass, function-level and IDOR candidates from the matrix (`result`, a
    RoleCrawlResult; `roles`, its RoleSessions). Roles
    decide the privilege direction (that is a role-level question); every
    candidate also names the PRINCIPALS behind it (`reached_by_principals`,
    `by_principal`) next to the existing role keys."""
    anon_roles = {r.role for r in roles if _trust(r.role) == 0}
    for e in result.endpoints:
        reachable = set(e.reachable_roles)
        if not reachable:
            continue
        reached_principals = list(e.reachable_principals)

        # Auth bypass: reachable anonymously at all -> served without credentials.
        anon_reach = reachable & anon_roles
        if anon_reach:
            result.auth_bypass_candidates.append({
                "path": e.path, "method": e.method, "reached_by": sorted(reachable),
                "reason": "reachable with no authentication (anonymous role got substantive 2xx)",
                "severity": "high", "class": "missing_authentication",
                "by_role": e.by_role,
                "reached_by_principals": sorted(reached_principals),
                "by_principal": _principal_summary(e, e.by_principal),
            })
        else:
            # Function-level authz gap: a lower-trust role reaches something a
            # strictly higher-trust role in this run does NOT -- the privilege
            # direction is inverted from what RBAC would produce.
            reached_trust = min(_trust(x) for x in reachable)
            higher_absent = sorted({r.role for r in roles
                                    if r.role not in reachable and _trust(r.role) > reached_trust})
            if higher_absent and reached_trust > 0:
                result.auth_bypass_candidates.append({
                    "path": e.path, "method": e.method, "reached_by": sorted(reachable),
                    "reason": f"reachable by lower-trust role(s) but not higher-trust role(s) "
                              f"{higher_absent} -- inverted privilege direction, a broken "
                              f"function-level authorization candidate",
                    "severity": "medium", "class": "authz",
                    "by_role": e.by_role,
                    "reached_by_principals": sorted(reached_principals),
                    "by_principal": _principal_summary(e, e.by_principal),
                })

        # IDOR/BOLA: an object-scoped endpoint reachable by >=1 authenticated
        # identity -- the target for a same-object cross-identity comparison.
        authed_reach = sorted(x for x in reachable if _trust(x) > 0)
        if e.object_scoped and authed_reach:
            authed_principals = sorted(
                pid for pid in reached_principals
                if _trust((e.by_principal.get(pid) or {}).get("role") or "") > 0)
            result.idor_candidates.append({
                "path": e.path, "method": e.method, "reached_by": authed_reach,
                "reason": "object-scoped endpoint ({id} in path) reachable by an authenticated "
                          "identity -- test same object id across identities for IDOR/BOLA",
                "severity": "high", "class": "idor",
                "by_role": e.by_role,
                "reached_by_principals": authed_principals,
                "by_principal": _principal_summary(e, e.by_principal),
            })
