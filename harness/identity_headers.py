"""
In-memory, NEVER-persisted transient credential store for tester-fed
cross-identity (Autorize-style) authorization testing.

The harness deliberately never writes session tokens to disk (see identity.py /
store.Session: a Session records a fingerprint, "not the credential itself…
without ever holding the token value"). The cross-identity validator, however,
needs another identity's real session headers at run time to replay a request as
that identity and see whether an access control actually holds.

This module holds those headers ONLY in process memory, for the lifetime of the
run -- exactly like Autorize's configured low-privilege cookie -- and provides no
persistence path whatsoever. It is cleared on restart. The tester populates it
(e.g. via POST /identities/session-headers); nothing here is ever logged, cached,
or written to a DB.

Ownership: a registration made with no lease (the tester's endpoint) lives until
`clear`. A registration made with a lease belongs to that engagement (`leased`, which
wraps Orchestrator.investigate_engagement and hands it `identity_lease=`): it is
visible only to readers that pass that lease -- `lease_of(run_context)` for the
engagement's run, which carries it while the engagement is running -- and is removed
when the engagement ends (returned, raised or cancelled), so one engagement's roles
never become another's "other identities" on the same host. The lease is passed
explicitly, never through a context variable.
"""
from __future__ import annotations
import functools
import threading

# host -> {identity_name: [{"owner": Lease | None, "role": str, "headers": dict}, ...]}
# Each name keeps one claim per owner; the last claim visible to a reader wins.
_STORE: dict[str, dict[str, list[dict]]] = {}
_LOCK = threading.Lock()


class Lease:
    """One engagement's ownership of the identities it registers. `parent` is the
    lease of the engagement whose run this one reused (its identities stay visible)."""
    __slots__ = ("parent",)

    def __init__(self, parent: "Lease | None"):
        self.parent = parent


def lease_of(run_context) -> "Lease | None":
    """The identity lease a run carries (set by `leased` for its engagement), or None."""
    lease = getattr(run_context, "identity_lease", None)
    return lease if isinstance(lease, Lease) else None


def _visible_owners(lease: "Lease | None") -> list:
    owners: list = [None]
    while lease is not None:
        owners.append(lease)
        lease = lease.parent
    return owners


def set_identity(host: str, name: str, headers: dict, role: str = "user", *,
                 lease: "Lease | None" = None) -> None:
    """Register (or replace) an identity's transient session headers for a host,
    owned by `lease` (None: the operator's, kept until `clear`)."""
    with _LOCK:
        claims = _STORE.setdefault(host, {}).setdefault(name, [])
        claims[:] = [c for c in claims if c["owner"] is not lease]
        claims.append({"owner": lease, "role": role, "headers": dict(headers or {})})


def identities_for_host(host: str, *, lease: "Lease | None" = None) -> list[dict]:
    """Identities visible under `lease` for a host, each as {name, role, headers}:
    the operator's plus those of the lease and its parents."""
    owners = _visible_owners(lease)
    out = []
    with _LOCK:
        for n, claims in _STORE.get(host, {}).items():
            seen = [c for c in claims if any(c["owner"] is o for o in owners)]
            if seen:
                out.append({"name": n, "role": seen[-1]["role"], "headers": dict(seen[-1]["headers"])})
    return out


def has_identities(host: str, *, lease: "Lease | None" = None) -> bool:
    return bool(identities_for_host(host, lease=lease))


def _release(lease: Lease) -> None:
    with _LOCK:
        for host in list(_STORE):
            names = _STORE[host]
            for n in list(names):
                names[n] = [c for c in names[n] if c["owner"] is not lease]
                if not names[n]:
                    del names[n]
            if not names:
                del _STORE[host]


def leased(fn):
    """Decorate an async engagement taking `run_context=` and `identity_lease=`: it is
    given a fresh Lease (child of the run's current one), which its run carries
    (`lease_of`) while it runs; identities registered under it are released when it
    ends, however it ends."""
    @functools.wraps(fn)
    async def wrapper(*args, **kwargs):
        run = kwargs.get("run_context")
        prior = lease_of(run)
        lease = Lease(prior)
        kwargs["identity_lease"] = lease
        if run is not None:
            run.identity_lease = lease
        try:
            return await fn(*args, **kwargs)
        finally:
            if run is not None:
                run.identity_lease = prior
            _release(lease)
    return wrapper


def all_headers() -> list[dict]:
    """Copies of every registered identity's headers, on every host and under every
    owner: the secrets a prompt to a cloud model must not carry (cloud_redaction)."""
    with _LOCK:
        return [dict(c["headers"]) for names in _STORE.values()
                for claims in names.values() for c in claims]


def clear(host: str | None = None) -> None:
    """Forget transient credentials -- for one host, or all of them."""
    with _LOCK:
        if host is None:
            _STORE.clear()
        else:
            _STORE.pop(host, None)
