"""A real run for a validator under test (refactor item 4, validator part).

An active validator sends only through its run's transport: asked to validate with
no run (none bound, none entered) it answers "skipped: no run" and sends nothing
(validators.base.NO_RUN_SKIP). A test that exercises an active leg therefore gives
it a run, built here:

    run = bind_run(self, validator)                 # hosts: validator.allowed_hosts
    run = bind_run(self, validator, ["t.test"])     # or named
    run = bind_run(self, validator, handler=fn)     # fake transport: fn(httpx.Request) -> httpx.Response

The run is a real `RunContext.create(allowed_hosts=...)`, so scope, the run's gate,
the request budget and evidence capture apply exactly as in an engagement. One
gate per run, as in production: the run's gate is the test's safety policy. A
test states it with `use_policy(self, {...})` (every run of the test, the
enclosing one included, gets a gate built from it with that run's scope) or per
run with `gate=` / `gate_config=`; a test that states none gets PERMISSIVE_GATE
(active and mutating sends inside the hosts).

The test's existing send doubles keep working: the run transport sends with
`httpx.AsyncClient.request`, so `patch("httpx.AsyncClient.request", ...)` and a
loopback server both still see every send. `handler` installs an
`httpx.MockTransport` under every client the run builds (default and per-session),
for the test's lifetime.
"""
from __future__ import annotations

import asyncio
from typing import Callable, Iterable
from unittest import mock
from urllib.parse import urlsplit

import httpx

from harness.run_context import RunContext
from harness.safety_gate import SafetyGate, SafetyGateConfig, gate_scope

PERMISSIVE_GATE = {"active_enabled": True, "allow_mutating_replay": True}


def make_run(allowed_hosts: Iterable[str] = ("127.0.0.1",), *, gate=None,
             gate_config: dict | None = None, config: dict | None = None,
             max_requests: int | None = None) -> RunContext:
    """A real RunContext over `allowed_hosts` (not entered, not published)."""
    return RunContext.create(allowed_hosts=list(allowed_hosts), gate=gate,
                             gate_config=PERMISSIVE_GATE if gate_config is None else gate_config,
                             config=config, max_requests=max_requests)


def hosts_of(*urls: str) -> list[str]:
    """The host names of `urls`, for a run scoped to a test's exchanges."""
    return sorted({urlsplit(u).hostname for u in urls if urlsplit(u).hostname})


def _close(run: RunContext) -> None:
    try:
        asyncio.run(run.aclose())
    except Exception:   # clients bound to a loop a test already closed: nothing left to send
        pass


def fake_transport(test, handler: Callable[[httpx.Request], httpx.Response]) -> None:
    """Route every client a run builds through `handler` for `test`'s lifetime."""
    from harness import run_context

    def _client(*, verify, timeout, http2, pins):
        return httpx.AsyncClient(follow_redirects=False, timeout=timeout,
                                 cookies=httpx.Cookies(), trust_env=False,
                                 transport=httpx.MockTransport(handler))
    patcher = mock.patch.object(run_context, "_target_client", _client)
    patcher.start()
    test.addCleanup(patcher.stop)


def gate_for(run: RunContext, gate_config: dict) -> SafetyGate:
    """A gate from `gate_config` with `run`'s scope folded in, as RunContext.create
    builds a run's own gate."""
    return SafetyGate(SafetyGateConfig.from_dict({
        **gate_config, "allowed_hosts": sorted(run.scope.allowed_hosts),
        "target_policy": run.target_policy}))


def _runs_of(test) -> list[RunContext]:
    runs: list[RunContext] = test.__dict__.setdefault("_fake_runs", [])
    enclosed = getattr(test, "enclosed_run", None)
    return ([enclosed] if enclosed is not None and enclosed not in runs else []) + runs


def use_policy(test, gate_config: dict | None = None, *, gate: SafetyGate | None = None
               ) -> SafetyGate:
    """State `test`'s safety policy (a gate config, or one `gate`): every run of the
    test -- the enclosing one (enclosed_case) and those run_for/bind_run made or will
    make without their own `gate`/`gate_config` -- gets a gate built from it with
    that run's scope. The enclosing run's gate (else the policy's own) is also the
    process-wide fallback gate for the test, for code with no run of its own.
    Returns that gate."""
    if (gate_config is None) == (gate is None):
        raise TypeError("use_policy takes a gate_config or a gate")
    test._run_policy = {"gate": gate} if gate is not None else {"gate_config": dict(gate_config)}
    for run in _runs_of(test):
        run.gate = gate if gate is not None else gate_for(run, gate_config)
    enclosed = getattr(test, "enclosed_run", None)
    fallback = enclosed.gate if enclosed is not None else (
        gate if gate is not None else SafetyGate(SafetyGateConfig.from_dict(dict(gate_config))))
    scope = gate_scope(fallback)
    scope.__enter__()
    test.addCleanup(scope.__exit__, None, None, None)
    return fallback


def run_for(test, allowed_hosts: Iterable[str] = ("127.0.0.1",), *, handler=None,
            **kwargs) -> RunContext:
    """make_run(), closed when `test` ends; `handler` installs a fake transport.
    With neither `gate` nor `gate_config`, the run takes the test's policy
    (use_policy) if it stated one."""
    if kwargs.get("gate") is None and kwargs.get("gate_config") is None:
        kwargs.update(getattr(test, "_run_policy", None) or {})
    run = make_run(allowed_hosts, **kwargs)
    test.__dict__.setdefault("_fake_runs", []).append(run)
    test.addCleanup(_close, run)
    if handler is not None:
        fake_transport(test, handler)
    return run


def bind_run(test, validator, allowed_hosts: Iterable[str] | None = None, *,
             handler=None, **kwargs) -> RunContext:
    """Bind a fresh run to `validator` (hosts default to validator.allowed_hosts,
    else loopback) and return it; closed when `test` ends."""
    if allowed_hosts is None:
        allowed_hosts = list(getattr(validator, "allowed_hosts", None) or ()) or ["127.0.0.1"]
    run = run_for(test, allowed_hosts, handler=handler, **kwargs)
    validator.run_context = run
    return run


def publish_run(test, allowed_hosts: Iterable[str] = ("127.0.0.1",), *, handler=None,
                **kwargs) -> RunContext:
    """A run made the enclosing one (current_run_context, and its gate the ambient
    gate) for `test`'s lifetime, for code that builds its own unbound legs (a
    registry, an orchestrator); unpublished and closed when `test` ends."""
    run = run_for(test, allowed_hosts, handler=handler, **kwargs)
    run.publish()
    test.addCleanup(_unpublish, run)   # runs before _close (cleanups are LIFO)
    return run


def _unpublish(run: RunContext) -> None:
    """Undo publish() in THIS (the test's) context: aclose() under asyncio.run
    would restore the ambient run and gate only in the event loop's copy."""
    from harness import run_context
    run._gate_published = False
    if run._run_pushed:
        run_context._ambient_run.set(run._run_restore)
        run._run_pushed, run._run_restore = False, None


def register_identities(run: RunContext, url: str) -> None:
    """Register the configured identities for `url`'s host (identity_headers) as
    sessions of `run`, plus an anonymous one, as the engagement does before a
    cross-identity leg runs (orchestrator_detect_steps)."""
    from harness import identity_headers
    from harness.run_context import ScopePolicy
    origin = ScopePolicy.origin_of(url)
    for ident in identity_headers.identities_for_host(urlsplit(url).hostname or "",
                                                     lease=identity_headers.lease_of(run)):
        name = ident.get("name") or "identity"
        if run.sessions.get(f"identity:{name}") is None:
            run.sessions.register(f"identity:{name}", name, dict(ident.get("headers") or {}),
                                  allowed_origins=[origin], role=ident.get("role", "user"),
                                  name=name)
    if run.sessions.get("anonymous") is None:
        run.sessions.register("anonymous", "anonymous", allowed_origins=[origin])


def enclosed_case(allowed_hosts: Iterable[str] = ("127.0.0.1", "localhost"), **kwargs):
    """A TestCase mixin: every test runs with a fresh run enclosing it, as an
    engagement encloses its legs (current_run_context), so an unbound leg the test
    builds sends through that run. Only the run is made current, not published:
    the test states its policy with use_policy(self, ...), which sets this run's
    gate (and makes it get_default_gate()'s answer). `allowed_hosts`/kwargs as
    make_run(); a class sets `enclosed_hosts = None` to run with no run at all.

        _RunCase = enclosed_case(["t.test"])
        class SsrfTests(_RunCase, unittest.TestCase): ...
    """
    hosts = tuple(allowed_hosts)

    class RunEnclosedCase:
        enclosed_hosts = hosts
        enclosed_run: RunContext | None = None

        def leg(self, validator):
            """Bind this test's run to `validator` (as the validator factory binds
            an engagement's run) and return it."""
            validator.run_context = self.enclosed_run
            return validator

        def run(self, result=None):
            from harness import run_context
            if self.enclosed_hosts is None:
                return super().run(result)
            run = self.enclosed_run = make_run(self.enclosed_hosts, **kwargs)
            previous = run_context._ambient_run.get()
            run_context._ambient_run.set(run)
            # IsolatedAsyncioTestCase runs setUp, the test and tearDown in a
            # context it copied at construction: make the run current there too.
            async_ctx = getattr(self, "_asyncioTestContext", None)
            async_token = async_ctx.run(run_context._ambient_run.set, run) \
                if async_ctx is not None else None
            try:
                return super().run(result)
            finally:
                if async_token is not None:
                    async_ctx.run(run_context._ambient_run.reset, async_token)
                run_context._ambient_run.set(previous)
                self.enclosed_run = None
                _close(run)

    return RunEnclosedCase
