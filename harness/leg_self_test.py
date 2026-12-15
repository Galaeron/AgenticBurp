"""
Run-derived confirmation trust tiers (P0-2).

`harness/confirmation_gate.py`'s LIVE_VERIFIED_MARKERS is a hand-maintained
frozenset asserting which confirmation legs are known to actually confirm
real instances live -- an assertion, not a measurement. If a leg silently
regresses (a validator refactor breaks its oracle, a dependency changes
behavior), the gate keeps stamping its class "live" forever, producing false
confidence.

This module is the measurement: it fires each active confirmation leg THIS
RUN against a disposable, owned loopback fixture
(testing/leg-verification/vuln_fixture.py) and its paired negative control,
and returns the frozenset of vulnerability-class markers whose leg BOTH
confirmed the vulnerable case and stayed silent (did not confirm) on the
safe one. That is the run-derived live set.

Feed the result into confirmation_gate.leg_tier() / apply_confirmation_
suppression() through their existing `live_verified_markers` override seam
(designed for exactly this in the Phase-2 live-verification work): a class
that did NOT pass its self-test this run is never treated as "live" this
run, regardless of what the static LIVE_VERIFIED_MARKERS seed says -- it
falls to "provisional" (capped at medium). The static seed remains the
OFFLINE default: it is used only when this self-test did not run at all
(the override passed to leg_tier()/apply_confirmation_suppression() is
None). Once the override is present -- even as an empty frozenset -- it
wins outright.

FAIL-SAFE, by construction: a case is added to the returned set only on an
explicit double-pass (confirmed on the vulnerable endpoint AND not-confirmed
on the control). Any case that raises, whose supporting tool is unavailable
(e.g. curl for the OOB command-injection leg, Playwright for the browser-XSS
leg), or that the fixture itself fails to serve, is simply left OUT --
never included on partial, exceptional, or default-truthy evidence. If the
whole self-test cannot run at all (fixture fails to import/bind/come up),
this returns an EMPTY frozenset, never None and never the static default --
"could not verify anything" must demote everything, not silently keep the
offline table's claims.

P0-7 (executed-negative-control requirement): a case only counts as a
double-pass when BOTH probes actually executed to a decisive outcome. The
positive probe must genuinely confirm (status == "confirmed" and
confirmed is True); the negative control must genuinely EXECUTE against the
paired safe endpoint and come back with a decisive "not_confirmed" verdict.
A negative control that never reached that decisive outcome -- it was
skipped (validator declined to run, e.g. the safety gate blocked it, a
required capability/tool was unavailable), it errored mid-run, or it
returned any other non-"not_confirmed" status -- is NOT treated as a
refutation. Before P0-7, `_case_passes` accepted any negative status other
than "confirmed", which let a skipped/errored/blocked/inconclusive control
qualify a leg as if it had been genuinely refuted; that was the bug. See
`_is_executed_confirmation` / `_is_executed_refutation` for the exact
classification.

CACHE / OVERRIDE LIFETIME: `run_self_test()` itself is stateless -- it
recomputes the live set fresh every call, with no persistent cache or
storage of any kind (no file, no DB row, nothing that outlives the call).
The only memoization anywhere in this feature is the one-per-Orchestrator-
instance cache in `harness.orchestrator_confirm.ConfirmMixin.
get_run_derived_live_markers` (`self._leg_self_test_cache`), which exists
purely so a single run doesn't re-fire the fixture more than once; it is
scoped to that Orchestrator instance's lifetime (i.e. one engagement run)
and is never persisted or shared across runs/processes. The resulting
frozenset is threaded straight through as the `live_verified_markers`
override into `confirmation_gate.leg_tier()` /
`apply_confirmation_suppression()` for that run only -- it is run-derived,
not a standing fact recorded anywhere.
"""
from __future__ import annotations

import asyncio
import contextvars
import importlib.util
import logging
import shutil
import threading
import time
import urllib.request
from pathlib import Path
from typing import Callable, NamedTuple

log = logging.getLogger("harness.leg_self_test")

# P0-7 throttle isolation: a context-local override for global_throttle's
# effective throttle instance. Unset (None) for everyone except code running
# inside the self-test's own execution context -- see run_self_test() and
# `_scoped_acquire` below. Using a contextvars.ContextVar (rather than
# mutating the shared global_throttle.throttle singleton in place) means a
# concurrent caller in a different context -- a different thread, or a
# different asyncio Task not spawned from inside the self-test -- never
# observes the self-test's fixture-only rate policy: it keeps resolving to
# the real, unmodified global_throttle.throttle for the whole duration of
# the self-test's execution, not just before/after it.
_SCOPED_THROTTLE: "contextvars.ContextVar[object | None]" = contextvars.ContextVar(
    "leg_self_test_scoped_throttle", default=None)

_FIXTURE = (Path(__file__).resolve().parent.parent
            / "testing" / "leg-verification" / "vuln_fixture.py")


def _load_make_app():
    spec = importlib.util.spec_from_file_location("vuln_fixture_self_test", _FIXTURE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.make_app


def _finding(vuln_class: str):
    from harness.models import Finding
    return Finding(vulnerability_class=vuln_class, confidence=0.5, severity="high",
                   summary=f"{vuln_class} self-test hypothesis", evidence="",
                   suggested_test="", basis="derived")


class LegCase(NamedTuple):
    """One self-test case. `marker` is the CONFIRMABLE_CLASS_MARKERS-style
    string added to the run-derived live set when this case passes.
    `build_tp`/`build_neg` take the fixture's base_url and return an
    HttpExchange for the vulnerable / paired-safe endpoint. `setup`, if
    given, is called with base_url before EACH of the TP and NEG probes (to
    reset any fixture-side mutable state). `available`, if given, gates the
    whole case on an external tool being present (fail-safe: unavailable ==
    left out, never assumed live); `unavailable_reason` says which tool, for
    `run_self_test(report_out=...)`."""
    marker: str
    finding_class: str
    validator_factory: Callable[[], object]
    build_tp: Callable[[str], object]
    build_neg: Callable[[str], object]
    setup: Callable[[str], None] | None = None
    available: Callable[[], bool] = lambda: True
    unavailable_reason: str = ""


def _reset(path: str):
    def _do(base_url: str) -> None:
        try:
            urllib.request.urlopen(
                urllib.request.Request(f"{base_url}{path}", method="POST"), timeout=2).read()
        except OSError:
            pass
    return _do


def _cross_site_poc_enabled() -> bool:
    """Fail-safe config read for the csrf LegCase's `available` gate (LB-5),
    mirroring how the command_injection case below gates on
    `shutil.which("curl")`: the self-test only attempts the real cross-site
    browser PoC when the operator has explicitly turned harness/config.yaml's
    `cross_site_poc.enabled` on (default OFF everywhere it ships). ANY
    failure to read config (missing file, bad YAML, import error) is treated
    as "not enabled", never as "enabled" -- same fail-safe-by-construction
    rule as every other `available` gate in this module."""
    try:
        from harness.server import load_config
        cfg, _ = load_config()
        return bool((cfg.get("cross_site_poc", {}) or {}).get("enabled", False))
    except Exception:  # boundary: fails safe: unreadable config = PoC not enabled
        return False


def _default_cases() -> list[LegCase]:
    """The self-test's built-in leg roster -- one case per class the owned
    loopback fixture has a matched vulnerable/safe pair for. Deliberately a
    SUBSET of CONFIRMABLE_CLASS_MARKERS: a class with no fixture coverage
    here simply never enters the run-derived live set and is treated as
    provisional, same as any other unverified class (fail-safe default, not
    an oversight to special-case)."""
    from harness.models import HttpExchange
    from harness import browser_driver

    def _get(base_url, path):
        return HttpExchange(url=f"{base_url}{path}", method="GET",
                            request_headers={}, request_body="")

    def _profile_patch(base_url, path):
        return HttpExchange(url=f"{base_url}{path}", method="PATCH",
                            request_headers={"Content-Type": "application/json"},
                            request_body='{"name": "alice"}')

    def _auth_post(base_url, path, body):
        return HttpExchange(url=f"{base_url}{path}", method="POST",
                            request_headers={"Content-Type": "application/json"},
                            request_body=body)

    def _comment_post(base_url, path):
        return HttpExchange(url=f"{base_url}{path}", method="POST",
                            request_headers={"Content-Type": "application/json"},
                            request_body='{"text": "hello world"}')

    def _pickle_cookie(base_url, path):
        import base64, pickle
        seed = base64.b64encode(pickle.dumps({"user": "alice"})).decode()
        return HttpExchange(url=f"{base_url}{path}", method="GET",
                            request_headers={"Cookie": f"session={seed}"}, request_body="")

    def _csrf_poc_exchange(base_url, path):
        # Form-urlencoded body (never JSON): a real cross-site <form> can
        # only auto-submit application/x-www-form-urlencoded (or multipart)
        # content, which is exactly the shape _cross_site_form_fields expects.
        # The Origin header mirrors what a REAL capture of a legitimate
        # same-origin submission would show -- letting the plain token-strip
        # replay branch (which simply forwards whatever Origin the capture
        # had) reach 2xx so execution falls through to the NEW cross-site-PoC
        # branch, where the REAL browser's own (unforgeable) cross-origin
        # Origin header is what the fixture's Origin-enforced control
        # actually exercises and rejects.
        return HttpExchange(
            url=f"{base_url}{path}", method="POST",
            request_headers={"Content-Type": "application/x-www-form-urlencoded",
                             "Cookie": "csrf_sid=leg-self-test-seed-session",
                             "Origin": base_url},
            request_body="note=seed")

    def _jwt_get(base_url, path):
        import base64, json
        h = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).rstrip(b"=").decode()
        p = base64.urlsafe_b64encode(json.dumps({"role": "user", "sub": "alice"}).encode()).rstrip(b"=").decode()
        seed = f"{h}.{p}.Z2FyYmFnZQ"
        return HttpExchange(url=f"{base_url}{path}", method="GET",
                            request_headers={"Authorization": f"Bearer {seed}"}, request_body="")

    def _leg(name, **overrides):
        # Refactor item 1: the self-test builds each leg through the one factory,
        # scoped to the loopback fixture, with the shared OOB listener.
        from harness.validators.factory import build_validator
        return build_validator(name, allowed_hosts=["127.0.0.1"], collaborator=None, **overrides)

    return [
        LegCase("ssti", "ssti",
                lambda: _leg("ssti"),
                lambda b: _get(b, "/ssti/render?q=seed"), lambda b: _get(b, "/ssti/echo?q=seed")),

        LegCase("open_redirect", "open_redirect",
                lambda: _leg("open_redirect"),
                lambda b: _get(b, "/redirect/open?url=/seed"), lambda b: _get(b, "/redirect/safe?url=/seed")),

        LegCase("ssrf", "ssrf",
                lambda: _leg("ssrf", timeout=1.0),
                lambda b: _get(b, "/ssrf/fetch?url=http://example.invalid/x"),
                lambda b: _get(b, "/ssrf/safe?url=http://example.invalid/x")),

        LegCase("mass_assignment", "mass_assignment",
                lambda: _leg("sequence"),
                lambda b: _profile_patch(b, "/account/profile"), lambda b: _profile_patch(b, "/account/profile-safe"),
                setup=_reset("/account/reset")),

        LegCase("privilege escalation", "privilege_escalation",
                lambda: _leg("sequence"),
                lambda b: _profile_patch(b, "/account/profile"), lambda b: _profile_patch(b, "/account/profile-safe"),
                setup=_reset("/account/reset")),

        LegCase("command_injection", "command_injection",
                lambda: _leg("command_injection", timeout=1.0),
                lambda b: _get(b, "/cmdi/ping?host=seed"), lambda b: _get(b, "/cmdi/safe?host=seed"),
                available=lambda: shutil.which("curl") is not None),

        LegCase("deserialization", "deserialization",
                lambda: _leg("deserialization_oob", timeout=2.0),
                lambda b: _pickle_cookie(b, "/deser/load"), lambda b: _pickle_cookie(b, "/deser/safe")),

        LegCase("session_fixation", "session_fixation",
                lambda: _leg("auth_sequence"),
                lambda b: _auth_post(b, "/auth/login-fixation", '{"username": "alice", "password": "x"}'),
                lambda b: _auth_post(b, "/auth/login-rotate", '{"username": "alice", "password": "x"}')),

        LegCase("weak_password", "weak_password",
                lambda: _leg("auth_sequence"),
                lambda b: _auth_post(b, "/auth/register-weak", '{"username": "alice", "password": "alicepw123"}'),
                lambda b: _auth_post(b, "/auth/register-strong", '{"username": "alice", "password": "alicepw123"}')),

        LegCase("username_enumeration", "username_enumeration",
                lambda: _leg("auth_sequence"),
                lambda b: _auth_post(b, "/auth/login-enum", '{"username": "alice", "password": "alicepw"}'),
                lambda b: _auth_post(b, "/auth/login-uniform", '{"username": "alice", "password": "alicepw"}')),

        # Stored XSS confirms only when the planted payload executes in a
        # browser (RV-E R19, RV-E2 E2), so without Playwright the case cannot
        # pass and is reported unavailable instead of run (RV-M M4).
        LegCase("xss", "xss",
                lambda: _leg("stored_xss"),
                lambda b: _comment_post(b, "/stored/comments"), lambda b: _comment_post(b, "/stored/comments-safe"),
                setup=_reset("/stored/reset"),
                available=lambda: browser_driver.playwright_available(),
                unavailable_reason="needs Playwright: stored XSS confirms only when the "
                                   "planted payload executes in a browser"),

        LegCase("jwt", "jwt",
                lambda: _leg("jwt_forge"),
                lambda b: _jwt_get(b, "/jwt/kid"), lambda b: _jwt_get(b, "/jwt/kid-safe")),

        # LB-5: cross-site browser PoC for CSRF -- gated on BOTH Playwright
        # being installed AND the operator explicitly opting into
        # config.yaml's `cross_site_poc.enabled` (default OFF). Unlike every
        # other case above, an unset flag means this case is simply never
        # attempted this run (fail-safe: "csrf" stays provisional, exactly as
        # today, with the flag off). TP = no declared defense (ambient
        # cookie rides along); NEG = the Origin/Referer-enforced control
        # (ambient cookie still present, but a real browser's own Origin
        # header on the cross-site POST is what the fixture rejects) -- the
        # SameSite=Strict/Lax and bearer-only controls are exercised directly
        # against the mechanism/validator in
        # harness/test_leg_live_verification.py, not via this TP/NEG pairing.
        LegCase("csrf", "csrf",
                lambda: _leg(
                    "csrf", cross_site_poc_enabled=True,
                    cross_site_readback_url=lambda u: u.replace("/transfer", "/state")),
                lambda b: _csrf_poc_exchange(b, "/csrf-poc/transfer"),
                lambda b: _csrf_poc_exchange(b, "/csrf-poc/transfer-origin"),
                setup=_reset("/csrf-poc/reset"),
                available=lambda: browser_driver.playwright_available() and _cross_site_poc_enabled()),
    ]


def _is_executed_confirmation(result) -> bool:
    """True only when the positive probe genuinely executed and reached a
    decisive confirmed verdict: status == "confirmed" AND confirmed is
    True. Anything else (not_confirmed, skipped, error, or any other
    status) means the probe either never ran to a decisive result or did
    not confirm -- not a pass."""
    return result.status == "confirmed" and result.confirmed is True


def _is_executed_refutation(result) -> bool:
    """P0-7 core: True only when the negative control genuinely EXECUTED
    against the paired safe endpoint and came back with a decisive
    "not_confirmed" verdict. This is the ONLY outcome that counts as a real,
    executed refutation.

    Every other status is deliberately NOT a refutation, because none of
    them is evidence the control actually ran to a decisive result:
      - "skipped" -- the validator's own precondition/gate declined to run
        the probe at all (safety gate blocked it, a required capability was
        unavailable, etc.). Never executed.
      - "error"   -- the probe raised / blew up mid-run. Inconclusive, not a
        decisive negative.
      - "confirmed" -- the "safe" endpoint also confirmed; not a refutation,
        the opposite of one.
      - anything else (including future/custom statuses that might read as
        "blocked", "unavailable", or "inconclusive") -- unrecognized, so
        treated the same fail-safe way: not proof of a genuine executed
        negative result.

    Before P0-7, `_case_passes` accepted any status other than "confirmed"
    as a refutation -- which let a skipped/errored/blocked/inconclusive
    control (i.e. one that never actually ran to a decisive verdict)
    silently qualify a leg as though it had been genuinely refuted. That
    was the bug this closes."""
    return result.status == "not_confirmed" and result.confirmed is not True


def _case_outcome(case: LegCase, base_url: str) -> tuple[bool, str]:
    """A case passes only on the full EXECUTED-PAIR double-check: the
    positive probe genuinely confirmed-true (`_is_executed_confirmation`)
    AND the negative control genuinely EXECUTED and was refuted
    (`_is_executed_refutation`) -- both real, decisive, executed outcomes
    from this run, not assumed ones. Returns (passed, reason); the reason
    names the leg that did not hold. Any exception propagates to the
    caller, which treats it as a fail (leave the marker out) -- never as a
    pass."""
    validator = case.validator_factory()

    if case.setup:
        case.setup(base_url)
    tp = asyncio.run(_validate_in_run(validator, case, case.build_tp(base_url)))
    if not _is_executed_confirmation(tp):
        return False, f"the positive probe returned {tp.status!r}, not an executed confirmation"

    if case.setup:
        case.setup(base_url)
    neg = asyncio.run(_validate_in_run(validator, case, case.build_neg(base_url)))
    if not _is_executed_refutation(neg):
        return False, f"the negative control returned {neg.status!r}, not an executed refutation"

    return True, "confirmed the vulnerable endpoint and refuted its negative control"


async def _validate_in_run(validator, case: LegCase, exchange):
    """Refactor item 4: an active leg sends only through a run. A leg with none of
    its own (bound, or an enclosing one) is validated inside a standalone run
    scoped to the loopback fixture, under the self-test's scoped gate. A leg object
    without a `run_context` attribute (not a Validator, e.g. a test double) is
    treated as having none."""
    if getattr(validator, "run_context", None) is not None:
        return await validator.validate(_finding(case.finding_class), exchange)
    from harness.run_context import standalone_context
    from harness.safety_gate import ambient_gate
    run = standalone_context(["127.0.0.1"], gate=ambient_gate())
    try:
        async with run:
            return await validator.validate(_finding(case.finding_class), exchange)
    finally:
        await run.aclose()


def _case_passes(case: LegCase, base_url: str) -> bool:
    """`_case_outcome` without the reason."""
    return _case_outcome(case, base_url)[0]


def _report(report_out: dict | None, marker: str, status: str, reason: str) -> None:
    if report_out is not None:
        report_out[marker] = {"status": status, "reason": reason}


def run_self_test(*, cases: list[LegCase] | None = None, health_timeout: float = 5.0,
                  report_out: dict | None = None) -> frozenset:
    """Fire every self-test case against a fresh, in-process fixture
    instance and return the frozenset of markers that BOTH confirmed-true
    on their vulnerable endpoint and refuted-false on their paired negative
    control THIS run. Never raises -- any failure (fixture won't start, a
    leg crashes, a tool is missing) degrades to leaving that marker (or all
    of them) out of the returned set, which is exactly the fail-safe this
    exists to guarantee: "could not verify" must never read as "verified
    live".

    `report_out`, if given, receives one entry per case that was reached,
    `{marker: {"status": "live" | "failed" | "unavailable" | "error",
    "reason": str}}`, so a case left out says why: an unavailable tool
    (e.g. "needs Playwright") is not an unexplained failure (RV-M M4)."""
    cases = _default_cases() if cases is None else cases
    if not cases:
        return frozenset()

    try:
        app = _load_make_app()()
    except Exception:  # boundary: logged
        log.warning("leg self-test: fixture failed to load -- all confirmable "
                    "classes fall back to provisional this run", exc_info=True)
        return frozenset()

    from werkzeug.serving import make_server
    server = make_server("127.0.0.1", 0, app, threaded=True)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    from harness import global_throttle, safety_gate
    from harness.global_throttle import GlobalRequestThrottle
    from harness.safety_gate import SafetyGate, SafetyGateConfig

    live: set[str] = set()
    try:
        deadline = time.time() + health_timeout
        up = False
        while time.time() < deadline:
            try:
                urllib.request.urlopen(f"{base_url}/health", timeout=0.5).read()
                up = True
                break
            except OSError:
                time.sleep(0.05)
        if not up:
            log.warning("leg self-test: fixture did not come up -- all confirmable "
                        "classes fall back to provisional this run")
            return frozenset()

        # P0-7 throttle isolation: the fixture probes must not be rate-limited
        # (it's a loopback, disposable fixture -- there's no "polite pace"
        # to keep with it), but that must NOT come at the cost of a
        # concurrent production engagement's real throttle policy. The old
        # approach called global_throttle.configure(0), which mutated the
        # single process-wide throttle singleton in place: for the whole
        # duration of the self-test, ANY concurrent caller going through
        # global_throttle.acquire() -- a real, enclosing engagement hitting
        # a live target -- would also see "unlimited" until the finally
        # block restored it. That is a real blast-radius hazard, not just a
        # cosmetic one.
        #
        # Instead: build a throwaway, unconfigured GlobalRequestThrottle
        # (rate 0 == unlimited == acquire() is a no-op) that is used ONLY by
        # code running inside this self-test's own execution context, via
        # the `_SCOPED_THROTTLE` contextvar + a dispatching replacement for
        # the module-level `global_throttle.acquire` free function (the one
        # every validator/send-site actually calls). The shared
        # `global_throttle.throttle` singleton's rate/burst/tokens are never
        # read or written here at all -- there is nothing to "restore"
        # because nothing shared was ever mutated. A concurrent caller whose
        # context does not have `_SCOPED_THROTTLE` set (a different thread,
        # or a different asyncio Task not spawned from inside this call)
        # keeps resolving straight through to the real, unmodified
        # `global_throttle.throttle` for the entire self-test run, not only
        # before/after it.
        local_throttle = GlobalRequestThrottle()
        real_acquire = global_throttle.acquire

        async def _scoped_acquire() -> None:
            scoped = _SCOPED_THROTTLE.get()
            if scoped is not None:
                await scoped.acquire()
            else:
                await real_acquire()

        # A scoped, task-local gate (harness.safety_gate.gate_scope) -- never
        # touches the process-wide default gate a concurrent/enclosing real
        # run relies on, and never grants anything beyond the loopback
        # fixture (allowed_hosts=["127.0.0.1"]).
        scoped_gate = SafetyGate(SafetyGateConfig.from_dict({
            "active_enabled": True, "allow_mutating_replay": True,
            "allowed_hosts": ["127.0.0.1"],
        }))
        token = _SCOPED_THROTTLE.set(local_throttle)
        global_throttle.acquire = _scoped_acquire
        try:
            # ARC-3: the disposable loopback fixture is also exempt from the shared
            # per-origin bucket (context-local, so a concurrent real run is still paced).
            with safety_gate.gate_scope(scoped_gate), global_throttle.unpaced():
                for case in cases:
                    try:
                        if not case.available():
                            # fail-safe: unavailable tool -- never counted as live
                            reason = case.unavailable_reason or "a required tool is unavailable"
                            log.info("leg self-test: case %r unavailable (%s) -- leaving it "
                                     "provisional this run", case.marker, reason)
                            _report(report_out, case.marker, "unavailable", reason)
                            continue
                        passed, reason = _case_outcome(case, base_url)
                        if passed:
                            live.add(case.marker)
                        _report(report_out, case.marker, "live" if passed else "failed", reason)
                    except Exception as exc:  # boundary: error outcome recorded
                        log.debug("leg self-test: case %r errored -- leaving it "
                                  "provisional this run", case.marker, exc_info=True)
                        _report(report_out, case.marker, "error",
                                f"the case raised {type(exc).__name__}")
                        continue
        finally:
            # Restore BOTH the contextvar and the module-level free function
            # to their exact prior state, regardless of outcome -- a
            # concurrent caller must never observe the scoped dispatch or
            # the fixture-only throttle after (or, per the contextvar scope,
            # during any interleaving outside this context) this call.
            _SCOPED_THROTTLE.reset(token)
            global_throttle.acquire = real_acquire
    except Exception:  # boundary: logged
        log.warning("leg self-test crashed -- all confirmable classes fall back "
                    "to provisional this run", exc_info=True)
        return frozenset()
    finally:
        try:
            server.shutdown()
            thread.join(timeout=5.0)
        except Exception:  # boundary: cleanup
            pass

    return frozenset(live)
