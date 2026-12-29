from __future__ import annotations
import os
import tempfile
import subprocess
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from harness.control_outcome import CONTROL_NOT_RUN, INCONCLUSIVE
from harness.models import Finding, HttpExchange, TestPlan
from harness.planner import exchange_fingerprint, plan_key_fingerprint
from harness.categories import canonicalize
from . import effects as fx
from .routing import LabelRule
from .base import TOOL_REPORTED, Validator, ValidationResult
# These helpers moved verbatim into sibling modules. The names below are what this
# module's own code reads, or what callers import from it.
from harness import engagement_terms, guardrails, withheld_values
from .sqlmap_policy import (
    ceiling_guardrail, create_endpoint_reason, DEFAULT_CREATE_ENDPOINT_MAX_REQUESTS, _ERROR_PROBE_SENDS, _light_note,
    LIGHT_TECHNIQUES, NO_SCAN_WRITE_METHODS, _TECHNIQUE_PROBE_CAPABILITY, _TOOL_CAPABILITY,
    _UNION_PROBE_MIN_SENDS, WRITE_ENDPOINT_MAX_REQUESTS, WRITE_METHODS,
)
from .sqlmap_params import (
    _addressable_params, _AUTH_REJECTION_CODES, boolean_probe_payloads, _content_type_of, _csrf_field_name,
    _error_probe_values, _extract_token, _form_top_level_params, _inferred_content_type_for_body,
    _json_top_level_params, _looks_like_auth_request, _looks_like_json, _marked_path_url,
    _mutate_form_param, _mutate_json_param, _mutate_query_param, _named_input,
    _query_top_level_params, response_code_args, _responses_differ,
)
from .sqlmap_signals import (
    _blip_note, _connection_failure, _decode_output, _DB_ERROR_MARKERS, _looks_like_db_error,
    _looks_like_db_syntax_error, _nothing_tested, _PARAMETER_VERDICT_RE, _PROXY_STOP_WHY,
    _text_has_db_error_markers, _transient, _with_light_note,
)
from .impact_count import ImpactCount, counting_enabled
from .sqlmap_probes import SqlmapProbes
from .sqlmap_report import (
    _DIFFERENTIAL_LOCATIONS, _MAX_REPRODUCED_POINTS, parse_injection_points, _payload_boundary,
    _point_label, _point_technique, _points_evidence, _union_column_count, _verdict_evidence,
    verdict_lines,
)


@dataclass(frozen=True)
class _LaunchLimits:
    """What bounds one sqlmap launch: a write endpoint, the light-scan reason and cap, the case it counts against."""
    write_endpoint: bool
    create_reason: str
    cap: int
    write_case: str


@dataclass(frozen=True)
class _ContainerLaunch:
    """sqlmap's argv inside the pinned container, its egress policy and the docker command line."""
    args: list[str]
    egress: object
    run_cmd: list[str]


# The reported points' measured impact: points the harness reproduced of points it attacked.
_IMPACT_POINTS = "reported injection points reproduced by the harness"


def _as_dict(guardrail) -> dict | None:
    return guardrail.to_dict() if guardrail else None


def _stop_guardrail(proxy, case: str) -> dict | None:
    """The guardrail behind a scan the run's tool proxy stopped part-way (the
    case's write ceiling); None for a stop no setting causes."""
    if proxy is None or proxy.stop_reason != "mutating_ceiling":
        return None
    return guardrails.make("ceiling_reached", check=_TOOL_CAPABILITY, reason=_PROXY_STOP_WHY[
        "mutating_ceiling"] + (f" (case {case})" if case else "")).to_dict()


class SqlmapValidator(SqlmapProbes, Validator):
    """Optional active SQLi validator.

    sqlmap is deliberately treated as a validator, not as an autonomous
    scanner. The LLM identifies a hypothesis; this adapter supplies the
    captured request and a tightly bounded, analyst-enabled invocation.
    No model-generated command line or URL is ever executed.
    """
    name = "sqlmap"
    polling_excluded = True
    # Engagement-path labels this leg confirms (validators/routing.py).
    engagement_labels = LabelRule(phrases=("sqli", "sql injection", "sql_injection"), excludes=("nosql",))
    finding_classes = {"sqli", "sql injection"}
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS, fx.EXTERNAL_TOOL})

    def __init__(self, binary: str = "sqlmap", timeout_seconds: int = 90,
                 level: int = 1, risk: int = 1, container_image: str | None = None,
                 run_context=None, allowed_hosts: list[str] | None = None,
                 quick_only: bool = False,
                 create_endpoint_max_requests: int = DEFAULT_CREATE_ENDPOINT_MAX_REQUESTS,
                 endpoint_family_seconds: float | None = None):
        self.binary = binary
        self.timeout_seconds = timeout_seconds
        self.level = max(1, min(level, 2))
        self.risk = max(1, min(risk, 2))
        # Safety item #12: sqlmap is the highest-risk active leg (it fuzzes the
        # target with many requests). It previously had NO scope check -- it ran
        # against exchange.url whatever the host was, trusting the caller to only
        # ever hand it in-scope exchanges. Enforce scope here too (defense in
        # depth): an off-scope host is refused before any sqlmap process starts.
        self.allowed_hosts = allowed_hosts or []
        # When set (and the docker daemon is up), sqlmap runs in a throwaway
        # container instead of on the host -- so the offensive tool never touches
        # host disk (where Defender quarantines it) and its version is pinned to
        # the image. The loopback target is rewritten to host.docker.internal so
        # the container reaches the same service the host means by localhost.
        self.container_image = container_image
        self.run_context = run_context
        self.quick_only = bool(quick_only)
        # Hard cap on the requests one light (create-endpoint) sqlmap scan may send.
        self.create_endpoint_max_requests = max(1, int(create_endpoint_max_requests))
        # per-endpoint-family wall-time share (harness/sqlmap_targeting.py).
        # None reads validators.sqlmap.endpoint_family_seconds from the run's config.
        self.endpoint_family_seconds = endpoint_family_seconds

    def _targeting(self):
        from harness.sqlmap_targeting import targeting_for
        return targeting_for(self.run_context, self, self.endpoint_family_seconds)

    def full_scan_covers(self, finding: Finding, exchange: HttpExchange):
        """(location, name) of the parameter-only finding's input when a full scan
        of `exchange` (no -p) tests it as `-p` would: a query or urlencoded form
        parameter present in the request. None for any other input; the execution
        registry then runs the case on its own (r9: per-parameter cases re-ran
        sqlmap on one-parameter requests the worklist had already scanned)."""
        if not getattr(finding, "parameter_only", False):
            return None
        loc, name = _named_input(finding)
        return (loc, name) if name and name in _addressable_params(loc, exchange) else None

    @staticmethod
    def _raw_request(exchange: HttpExchange) -> str:
        parts = urlsplit(exchange.url)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        lines = [f"{exchange.method.upper()} {path} HTTP/1.1"]
        host = parts.netloc
        saw_host = False
        for k, v in exchange.request_headers.items():
            if k.lower() == "host":
                saw_host = True
            lines.append(f"{k}: {v}")
        if not saw_host and host:
            lines.append(f"Host: {host}")
        lines.append("")
        lines.append(exchange.request_body or "")
        return "\r\n".join(lines)

    def plan(self, finding: Finding, exchange: HttpExchange) -> TestPlan | None:
        if not self.applies(finding, exchange):
            return None
        if self._targeting().transport_reason(exchange):
            return None  # a long-polling transport endpoint is never queued
        return TestPlan(
            # The id ignores cache-buster parameters (planner.plan_key_fingerprint);
            # the binding below stays the exact capture.
            id=f"sqlmap:{finding.vulnerability_class}:{plan_key_fingerprint(exchange)[:20]}",
            capability="sql_injection_validation",
            finding_class=finding.vulnerability_class,
            category=canonicalize(finding.vulnerability_class) or "sqli",
            source_exchange_url=exchange.url,
            mutation={"strategy": "validate-captured-request", "target": "captured-request"},
            success_signals=["tool reports an injectable parameter", "tool identifies exploitable SQL injection"],
            requires_approval=True, execution_plane="local_tool",
            rationale="Use the original captured request; never use a model-generated URL or command.",
            source_exchange_hash=exchange_fingerprint(exchange),
        )

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        light: dict = {}
        result = await self._validate(finding, exchange, light)
        if light.get("launched"):
            # Every verdict of a light scan says so, and why (create endpoint, cap).
            return _with_light_note(result, _light_note(light["reason"], light["cap"],
                                                        light.get("proxy")))
        return result

    async def _validate(self, finding: Finding, exchange: HttpExchange,
                        light: dict) -> ValidationResult:
        if not self.applies(finding, exchange):
            return ValidationResult(self.name, "skipped", finding.vulnerability_class,
                                    summary="validator does not apply")
        if not exchange.url.startswith(("http://", "https://")):
            return ValidationResult(self.name, "skipped", finding.vulnerability_class,
                                    summary="unsupported URL scheme")

        # Safety item #12: refuse an off-scope host before launching sqlmap.
        from harness import scope_lock
        if not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            why = scope_lock.out_of_scope_reason(exchange.url, self.allowed_hosts)
            return ValidationResult(self.name, "skipped", finding.vulnerability_class, summary=why,
                                    guardrail=guardrails.make("scope", reason=why).to_dict())

        # A long-polling transport endpoint's parameters are transport state
        # (protocol version, transport, session id, cache-buster), not application
        # input; nothing is sent to it. Past the endpoint family's time share the
        # next target waits; a started scan always finishes.
        targeting = self._targeting()
        transport = targeting.transport_reason(exchange)
        if transport:
            targeting.note_transport_skip(exchange)
            why = (f"{urlsplit(exchange.url).path or '/'} is a long-polling transport endpoint "
                   f"({transport}); its parameters are transport state, not application input")
            return ValidationResult(self.name, "skipped", finding.vulnerability_class,
                                    summary=f"sqlmap not launched: {why}",
                                    limitation=f"skipped: {why}; not a negative result")
        held = targeting.hold_reason(exchange.method, exchange.url)
        if held:
            return ValidationResult(self.name, "inconclusive", finding.vulnerability_class,
                                    summary=f"sqlmap held: {held}",
                                    limitation=f"held: {held}; not a negative result")
        token = targeting.start(exchange.method, exchange.url)
        try:
            return await self._validate_scoped(finding, exchange, light)
        finally:
            targeting.finish(token)

    async def _validate_scoped(self, finding: Finding, exchange: HttpExchange,
                               light: dict) -> ValidationResult:
        # Per-parameter dispatch (coverage case driver): test the named parameter
        # alone, so a clean result is bound to it and to nothing else.
        only = None
        if getattr(finding, "parameter_only", False):
            from .injection_targets import NAMED_PARAMETER_UNTESTED
            loc, name = _named_input(finding)
            if loc == "path" and _marked_path_url(exchange.url, name) is None:
                return ValidationResult(
                    self.name, "skipped", finding.vulnerability_class,
                    summary=f"the path input {name!r} is not an object id in the replayed "
                            "request's path, so it was not tested",
                    control_outcome=NAMED_PARAMETER_UNTESTED)
            if loc != "path" and name not in _addressable_params(loc, exchange):
                return ValidationResult(
                    self.name, "skipped", finding.vulnerability_class,
                    summary=f"the {loc or 'unnamed'} parameter {name!r} is not a query or form "
                            "parameter of the replayed request, so it was not tested",
                    control_outcome=NAMED_PARAMETER_UNTESTED)
            only = [(loc, name)]
        from .injection_targets import guessed_body
        if only is None and guessed_body(exchange):
            # The crawler's guessed body names no parameter of the endpoint;
            # only the query string's parameters are inputs to test.
            queries = _query_top_level_params(exchange.url)
            if not queries:
                why = ("the request body is a harness-guessed placeholder, not the endpoint's "
                       "parameters, and the request has no query parameter")
                return ValidationResult(self.name, "skipped", finding.vulnerability_class,
                                        summary=f"sqlmap not launched: {why}",
                                        limitation=f"skipped: {why}; not a negative result")
            only = [("query", q) for q in queries]
        result = await self._validate_request(finding, exchange, only, light)
        # The preflight saw a true and a false predicate differ: sqlmap's miss does not undo it.
        lead = light.get("lead")
        result = lead if lead is not None and result.status == "not_confirmed" else result
        if only and result is not None:
            # Every send below targets `only` (-p and the probes' only_params).
            from .injection_targets import tested_inputs
            result.tested_parameters = tested_inputs(finding, only)
        return result

    async def _validate_request(self, finding: Finding, exchange: HttpExchange,
                                only: list[tuple[str, str]] | None,
                                light: dict) -> ValidationResult:
        """Gate, bounded preflight, launch limits, then one bounded sqlmap scan of the captured request."""
        withheld = withheld_values.withheld_reason(exchange.url, exchange.request_headers, exchange.request_body)
        if withheld:
            return ValidationResult(self.name, "skipped", finding.vulnerability_class,
                                    summary=f"sqlmap not launched: {withheld}",
                                    limitation=f"skipped: {withheld}; not a negative result")
        stop = self._request_step_gate(finding, exchange)
        if stop is None and exchange.method.upper() == "GET":
            stop, light["lead"] = await self._request_step_preflight(finding, exchange, only)
        if stop is not None:
            return stop
        limits = self._request_step_limits(finding, exchange)
        if isinstance(limits, ValidationResult):
            return limits
        if limits.create_reason:
            light.update(reason=limits.create_reason, cap=limits.cap)
        with tempfile.TemporaryDirectory(prefix="harness-sqlmap-") as td:
            # Keep the raw request text around as an audit artifact (it's
            # what the original design intended an analyst to be able to
            # inspect), but invoke sqlmap with explicit -u/-H/--data flags
            # rather than `-r <file>`. Verified directly against a live
            # target (OWASP Juice Shop): `-r <file>` with this exact
            # request content silently matched zero targets and exited
            # instantly with no injection attempts and no error -- with
            # the request's content byte-for-byte identical fed via -u/
            # --data/-H instead, sqlmap correctly parsed it, tested it,
            # and found a real, confirmed injection. The `-r` failure
            # mode is unexplained (isolated it to request-file parsing
            # specifically, not to --ignore-code, --smart, or Content-
            # Length) and is a known-broken path in the sqlmap version
            # available here (1.8.4) rather than something worth working
            # around blindly -- -u/-H/--data is the standard, most-tested
            # sqlmap invocation shape, so prefer it outright.
            request_file = Path(td) / "request.txt"
            request_file.write_text(self._raw_request(exchange), encoding="utf-8")
            cmd, target_url = self._request_step_command(exchange, only, limits)
            ran = await self._request_step_run(finding, exchange, only, limits, cmd, target_url, light)
            if isinstance(ran, ValidationResult):
                return ran
            proc, proxy = ran
            return await self._request_step_verdict(finding, exchange, only, limits, cmd, proc, proxy)

    def _request_step_gate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult | None:
        """The safety gate's refusal of a non-GET scan, or None."""
        if exchange.method.upper() == "GET":
            return None
        # sqlmap fuzzes a parameter by sending many requests with
        # different payloads to the SAME endpoint via the SAME
        # method. If that endpoint is a real mutating action (a
        # checkout, a transfer, a coupon redemption), sqlmap will
        # fire that real action repeatedly while fuzzing -- no
        # destructive SQL payload (DROP TABLE etc.) is required for
        # this to cause real harm, just the sheer repetition against
        # a live mutating endpoint. GET is exempted because it's
        # the one method HTTP semantics itself says shouldn't have
        # side effects; anything else requires the same explicit,
        # separate opt-in the rest of this harness's mutating-replay
        # techniques require.
        gate = self.run_context.gate
        gate_decision = gate.authorize(
            validator_name=self.name, method=exchange.method, url=exchange.url,
            body=exchange.request_body,
        )
        if gate_decision.allowed:
            return None
        return ValidationResult(
            self.name, "blocked", finding.vulnerability_class,
            summary=f"Blocked by safety gate: {gate_decision.reason} "
                    f"(sqlmap would fuzz a {exchange.method.upper()} endpoint, sending many "
                    f"requests to what may be a real mutating action)",
            guardrail=_as_dict(guardrails.from_authorization(gate_decision)),
        )

    async def _request_step_preflight(self, finding: Finding, exchange: HttpExchange,
                                      only: list[tuple[str, str]] | None,
                                      ) -> tuple[ValidationResult | None, ValidationResult | None]:
        """A GET's bounded boolean preflight: (its result when it ends the case, the lead it
        leaves for the scan to settle)."""
        # A two-request boolean differential is both cheaper and more tightly
        # bounded than launching sqlmap. Run it first for parameterized GETs;
        # if it proves injection, avoid the heavier tool entirely. If it is
        # inconclusive, retain the existing sqlmap path for broader techniques.
        # This also keeps external authorized targets testable when a container
        # runtime's network policy cannot route directly to that hostname.
        quick = await self._boolean_probe_fallback(finding, exchange, only_params=only)
        if quick is not None and quick.confirmed:
            quick.summary = "Bounded boolean preflight confirmed SQL injection: " + quick.summary
            return quick, None
        if self.quick_only and quick is None and only and only[0][0] == "path":
            # The preflight mutates query and body parameters only: a path input
            # it could not reach is untested, not a negative.
            from .injection_targets import NAMED_PARAMETER_UNTESTED
            return ValidationResult(
                self.name, "skipped", finding.vulnerability_class,
                summary="the bounded boolean preflight cannot inject into a path "
                        "segment, and sqlmap is not launched (quick_only); untested",
                control_outcome=NAMED_PARAMETER_UNTESTED), None
        if self.quick_only:
            return quick or ValidationResult(
                self.name, "skipped", finding.vulnerability_class, control_outcome=CONTROL_NOT_RUN,
                summary="the request has no query or top-level body parameter the bounded boolean "
                        "preflight can test, and sqlmap is not launched (quick_only); untested",
            ), None
        return None, (quick if quick is not None and quick.control_outcome == INCONCLUSIVE else None)

    def _request_step_limits(self, finding: Finding,
                             exchange: HttpExchange) -> _LaunchLimits | ValidationResult:
        """Whether sqlmap may launch for this request, and with which request cap."""
        # Sqlmap is a separate process with its own traffic. Inside a run it
        # launches only while that run could still send: not cancelled, budget left,
        # URL in the run's scope. The run's cancel token then reaches the process.
        run = self.run_context
        refusal = None
        if run is not None:
            remaining = run.budget.remaining
            if run.cancel.cancelled:
                refusal = "the run was cancelled"
            elif remaining is not None and remaining <= 0:
                refusal = "the run's request budget is exhausted"
            elif not run.scope.in_scope(exchange.url):
                refusal = "the URL is outside the run's scope"
        else:
            from harness.target_request_policy import unjudged_tool_denial
            refusal = unjudged_tool_denial()
        if refusal:
            held = (guardrails.make("scope", reason=refusal)
                    if refusal == "the URL is outside the run's scope" else None)
            return ValidationResult(self.name, "skipped", finding.vulnerability_class,
                                    summary=f"sqlmap not launched: {refusal}", guardrail=_as_dict(held))
        terms = run.target_policy.terms if run is not None else engagement_terms.current()
        if terms is not None and (listed := terms.listed_login_denial(exchange.url)):
            return ValidationResult(self.name, "skipped", finding.vulnerability_class,
                                    summary=f"sqlmap not launched: {listed}",
                                    limitation=f"skipped: {listed}; not a negative result")
        method = exchange.method.upper()
        if method in NO_SCAN_WRITE_METHODS:
            why = (f"{method} {urlsplit(exchange.url).path} is not scanned: "
                   "every sqlmap request may delete an object and a deletion has no restore")
            return ValidationResult(self.name, "skipped", finding.vulnerability_class,
                                    summary=f"sqlmap not launched: {why}",
                                    limitation=f"skipped: {why}; not a negative result")
        limits = (self._write_limits(finding, exchange) if method in WRITE_METHODS
                  else self._create_limits(exchange))
        if isinstance(limits, _LaunchLimits) and limits.create_reason and run is None:
            # The cap is enforced by the run's tool proxy; without a run nothing
            # would bound how many objects the scan creates.
            note = _light_note(limits.create_reason, limits.cap, None)
            return ValidationResult(
                self.name, "skipped", finding.vulnerability_class,
                summary=f"sqlmap not launched: {note} needs a run to enforce the cap",
                limitation=f"skipped: {note}; not launched without a run to enforce the cap")
        return limits

    def _write_limits(self, finding: Finding, exchange: HttpExchange) -> _LaunchLimits | ValidationResult:
        """A write endpoint's light scan: capped by the case's mutating ceiling inside a run."""
        create_reason = f"write endpoint: {exchange.method.upper()} {urlsplit(exchange.url).path}"
        cap = min(self.create_endpoint_max_requests, WRITE_ENDPOINT_MAX_REQUESTS)
        write_case = ""
        run = self.run_context
        if run is not None:
            # Every proxied write is counted against the case's mutating ceiling,
            # so the scan's cap is also what that ceiling has left.
            from harness.run_context import case_ref_of
            write_case = finding.finding_id or case_ref_of(self.run_context)
            left = (run.gate.mutating_headroom(write_case, _TOOL_CAPABILITY)[0]
                    if write_case else 0)
            if left <= 0:
                why = ("the case's mutating-request ceiling is spent" if write_case
                       else "no case reference to count its writes against")
                return ValidationResult(
                    self.name, "skipped", finding.vulnerability_class,
                    summary=f"sqlmap not launched on {create_reason}: {why}",
                    limitation=f"skipped: {why}; not a negative result",
                    guardrail=_as_dict(ceiling_guardrail(run.gate, write_case, _TOOL_CAPABILITY,
                                                         reason=why) if write_case else None))
            cap = min(cap, left)
        return _LaunchLimits(write_endpoint=True, create_reason=create_reason, cap=cap,
                             write_case=write_case)

    def _create_limits(self, exchange: HttpExchange) -> _LaunchLimits:
        """A read or create endpoint: light only when the request creates objects."""
        create = create_endpoint_reason(exchange)
        return _LaunchLimits(write_endpoint=False,
                             create_reason=f"create endpoint: {create}" if create else "",
                             cap=self.create_endpoint_max_requests, write_case="")

    def _request_step_command(self, exchange: HttpExchange, only: list[tuple[str, str]] | None,
                              limits: _LaunchLimits) -> tuple[list[str], str]:
        """The safety-checked sqlmap argv for the real target, and the -u URL."""
        create_reason = limits.create_reason
        # A path input is marked in the URL itself (sqlmap has no `-p` name for it).
        path_point = bool(only) and only[0][0] == "path"
        marked = (_marked_path_url(exchange.url.replace("*", "%2A"), only[0][1])
                  if only and path_point else None)
        target_url = marked if marked is not None else exchange.url
        cmd = [self.binary, "-u", target_url, "--batch",
               "--level", "1" if create_reason else str(self.level),
               "--risk", "1" if create_reason else str(self.risk),
               "--threads", "1", "--timeout", "10", "--retries", "1",
               "--flush-session", "--disable-coloring",
               # sqlmap's heuristic WAF/IPS probe sends one request with a random
               # parameter carrying a UNION/xp_cmdshell/script payload; the run's
               # gate hard-denies it as destructive (91 blocked sends in r7), so
               # the probe only spends budget and never learns anything.
               "--skip-waf"]
        if create_reason:
            cmd += ["--technique", LIGHT_TECHNIQUES]
        if path_point:
            cmd += ["--param-filter", "URI"]
        elif only:
            cmd += ["-p", ",".join(name for _, name in only)]
        # Deliberately no --smart: verified directly against a live
        # target (OWASP Juice Shop's login endpoint, a genuinely
        # injectable, well-known case) that --smart's cheap "is this
        # parameter dynamic" heuristic incorrectly judges a real JSON
        # boolean-blind injection point as not worth testing, and
        # skips it -- a false negative on exactly the kind of finding
        # this validator exists to confirm. --smart trades completeness
        # for fewer requests; for a single bounded, analyst-approved
        # confirmatory run (not a broad unattended crawl), a missed
        # real vulnerability is a worse failure than a few extra
        # seconds of testing.
        if exchange.request_body:
            cmd += ["--data", exchange.request_body]
        if exchange.method.upper() not in ("GET", "POST"):
            cmd += ["--method", exchange.method.upper()]
        from harness import traffic_marker
        marker = traffic_marker.for_tool(self.run_context)
        for k, v in marker.apply(dict(exchange.request_headers)).items():
            if k.lower() in ("host", "content-length"):
                continue  # sqlmap derives these itself from -u/--data
            cmd += ["-H", f"{k}: {v}"]
        # If the capture lacked a Content-Type but the body is JSON/form-
        # shaped, add it explicitly so the server actually parses the body
        # sqlmap is injecting into (same root cause as the probe fix above;
        # sqlmap's own JSON auto-detection is reliable but this makes the
        # invocation correct regardless of it).
        _inferred_ct = _inferred_content_type_for_body(
            exchange.request_body or "", _content_type_of(exchange)
        )
        if _inferred_ct is not None:
            cmd += ["-H", f"Content-Type: {_inferred_ct}"]
        cmd += response_code_args(exchange)
        if not path_point and "*" in " ".join([target_url, exchange.request_body or "",
                                               *exchange.request_headers.values()]):
            # sqlmap reads a literal "*" as its own injection mark, tests that place only and
            # ignores -p: tell it that the captured ones are plain text.
            cmd += ["--answers", "found in option=n"]
        self._check_command_safety(cmd)
        return cmd, target_url

    def _check_command_safety(self, cmd: list[str]) -> None:
        """Raise unless the argv is free of destructive flags and within the level/risk ceilings."""
        # Defense in depth, independent of the level/risk clamping in
        # __init__: assert none of sqlmap's destructive/exfiltration
        # flags are present in the final command, regardless of how
        # cmd got built. This exists so a future edit to the command
        # step that adds a flag without realizing its implications fails
        # loudly here rather than silently shipping a validator that
        # can dump a database or open a shell on the target. See
        # test_safety_gate.py's test_sqlmap_command_never_contains_
        # destructive_flags for the corresponding test.
        _DENIED_SQLMAP_FLAGS = (
            "--dump", "--dump-all", "--os-shell", "--os-pwn", "--os-cmd",
            "--sql-shell", "--file-write", "--file-dest", "--file-read",
            "--reg-read", "--reg-add", "--reg-del", "--privesc",
        )
        # NOTE: these are `if ... raise`, NOT `assert`. A safety invariant must
        # never be a Python assert -- `python -O` strips assert statements, which
        # would silently remove the only guard stopping a --dump/--os-shell from
        # reaching the target. RuntimeError always runs regardless of -O.
        for denied in _DENIED_SQLMAP_FLAGS:
            if denied in cmd:
                raise RuntimeError(
                    f"Refusing to run sqlmap: denied flag {denied!r} present in constructed "
                    f"command. This is a hard-coded safety invariant, not a config option.")
        if self.risk > 2:
            raise RuntimeError(f"Refusing to run sqlmap: risk={self.risk} exceeds the hard ceiling of 2.")
        if self.level > 2:
            raise RuntimeError(f"Refusing to run sqlmap: level={self.level} exceeds the hard ceiling of 2.")

    async def _request_step_run(self, finding: Finding, exchange: HttpExchange,
                                only: list[tuple[str, str]] | None, limits: _LaunchLimits,
                                cmd: list[str], target_url: str, light: dict):
        """Launch sqlmap (through the run's proxy inside a run): (process, proxy), or the result that ends it."""
        # Inside a run sqlmap never sees the real target. It is pointed at a
        # loopback proxy that replays each of its requests through the run --
        # budget, scope, gate, cancellation, TLS -- so its own traffic is counted,
        # and the run's budget running out stops it. `cmd` keeps the real target
        # as the record of what was tested; only the launched argv is proxied.
        run = self.run_context
        proxy = None
        launch_cmd = cmd
        cancel = run.cancel if run is not None else None
        if run is not None:
            from harness.tool_proxy import ToolProxy
            proxy = await ToolProxy(run, exchange.url, capability=_TOOL_CAPABILITY,
                                    case_ref=limits.write_case,
                                    **({"max_forwarded": limits.cap, "cap_stops": True}
                                       if limits.create_reason else {})).start()
            light["proxy"] = proxy
            launch_cmd = list(cmd)
            launch_cmd[launch_cmd.index("-u") + 1] = proxy.url_for(target_url)
            cancel = lambda: run.cancel.cancelled or proxy.stop_requested  # noqa: E731
        container = self._container_launch(launch_cmd)
        light["launched"] = bool(limits.create_reason)
        try:
            return await self._launch(launch_cmd, container, exchange, cancel), proxy
        except FileNotFoundError:
            # sqlmap is an optional, heavier dependency -- don't let its
            # absence silently mean "SQL injection can never be
            # actively confirmed on this machine." Found live, this
            # session: sqlmap wasn't installed at all, so every SQLi
            # confirmation attempt (including one against a request
            # that already carried a real, working injection payload)
            # failed with this exact error, and every sqli finding
            # stayed confirmed=False all session with no visible sign
            # why. Fall back to a lightweight, dependency-free boolean-
            # differential probe over every query/body parameter
            # (not just auth fields -- see _boolean_probe_fallback's
            # own docstring) rather than doing nothing.
            fallback = await self._boolean_probe_fallback(finding, exchange, only_params=only)
            if fallback is not None:
                return fallback
            return ValidationResult(self.name, "error", finding.vulnerability_class,
                                    summary="sqlmap executable not found; install sqlmap for full active SQLi "
                                            "validation (a lightweight boolean-probe fallback also ran and did "
                                            "not apply to this exchange -- no query or body parameters to mutate)",
                                    command=cmd)
        except subprocess.TimeoutExpired as exc:
            partial = (_decode_output(exc.stdout) + "\n" + _decode_output(exc.stderr))[-4000:]
            return ValidationResult(self.name, "error", finding.vulnerability_class,
                                    summary=f"sqlmap timed out after {self.timeout_seconds}s",
                                    evidence=partial, raw_output=partial, command=cmd)
        except Exception as exc:  # boundary: error outcome recorded
            return self._launch_failure(finding, exc, proxy, cmd, limits.write_case)
        finally:
            if proxy is not None:
                await proxy.close()

    def _container_launch(self, launch_cmd: list[str]) -> _ContainerLaunch | None:
        """The pinned-container form of the launched argv, or None to run on the host."""
        from harness import tool_runner
        if not (self.container_image and tool_runner.available()[0]):
            return None
        # Container mode: wrap the (already safety-checked) sqlmap args in a
        # `docker run --rm` and rewrite the -u target to host.docker.internal.
        # The safety-flag assertions ran on the raw sqlmap `cmd`, so the
        # denied-flag invariant holds regardless of how the process is spawned.
        args = list(launch_cmd[1:])  # drop self.binary; the image entrypoint IS sqlmap
        for i in range(1, len(args)):
            if args[i - 1] == "-u":
                args[i] = tool_runner.localhost_url(args[i])
        # A containerised sqlmap makes its OWN outbound
        # requests, so this run's egress is constrained by a per-run
        # EgressPolicy (the container should only reach the in-container
        # host alias the target was rewritten to), it FAILS CLOSED if
        # that control is unavailable, and it goes through
        # tool_runner.run's force-clean wrapper -- a Python-side timeout
        # does not bound container activity -- rather than a bare
        # docker_cmd + subprocess.run.
        egress = tool_runner.EgressPolicy(allowed_hosts=(tool_runner._HOST_ALIAS,))
        return _ContainerLaunch(args=args, egress=egress,
                                run_cmd=tool_runner.docker_cmd(self.container_image, args, egress=egress))

    async def _launch(self, launch_cmd: list[str], container: _ContainerLaunch | None,
                      exchange: HttpExchange, cancel) -> subprocess.CompletedProcess:
        """Run sqlmap in the pinned container when one is prepared, else as an owned host process."""
        from harness import tool_runner
        if container is not None:
            receipt: dict = {}
            # Cancellable -- a cancelled run or task stops the CLI tree
            # and removes the exact container before this returns.
            rc, out, err = await tool_runner.call_cancellable(
                tool_runner.run, self.container_image, container.args,
                timeout=self.timeout_seconds, egress=container.egress, enforce_egress=True,
                receipt=receipt, cancel=cancel,
                category="sql_injection", phase="exploitation", target_url=exchange.url,
            )
            return subprocess.CompletedProcess(receipt.get("argv", container.run_cmd), rc, out, err)
        # An owned process tree with bounded output, stopped as a
        # whole on cancel/timeout. stdin is DEVNULL there: sqlmap can block
        # on a stdin read even with --batch (verified: it hung silently
        # until the timeout, indistinguishable from a slow scan).
        return await tool_runner.call_cancellable(
            tool_runner.run_process, launch_cmd,
            timeout=self.timeout_seconds, env=os.environ.copy(), cancel=cancel,
            category="sql_injection", phase="exploitation", target_url=exchange.url,
        )

    def _launch_failure(self, finding: Finding, exc: Exception, proxy,
                        cmd: list[str], write_case: str = "") -> ValidationResult:
        """The result of a launch that raised: a stop the run asked for, or an execution error."""
        from harness import tool_runner
        if isinstance(exc, tool_runner.ToolCleanupFailed):
            raise exc   # never report a clean result while sqlmap may still run
        if isinstance(exc, tool_runner.ToolRunCancelled):
            why = ("the run's request budget is exhausted "
                   f"({proxy.forwarded} sqlmap request(s) were sent through the run)"
                   if proxy is not None and proxy.stop_reason == "budget_exhausted"
                   else _PROXY_STOP_WHY.get(proxy.stop_reason if proxy is not None else "",
                                            "the run was cancelled"))
            return ValidationResult(self.name, "skipped", finding.vulnerability_class,
                                    summary=f"sqlmap stopped: {why}", command=cmd,
                                    transient_stop=_transient(proxy),
                                    guardrail=_stop_guardrail(proxy, write_case))
        return ValidationResult(self.name, "error", finding.vulnerability_class,
                                summary=f"sqlmap execution failed: {exc}", command=cmd)

    async def _request_step_verdict(self, finding: Finding, exchange: HttpExchange,
                                    only: list[tuple[str, str]] | None, limits: _LaunchLimits,
                                    cmd: list[str], proc: subprocess.CompletedProcess,
                                    proxy) -> ValidationResult:
        """Read sqlmap's output: confirmed, not a negative (stopped, unreachable, untested), or not confirmed."""
        output = ((proc.stdout or "") + "\n" + (proc.stderr or ""))[-12000:]
        lower = output.lower()
        if proc.returncode == 0 and "is vulnerable" in lower:
            return await self._sqlmap_confirmation(finding, exchange, output, cmd)
        verdict_evidence, verdict = _verdict_evidence(output)
        if proxy is not None and proxy.stop_reason:
            # The run refused part of the scan: an incomplete scan is not a negative.
            why = _PROXY_STOP_WHY.get(proxy.stop_reason, "the run was cancelled")
            return ValidationResult(
                self.name, "skipped", finding.vulnerability_class,
                summary=f"sqlmap incomplete: {why} after {proxy.forwarded} request(s) "
                        "were sent through the run -- not a negative result",
                evidence=verdict_evidence, raw_output=output, command=cmd, limitation=verdict,
                transient_stop=_transient(proxy))
        unreachable = _connection_failure(output, proxy)
        if unreachable:
            # sqlmap never got an answer to test: "we don't know", not a negative.
            return ValidationResult(
                self.name, "error", finding.vulnerability_class,
                summary=f"sqlmap could not reach the target ({unreachable}) -- not a negative result",
                evidence=verdict_evidence, raw_output=output, command=cmd,
                limitation=f"transport failure: {unreachable}; not a negative result")
        # Secondary confirmation for auth/login endpoints (HANDOVER_6 §3/§6.3):
        # sqlmap's own analysis is fragile on a valid-cred (2xx) login capture
        # even with --ignore-code, because it must infer the 2xx<->401 flip
        # through its heuristics. The dependency-free boolean-differential probe
        # reads that flip DIRECTLY (tautology -> 200, contradiction -> 401), so
        # run it as a fallback and prefer a real CONFIRMED over sqlmap's miss.
        # Bounded to auth-shaped requests so a normal not_confirmed doesn't pay
        # for extra probes. The mutating method (if any) was already authorised
        # by the safety gate before sqlmap ran.
        if not limits.write_endpoint and _looks_like_auth_request(exchange):
            secondary = await self._boolean_probe_fallback(finding, exchange, only_params=only)
            if secondary is not None and secondary.confirmed:
                secondary.summary = ("sqlmap did not confirm, but a boolean-differential probe did "
                                     "(auth endpoint): " + secondary.summary)
                secondary.raw_output = (secondary.raw_output or "") + "\n\n--- sqlmap output ---\n" + output
                return secondary
            if secondary is not None and secondary.status == "inconclusive":
                return secondary    # a difference was seen: sqlmap's miss does not undo it
        return self._unconfirmed_verdict(finding, exchange, only, cmd, proc, proxy, output,
                                         verdict_evidence, verdict)

    def _unconfirmed_verdict(self, finding: Finding, exchange: HttpExchange,
                             only: list[tuple[str, str]] | None, cmd: list[str],
                             proc: subprocess.CompletedProcess, proxy, output: str,
                             verdict_evidence: str, verdict: str) -> ValidationResult:
        """sqlmap found nothing: untested, inconclusive (no verdict reached) or not confirmed."""
        if only and "not present within" in output.lower():
            # A `-p` sqlmap could not find tested nothing: never a negative.
            from .injection_targets import NAMED_PARAMETER_UNTESTED
            return ValidationResult(
                self.name, "inconclusive", finding.vulnerability_class,
                summary=f"sqlmap did not find parameter {only[0][1]!r} to test "
                        "-- not a negative result",
                evidence=verdict_evidence, raw_output=output, command=cmd,
                control_outcome=NAMED_PARAMETER_UNTESTED, limitation=verdict)
        if untested := _nothing_tested(exchange, proxy, output):
            return ValidationResult(
                self.name, "inconclusive", finding.vulnerability_class, confidence=0.0,
                summary=f"SQL injection not tested: {untested} -- not a negative result",
                evidence=verdict_evidence, raw_output=output, command=cmd,
                control_outcome=CONTROL_NOT_RUN, limitation=verdict)
        blips = _blip_note(output)
        if proc.returncode != 0 and not _PARAMETER_VERDICT_RE.search(output):
            # Sqlmap exited nonzero WITHOUT reaching its own "not
            # injectable" verdict (a crash, a bad option, a tool error). Nothing
            # was compared, so this is "we don't know", never a negative. A
            # nonzero exit that carries the verdict is sqlmap's normal negative
            # (it exits 1 on "all tested parameters do not appear to be
            # injectable") and stays not_confirmed below.
            return ValidationResult(
                self.name, "inconclusive", finding.vulnerability_class,
                confidence=0.0,
                summary=f"sqlmap exited {proc.returncode} without its parameter verdict "
                        "-- not a negative result",
                evidence=verdict_evidence, raw_output=output, command=cmd,
                control_outcome=CONTROL_NOT_RUN,
                limitation="; ".join(x for x in (
                    f"sqlmap exit code {proc.returncode} and no tested-parameter verdict",
                    blips, verdict) if x),
            )
        # Not a held control: sqlmap's "not injectable" is the absence of its
        # oracle signal, so control_outcome stays unset and the confirmation
        # gate reports the finding UNVERIFIED, not refuted.
        return ValidationResult(
            self.name, "not_confirmed", finding.vulnerability_class,
            confidence=0.2 if proc.returncode == 0 else 0.0,
            summary="sqlmap did not establish SQL injection for the captured request"
                    + (f" ({verdict_lines(output)[-1]})" if verdict else ""),
            evidence=verdict_evidence, raw_output=output, command=cmd,
            limitation="; ".join(x for x in (blips, verdict) if x),
        )

    async def _sqlmap_confirmation(self, finding: Finding, exchange: HttpExchange,
                                   output: str, cmd: list[str]) -> ValidationResult:
        """The confirmation for a sqlmap that reported the target injectable (Ticket 2B).

        sqlmap stays the authority for the verdict. Its injection points lead the
        evidence, and each point the harness can mutate (up to _MAX_REPRODUCED_POINTS)
        is reproduced by the harness itself on that parameter alone, through the run's
        transport and with the harness's own payloads (never sqlmap's): a boolean point
        by the true/false differential, an error-based point by a breaking value
        against a balanced control, a UNION point by a fresh marker returned as a
        column value. The first one that reproduces gives the result its
        baseline/attack/control artifacts; otherwise the result is marked
        tool-reported and names no exchanges, so its proof stays a candidate.
        In active mode the eligible points after the first reproduced one are
        reproduced too, for the measured impact only (points reproduced of points
        whose attack was sent); a refusal or failed send ends that count.
        A write endpoint (PUT/PATCH/DELETE) is never replayed: every send may change
        state, and its scan already stopped at the write cap."""
        points = parse_injection_points(output)
        result = ValidationResult(
            self.name, "confirmed", finding.vulnerability_class,
            confidence=0.98,
            summary="sqlmap independently reported the target as injectable",
            evidence=_points_evidence(points, output), raw_output=output, command=cmd,
            injection_points=tuple(points),
        )
        write = exchange.method.upper() in WRITE_METHODS
        eligible = [] if write else [p for p in points if p["place"] in _DIFFERENTIAL_LOCATIONS
                                     and _point_technique(p)]
        count = ImpactCount(_IMPACT_POINTS)
        counting = counting_enabled(self.run_context)
        first = None
        for point in eligible[:_MAX_REPRODUCED_POINTS]:
            if first is None:
                repro, how = await self._reproduce_point(finding, exchange, point, count)
                if repro is not None and repro.confirmed:
                    first = (point, repro, how)
                continue
            if count.stopped or not counting:
                break
            try:
                await self._reproduce_point(finding, exchange, point, count)
            except Exception as exc:  # boundary: a counting send never changes the verdict
                count.stop(f"a send failed ({type(exc).__name__})")
        if first is not None:
            point, repro, how = first
            result.impact_facts = repro.impact_facts   # q42: the reproduced technique's impact
            result.summary = (f"sqlmap reported injection at {_point_label(point)} ({point['type']}); "
                              f"the harness reproduced {how} on the same parameter")
            result.evidence = _points_evidence(points, output, repro.evidence)
            if counting:
                count.stamp(result)
            return result.with_artifacts(
                baseline=repro.baseline_artifact_id, attack=repro.attack_artifact_id,
                controls=repro.control_artifact_ids)
        result.summary = "tool-reported, not reproduced by the harness: " + result.summary
        result.evidence_source = TOOL_REPORTED
        result.limitation = ("tool-reported: the harness did not reproduce the reported technique"
                             + (" (write endpoints are not replayed)" if write else ""))
        return result

    async def _reproduce_point(self, finding: Finding, exchange: HttpExchange, point: dict,
                               count: ImpactCount) -> tuple[ValidationResult | None, str]:
        """The harness's own reproduction of one reported point, and how it reproduces;
        `count` gains the point's trial (a hit when it reproduced)."""
        technique = _point_technique(point)
        if technique == "boolean":
            repro = await self._boolean_probe_fallback(
                finding, exchange, only_params=[(point["place"], point["parameter"])], count=count)
            return repro, "a true/false differential"
        repro = await self._technique_probe(finding, exchange, point, technique, count=count)
        return repro, ("a DB error for a breaking value that a balanced control did not produce"
                       if technique == "error" else "a fresh UNION marker returned as a column value")
