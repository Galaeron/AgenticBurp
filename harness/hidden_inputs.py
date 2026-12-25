"""Inputs a page accepts but never shows (engagement.hidden_inputs, off by default).

Checks test the inputs a capture, a form or an API description shows. This step runs after
discovery and looks for three it does not: parameters of GET endpoints (hidden_params), the
JSON body of a write route found without one (learned_bodies) and other sites at the same
address (virtual_hosts). Each part's module says when something counts.

What is found is an input, not a finding. A parameter or a body becomes a captured request
of its endpoint (capture_source "hidden_inputs", the proof in SurfaceEndpoint.discovered),
so the worklist, the review and the coverage drive test it like any other. A virtual host
is only reported: an engagement covers one origin, and the operator starts the next.

Every request goes through the run's transport: scope, gate, pace, budget, cancellation.
Parameters and bodies are asked as one principal that reaches the endpoint, an anonymous
one first; virtual hosts without credentials. The three parts share max_requests.

Bodies are writes. They need validators.allow_mutating_replay and spend the
`hidden_bodies` ceiling, per route. Never sent: DELETE, and a route the shared classifier
(destructive_urls) reads as an act. An accepted POST may have created something: it is
named in the change log and left in place. A PUT or PATCH is tried only on an object that
can be read and wholly written back, and is written back.
"""
from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from harness import destructive_urls, hidden_names, hidden_params, learned_bodies, read_bodies, run_changes
from harness import virtual_hosts
from harness.answer_difference import MAX_TEXT, Answer
from harness.engagement import _body_quality, template_from_exchange
from harness.hidden_params import Stop
from harness.models import HttpExchange
from harness.route_feed import probe_path
from harness.run_context import TypedRequest

__all__ = ["Handover", "apply", "discover", "SOURCE"]

log = logging.getLogger("harness.hidden_inputs")

SOURCE = "hidden_inputs"
SLOW_MS = 8_000             # an endpoint this slow is left alone
_CAPTURED_BODY = 4_000      # response text kept with a capture, as route_feed keeps it
_MAX_LISTED = 200
_JSON = {"Content-Type": "application/json"}


@dataclass
class Handover:
    """One input for the engagement: the endpoint, the request that shows it, the proof."""
    key: str                # "METHOD path" of the endpoint
    exchange: dict
    discovered: dict = field(default_factory=dict)
    lead: bool = False      # the shape later checks replay for this endpoint


def apply(state, rc, handovers) -> None:
    """Hand the found inputs to the engagement, as captures of their endpoints."""
    for item in handovers:
        exchange = HttpExchange(**item.exchange)
        endpoint = state.endpoints.get(item.key)
        if endpoint is None:
            continue
        state.record_template(exchange.url, exchange.method, exchange)
        if item.lead:
            endpoint.template = template_from_exchange(exchange)
        if item.discovered and item.discovered not in endpoint.discovered:
            endpoint.discovered.append(item.discovered)
        rc.captured.append(exchange.model_dump())


class _Step:
    """One run of the three parts over one engagement state."""

    def __init__(self, state, base_url: str, run_context, settings, *, deadline: float | None):
        self.state, self.run, self.settings, self.deadline = state, run_context, settings, deadline
        self.base = urlsplit(base_url)
        self.transport = run_context.target_transport()
        self.attempts = 0
        self.found: list[Handover] = []
        self.report: dict = {"parameters": [], "bodies": [], "vhosts": [], "ended": [], "requests": 0}
        from harness import config_model
        self.allow_actions = bool(config_model.section_of(
            run_context.config, "engagement").discovery_state_changing)

    @property
    def requests(self) -> int:
        return max(self.attempts, self.transport.sent_count)

    def ended(self, what: str, why: str) -> None:
        if len(self.report["ended"]) < _MAX_LISTED:
            self.report["ended"].append({"at": what, "why": why})

    # -- sending --------------------------------------------------------------------
    async def send(self, request: TypedRequest, *, capability: str, session_ref: str | None = None,
                   case_ref: str = "", cleanup: bool = False):
        """One request's answered outcome, or Stop. `cleanup`: it undoes a write or checks
        that it is undone, so no limit of this step keeps it back."""
        if not cleanup and self.requests >= self.settings.max_requests:
            raise Stop("engagement.hidden_inputs.max_requests reached", run_over=True)
        if not cleanup and self.deadline is not None and time.monotonic() >= self.deadline:
            raise Stop("time limit of the investigation reached", run_over=True)
        if cleanup and getattr(self.run.budget, "remaining", None) == 0 and hasattr(self.run.budget, "allow_over"):
            self.run.budget.allow_over()
        self.attempts += 1
        out = await self.transport.execute(request, capability=capability, session_ref=session_ref,
                                           case_ref=case_ref, max_redirects=0,
                                           allow_cancelled_cleanup=cleanup)
        if not out.ok or out.status is None:
            raise Stop(f"a request was not answered ({out.outcome})",
                       run_over=out.outcome in ("cancelled", "budget_exhausted", "host_paused"))
        if cleanup:
            return out
        if out.status == 429:
            raise Stop("the target asks for fewer requests (429)", run_over=True)
        if out.elapsed_ms is not None and out.elapsed_ms > SLOW_MS:
            raise Stop("the endpoint became slow")
        return out

    # -- who asks -------------------------------------------------------------------
    def caller(self, endpoint, *, write: bool = False) -> str | None:
        """The session of a principal the endpoint answers, one without credentials first."""
        cells = list((endpoint.access_by_principal or {}).values())
        wanted = [c for c in cells if c.get("reachable")] or [
            c for c in cells if c.get("status") not in (None, 401, 403, 404, 405)]
        sessions = [s for s in (self.run.sessions.get(c.get("session_ref")) for c in wanted) if s is not None]
        if not sessions and write:
            sessions = [s for s in self.run.sessions.identities() if s.headers]
        sessions.sort(key=lambda s: bool(s.headers) is not write)
        return sessions[0].session_id if sessions else None

    def url_of(self, endpoint) -> str:
        """An address the endpoint answered at, else its path with the ids of its template."""
        origin = f"{self.base.scheme}://{self.base.netloc}"
        for variant in endpoint.capture_variants:
            url, status = str(variant.get("url") or ""), variant.get("response_status")
            if url.startswith(origin + "/") and isinstance(status, int) and 200 <= status < 400:
                return url.partition("#")[0]
        path, template = endpoint.path, endpoint.template or {}
        ids = [str(i) for i in template.get("path_ids") or []]
        for slot in range(path.count("{id}")):
            path = path.replace("{id}", ids[slot] if slot < len(ids) else "1", 1)
        query = str(template.get("query") or "")
        return origin + path + (f"?{query}" if query and endpoint.method == "GET" else "")

    def exchange(self, method: str, out, session_ref: str | None, note: str, *, body: str = "") -> dict:
        session = self.run.sessions.get(session_ref)
        return HttpExchange(
            url=out.final_url, method=method,
            request_headers={**(session.headers if session else {}), **(_JSON if body else {})},
            request_body=body, response_status=out.status,
            response_headers={k: v for k, v in out.headers.items() if k.lower() != "set-cookie"},
            response_body=out.body[:_CAPTURED_BODY], analyst_note=note, capture_source=SOURCE).model_dump()

    def ranked(self, methods: tuple[str, ...]) -> list:
        """The endpoints of `methods` with a fillable path, the most promising first."""
        chosen = [e for e in self.state.endpoints.values()
                  if e.method in methods and "{" not in e.path.replace("{id}", "")]
        return sorted(chosen, key=lambda e: (-e.fused_score()[0], e.key))

    # -- A: parameters ----------------------------------------------------------------
    async def parameters(self) -> None:
        known = hidden_names.known_names(self.state)
        for endpoint in self.ranked(("GET",)):
            url = self.url_of(endpoint)
            answered = [c.get("status") for c in (endpoint.access_by_principal or {}).values()]
            if (endpoint.is_parameterless_static() or probe_path(url)
                    or destructive_urls.withheld(url, allow_actions=self.allow_actions)
                    or (answered and not any(isinstance(s, int) and (s < 400 or s in (400, 422))
                                             for s in answered))):
                continue
            shown = {label.partition(":")[2].lower() for label in endpoint.captured_parameters()}
            names = [n for n in dict.fromkeys([*known.near(endpoint.path), *hidden_names.WORDS])
                     if n.lower() not in shown and not hidden_names.held(n, allow_actions=self.allow_actions)]
            if await self.search(endpoint, url, names, shown):
                return

    async def search(self, endpoint, url: str, names: list[str], shown: set[str]) -> bool:
        """Search one endpoint; whether the run's part is over."""
        session_ref = self.caller(endpoint)

        async def ask(address: str, sent: tuple[str, ...], values: tuple[str, ...]) -> Answer:
            out = await self.send(TypedRequest("GET", address), capability="hidden_params",
                                  session_ref=session_ref)
            return Answer(out.status, out.body[:MAX_TEXT + 1], out.headers, sent, values, outcome=out)
        job, why, over = await hidden_params.search(
            url, names, ask=ask, limit=self.settings.max_requests_per_endpoint, known=shown)
        if why:
            self.ended(endpoint.key, why)
        for found in job.found:
            proof = {"kind": "parameter", **found.proof()}
            self.report["parameters"].append({"endpoint": endpoint.key, **proof})
            self.found.append(Handover(
                endpoint.key, self.exchange("GET", found.answer.outcome, session_ref,
                                            f"discovered parameter {found.name} ({SOURCE})"),
                proof, lead=found is job.found[0]))
        if len(job.found) > 1 and not over:
            try:        # one request with all of them, for the checks that replay one shape
                out = await self.send(TypedRequest("GET", hidden_params.with_parameters(
                    url, [(f.name, hidden_names.random_value()) for f in job.found])),
                    capability="hidden_params", session_ref=session_ref)
            except Stop as stop:
                return stop.run_over
            if out.status < 400:
                self.found.append(Handover(endpoint.key, self.exchange(
                    "GET", out, session_ref, f"discovered parameters together ({SOURCE})"), lead=True))
        return over

    # -- B: bodies --------------------------------------------------------------------
    async def bodies(self) -> None:
        for endpoint in self.ranked(("POST", "PUT", "PATCH")):
            templates = [endpoint.template] + [v.get("template") for v in endpoint.capture_variants]
            guess_worked = any(isinstance(v.get("response_status"), int) and 200 <= v["response_status"] < 300
                               for v in endpoint.capture_variants)
            if guess_worked or any(_body_quality(t) > 1 for t in templates):
                continue        # a body is known
            url = self.url_of(endpoint)
            act = destructive_urls.withheld(url, endpoint.method) or destructive_urls.withheld(
                url, allow_actions=self.allow_actions, guessed=True)
            if act or probe_path(url):
                self.ended(endpoint.key, f"reads as an act ({act.word}): never sent" if act else "not a route")
                continue
            try:
                await self.learn(endpoint, url)
            except Stop as stop:
                self.ended(endpoint.key, stop.reason)
                if stop.run_over:
                    return

    async def learn(self, endpoint, url: str) -> None:
        method, session_ref = endpoint.method, self.caller(endpoint, write=True)
        case_ref = f"hidden_bodies:{endpoint.key}"
        before = None
        if method != "POST":
            before, why = await self.snapshot(url, session_ref)
            if before is None:
                self.ended(endpoint.key, why)
                return

        artifacts: list[str] = []

        async def send(body: dict):
            out = await self.send(TypedRequest(method, url, headers=dict(_JSON), body=json.dumps(body)),
                                  capability="hidden_bodies", session_ref=session_ref, case_ref=case_ref)
            artifacts.append(out.artifact_id)
            return out
        ceiling = self.run.gate.mutating_headroom(case_ref, "hidden_bodies")[0] - (before is not None)
        entry: dict = {"endpoint": endpoint.key}
        try:
            learned = await learned_bodies.learn(send, max_sends=ceiling)
        finally:
            if before is not None and ceiling > 0:      # whatever was answered: a write may have worked
                entry["restored"] = await self.put_back(method, url, session_ref, case_ref, before)
                self.report["bodies"].append(entry)
        entry.update(ended=learned.ended, requests=learned.sends, status=learned.status,
                     fields=_field_paths(learned.body))
        if learned.refused:
            entry["never_filled"] = learned.refused[:10]
        if before is None:
            self.report["bodies"].append(entry)
            if learned.accepted:
                entry["left_in_place"] = True
                run_changes.note_object(self.run, artifacts[-1:], detail="sent to learn this route's body; "
                                        "what it created was left in place")
        if learned.complete:
            self.found.append(Handover(
                endpoint.key, self.exchange(method, learned.answer, session_ref,
                                            f"request body learned from the server's error messages ({SOURCE})",
                                            body=json.dumps(learned.body)),
                {"kind": "body", "fields": entry["fields"], "status": learned.status}, lead=True))

    async def read(self, url: str, session_ref: str | None, *, cleanup: bool = False):
        out = await self.send(TypedRequest("GET", url), capability="hidden_bodies", session_ref=session_ref,
                              cleanup=cleanup)
        try:
            return read_bodies.read_object(json.loads(out.body)) if 200 <= out.status < 300 else None
        except (ValueError, RecursionError):
            return None

    async def snapshot(self, url: str, session_ref: str | None) -> tuple[dict | None, str]:
        """The object as it is, when every field of it could be written back."""
        found = await self.read(url, session_ref)
        if found is None:
            return None, "the object cannot be read, so a write could not be undone"
        fields, why = read_bodies.body_from_read(found)
        if fields is None:
            return None, why
        lost = [k for k, v in found.items() if k not in fields and not _server_kept(k)]
        return (None, "the object has fields that cannot be written back") if lost else (found, "")

    async def put_back(self, method: str, url: str, session_ref: str | None, case_ref: str,
                       before: dict) -> bool:
        """Undo what the PUTs/PATCHes changed and check it; a failure is an error in the change log."""
        ok, detail = False, "the object could not be read after the write"
        try:
            now = await self.read(url, session_ref, cleanup=True)
            if now is not None and _same(before, now):
                ok, detail = True, "the write changed nothing"
            else:
                await self.send(TypedRequest(method, url, headers=dict(_JSON), restore_ref=case_ref,
                                             body=json.dumps(read_bodies.settable_fields(before))),
                                capability="hidden_bodies", session_ref=session_ref, case_ref=case_ref,
                                cleanup=True)
                now = await self.read(url, session_ref, cleanup=True)
                ok = now is not None and _same(before, now)
                detail = "written back as it was read before" if ok else "the object differs from before the write"
        except Stop as stop:
            detail = f"not written back: {stop.reason}"
        log_ = self.run.change_log
        writes = [e["artifact_id"] for e in (log_.entries() if log_ is not None else [])
                  if e["case_ref"] == case_ref and e["restore_status"] != run_changes.RESTORE_SEND]
        run_changes.mark_restore(self.run, writes, ok=ok, detail=detail)
        if not ok:
            log.error("hidden_inputs: %s %s was not put back: %s", method, run_changes.redacted_path(url), detail)
        return ok

    # -- C: virtual hosts ---------------------------------------------------------------
    async def vhosts(self) -> None:
        named = dict(self.run.observations.named_hosts())
        for endpoint in list(self.state.endpoints.values()):
            for variant in endpoint.capture_variants[:10]:
                for host in virtual_hosts.linked_hosts(str(variant.get("response_body") or "")):
                    named.setdefault(host, "link")
        entries = getattr(self.run.scope, "hosts", None) or self.run.scope.allowed_hosts
        url = f"{self.base.scheme}://{self.base.netloc}/"

        async def ask(host: str, random: bool) -> Answer:
            out = await self.send(TypedRequest("GET", url, host_name=host, random_name=random),
                                  capability="hidden_vhosts")
            return Answer(out.status, out.body[:MAX_TEXT + 1], out.headers, (host, host.partition(".")[0]),
                          outcome=out)
        for name, source in virtual_hosts.candidate_names(url, entries, named, self.run.scope.in_scope).items():
            try:
                site = await virtual_hosts.examine(name, ask)
            except Stop as stop:
                self.ended(name, stop.reason)
                if stop.run_over:
                    return
                continue
            if site is not None:
                self.report["vhosts"].append({**site, "named_by": source})


def _field_paths(body: dict, prefix: str = "") -> list[str]:
    return [p for k, v in body.items()
            for p in ([f"{prefix}{k}"] if not (isinstance(v, dict) and v) else _field_paths(v, f"{prefix}{k}."))]


def _server_kept(key: str) -> bool:
    """An identifier or a time the server writes itself."""
    return bool(read_bodies._ID_FIELD.search(key) or read_bodies._CAMEL_ID_FIELD.search(key)
                or read_bodies._VOLATILE_KEY.match(read_bodies._norm(key))
                or read_bodies._TIMESTAMP_KEY.search(key))


def _same(before: dict, now: dict) -> bool:
    def kept(obj: dict) -> dict:
        return {k: v for k, v in obj.items() if not read_bodies._VOLATILE_KEY.match(read_bodies._norm(k))}
    return kept(before) == kept(now)


async def discover(state, base_url: str, run_context, settings, *,
                   deadline: float | None = None) -> tuple[list[Handover], dict]:
    """(the inputs found, the report). `settings` is the typed engagement.hidden_inputs."""
    if run_context is None or not run_context.gate.config.active_enabled:
        return [], {"skipped": "needs an owning run and validators.active_enabled"}
    step = _Step(state, base_url, run_context, settings, deadline=deadline)
    if settings.vhosts:
        await step.vhosts()
    if settings.bodies:
        if run_context.gate.config.allow_mutating_replay:
            await step.bodies()
        else:
            step.ended("bodies", "needs validators.allow_mutating_replay")
    await step.parameters()
    step.report["requests"] = step.requests
    log.info("hidden_inputs: %d parameter(s), %d body(ies), %d virtual host(s) in %d request(s)",
             len(step.report["parameters"]), len(step.report["bodies"]), len(step.report["vhosts"]),
             step.requests)
    return step.found, step.report
