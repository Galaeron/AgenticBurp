"""
Verb-tampering / HTTP method access-control bypass (V15, WSTG-CONF-06).

Safe subset: read-only method alternates (HEAD, OPTIONS, GET) + method-override
headers (X-HTTP-Method-Override, X-Method-Override, X-HTTP-Method). Confirms a
denial→2xx transition: an endpoint that denies the intended method (401/403) but
serves a substantive 2xx for a different method or override has a method-scoped
authorization hole.

By default does NOT send blind PUT/DELETE. The mutating-method case (the common
high-value shape: GET-protected but PUT/PATCH/DELETE-open) is gated behind an
explicit opt-in `validators.verb_tamper.try_mutating_methods` (off by default),
and even then every mutating send goes through the safety gate + allow_mutating_replay
(triple-gated) per LEG_DECISIONS.md #1. Active; scope-gated.

An override is a POST. A server that ignores the override header executes it as
a POST, and on a collection that creates an object: an answer with a 201, a
Location header, or a JSON body naming an id the URL does not carry. That is a
negative for the bypass, never an observation. The object is named in the result
and in the run's change log; with a known DELETE route (the engagement's route
inventory or `validators.write_integrity.restore_routes`) a 201/Location create
is deleted and verified gone, otherwise it is named as left in place and the
remaining override POSTs are withheld (each would create another). An id named
only by the body is never deleted on that alone: it could be an existing object
the override honoured. Before any override POST, a path where this run already
saw a POST create, with no DELETE route known, gets none at all (the result says
why and is not a negative).

Where the caller may read the page (a captured GET or HEAD that got a 2xx), the first
other identity of the run that is refused it takes the caller's place; at most three are
asked. A caller who is refused costs no request more, and a write is never sent again as
somebody else to find out who may send it.
"""
from __future__ import annotations
from harness import scope_lock

import logging
from dataclasses import dataclass, field
from types import SimpleNamespace
from urllib.parse import urljoin, urlsplit, urlunsplit

from harness import global_throttle, guardrails, security
from harness.intermediary_block import throttled
from harness.models import Finding, HttpExchange
from harness.private_sends import Keeper
from harness.safety_gate import GatedAsyncClient, SafetyGateBlocked
from .base import Validator, ValidationResult, artifact_id_of
from . import effects as fx
from .injection_targets import replay_headers
from .send_failures import case_of, write_shortfall

log = logging.getLogger(__name__)

_OVERRIDE_HEADERS = ("X-HTTP-Method-Override", "X-Method-Override", "X-HTTP-Method")
_SAFE_METHODS = ("HEAD", "OPTIONS", "GET")
_MAX_OTHERS = 3         # identities asked for the page the caller may read
# Only reached under the explicit try_mutating_methods opt-in + allow_mutating_replay.
_MUTATING_METHODS = ("PUT", "PATCH", "DELETE")


def _path_segments(url: str) -> set[str]:
    return {s for s in urlsplit(url).path.split("/") if s}


def _created(url: str, status, headers, body: str) -> dict | None:
    """What a 2xx answer to an override POST shows the server CREATED, or None.

    `strong` (201, or a Location header) is a create beyond doubt; an id named
    only by the JSON body (and not already in the URL) is read as a create too,
    but could be an existing object an honoured override returned."""
    if status is None or not 200 <= status < 300:
        return None
    from .write_integrity_validator import _created_id, _item_url
    lower = {str(k).lower(): v for k, v in (headers or {}).items()}
    location = str(lower.get("location") or "").strip()
    in_path = _path_segments(url)
    body_id = _created_id(SimpleNamespace(body=body, headers={}))
    if body_id in in_path:
        body_id = ""
    item, oid = "", body_id
    if location:
        target = urljoin(url, location)
        parts = urlsplit(target)
        if parts.netloc.lower() == urlsplit(url).netloc.lower():
            item = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
            last = [s for s in parts.path.split("/") if s]
            oid = oid or (last[-1] if last and last[-1] not in in_path else "")
    if not item and body_id:
        item = _item_url(url, body_id)
    if status == 201 or location:
        why = f"HTTP {status}" + (f", Location: {Keeper().url(location)[:200]}" if location else "")
        return {"strong": True, "item": item, "id": oid, "why": why}
    if body_id:
        return {"strong": False, "item": item, "id": body_id,
                "why": f"HTTP {status}, the body names id {body_id!r} (no 201 or Location)"}
    return None


@dataclass
class _VerbRun:
    """One validation's denied request, and what its alternates and overrides have seen so far."""
    finding: Finding
    url: str
    orig_method: str
    headers: dict[str, str]
    orig_status: int
    # Sends that got no response: an alternate or override that was
    # never answered is not part of a negative. A refusal that ends the run
    # (budget, cancellation) stops the remaining sends.
    refused: list[str] = field(default_factory=list)
    held: list = field(default_factory=list)   # the guardrail of each gate refusal, the first one reported
    errors: list[str] = field(default_factory=list)
    # Override POSTs deliberately not sent (each would create an object that
    # cannot be undone), and answers that cannot tell a create from a read:
    # neither is part of a negative.
    withheld: list[str] = field(default_factory=list)
    creates: list[dict] = field(default_factory=list)
    planned: int = 0
    stopped: bool = False
    asked_as: str = ""      # words for the evidence, where another identity took the caller's place
    unpaid: bool = False    # the finding's write ceiling does not pay for the writes: none is sent


class VerbTamperValidator(Validator):
    name = "verb_tamper"
    finding_classes = {"misconfig", "misconfiguration", "verb tamper", "verb_tamper",
                       "method tampering", "http method", "http_method"}
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})

    def __init__(self, *, allowed_hosts: list[str] | None = None, timeout: float = 10.0,
                 try_mutating_methods: bool = False, run_context=None,
                 restore_routes=(), route_inventory=None):
        self.allowed_hosts = allowed_hosts or []
        self.timeout = timeout
        # Off by default: sending a blind PUT/DELETE to an endpoint we have not
        # confirmed is safe to mutate can destroy data. When on, still gated by
        # the safety gate (allow_mutating_replay).
        self.try_mutating_methods = bool(try_mutating_methods)
        self.run_context = run_context
        # Where an override POST's create can be undone: declared routes
        # ("DELETE /api/things/{id}") plus a callable route inventory (the drive's
        # engagement endpoints), as write_integrity finds its restore routes.
        self.restore_routes = tuple(restore_routes or ())
        self.route_inventory = route_inventory

    async def _request(self, method: str, url: str, headers: dict, *, cleanup: bool = False,
                       restore_ref: str = "", case_ref: str = ""):
        # Only through the run (Validator's no-run guard).
        from harness.run_context import TypedRequest
        from .transport import bind_session
        session_ref, request_headers = bind_session(self.run_context, headers)
        return await self.run_context.executor().execute(
            TypedRequest(method, url, headers=request_headers, restore_ref=restore_ref),
            capability=self.name, session_ref=session_ref, case_ref=case_ref,
            **({"allow_cancelled_cleanup": True} if cleanup else {}))

    def _response_parts(self, response):
        if not response.executed or response.outcome == "error":
            return None, ""
        return response.status, response.body or ""

    def _headers_of(self, response) -> dict:
        if response is None:
            return {}
        return dict(getattr(response, "headers", None) or {})

    # -- restore routes ---------------------------------------------------------

    def _delete_route_known(self, item_url: str) -> bool:
        from harness.engagement import normalize_path
        from .write_integrity_validator import route_set
        routes = list(self.restore_routes)
        if callable(self.route_inventory):
            try:
                routes += list(self.route_inventory() or ())
            except Exception:  # boundary: logged at debug
                log.debug("verb_tamper: route inventory failed", exc_info=True)
        template = normalize_path(item_url).rstrip("/").lower()
        return ("DELETE", template) in route_set(routes)

    def _observed_create(self, url: str) -> dict | None:
        """A change-log entry showing this run already saw a POST to this path
        create an object (201, or a created id), else None."""
        change_log = getattr(self.run_context, "change_log", None)
        if change_log is None:
            return None
        from harness.engagement import normalize_path
        from harness.run_changes import RESTORE_SEND
        key, host = normalize_path(url), urlsplit(url).netloc.lower()
        try:
            entries = change_log.entries()
        except Exception:  # boundary: change log unavailable: no write attribution
            return None
        for entry in entries:
            if (entry.get("method") == "POST" and entry.get("host") == host
                    and entry.get("restore_status") != RESTORE_SEND
                    and normalize_path(entry.get("path") or "") == key
                    and (entry.get("status") == 201
                         or str(entry.get("object_ref") or "").startswith("created:"))):
                return entry
        return None

    async def _undo(self, finding: Finding, made: dict, headers: dict) -> bool:
        """DELETE the created item and read it back. True when the read shows it gone."""
        from .write_integrity_validator import _absent
        item = made["item"]
        ref = f"{getattr(finding, 'finding_id', '') or self.name}:verb_tamper_restore"
        undo = check = None
        try:
            undo = await self._request("DELETE", item, headers, cleanup=True, restore_ref=ref,
                                       case_ref=case_of(finding))
            check = await self._request("GET", item, headers, cleanup=True)
        except Exception as e:  # boundary: undo error recorded on the made entry
            made["undo_error"] = f"{e.__class__.__name__}: {e}"[:200]
        made["undo_status"] = getattr(undo, "status", None)
        return _absent(check)

    async def _handle_create(self, finding: Finding, made: dict, header: str, resp,
                             headers: dict) -> dict:
        """Record (and, when it can be undone, undo) the object an override POST
        created. Sets made["restore"]: deleted_verified | restore_failed | left_in_place."""
        from harness import run_changes
        from harness.engagement import normalize_path
        made["header"], made["artifact"] = header, artifact_id_of(resp)
        made["object"] = made["item"] or f"an object created at {urlsplit(made['url']).path}"
        oref = f"created:{made['id']}" if made["id"] else (urlsplit(made["item"]).path if made["item"] else "")
        if not made["strong"]:
            made["restore"] = "left_in_place"
            made["left_why"] = ("only the answer's body names the id; deleting on that alone could "
                                "remove an object that already existed")
        elif not made["item"]:
            made["restore"] = "left_in_place"
            made["left_why"] = "the answer names no object to delete"
        elif not self._delete_route_known(made["item"]):
            made["restore"] = "left_in_place"
            made["left_why"] = (f"no DELETE route is known for {normalize_path(made['item'])} "
                                f"(route inventory or validators.write_integrity.restore_routes)")
        else:
            gone = await self._undo(finding, made, headers)
            made["restore"] = "deleted_verified" if gone else "restore_failed"
        if made["artifact"]:
            if made["restore"] == "left_in_place":
                run_changes.note_object(self.run_context, [made["artifact"]], object_ref=oref,
                                        detail=f"verb_tamper override POST create LEFT IN PLACE: "
                                               f"{made['object']} ({made['left_why']})")
            else:
                run_changes.note_object(self.run_context, [made["artifact"]], object_ref=oref)
                run_changes.mark_restore(
                    self.run_context, [made["artifact"]], ok=made["restore"] == "deleted_verified",
                    detail=(f"verb_tamper override POST create deleted and verified gone ({made['item']})"
                            if made["restore"] == "deleted_verified" else
                            f"verb_tamper override POST create NOT removed: {made['item']} "
                            f"(delete HTTP {made.get('undo_status')})"))
        if made["restore"] == "left_in_place":
            log.warning("verb_tamper: POST + %s was executed as a POST and created %s; "
                        "left in place (%s)", header, made["object"], made["left_why"])
        elif made["restore"] == "restore_failed":
            log.error("RESTORE FAILED: verb_tamper POST + %s created %s; the DELETE did not "
                      "verify it gone -- remove it manually", header, made["item"])
        return made

    @staticmethod
    def _creates_note(creates: list[dict]) -> str:
        if not creates:
            return ""
        parts = []
        for m in creates:
            state = {"deleted_verified": "deleted and verified gone",
                     "restore_failed": "RESTORE FAILED",
                     "left_in_place": f"LEFT IN PLACE ({m.get('left_why', '')})"}[m["restore"]]
            parts.append(f"POST + {m['header']} -> {m['why']}: created {m['object']}"
                         + (f" [artifact {m['artifact']}]" if m.get("artifact") else "")
                         + f", {state}")
        return " Override POST create(s): " + "; ".join(parts) + "."

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        # A denial-bypass test: with no captured denial there is nothing to tamper
        # past, so a "misconfig" finding on a 2xx read (r5: exposed admin
        # configuration data) is never routed here to be "tested" by a skip.
        if (exchange.response_status or 0) not in (401, 403, 405):
            return False
        return super().applies(finding, exchange)

    def _skip(self, why: str, guardrail=None) -> ValidationResult:
        return ValidationResult(self.name, "skipped", "misconfig", summary=why,
                                guardrail=guardrail.to_dict() if guardrail else None)

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        host = urlsplit(exchange.url).hostname or ""
        if self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            return self._skip(f"host {host!r} out of scope",
                              guardrails.make("scope", reason=f"host {host!r} out of scope"))
        orig_status = exchange.response_status or 0
        orig_method, headers, asked_as = (exchange.method or "GET").upper(), replay_headers(exchange), ""

        if 200 <= orig_status < 300:
            refused = await self._refused_instead(finding, exchange.url, orig_method, headers)
            if refused is None:
                return self._skip("original request already succeeded (2xx) — no denial to bypass")
            orig_status, headers, asked_as = refused

        if orig_status not in (401, 403, 405):
            return self._skip(f"original status {orig_status} is not a denial (401/403/405)")

        run = _VerbRun(finding, exchange.url, orig_method, headers, orig_status, asked_as=asked_as)
        observation = await self._verb_step_safe_methods(run)
        if observation is None:
            observation = await self._verb_step_overrides(run)
        if observation is None and self.try_mutating_methods and not run.unpaid:
            observation = await self._verb_step_mutating_methods(run)
        result = observation if observation is not None else self._verb_step_verdict(run)
        result.evidence += run.asked_as
        return result

    async def _refused_instead(self, finding: Finding, url: str, method: str, headers: dict) -> tuple[int, dict, str] | None:
        """The caller may read the page: (the refusal, the headers, words for the evidence) of the first other
        identity of the run that may not. None where there is none, or the request is no plain read."""
        from harness.crawler import _DESTRUCTIVE_NAVIGATION
        from .transport import bind_session
        if self.run_context is None or method not in ("GET", "HEAD") or _DESTRUCTIVE_NAVIGATION.search(urlsplit(url).path):
            return None
        own_ref, _ = bind_session(self.run_context, headers)
        plain = {k: v for k, v in headers.items() if not security.is_identity_credential_header(k)}
        others = [i for i in self.run_context.sessions.identities() if i.session_id != own_ref and i.headers]
        for ident in others[:_MAX_OTHERS]:
            asked = {**plain, **ident.headers}
            try:
                answer = await self._request(method, url, asked, case_ref=case_of(finding))
            except SafetyGateBlocked:
                return None
            if answer.ok and answer.status in (401, 403):
                return answer.status, asked, (f" Asked as identity {ident.name or ident.principal_id!r} of this run, which is "
                                              "refused the page; the captured caller may read it.")
        return None

    async def _verb_probe(self, run: _VerbRun, label: str, method: str, h: dict):
        """(status, text, answer) for one send; (None, "", None) when it was refused or unanswered."""
        run.planned += 1
        if run.stopped:
            run.refused.append(f"{label}: not sent after the run stopped")
            return None, "", None
        try:
            resp = await self._request(method, run.url, h, case_ref=case_of(run.finding))
        except SafetyGateBlocked as e:
            run.refused.append(f"{label}: refused ({e.decision.reason})")
            run.held.extend(filter(None, [guardrails.from_authorization(e.decision)]))
            return None, "", None
        except Exception as e:  # boundary: error recorded in the result's errors
            run.errors.append(f"{label}: {e.__class__.__name__}")
            return None, "", None
        if not resp.ok:
            if not resp.executed:
                run.refused.append(f"{label}: refused by the run ({resp.outcome})")
                run.held.extend(filter(None, [guardrails.Guardrail.from_dict(
                    guardrails.from_outcome(resp))]))
                run.stopped = resp.outcome in ("budget_exhausted", "cancelled")
            else:
                art = getattr(resp, "artifact", None)
                run.errors.append(f"{label}: {getattr(art, 'transport_outcome', '') or resp.error}")
            return None, "", None
        status, text = self._response_parts(resp)
        if throttled(status):   # the rate limiter answered, not the application
            run.errors.append(f"{label}: {throttled(status)}")
            return None, "", None
        return status, text, resp

    async def _verb_step_safe_methods(self, run: _VerbRun) -> ValidationResult | None:
        """Each safe alternate method; an observation when one answers a substantive 2xx."""
        orig_method, orig_status, url = run.orig_method, run.orig_status, run.url
        for method in _SAFE_METHODS:
            if method == orig_method:
                continue
            status, text, _ = await self._verb_probe(run, method, method, run.headers)
            if status is not None and 200 <= status < 300 and len(text) > 10:
                # RETIRED (review 2026-09-09): an alternate method returning 2xx where
                # the original was denied is NOT proof of an authz bypass -- it can be
                # ordinary routing (a public GET beside a private POST). It no longer
                # sets confirmed=True. Re-qualify: compare the SAME protected data/
                # action under the SAME unauthorized principal across methods, with a
                # public-GET/private-write control; only then confirmed=True.
                return ValidationResult(
                    self.name, "not_confirmed", "misconfig", confidence=0.4,
                    summary=f"OBSERVATION (not confirmed): {orig_method} returns {orig_status} but "
                            f"{method} returns {status} with a substantive body -- may be "
                            f"ordinary routing, not an authz bypass; needs a same-principal same-data control.",
                    evidence=f"Original: {orig_method} {url} -> {orig_status}. "
                             f"Alternate: {method} -> {status} ({len(text)} bytes).")
        return None

    def _verb_override_headers(self, run: _VerbRun) -> tuple[str, ...]:
        """The override headers to send; none (each withheld) when an earlier create here cannot be undone."""
        # A POST here already created objects in this run and nothing can undo one:
        # an override the server ignores would create another, so none is sent.
        from .write_integrity_validator import _item_url
        url = run.url
        observed = self._observed_create(url)
        if observed is not None and not self._delete_route_known(_item_url(url, "1")):
            from harness.engagement import normalize_path
            reason = (f"not sent: a POST to {urlsplit(url).path} created an object earlier in this run "
                      f"(change log #{observed.get('seq')}, {observed.get('object_ref') or 'HTTP 201'}) "
                      f"and no DELETE route is known for {normalize_path(_item_url(url, '1'))} to undo "
                      f"another (route inventory or validators.write_integrity.restore_routes)")
            for override_header in _OVERRIDE_HEADERS:
                run.planned += 1
                run.withheld.append(f"POST + {override_header}: {reason}")
            return ()
        return _OVERRIDE_HEADERS

    def _verb_unpaid(self, run: _VerbRun, override_headers: tuple[str, ...], undoable: bool) -> bool:
        """Whether the finding's write ceiling is short of every write of this check, the delete
        of what an override may create included; each is then withheld."""
        methods = [m for m in _MUTATING_METHODS if m != run.orig_method] if self.try_mutating_methods else []
        writes = [f"POST + {h}" for h in override_headers] + methods
        need = len(writes) + (len(override_headers) if undoable else 0)
        short = write_shortfall(self.run_context, self.name, case_of(run.finding), "POST", need,
                                "the check's writes", "no write was sent") if writes else None
        if short is None:
            return False
        run.unpaid = True
        run.planned += len(writes)
        run.withheld.extend(f"{w}: {short[0]}" for w in writes)
        run.held.append(short[1])
        return True

    async def _verb_step_overrides(self, run: _VerbRun) -> ValidationResult | None:
        """POST with each method-override header; an observation or a restore failure ends the check."""
        from .write_integrity_validator import _item_url
        override_headers = self._verb_override_headers(run)
        undoable = bool(override_headers) and self._delete_route_known(_item_url(run.url, "1"))
        if self._verb_unpaid(run, override_headers, undoable):
            return None
        for idx, override_header in enumerate(override_headers):
            remaining = self.run_context.budget.remaining if undoable else None
            if remaining is not None and remaining < 3:
                # A create here would be deleted and read back: never send a POST
                # whose cleanup the run could not pay for.
                rest = override_headers[idx:]
                run.planned += len(rest)
                run.withheld.extend(f"POST + {r}: not sent: the run's request budget ({remaining} left) "
                                    f"cannot pay for the POST plus the delete and read-back a create needs"
                                    for r in rest)
                break
            h = dict(run.headers or {})
            h[override_header] = run.orig_method
            status, text, resp = await self._verb_probe(run, f"POST + {override_header}", "POST", h)
            made = _created(run.url, status, self._headers_of(resp), text)
            if made is not None:
                ended, stop = await self._verb_override_created(
                    run, made, override_header, override_headers[idx + 1:], resp)
                if ended is not None:
                    return ended
                if stop:
                    break
                continue
            if status is not None and 200 <= status < 300 and len(text) > 10:
                # RETIRED (review 2026-09-09) -- see the note above; observation only.
                return ValidationResult(
                    self.name, "not_confirmed", "misconfig", confidence=0.4,
                    summary=f"OBSERVATION (not confirmed): POST with {override_header}: {run.orig_method} "
                            f"returns {status} (original {run.orig_method} returns {run.orig_status}) "
                            f"-- needs a same-principal same-data control to distinguish a real bypass.",
                    evidence=f"Original: {run.orig_method} {run.url} -> {run.orig_status}. "
                             f"Override: POST + {override_header}: {run.orig_method} -> {status}."
                             + self._creates_note(run.creates))
        return None

    async def _verb_override_created(self, run: _VerbRun, made: dict, override_header: str,
                                     rest: tuple[str, ...], resp) -> tuple[ValidationResult | None, bool]:
        """An ignored override created an object: (the error result if it could not be removed,
        whether to stop sending overrides)."""
        orig_method, url = run.orig_method, run.url
        # The override was ignored: the server executed a POST and created an
        # object. A negative for the bypass -- never an observation.
        made["url"] = url
        await self._handle_create(run.finding, made, override_header, resp, run.headers)
        run.creates.append(made)
        if made["restore"] == "restore_failed":
            message = (f"RESTORE FAILED: verb_tamper's POST + {override_header}: {orig_method} "
                       f"was executed as a POST and created {made['item']}; the DELETE did "
                       f"not verify it gone -- remove it manually.")
            return ValidationResult(
                self.name, "error", "misconfig", confidence=0.0,
                summary=message,
                evidence=f"Original: {orig_method} {url} -> {run.orig_status}."
                         + self._creates_note(run.creates),
                limitation="An override POST the server ignored created an object that "
                           "could not be removed and verified gone."), True
        if not made["strong"]:
            run.withheld.append(f"POST + {override_header}: {made['why']} -- read as a create "
                                f"(left in place), but it could be the override honoured")
        if made["restore"] != "deleted_verified":
            run.planned += len(rest)
            run.withheld.extend(
                f"POST + {r}: not sent: the POST + {override_header} override created "
                f"{made['object']}, left in place; another would create another" for r in rest)
            return None, True
        return None, False

    async def _verb_step_mutating_methods(self, run: _VerbRun) -> ValidationResult | None:
        """Opt-in mutating-method variant: the common exploitable shape is a
        GET/POST-denied endpoint that serves a mutating method. Triple-gated
        (this flag + active_enabled + allow_mutating_replay via GatedAsyncClient)."""
        orig_method, orig_status, url = run.orig_method, run.orig_status, run.url
        for method in _MUTATING_METHODS:
            if method == orig_method:
                continue
            n_refused = len(run.refused)
            status, text, _ = await self._verb_probe(run, method, method, run.headers)
            if len(run.refused) > n_refused:
                # mutating replay not authorized -- stop trying mutating methods.
                rest = [m for m in _MUTATING_METHODS[_MUTATING_METHODS.index(method) + 1:]
                        if m != orig_method]
                run.refused.extend(f"{m}: not sent after {method} was refused" for m in rest)
                run.planned += len(rest)
                break
            if status is not None and 200 <= status < 300 and len(text) > 10:
                # RETIRED (review 2026-09-09) -- see the note above; observation only.
                return ValidationResult(
                    self.name, "not_confirmed", "misconfig", confidence=0.4,
                    summary=f"OBSERVATION (not confirmed, mutating): {orig_method} returns {orig_status} "
                            f"but {method} returns {status} with a substantive body -- "
                            f"needs a same-principal same-data control to distinguish a real bypass.",
                    evidence=f"Original: {orig_method} {url} -> {orig_status}. "
                             f"Mutating alternate: {method} -> {status} "
                             f"({len(text)} bytes). Sent under the try_mutating_methods opt-in "
                             f"+ allow_mutating_replay." + self._creates_note(run.creates))
        return None

    def _verb_step_verdict(self, run: _VerbRun) -> ValidationResult:
        """No substantive 2xx: inconclusive or blocked when sends went unanswered or withheld, else not_confirmed."""
        orig_method, orig_status, url = run.orig_method, run.orig_status, run.url
        refused, errors, withheld, creates, planned = (run.refused, run.errors, run.withheld,
                                                       run.creates, run.planned)
        held = run.held
        # With try_mutating_methods off the mutating methods are held, not tested.
        # The result keeps its verdict from what ran and names it.
        flag = None if self.try_mutating_methods else guardrails.make(
            "owner_flag", setting=guardrails.OWNER_FLAGS[self.name][0],
            consequence=guardrails.OWNER_FLAGS[self.name][1],
            reason="the mutating-method cases are off; the safe methods and overrides ran")
        flag_note = "" if flag is None else (" PUT/PATCH/DELETE were not tried: "
                                             f"{flag.setting} is off.")
        tried_mut = f" + {len(_MUTATING_METHODS)} mutating methods" if self.try_mutating_methods else ""
        left = [m["object"] for m in creates if m["restore"] == "left_in_place"]
        deleted = sum(1 for m in creates if m["restore"] == "deleted_verified")
        created_note = ""
        if creates:
            created_note = (f" The override was ignored: {len(creates)} override POST(s) were executed "
                            f"as POSTs and created objects; {deleted} deleted and verified gone"
                            + (f"; LEFT IN PLACE: {' | '.join(left)}" if left else "") + ".")
        if refused or errors or withheld:
            unanswered = refused + errors + withheld
            answered = planned - len(refused) - len(errors) - len(withheld)
            what = "got no response" if not withheld else "got no response or were withheld"
            if held and flag is not None:   # one guardrail per result; the flag goes to the handoff
                from harness import run_changes
                run_changes.note_guardrail(self.run_context, method="PUT", url=url,
                                           capability=self.name, guardrail=flag.to_dict())
            return ValidationResult(
                self.name,
                "blocked" if (refused or withheld) and not errors and not answered else "inconclusive",
                "misconfig", confidence=0.0,
                summary=f"Verb-tamper check incomplete: {len(unanswered)} of {planned} send(s) {what} "
                        f"({'; '.join(unanswered[:4])}); not a negative result"
                        + ("." + created_note if created_note else "")
                        + (("" if created_note else ".") + flag_note if flag_note else ""),
                evidence=f"Original: {orig_method} {url} -> {orig_status}. {answered} answered "
                         f"alternate(s)/override(s) returned no substantive 2xx; the unanswered ones "
                         f"were never tested." + self._creates_note(creates),
                guardrail=held[0].to_dict() if held else flag.to_dict() if flag else None)
        if creates:
            return ValidationResult(
                self.name, "not_confirmed", "misconfig", confidence=0.0,
                summary="No verb-tamper bypass." + created_note + flag_note,
                evidence=f"Original: {orig_method} {url} -> {orig_status}. Tried "
                         f"{len(_SAFE_METHODS)-1} safe alternate methods + {len(_OVERRIDE_HEADERS)} "
                         f"override headers{tried_mut}; none returned a substantive 2xx read."
                         + self._creates_note(creates),
                guardrail=flag.to_dict() if flag else None)
        return ValidationResult(
            self.name, "not_confirmed", "misconfig", confidence=0.0,
            summary="No verb-tamper bypass found with safe methods and override headers"
                    + (" or mutating methods" if self.try_mutating_methods else "") + "." + flag_note,
            evidence=f"Tried {len(_SAFE_METHODS)-1} safe alternate methods + {len(_OVERRIDE_HEADERS)} "
                     f"override headers{tried_mut}; none returned a substantive 2xx.",
            guardrail=flag.to_dict() if flag else None)
