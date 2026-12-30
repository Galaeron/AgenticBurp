"""
Stored / second-order XSS confirmation leg (plant -> independent render).

Reflected-XSS confirmation (browser_xss) loads ONE URL whose own query param
carries the payload. Stored XSS is a SEQUENCE across two requests -- write the
payload via endpoint A, then have it come back on an independent READ of endpoint
B and execute there -- which no single-request leg can prove. This is that
plant->observe primitive (improvement-note #3), and the concrete second-order
data-flow confirmation (#5): the value provably crosses requests.

  1. PLANT   -- send the write with a script-executable, nonce-tagged payload in
                ONE harmless text field, the others at their captured values.
  2. RENDER  -- independently GET the resource (and its collection) again.
  3. CONFIRM -- stored XSS only when the payload comes back UNESCAPED in a
                text/html response on that independent read AND a headless
                browser loading that page logs a console message, or raises an
                alert/confirm/prompt dialog, EXACTLY equal to the value THIS
                attempt's payload computes at run time (a dialog counts as well as
                the console). The payload alerts
                and logs a product of two random operands, so the stored text
                holds the operands but never the result: a page that logs the
                stored source (a textarea's value) shows the operands, not the
                product. Any other dialog, or a page error, is noted as a
                candidate to check by hand. The unescaped string alone is a
                candidate (inconclusive): an inert context (<textarea>, a comment,
                a CSP) stores it without running it, and with no browser there is
                no execution proof. A JSON API that stores-and-returns the string
                escaped, or in a non-HTML content type, is NOT a candidate -- the
                same precision line browser_xss draws (no HTML sink, no confirm)
                -- unless a client view renders it:
     A plant the server rejects (an error status) stored nothing. The fields are
     tried one after the other (_MAX_FIELD_PLANTS, the most text-like first), each
     with every payload shape, until one renders. A credential, identity or contact
     field (injection_targets.protected_fields) and one whose value the server
     checks (_CHECKED_FIELD) is never written, so a flaw that shows only there is
     not found. When every plant is rejected nothing was stored, and the result is
     inconclusive, not a negative.
  4. VIEWS   -- a JSON render that holds the payload in one of its strings
                (however the serializer escaped it) runs no script, but a page
                script that fetches it may render it. The client views a crawl
                saw read that API (client_routes.views_for_api: the run's route
                map, or the host's stored engagement snapshot) are loaded in the
                browser as the captured identity, and only the same computed
                value confirms. A view that raised a dialog or a page error, or
                no browser to load one, leaves a candidate, never a negative.

  5. RESTORE -- the captured write is sent again and the pages are read once more
                (_restore), also after an error. Every write is charged to the
                finding's write ceiling: with room for two or more, one is kept for
                the restore; with room for one, the plant is made and left. An object
                a POST created is left too: sending the write again would add another.
                The result and the change log name the field, whether it was restored
                and, if not, that it must be put back by hand (_PlantLog.statement).

Scope-gated; the plant is a mutating write, so it self-gates on
validators.allow_mutating_replay and routes through the safety gate.
"""
from __future__ import annotations
from harness import scope_lock

import json
import re
import secrets
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

from harness import global_throttle, guardrails, proof_pictures, run_changes
from harness.control_outcome import PARTIAL_COVERAGE
from harness.models import Finding, HttpExchange
from harness.safety_gate import GatedAsyncClient, SafetyGateBlocked
from .base import Validator, ValidationResult, artifact_id_of
from . import effects as fx
from .injection_targets import protected_fields
from harness.validators.sqlmap import _looks_like_json, _content_type_of


def _challenge() -> tuple[int, int, str]:
    """Two random six-digit operands and the product the payload logs when it
    runs. The product (under 2**53, so exact in JavaScript) never appears in
    the payload text, so only execution can produce it (E2)."""
    a, b = (100000 + secrets.randbelow(900000) for _ in range(2))
    return a, b, str(a * b)


def _payloads(a: int, b: int) -> list[str]:
    # Alert first: a sink that lets only alert() run still shows the product.
    js = f"alert({a}*{b});console.log({a}*{b})"
    return [f"<svg/onload={js}>", f"<script>{js}</script>", f"<img src=x onerror={js}>"]


LEFT_IN_RUN = "_stored_xss_left"      # on the RunContext: the payloads that stayed on the target


_DIALOG_TYPES = ("alert", "confirm", "prompt")


def _dialog_messages(obs) -> list[str]:
    """The message of each alert/confirm/prompt dialog the page raised (the
    driver records one as "type:message")."""
    out = []
    for entry in getattr(obs, "dialogs", None) or []:
        kind, sep, message = str(entry).partition(":")
        if sep and kind in _DIALOG_TYPES:
            out.append(message.strip())
    return out


def _unmatched_signal(obs) -> tuple[str, str]:
    """(note, detail) for a page that raised a dialog or a page error without
    the computed product -- a candidate to check by hand, never a negative -- or ("", "") when it raised neither."""
    if getattr(obs, "dialogs", None):
        return ("a dialog fired, but not with the computed value; check manually",
                f"dialog {str(obs.dialogs[0])[:120]!r}")
    if getattr(obs, "page_errors", None):
        return ("a page error was raised, but no computed value was shown; check manually",
                f"error {str(obs.page_errors[0])[:120]!r}")
    return "", ""


# The closing sentence of a confirm shown by a dialog alone, and the marker of a
# candidate note that asks for a manual check.
_DIALOG_ONLY = "Execution was shown by a dialog only, not by the console."
_CHECK_MANUALLY = "check manually"

# Client views loaded after a JSON render held the payload: at most this many per
# payload, each given this long to fetch the API and render it.
_MAX_VIEWS = 3
# Click recipes loaded per payload shape, apart from _MAX_VIEWS.
_MAX_CLICK_VIEWS = 2
_VIEW_WAIT_MS = 2500


def _in_json(text: str, payload: str) -> bool:
    """Whether a JSON body holds `payload` intact in one of its strings, however
    the serializer escaped it (`\\u003c`, `\\/`)."""
    try:
        doc = json.loads(text or "")
    except (ValueError, TypeError):
        return False
    stack, seen = [doc], 0
    while stack and seen < 50_000:
        node = stack.pop()
        seen += 1
        if isinstance(node, str):
            if payload in node:
                return True
        elif isinstance(node, dict):
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return False


def _identity_headers(headers: dict | None) -> dict:
    """The headers of a captured API call that carry its identity (Authorization,
    Cookie, X-* tokens), for loading a page as the same user. Accept, Origin and
    the like describe the API call, not the page the browser loads."""
    keep = {}
    for k, v in (headers or {}).items():
        low = (k or "").lower()
        if low in ("authorization", "cookie", "proxy-authorization") or (
                low.startswith("x-") and low != "x-requested-with"
                and not low.startswith("x-forwarded")):
            keep[k] = v
    return keep


def _view_label(view: str) -> str:
    parts = urlsplit(view)
    return (parts.path or "/") + (f"#{parts.fragment}" if parts.fragment else "")


def _keep(candidate, payload: str, rurl: str, note: str):
    """The candidate to report: the first one, unless a later one raised a
    dialog or a page error and it did not."""
    if candidate is None or (_CHECK_MANUALLY in note and _CHECK_MANUALLY not in candidate[2]):
        return payload, rurl, note
    return candidate


class _Attempts(list):
    """G2b: every send as (kind, description), plus the guardrail (a dict) of the
    first refusal that named one."""
    guardrail = None


def _hold(attempts, decision) -> None:
    if isinstance(attempts, _Attempts) and attempts.guardrail is None:
        found = guardrails.from_authorization(decision)
        attempts.guardrail = found.to_dict() if found else None


class _Recorded:
    """A client whose sends are recorded in `attempts`, for a helper that
    swallows its own transport errors (fetch_source_form skips a page it could
    not read)."""

    def __init__(self, client, attempts: list, stage: str):
        self._client, self._attempts, self._stage = client, attempts, stage

    async def request(self, method: str, url: str, **kwargs):
        try:
            resp = await self._client.request(method, url, **kwargs)
        except SafetyGateBlocked as e:
            self._attempts.append(("blocked", f"{self._stage} {url}: refused ({e.decision.reason})"))
            _hold(self._attempts, e.decision)
            raise
        except httpx.HTTPError as e:
            self._attempts.append(("error", f"{self._stage} {url}: {e.__class__.__name__}"))
            raise
        self._attempts.append(("ok", self._stage))
        return resp


def _text_fieldish(v) -> bool:
    return isinstance(v, str)


# The fields a plant is tried in, one at a time (see the module doc): at most this many
# string fields, those whose name reads as a checked value last, then those whose
# captured value is no prose (no whitespace), then the shorter.
_MAX_FIELD_PLANTS = 4
_CHECKED_FIELD = re.compile(
    r"token|csrf|xsrf|captcha|nonce|signature|hash|pass(?:word|wd)?|secret|key|e-?mail|"
    r"answer|code|otp|url|uri|href|website|homepage|link|date|time|uuid|(?:^|_|[a-z])id$|^id$", re.I)


def _plant_field_order(items) -> list[str]:
    """The string field names of `items` ((name, value) pairs), most text-like first."""
    def text_like(item):
        name, value = item
        value = str(value or "")
        return (bool(_CHECKED_FIELD.search(name or "")), not any(c.isspace() for c in value),
                -len(value))
    out: list[str] = []
    for name, _value in sorted(items, key=text_like):
        if name and name not in out:
            out.append(name)
    return out


def _harmless(items) -> list[str]:
    """The field names of a write's `items` a payload may be planted in, most text-like
    first: no protected field, and none whose name or value reads as a checked one."""
    items = [(n, str(v or "")) for n, v in items if n]
    refused = protected_fields(n for n, _ in items)
    return _plant_field_order([(n, v) for n, v in items if n not in refused and not _CHECKED_FIELD.search(n)
                               and not re.match(r"\w+://", v)])


@dataclass
class _PlantLog:
    """What one validate() wrote to the target, and what became of it."""
    run: Any                     # the RunContext
    case_ref: str
    method: str
    url: str
    captured_response: str
    tried: bool = False          # a plant was sent, whatever became of it
    allowed: int | None = None   # writes the finding's ceiling still allows; None: not counted
    fields: list = field(default_factory=list)        # fields a plant was accepted in, or may have been
    payloads: list = field(default_factory=list)
    artifacts: list = field(default_factory=list)     # the accepted plants' exchanges
    unanswered: bool = False     # a plant got no answer: it may have been stored
    created: bool = False        # the plants made new objects
    skipped: str = ""            # why a plant or field was not tried: the check is partial
    outcome: str = ""            # restored | left | failed, once decided
    why: str = ""

    def may_plant(self, reads: int) -> bool:
        """Whether one more plant fits beside the restore. The first is always tried, so
        that a refusal is the gate's own and is recorded as one."""
        if not self.tried and self.allowed in (0, 1):
            return True
        if self.allowed is not None and self.allowed < 2:
            self.skipped = "the per-finding write ceiling allows no further plant"
            return False
        left = self.run.budget.remaining
        if left is not None and 0 < left < 2 + reads:
            self.skipped = "the run's request budget does not cover another plant and its restore"
            return False
        return True

    def spend(self) -> None:
        self.tried = True
        if self.allowed is not None:
            self.allowed = max(self.allowed - 1, 0)

    def landed(self, name: str, payload: str, resp) -> None:
        """Record an accepted plant, or (`resp` None) one that got no answer."""
        if name not in self.fields:
            self.fields.append(name)
        self.payloads.append(payload)
        if resp is None:
            self.unanswered = True
            return
        self.artifacts.append(artifact_id_of(resp))
        if self.method == "POST":
            made = run_changes.object_ref("", resp.text)
            self.created |= resp.status_code == 201 or (
                bool(made) and made != run_changes.object_ref("", self.captured_response))

    def settle(self, outcome: str, why: str) -> None:
        self.outcome, self.why = outcome, why
        if outcome != "restored" and self.run is not None:      # what client_injection may look for, without a write
            left = getattr(self.run, LEFT_IN_RUN, None) or []
            setattr(self.run, LEFT_IN_RUN, [*left, *self.payloads])
        if outcome == "left":
            run_changes.note_object(self.run, self.artifacts, detail=self.statement())
        else:
            run_changes.mark_restore(self.run, self.artifacts, ok=outcome == "restored", detail=self.statement())

    def statement(self) -> str:
        """What was changed and whether it was put back, for the result and the change log."""
        if not self.outcome:
            return ""
        where = f"{self.method} {urlsplit(self.url).path}"
        names = ", ".join(repr(f) for f in self.fields)
        if self.outcome == "restored":
            return f"Field {names} of the object at {where} was overwritten and restored: {self.why}."
        if self.created:
            return (f"NOT RESTORED: {where} created {len(self.artifacts)} object(s) that hold the payload in "
                    f"field {names} ({self.why}); delete them by hand.")
        holds = "holds" if self.artifacts else "may hold"
        return (f"{'RESTORE FAILED' if self.outcome == 'failed' else 'NOT RESTORED'}: field {names} of the object "
                f"at {where} {holds} the payload ({self.why}). Its original value is in the captured request; "
                f"put it back by hand.")


@dataclass
class _PlantRun:
    """One validate()'s plant-and-render state, shared by its payload rounds."""
    exchange: HttpExchange
    method: str
    write_path: str
    headers: dict                     # the captured headers, for the plant
    render_urls: list
    attempts: list                    # every send: ("ok" | "blocked" | "error", description)
    expected: str                     # the payload's computed value a browser must show
    read_headers: dict                # the plant headers without Content-Type, for the reads
    candidate: Any = None             # (payload, render url, note): an unescaped render a browser did not run
    # (view, note) for each client view loaded after a JSON render held the
    # payload; no_browser is the note of a view no browser could load.
    viewed: list = field(default_factory=list)
    no_browser: str = ""
    rejected: list = field(default_factory=list)      # every rejected plant


class StoredXssValidator(Validator):
    name = "stored_xss"
    polling_excluded = True
    finding_classes = {"xss", "stored xss", "stored_xss", "persistent xss", "persistent_xss",
                       "cross-site scripting", "cross_site_scripting", "second order xss",
                       "second_order_xss"}
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS, fx.BROWSER})

    def __init__(self, *, allowed_hosts: list[str] | None = None, timeout: float = 10.0,
                 driver=None, run_context=None):
        self.allowed_hosts = allowed_hosts or []
        self.timeout = timeout
        self._driver = driver
        # See browser_xss_validator's identical field -- bound per-dispatch
        # by ValidatorRegistry.bind_run_context. Used both to pick THIS run's
        # own gate for the plant/render client (instead of always the process
        # default) and to thread scope/gate/budget/cancel into the optional
        # execution-grade browser confirm below.
        self.run_context = run_context

    def _skip(self, why: str, guardrail=None) -> ValidationResult:
        return ValidationResult(self.name, "skipped", "xss", summary=why,
                                guardrail=guardrail.to_dict() if guardrail else None)

    async def _request(self, client, method: str, url: str, attempts: list, stage: str, **kwargs):
        """One throttled send, recorded in `attempts` as ("ok" | "blocked" |
        "error", description). Returns the response, or None when it got none.
        A gate or run refusal is recorded and re-raised: it refuses the rest too."""
        await global_throttle.acquire(self.run_context)
        try:
            resp = await client.request(method, url, **kwargs)
        except SafetyGateBlocked as e:
            attempts.append(("blocked", f"{stage}: refused ({e.decision.reason})"))
            _hold(attempts, e.decision)
            raise
        except httpx.HTTPError as e:
            attempts.append(("error", f"{stage}: {e.__class__.__name__}"))
            return None
        attempts.append(("ok", stage))
        return resp

    def _incomplete(self, attempts: list, method: str, write_path: str,
                    via: str = "") -> ValidationResult:
        """A plant or render that got no response is not a negative."""
        unsent = [(kind, why) for kind, why in attempts if kind != "ok"]
        answered = len(attempts) - len(unsent)
        refused = any(kind == "blocked" for kind, _ in unsent)
        failed = "; ".join(why for _, why in unsent[:4])
        return ValidationResult(
            self.name, "blocked" if refused and not answered else "inconclusive", "xss",
            confidence=0.0,
            summary=f"Stored-XSS check incomplete: {len(unsent)} of {len(attempts)} send(s) got no "
                    f"response ({failed}); not a negative result",
            evidence=(f"Planted script-executable payloads via {method} {write_path}{via}; no "
                      f"unescaped render was seen, but a plant or render that never got a response "
                      f"cannot show one."))

    def _json_object(self, body: str):
        try:
            o = json.loads(body)
            return o if isinstance(o, dict) else None
        except (ValueError, TypeError):
            return None

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        if not super().applies(finding, exchange):
            return False
        if (exchange.method or "").upper() not in ("POST", "PUT", "PATCH"):
            return False
        from harness import socket_messages
        if socket_messages.is_message(exchange.url):
            return False   # A message has no page that shows it, so nothing could be read back or restored
        from .injection_targets import guessed_body
        if guessed_body(exchange):
            return False   # A guessed body's fields are not the endpoint's inputs
        # need at least one text field to plant into (JSON string field or a form value)
        obj = self._json_object(exchange.request_body or "")
        if obj is not None:
            return any(_text_fieldish(v) for v in obj.values())
        return bool(exchange.request_body) and "=" in (exchange.request_body or "")

    def _render_urls(self, url: str) -> list[str]:
        """Independent-read candidates: the resource itself, and its collection
        (parent path). A REST collection commonly renders what a POST to it stored."""
        parts = urlsplit(url)
        urls = [url]
        segs = [s for s in parts.path.split("/") if s]
        if len(segs) >= 1:
            parent = "/" + "/".join(segs[:-1])
            urls.append(urlunsplit((parts.scheme, parts.netloc, parent or "/", "", "")))
        # de-dupe, preserve order
        seen, out = set(), []
        for u in urls:
            if u not in seen:
                seen.add(u); out.append(u)
        return out

    def _plant_body(self, exchange: HttpExchange, payload: str, only: str):
        """The write body with `payload` in the string field `only` alone, the others
        at their captured values."""
        body = exchange.request_body or ""
        obj = self._json_object(body)
        if obj is not None:
            planted = {k: (payload if _text_fieldish(v) and k == only else v)
                       for k, v in obj.items()}
            return json.dumps(planted), "application/json"
        from urllib.parse import parse_qsl, urlencode
        pairs = [(k, payload if k == only else v)
                 for k, v in parse_qsl(body, keep_blank_values=True)]
        return urlencode(pairs), "application/x-www-form-urlencoded"

    def _harmless_fields(self, exchange: HttpExchange) -> list[str]:
        """The fields of the captured body a payload may be planted in (_harmless)."""
        body = exchange.request_body or ""
        obj = self._json_object(body)
        if obj is not None:
            return _harmless((k, v) for k, v in obj.items() if _text_fieldish(v))
        from urllib.parse import parse_qsl
        return _harmless(parse_qsl(body, keep_blank_values=True))

    def _plant_fields(self, exchange: HttpExchange) -> list[str]:
        """The fields tried after the first one rendered nothing or was rejected."""
        return self._harmless_fields(exchange)[1:]

    async def _plant(self, client, method: str, url: str, body: str, headers: dict, name: str,
                     payload: str, plants: _PlantLog, attempts: list, rejected: list):
        """Send one plant, charged to the finding's write ceiling. The accepted response,
        or None when it was rejected (an error status, recorded in `rejected`) or got no
        answer (recorded by _request)."""
        stage = f"plant {method} {urlsplit(url).path} (field {name})"
        try:
            resp = await self._request(client, method, url, attempts, stage, headers=headers,
                                       content=body, case_ref=plants.case_ref)
        except SafetyGateBlocked:
            raise                    # nothing was sent
        except BaseException:        # a cancelled send may have arrived: undo it like one that did
            plants.landed(name, payload, None)
            raise
        plants.spend()
        if resp is not None and resp.status_code >= 400:
            rejected.append(f"{stage} -> {resp.status_code}")
            return None
        plants.landed(name, payload, resp)
        return resp

    async def _restore(self, client, plants: _PlantLog, body, headers: dict, read_headers: dict,
                       render_urls: list[str], attempts: list) -> None:
        """Undo the plants with the captured write (`body`, or an async callable giving
        (url, body), or None when the write only creates), and read the pages again."""
        if not plants.fields or plants.outcome:
            return
        if plants.created or body is None:
            plants.created = True
            return plants.settle("left", "sending the write again would create another object")
        if plants.method == "POST" and not plants.artifacts:
            return plants.settle("left", "a POST that got no answer is not repeated")
        if plants.allowed == 0:
            return plants.settle("left", "the per-finding write ceiling left no write for a restore")
        why = "the restoring write got no answer"
        try:
            url, text = await body() if callable(body) else (plants.url, body)
            resp = await self._request(client, plants.method, url, attempts, "restore", headers=headers, content=text,
                                       case_ref=plants.case_ref, restore_ref=f"stored_xss_restore:{plants.fields[-1]}")
            if resp is not None and resp.status_code >= 400:
                why = f"the restoring write answered HTTP {resp.status_code}"
            elif resp is not None:
                shown = False
                for rurl in render_urls:
                    page = await self._request(client, "GET", rurl, [], "restore check", headers=read_headers or None)
                    text = "" if page is None else page.text or ""
                    shown |= any(p in text or _in_json(text, p) for p in plants.payloads)
                if not shown:
                    return plants.settle("restored", "the captured write was sent again and accepted, and "
                                                     "no page read afterwards shows the payload")
                why = "the captured write was sent again, but a page still shows the payload"
        except SafetyGateBlocked as e:
            why = f"the restoring write or its check was refused: {e.decision.reason}"
        except httpx.HTTPError as e:
            why = f"the restoring write failed: {e.__class__.__name__}"
        plants.settle("failed", why)

    def _source_page_candidates(self, exchange: HttpExchange) -> list[str]:
        """Where the CSRF-bearing form that targets this write endpoint is most
        likely rendered, so the plant can mint a FRESH token bound to its own
        session (the captured token is bound to the crawl's session and a fresh
        client would be told 'session does not contain a CSRF token'). Generic,
        not lab-shaped: the Referer, then the parent resource carrying each
        id-shaped body param (e.g. POST /post/comment + body postId=1 ->
        GET /post?postId=1), then the bare parent."""
        parts = urlsplit(exchange.url)
        base = f"{parts.scheme}://{parts.netloc}"
        cands: list[str] = []
        for k, v in (exchange.request_headers or {}).items():
            if (k or "").lower() == "referer" and v:
                cands.append(v)
        segs = [s for s in parts.path.split("/") if s]
        parent = "/" + "/".join(segs[:-1]) if len(segs) >= 1 else "/"
        from urllib.parse import parse_qsl
        for k, val in parse_qsl(exchange.request_body or "", keep_blank_values=True):
            low = (k or "").lower()
            if val and (low == "id" or low.endswith("id")):
                cands.append(f"{base}{parent}?{k}={val}")
        cands.append(f"{base}{parent}")
        seen, out = set(), []
        for u in cands:
            if u and u not in seen:
                seen.add(u); out.append(u)
        return out

    @staticmethod
    def _form_fields(form) -> list[str]:
        """The form's free-text fields a payload may be planted in (_harmless)."""
        fields = [f for f in getattr(form, "fields", []) or [] if f.name]
        texts = {f.name for f in fields if (f.type or "text").lower() in ("text", "search", "textarea")}
        # A textarea names its purpose best: free text comes first.
        areas = {f.name for f in fields if (f.type or "").lower() == "textarea"}
        return sorted((n for n in _harmless((f.name, f.value) for f in fields) if n in texts),
                      key=lambda n: n not in areas)

    def _form_plant_body(self, form, payload: str, only: str | None = None, captured=(), values=None) -> str:
        """Build the write body from a FRESH form: the payload goes into the one free-text
        field `only` (the first of _form_fields by default) and nowhere else. Hidden
        tokens and ids keep their server value; every other field keeps the value the
        form shows (`values`, the form as it was before any plant, or this one), else
        the captured one, so nothing else changes. A field with neither gets a valid
        email or URL, so that the write is accepted."""
        from urllib.parse import urlencode
        only = only or next(iter(self._form_fields(form)), None)
        shown = {f.name: f.value or f.text for f in getattr(values or form, "fields", []) or []}
        captured_values = dict(captured)
        pairs = []
        for fld in getattr(form, "fields", []) or []:
            name = fld.name or ""
            if not name:
                continue
            t = (fld.type or "text").lower()
            low = name.lower()
            if t in ("checkbox", "radio") and captured:
                if (name, fld.value or "on") in captured:
                    pairs.append((name, fld.value or "on"))
            elif t in ("hidden", "submit", "button", "checkbox", "radio"):
                pairs.append((name, fld.value or ""))
            elif name == only:
                pairs.append((name, payload))
            elif shown.get(name) or name in captured_values:
                pairs.append((name, shown.get(name) or captured_values[name]))
            elif t == "email" or "email" in low:
                pairs.append((name, "prober@example.com"))
            elif t == "url" or any(x in low for x in ("website", "url", "link", "homepage")):
                pairs.append((name, "http://example.com/"))
            elif t in ("text", "search", "textarea", ""):
                pairs.append((name, "test"))
            else:
                pairs.append((name, ""))
        return urlencode(pairs)

    async def _plant_via_source_form(self, exchange: HttpExchange, gate, headers: dict,
                                     method: str, render_urls: list[str], attempts: list,
                                     plants: _PlantLog):
        """Session-aware plant: GET the source page in THIS client's session to
        obtain a fresh CSRF-bound form, plant into it, then read it back. Returns
        a ValidationResult when a matching source form was found (confirmed,
        candidate, incomplete or not), or None to let the caller fall back to the
        captured-body plant. Every send is recorded in `attempts`."""
        from urllib.parse import parse_qsl
        from harness.validators.source_form import fetch_source_form
        action_path = urlsplit(exchange.url).path
        read_headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
        planted_headers = {**read_headers, "Content-Type": "application/x-www-form-urlencoded"}
        captured = parse_qsl(exchange.request_body or "", keep_blank_values=True)

        def select(forms):
            return next((f for f in forms
                        if urlsplit(f.action).path == action_path
                        and (f.method or "POST").upper() == method), None)

        try:
            async with self._client(gate, plants.case_ref) as client:
                source = _Recorded(client, attempts, "source page GET")
                found = await fetch_source_form(source, self._source_page_candidates(exchange),
                                                read_headers, select, run=self.run_context)
                if found is None:
                    return None  # no discoverable source form -> caller falls back
                before = found.form
                pages = list(dict.fromkeys([found.source_url, *render_urls]))
                try:
                    return await self._form_rounds(client, before, found.source_url, captured, planted_headers,
                                                   read_headers, method, action_path, pages, attempts, plants)
                finally:
                    # A field the form showed empty takes a new entry: there is no value to put back.
                    entry = not any((f.value or f.text) for f in before.fields if f.name in plants.fields)

                    async def captured_write():
                        again = await fetch_source_form(source, [found.source_url], read_headers, select,
                                                        run=self.run_context)
                        form, name = (again.form if again else before), plants.fields[-1]
                        value = next((f.value or f.text for f in before.fields if f.name == name), "")
                        return form.action, self._form_plant_body(form, value, name, captured, before)
                    await self._restore(client, plants, None if entry else captured_write, planted_headers,
                                        read_headers, pages, attempts)
        except httpx.HTTPError:
            return None

    async def _form_rounds(self, client, form, source_url: str, captured: list, planted_headers: dict,
                           read_headers: dict, method: str, action_path: str, pages: list[str],
                           attempts: list, plants: _PlantLog) -> ValidationResult:
        """Plant into the source form, one field and one payload shape at a time, and
        read the pages back after each."""
        via = f" through a fresh CSRF-bound form from {source_url}"
        fields = self._form_fields(form)
        if not fields:
            return self._no_harmless_field()
        candidate = None
        rejected: list[str] = []
        a, b, expected = _challenge()
        try:
            for name in fields[:_MAX_FIELD_PLANTS]:
                for payload in _payloads(a, b):
                    if not plants.may_plant(len(pages)):
                        break
                    body = self._form_plant_body(form, payload, name, captured)
                    if await self._plant(client, method, form.action, body, planted_headers, name, payload,
                                         plants, attempts, rejected) is None:
                        continue  # this payload never landed; try the next shape
                    for rurl in pages:
                        rr = await self._request(client, "GET", rurl, attempts,
                                                 f"render GET {urlsplit(rurl).path}",
                                                 headers=read_headers or None)
                        if rr is None:
                            continue
                        if ("html" in (rr.headers.get("content-type") or "").lower()
                                and payload in (rr.text or "")):
                            executed, note = await self._browser_confirm(rurl, expected)
                            if executed:
                                return self._executed(method, action_path, payload, rurl, note, via)
                            candidate = _keep(candidate, payload, rurl, note)
                            if executed is None:
                                return self._unproven(method, action_path, *candidate, via)
                            break  # inert here; try the next payload shape
                if candidate or plants.skipped:
                    break
        except SafetyGateBlocked:
            pass  # recorded where it was raised; it refuses every further send
        if candidate:
            return self._unproven(method, action_path, *candidate, via)
        if any(kind != "ok" for kind, _ in attempts):
            return self._incomplete(attempts, method, action_path, via)
        if rejected and not plants.artifacts:
            return self._all_rejected(rejected, method, action_path)
        return ValidationResult(
            self.name, "not_confirmed", "xss", confidence=0.0,
            summary="No stored XSS: planted payloads were not reflected unescaped in an HTML render",
            control_outcome=PARTIAL_COVERAGE if plants.skipped or len(fields) > _MAX_FIELD_PLANTS else "",
            evidence=(f"Submitted a fresh CSRF-bound form at {action_path} and re-read the "
                      f"rendered page; the payload never returned unescaped in a text/html response."))

    def _no_harmless_field(self) -> ValidationResult:
        return self._skip("the write has no harmless text field to plant in: its text fields are credentials, "
                          "identity or contact data, or values the server checks")

    def _all_rejected(self, rejected: list, method: str, write_path: str) -> ValidationResult:
        return ValidationResult(
            self.name, "inconclusive", "xss", confidence=0.0,
            summary=f"Stored-XSS check incomplete: the server rejected every plant "
                    f"({len(rejected)}); nothing was stored, so this is not a negative result",
            evidence=(f"Planted script-executable payloads via {method} {write_path}, in one text field "
                      f"at a time; each write was refused ({'; '.join(rejected[:4])})."))

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        attempts = _Attempts()
        plants = _PlantLog(self.run_context, getattr(finding, "finding_id", "") or "",
                           (exchange.method or "POST").upper(), exchange.url, exchange.response_body or "")
        result = await self._validate(finding, exchange, attempts, plants)
        if result is not None and plants.skipped:
            result.summary += f" Partial: {plants.skipped}."
        if result is not None and plants.outcome:
            result.summary += f" {plants.statement()}"
            if plants.outcome != "restored":
                result.limitation = plants.statement()
        if (result is not None and attempts.guardrail and result.guardrail is None
                and result.status != "confirmed"):
            result.guardrail = attempts.guardrail   # G2b: a plant or render a guardrail refused
        return result

    async def _validate(self, finding: Finding, exchange: HttpExchange,
                        attempts: list, plants: _PlantLog) -> ValidationResult:
        host = urlsplit(exchange.url).hostname or ""
        if self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            return self._skip(f"host {host!r} out of scope",
                              guardrails.make("scope", reason=f"host {host!r} out of scope"))
        gate = self.run_context.gate
        if not gate.config.allow_mutating_replay:
            return self._skip("stored-XSS plant is a mutating write; needs validators.allow_mutating_replay",
                              guardrails.make("mutating_replay_off", reason="the plant is a write"))
        fields = self._harmless_fields(exchange)
        if not fields:
            return self._no_harmless_field()
        if plants.case_ref:
            plants.allowed = gate.mutating_headroom(plants.case_ref, self.name)[0]
        method = plants.method
        headers = {k: v for k, v in (exchange.request_headers or {}).items()
                   if k.lower() not in ("content-length", "host")}
        render_urls = self._render_urls(exchange.url)
        # Every send, as ("ok" | "blocked" | "error", description): a plant that
        # never landed, or a render never read back, is not a negative.
        # `attempts` (an _Attempts) also keeps the first refusal's guardrail.

        # Form (urlencoded) writes are commonly CSRF-token-bound: the captured
        # token belongs to the crawl's session, so a fresh client is rejected
        # ("session does not contain a CSRF token"). Mint a fresh token in THIS
        # session from the source page first; only fall back to replaying the
        # captured body when no source form is discoverable (e.g. a JSON API).
        if self._json_object(exchange.request_body or "") is None and "=" in (exchange.request_body or ""):
            via_source = await self._plant_via_source_form(exchange, gate, headers, method,
                                                           render_urls, attempts, plants)
            if via_source is not None:
                return via_source

        write_path = urlsplit(exchange.url).path
        a, b, expected = _challenge()
        run = _PlantRun(exchange, method, write_path, headers, render_urls, attempts, expected,
                        read_headers={k: v for k, v in headers.items() if k.lower() != "content-type"})
        body, ctype = exchange.request_body or "", self._plant_body(exchange, "", "")[1]
        planted_headers = {**run.read_headers, "Content-Type": ctype}
        try:
            for name in fields[:_MAX_FIELD_PLANTS]:
                for payload in _payloads(a, b):
                    if not plants.may_plant(len(render_urls)):
                        break
                    try:
                        async with self._client(gate, plants.case_ref) as client:
                            done = await self._payload_round(client, run, plants, planted_headers, name, payload)
                            if done is not None:
                                return done
                    except SafetyGateBlocked:
                        return self._plant_verdict(run, plants, fields)  # recorded; it refuses the rest too
                if run.candidate or run.no_browser or plants.skipped:
                    break
            return self._plant_verdict(run, plants, fields)
        finally:
            async with self._client(gate, plants.case_ref) as client:
                await self._restore(client, plants, body, planted_headers, run.read_headers, render_urls, attempts)

    def _client(self, gate, case_ref: str) -> GatedAsyncClient:
        return GatedAsyncClient(gate, self.name, run_context=self.run_context, case_ref=case_ref, timeout=self.timeout,
                                follow_redirects=False, verify=False)

    async def _payload_round(self, client, run: "_PlantRun", plants: _PlantLog, headers: dict, name: str,
                             payload: str) -> ValidationResult | None:
        """Plant one payload shape in the field `name` and read every render back: a
        verdict, or None to try the next shape (this one never landed, or ran nowhere)."""
        body, _ctype = self._plant_body(run.exchange, payload, name)
        if await self._plant(client, run.method, run.exchange.url, body, headers, name, payload, plants,
                             run.attempts, run.rejected) is None:
            return None  # this payload never landed; try the next shape
        json_renders: list[str] = []
        done = await self._read_renders(client, run, payload, json_renders)
        if done is not None:
            return done
        if json_renders and not run.no_browser:
            executed, view, rurl, note = await self._confirm_in_views(
                json_renders, run.expected, run.read_headers, run.viewed)
            if executed:
                return self._executed_in_view(run.method, run.write_path, payload, rurl,
                                              view, note)
            if executed is None and view:
                run.no_browser = note
        return None

    async def _read_renders(self, client, run: "_PlantRun", payload: str,
                            json_renders: list[str]) -> ValidationResult | None:
        """GET each render URL. A JSON render holding the payload is noted in `json_renders`;
        an HTML render holding it unescaped goes to the browser."""
        for rurl in run.render_urls:
            r = await self._request(client, "GET", rurl, run.attempts,
                                    f"render GET {urlsplit(rurl).path}",
                                    headers=run.read_headers or None)
            if r is None:
                continue
            ct = (r.headers.get("content-type") or "").lower()
            if "html" not in ct and _in_json(r.text or "", payload):
                json_renders.append(rurl)
            if "html" in ct and payload in (r.text or ""):
                # An unescaped string is not execution (an inert
                # <textarea>, a comment, a CSP). Only the payload's
                # computed value, logged or shown in a dialog by a
                # browser, confirms.
                executed, note = await self._browser_confirm(rurl, run.expected)
                if executed:
                    return self._executed(run.method, run.write_path, payload, rurl, note)
                run.candidate = _keep(run.candidate, payload, rurl, note)
                if executed is None:
                    return self._unproven(run.method, run.write_path, *run.candidate)
                break  # inert here; try the next payload shape
        return None

    def _plant_verdict(self, run: "_PlantRun", plants: _PlantLog, fields: list) -> ValidationResult:
        """After every payload shape: an unproven candidate, an incomplete or refused
        check, an unproven client view, else no stored XSS."""
        method, write_path, viewed = run.method, run.write_path, run.viewed
        if run.candidate:
            return self._unproven(method, write_path, *run.candidate)
        if any(kind != "ok" for kind, _ in run.attempts):
            return self._incomplete(run.attempts, method, write_path)
        if run.rejected and not plants.artifacts:
            return self._all_rejected(run.rejected, method, write_path)
        flagged = next(((v, n) for v, n in viewed if _CHECK_MANUALLY in n), None)
        if run.no_browser or flagged:
            view, note = flagged or ("", run.no_browser)
            return self._view_unproven(method, write_path, view, note)
        labels = sorted({_view_label(v) for v, _ in viewed})
        return ValidationResult(
            self.name, "not_confirmed", "xss", confidence=0.0,
            summary="No stored XSS: planted payloads were not reflected unescaped in an HTML render"
                    + (", nor run by the client views that read the JSON API" if viewed else "") + ".",
            control_outcome=PARTIAL_COVERAGE if plants.skipped or len(fields) > _MAX_FIELD_PLANTS else "",
            evidence=f"Planted script-executable payloads via {method} and re-read {len(run.render_urls)} "
                     f"endpoint(s); none returned the payload unescaped in a text/html response."
                     + (f" A JSON response returned it, and {len(viewed)} load(s) of the client "
                        f"view(s) that read that API ({', '.join(labels)}) did not run it."
                        if viewed else ""))

    def _client_views(self, api_url: str) -> list[str]:
        """The page URLs of the client views a crawl saw read `api_url`, in scope:
        from the run's route map, or, for a run without one, from the host's stored
        engagement snapshot (route_candidates.stored_routes)."""
        rc = self.run_context
        routes = getattr(rc, "client_routes", None) if rc is not None else None
        if routes is None:
            from harness.validators.route_candidates import stored_routes
            routes = stored_routes(api_url)
        try:
            views = routes.views_for_api("GET", api_url) if routes is not None else []
        except Exception:  # boundary: no client views: API-only check
            return []
        return [v for v in views
                if not self.allowed_hosts or scope_lock.host_in_scope(v, self.allowed_hosts)]

    def _client_click_views(self, api_url: str) -> list[tuple[str, str]]:
        """(page URL, selector) of each click recipe a crawl recorded for `api_url`
        (client_routes.clicks_for_api: the view read that API only after a click on
        that control, e.g. a dialog), in scope, from the same map as _client_views."""
        rc = self.run_context
        routes = getattr(rc, "client_routes", None) if rc is not None else None
        if routes is None:
            from harness.validators.route_candidates import stored_routes
            routes = stored_routes(api_url)
        clicks_for_api = getattr(routes, "clicks_for_api", None)
        try:
            recipes = clicks_for_api("GET", api_url) if callable(clicks_for_api) else []
        except Exception:  # boundary: an unreadable route map offers no click recipe
            return []
        return [(v, s) for v, s in recipes
                if not self.allowed_hosts or scope_lock.host_in_scope(v, self.allowed_hosts)]

    async def _confirm_in_views(self, json_renders: list[str], expected: str, headers: dict,
                                viewed: list) -> tuple:
        """Load the client views that read the JSON renders holding the payload (at
        most _MAX_VIEWS), as the captured identity, and look for the computed value
        (_browser_confirm). Returns (executed, view, render url, note) for the first
        view that ran it or that no browser could load, else for the last one
        loaded; view is "" when no view is known. Each load goes into `viewed`."""
        views: list[tuple[str, str, tuple]] = []
        for rurl in json_renders:
            for view in self._client_views(rurl):
                if len(views) < _MAX_VIEWS and view not in [v for v, _, _c in views]:
                    views.append((view, rurl, ()))
        # Click recipes (driver_capture.click_explore): a view that reads the API
        # only once a control is clicked is loaded and that control clicked.
        recipes = 0
        for rurl in json_renders:
            for view, selector in self._client_click_views(rurl):
                entry = (view, rurl, (selector,))
                if recipes < _MAX_CLICK_VIEWS and entry not in views:
                    views.append(entry)
                    recipes += 1
        last = (False, "", "", "")
        for view, rurl, clicks in views:
            executed, note = await self._browser_confirm(
                view, expected, headers=_identity_headers(headers), wait_ms=_VIEW_WAIT_MS,
                clicks=clicks)
            if executed is not None:
                viewed.append((view, note))
            last = (executed, view, rurl, note)
            if executed or executed is None:
                break
        return last

    def _executed_in_view(self, method: str, write_path: str, payload: str, api_url: str,
                          view: str, note: str) -> ValidationResult:
        shown = " (shown by a dialog only)" if note.endswith(_DIALOG_ONLY) else ""
        api_path = urlsplit(api_url).path
        return ValidationResult(
            self.name, "confirmed", "xss", confidence=0.95,
            summary=f"Stored XSS confirmed{shown}: a payload written via {method} {write_path} "
                    f"executed when the client view {_view_label(view)} rendered it from "
                    f"{api_path}.",
            evidence=(f"Planted {payload!r}; an independent GET of {api_url} returned it in a JSON "
                      f"response, and loading {view}, a client view a crawl saw read {api_path}, "
                      f"ran it -- stored, then rendered by the page's own script. {note}"))

    def _view_unproven(self, method: str, write_path: str, view: str,
                       note: str) -> ValidationResult:
        where = f"the client view {_view_label(view)}" if view else "a client view"
        return ValidationResult(
            self.name, "inconclusive", "xss", confidence=0.4,
            summary=f"Stored XSS candidate, not confirmed: a payload written via {method} {write_path} "
                    f"comes back in a JSON response that {where} reads, but execution was not "
                    f"observed.",
            evidence=(f"Planted script-executable payloads; an independent read returned one intact "
                      f"in a JSON response, and a crawl saw {where} read that API. {note}"))

    def _executed(self, method: str, write_path: str, payload: str, rurl: str, note: str,
                  via: str = "") -> ValidationResult:
        shown = " (shown by a dialog only)" if note.endswith(_DIALOG_ONLY) else ""
        return ValidationResult(
            self.name, "confirmed", "xss", confidence=0.95,
            summary=f"Stored XSS confirmed{shown}: a payload written via {method} {write_path} "
                    f"executed when {urlsplit(rurl).path} was rendered on an independent read.",
            evidence=(f"Planted {payload!r}{via}; an independent GET of {rurl} returned it intact "
                      f"(angle brackets + handler) in a text/html response -- stored, not just "
                      f"reflected. {note}"))

    def _unproven(self, method: str, write_path: str, payload: str, rurl: str, note: str,
                  via: str = "") -> ValidationResult:
        return ValidationResult(
            self.name, "inconclusive", "xss", confidence=0.5,
            summary=f"Stored XSS candidate, not confirmed: a payload written via {method} {write_path} "
                    f"comes back unescaped in the HTML of {urlsplit(rurl).path}, but execution was not "
                    f"observed.",
            evidence=(f"Planted {payload!r}{via}; an independent GET of {rurl} returned it intact in a "
                      f"text/html response. A raw string match is not execution (an inert context such "
                      f"as <textarea>, or a CSP, stops it). {note}"))

    async def _browser_confirm(self, url: str, expected: str, *, headers: dict | None = None,
                               wait_ms: int = 1200, clicks=()) -> tuple[bool | None, str]:
        """Load the rendered page in a headless browser and look for a console
        message, or an alert/confirm/prompt dialog, exactly equal to
        ``expected``, the value THIS attempt's payload computes when it runs
        (a dialog counts too). Returns (executed, note): True only for
        that exact event; False when the page loaded and the payload did not
        run, the note saying so when a dialog or page error fired; None when no
        browser could check. Any other output, including a message that merely
        contains the payload's text, is the page's own (E2: a page that logs
        the stored source echoes it without running it). `headers` (an identity's,
        for a client view) go to the driver only when given. `clicks` (a click
        recipe's selectors) are clicked after the load (driver.visit(clicks=...));
        a recipe click that could not be made leaves a candidate to check
        manually, never a negative."""
        driver = self._driver
        try:
            if driver is None:
                from harness import browser_driver
                driver = browser_driver.default_driver()
                if driver is None:
                    return None, "No browser available to prove execution."
            rc = self.run_context
            visit_kw = (dict(scope=rc.scope, gate=rc.gate, budget=rc.budget, cancel=rc.cancel,
                         run_context=rc)
                        if rc is not None else {})
            if headers:
                visit_kw["headers"] = headers
            if clicks:
                visit_kw["clicks"] = tuple(clicks)
            obs = await driver.visit(url, wait_ms=wait_ms, **visit_kw)
        except Exception as e:  # boundary: returns 'execution unproven' with the error type
            return None, f"The browser check of {url} failed ({type(e).__name__}); execution unproven."
        if getattr(obs, "load_error", None):
            return None, f"The browser could not load {url} ({obs.load_error}); execution unproven."
        if clicks:
            done = list(getattr(obs, "clicks", None) or [])
            clicked = len(done) >= len(clicks) and all(d.endswith(": clicked") for d in done)
            how = f"After clicking {', '.join(clicks)} on the view: "
            if not clicked:
                return False, (f"A headless browser loaded {url}, but the recorded click on "
                               f"{', '.join(clicks)} could not be made "
                               f"({'; '.join(done)[:200] or 'no click reported'}); "
                               f"{_CHECK_MANUALLY}.")
        else:
            how = ""
        executed, note = self._judge(obs, url, expected)
        if executed:
            proof_pictures.keep(self.run_context, obs, url=url)
        return executed, how + note

    @staticmethod
    def _judge(obs, url: str, expected: str) -> tuple[bool, str]:
        """_browser_confirm's reading of one loaded page."""
        if any(str(m).strip() == expected for m in (getattr(obs, "console", None) or [])):
            return True, (f"Execution confirmed: the payload executed in a headless browser "
                          f"(it logged {expected}, a value computed at run time that the stored "
                          f"text does not contain).")
        if expected in _dialog_messages(obs):
            return True, (f"Execution confirmed: the payload executed in a headless browser "
                          f"(a dialog showed {expected}, a value computed at run time that the "
                          f"stored text does not contain). {_DIALOG_ONLY}")
        signal, detail = _unmatched_signal(obs)
        if signal:
            return False, (f"A headless browser loaded {url}: {signal} ({detail}); the computed "
                           f"value was not shown.")
        return False, f"A headless browser loaded {url} and the payload did not execute."
