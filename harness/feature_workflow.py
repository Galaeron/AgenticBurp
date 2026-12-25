"""
Stateful, authenticated agent-role feature crawling.

Route/vocabulary discovery finds endpoints that EXIST as URLs. It provably cannot
reach an app's real workflow surface (sessions 11/13/15): a ticket is created by
POSTing a form, an integration fires only after that ticket exists, a template is
rendered only at the end of a flow. Those requests never appear until a session
DRIVES the feature. This module is the automated driver: given a role's real
captured session headers, it walks the app the way a user would --

  GET a page -> read its forms and links -> SUBMIT a form (create ticket, use
  integration, trigger webhook) with benign default values -> follow the result
  -> repeat, bounded --

and RETAINS every request/response as an analyzable `HttpExchange`. Because each
send carries the role's session, the captured exchange carries the authenticated
context (the session cookie, the workflow body) the confirmation legs need. It is
the active counterpart to `burp_sitemap` (which imports a human's browsing): both
produce the credential-bearing, workflow-shaped exchanges the crawler can't.

The network seam is an injected `fetch_fn` (like worklist_investigator's
`probe_fn`), so the driver is exercised hermetically against an in-memory app in
tests and against a real, scope-gated, throttled httpx client in production. Form
and link extraction is pure (stdlib HTMLParser + JSON walk), deterministic, and
unit-tested on its own. Bounded by max_steps and max_depth; mutating submits are
opt-in (`submit_forms`) and still pass through the caller's gated client.
"""
from __future__ import annotations

from harness import scope_lock

import json
import logging
from dataclasses import dataclass, field
from typing import Any
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlencode, urlunsplit

from harness import destructive_urls
from harness.document_base import document_base, resolve
from harness.models import HttpExchange

log = logging.getLogger("harness.feature_workflow")

# Benign default values by input name/type -- enough to pass typical validation
# and actually create the object, never an attack payload (the confirmation legs
# inject payloads later; this leg's job is only to REACH the workflow surface).
_MARKER = "harness-workflow-probe"

# A workflow crawl must preserve the authenticated state it is meant to inspect.
# Following logout/signout links destroys that state before deeper privileged
# links are reached; delete/remove/reset actions are unsafe speculative workflow
# steps. The rule is the crawler's (destructive_urls).
def _destructive_navigation(url: str, method: str = "GET") -> bool:
    return destructive_urls.withheld(url, method) is not None


@dataclass
class FormField:
    name: str
    type: str = "text"
    value: str = ""
    # The control as the page rendered it (form templates): a checkbox or radio's
    # `checked`, a `disabled` control (never submitted), a file input's `accept`,
    # and a textarea's text. `value` keeps its old meaning, so body() and the
    # workflow crawl are unchanged.
    checked: bool = False
    disabled: bool = False
    accept: str = ""
    text: str = ""


@dataclass
class FormAction:
    method: str
    action: str                       # absolute URL
    fields: list[FormField] = field(default_factory=list)
    enctype: str = "application/x-www-form-urlencoded"

    def signature(self) -> tuple:
        """Dedup key: same target + same field names is the same form."""
        return (self.method, self.action, tuple(sorted(f.name for f in self.fields if f.name)))

    def body(self) -> str:
        """A urlencoded submission with a benign default per field. Hidden fields
        (CSRF tokens, ids) keep their server-supplied value so the submit is
        accepted; visible fields get a type-appropriate default."""
        pairs = []
        for f in self.fields:
            if not f.name:
                continue
            pairs.append((f.name, f.value if f.value else _default_value(f.name, f.type)))
        return urlencode(pairs)

    def state_change(self, *, allow_actions: bool = False) -> "destructive_urls.StateChange | None":
        """Why this form must not be submitted speculatively, or None: its action address,
        or a control that names the act (`action=delete`, a submit button "Delete")."""
        method = (self.method or "GET").upper()
        named = urlencode([
            (f.name if (f.type or "").lower() != "submit" else "submit", f.value)
            for f in self.fields
            if f.name and f.value and ((f.type or "").lower() == "submit"
                                       or destructive_urls.is_action_name(f.name))])
        return (destructive_urls.withheld(self.action, method, allow_actions=allow_actions)
                or destructive_urls.withheld("/?" + named, method, allow_actions=allow_actions))

    def has_type(self, *types: str) -> bool:
        wanted = {t.lower() for t in types}
        return any((f.type or "text").lower() in wanted for f in self.fields if f.name)

    def field_schema(self) -> list[dict]:
        """Each named field's name and type (a file input's `accept` too). Never a value."""
        out = []
        for f in self.fields:
            if not f.name:
                continue
            entry = {"name": f.name, "type": (f.type or "text").lower()}
            if entry["type"] == "file" and f.accept:
                entry["accept"] = f.accept
            out.append(entry)
        return out

    def submission_entries(self) -> list[tuple[str, str, bool]]:
        """(name, value, is_file) for what a browser submits when this form is sent
        UNCHANGED, in document order: each control's own current value, checked
        boxes and radios only, no disabled control, the first submit button as the
        submitter. Hidden fields (anti-CSRF tokens) keep their value as rendered. A
        password's value is never kept and a file input is an empty part."""
        entries = []
        submitter = False
        for f in self.fields:
            kind = (f.type or "text").lower()
            if not f.name or f.disabled or kind in ("button", "reset", "image"):
                continue
            if kind in ("checkbox", "radio"):
                if f.checked:
                    entries.append((f.name, f.value or "on", False))
            elif kind == "submit":
                if not submitter:
                    submitter = True
                    entries.append((f.name, f.value, False))
            elif kind == "file":
                entries.append((f.name, "", True))
            elif kind == "password":
                entries.append((f.name, "", False))
            elif kind == "textarea":
                entries.append((f.name, f.text, False))
            else:
                entries.append((f.name, f.value, False))
        return entries

    def current_request(self) -> tuple[str, str, str]:
        """(url, body, content_type) of this form submitted unchanged. A GET form's
        controls replace the action's query, as a browser does; a multipart form is
        encoded as multipart (an empty part per file input)."""
        entries = self.submission_entries()
        pairs = [(n, v) for n, v, is_file in entries if not is_file]
        if (self.method or "GET").upper() == "GET":
            parts = urlsplit(self.action)
            return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(pairs), "")), "", ""
        action = self.action.split("#", 1)[0]
        if "multipart/form-data" in (self.enctype or "").lower():
            body, ctype = multipart_body(entries)
            return action, body, ctype
        return action, urlencode(pairs), "application/x-www-form-urlencoded"


# A fixed boundary keeps a template deterministic (the same form, the same body).
_FORM_BOUNDARY = "----harness-form-template"


def _part_name(name: str) -> str:
    # HTML's multipart/form-data encoding of a field name.
    return name.replace('"', "%22").replace("\r", "%0D").replace("\n", "%0A")


def multipart_body(entries) -> tuple[str, str]:
    """`entries` as (name, value, is_file) -> (multipart body, content type). A file
    entry is the empty part a browser sends for a file input with no file chosen."""
    lines = []
    for name, value, is_file in entries:
        lines.append(f"--{_FORM_BOUNDARY}")
        if is_file:
            lines += [f'Content-Disposition: form-data; name="{_part_name(name)}"; filename=""',
                      "Content-Type: application/octet-stream", "", ""]
        else:
            lines += [f'Content-Disposition: form-data; name="{_part_name(name)}"', "", value or ""]
    lines += [f"--{_FORM_BOUNDARY}--", ""]
    return "\r\n".join(lines), f"multipart/form-data; boundary={_FORM_BOUNDARY}"


def _default_value(name: str, input_type: str) -> str:
    t = (input_type or "text").lower()
    n = (name or "").lower()
    if t in ("hidden", "submit", "button"):
        return ""  # caller keeps the supplied value; empty only if none was given
    if t == "email" or "email" in n:
        return "probe@example.com"
    if t in ("number", "range") or any(k in n for k in ("qty", "quantity", "amount", "count")):
        return "1"
    if t == "checkbox" or t == "radio":
        return "on"
    if t == "url" or "url" in n or "link" in n or "website" in n or "homepage" in n:
        # A URL-shaped field (including a "website" input) rejects an arbitrary
        # marker string with a 400, which would drop the whole form template at
        # capture time -- give it a syntactically valid URL so the probe is
        # accepted and the replay shape survives.
        return "http://example.com/"
    if t == "date":
        return "2020-01-01"
    if t == "password" or "password" in n:
        return "Probe-Passw0rd!"
    if "subject" in n or "title" in n:
        return f"{_MARKER}-subject"
    if "body" in n or "message" in n or "comment" in n or "description" in n or t == "textarea":
        return f"{_MARKER}-body"
    return f"{_MARKER}"


class _FormParser(HTMLParser):
    """Collects <form>s (with their input/select/textarea fields) and <a href>
    links from an HTML document. Robust to unclosed tags -- fields seen while a
    form is open attach to it; a stray input outside any form is ignored."""

    def __init__(self, base_url: str):
        super().__init__(convert_charrefs=True)
        self.base_url = self.link_base = base_url
        self.forms: list[FormAction] = []
        self.links: list[str] = []
        self._cur: FormAction | None = None
        self._in_textarea_name: str | None = None
        self._cur_textarea: FormField | None = None
        # The <select> currently open inside self._cur, so its <option> values
        # can be captured as the field's real submitted value.
        self._cur_select: FormField | None = None
        self._in_option = False
        self._option_has_value = False
        self._submitter_captured = False

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            method = (a.get("method") or "GET").upper()
            # A form without an action goes to the page itself, whatever its <base>.
            action = resolve(self.link_base, a["action"]) if a.get("action") else self.base_url
            self._cur = FormAction(method=method, action=action,
                                   enctype=a.get("enctype") or "application/x-www-form-urlencoded")
            self._submitter_captured = False
        elif tag == "input" and self._cur is not None:
            name = a.get("name") or ""
            if name:
                self._cur.fields.append(FormField(
                    name=name, type=a.get("type") or "text", value=a.get("value") or "",
                    checked="checked" in a, disabled="disabled" in a,
                    accept=a.get("accept") or ""))
        elif tag == "select" and self._cur is not None:
            name = a.get("name") or ""
            if name:
                fld = FormField(name=name, type="select", value="", disabled="disabled" in a)
                self._cur.fields.append(fld)
                self._cur_select = fld
        elif tag == "option" and self._cur_select is not None:
            # A <select>'s real submitted value is one of its <option> values,
            # not a synthesized default. Capture the first option and prefer an
            # explicitly selected one, so a URL-bearing control (e.g. an SSRF
            # stockApi select) replays a value the app actually accepts instead
            # of a marker string that the server rejects with 400.
            val = a.get("value")
            selected = "selected" in a
            self._in_option = True
            self._option_has_value = val is not None
            if val is not None and (selected or not self._cur_select.value):
                self._cur_select.value = val
            self._option_selected = selected
        elif tag == "textarea" and self._cur is not None:
            self._in_textarea_name = a.get("name") or ""
            if self._in_textarea_name:
                self._cur_textarea = FormField(name=self._in_textarea_name, type="textarea",
                                               disabled="disabled" in a)
                self._cur.fields.append(self._cur_textarea)
        elif tag == "button" and self._cur is not None:
            # HTML submits only the button that triggered the form.  A headless
            # workflow needs one deterministic submitter; choose the first named
            # submit button, which is commonly the safer Preview/Test action
            # before Save/Delete.  Capturing no button at all can select a server
            # 404/default branch and lose the real request shape.
            name = a.get("name") or ""
            button_type = (a.get("type") or "submit").lower()
            if name and button_type == "submit" and not self._submitter_captured:
                self._cur.fields.append(FormField(
                    name=name, type="submit", value=a.get("value") or ""))
                self._submitter_captured = True
        elif tag == "a":
            href = a.get("href") or ""
            if href and not href.startswith(("#", "javascript:", "mailto:", "tel:")):
                self.links += filter(None, [resolve(self.link_base, href)])

    def handle_data(self, data):
        # A textarea's text is its current value (form templates). A browser drops
        # one newline straight after the start tag.
        textarea = self._cur_textarea
        if textarea is not None and self._in_textarea_name:
            if not textarea.text and data.startswith("\n"):
                data = data[1:]
            textarea.text += data
        # <option> with no value attribute submits its visible text. Capture it
        # as the select's value when no earlier option already supplied one.
        if (self._in_option and not self._option_has_value
                and self._cur_select is not None):
            text = (data or "").strip()
            if text and (getattr(self, "_option_selected", False)
                         or not self._cur_select.value):
                self._cur_select.value = text

    def handle_endtag(self, tag):
        if tag == "form" and self._cur is not None:
            self.forms.append(self._cur)
            self._cur = None
            self._cur_select = None
            self._in_option = False
            self._submitter_captured = False
        elif tag == "select":
            self._cur_select = None
            self._in_option = False
        elif tag == "option":
            self._in_option = False
        elif tag == "textarea":
            self._in_textarea_name = None
            self._cur_textarea = None


def extract_forms(html: str, base_url: str) -> list[FormAction]:
    p = _FormParser(base_url)
    p.link_base = document_base(html, base_url)
    try:
        p.feed(html or "")
    except Exception as e:  # boundary: a malformed doc must not sink the crawl
        log.debug("feature_workflow: HTML parse error on %s: %s", base_url, e)
    if p._cur is not None:  # an unclosed trailing <form>
        p.forms.append(p._cur)
    return p.forms


def extract_links(html: str, base_url: str) -> list[str]:
    p = _FormParser(base_url)
    p.link_base = document_base(html, base_url)
    try:
        p.feed(html or "")
    except Exception:  # boundary: HTMLParser on hostile markup; mining keeps what it parsed
        pass
    return p.links


# JSON keys whose string value is a navigable link/action to follow.
_JSON_LINK_KEYS = ("href", "url", "link", "self", "next", "location", "endpoint", "action")


def extract_json_links(body: str, base_url: str) -> list[str]:
    """Same-origin links referenced in a JSON API response (HATEOAS-style
    `_links`/`href`, or a bare `url` field) -- so a JSON app's workflow graph is
    walkable too, not just an HTML one."""
    try:
        obj = json.loads(body or "")
    except (ValueError, TypeError):
        return []
    out: list[str] = []

    def _walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if isinstance(v, str) and k.lower() in _JSON_LINK_KEYS and ("/" in v):
                    out.extend(filter(None, [resolve(base_url, v)]))
                elif isinstance(v, (dict, list)):
                    _walk(v)
        elif isinstance(o, list):
            for item in o:
                _walk(item)

    _walk(obj)
    return out


@dataclass
class FeatureCrawlResult:
    base_url: str
    role: str
    captured: list = field(default_factory=list)   # HttpExchange
    steps: int = 0
    forms_submitted: int = 0
    errors: list = field(default_factory=list)
    # State-changing-looking links and forms seen and not requested.
    suppressed_navigation: set = field(default_factory=set)

    def to_dict(self) -> dict:
        return {"base_url": self.base_url, "role": self.role,
                "captured_count": len(self.captured), "steps": self.steps,
                "forms_submitted": self.forms_submitted, "errors": self.errors,
                "suppressed_navigation": sorted(self.suppressed_navigation)}


def _same_origin(url: str, base_url: str) -> bool:
    a, b = urlsplit(url), urlsplit(base_url)
    return (a.netloc or b.netloc) == b.netloc


def _looks_html(headers: dict, body: str) -> bool:
    ctype = " ".join(v for k, v in (headers or {}).items() if k.lower() == "content-type").lower()
    if "html" in ctype:
        return True
    if ctype:  # a declared non-HTML type is authoritative
        return False
    return "<html" in (body or "")[:1000].lower() or "<form" in (body or "")[:2000].lower()


async def crawl_features(
    base_url: str,
    role: str,
    headers: dict,
    *,
    fetch_fn,
    seed_paths: list[str] | None = None,
    allowed_hosts: list[str] | None = None,
    submit_forms: bool = True,
    max_steps: int = 40,
    max_depth: int = 3,
    max_captured: int = 200,
) -> FeatureCrawlResult:
    """Drive the app's workflows as `role`, capturing every exchange.

    `fetch_fn(method, url, headers, body) -> response` is the network seam. The
    response must expose `.status_code`, `.text`, and `.headers` (an httpx
    Response, or a test double). Production passes a scope-gated, throttled,
    run-context executor (see `run_context_fetch_fn`).

    BFS from `seed_paths` (default `/`): GET a node, extract its forms + links,
    enqueue same-origin links, and -- when `submit_forms` -- submit each new form
    with benign defaults and enqueue the result. Deduped by (method, url) for GETs
    and by form signature for submits. Bounded by max_steps and max_depth so a
    large app can't fan out unbounded."""
    result = FeatureCrawlResult(base_url=base_url, role=role)
    seeds = seed_paths or ["/"]
    crawl = _FeatureCrawl(
        result=result, base_url=base_url, role=role, headers=headers, fetch_fn=fetch_fn,
        allowed_hosts=allowed_hosts, submit_forms=submit_forms, max_depth=max_depth,
        max_captured=max_captured,
        origin=f"{urlsplit(base_url).scheme}://{urlsplit(base_url).netloc}",
        # queue items: (url, depth). start with GETs of the seeds.
        queue=[(urljoin(base_url + "/", s.lstrip("/")), 0) for s in seeds],
    )
    while crawl.queue and result.steps < max_steps:
        url, depth = crawl.queue.pop(0)
        if url in crawl.seen_get or not _same_origin(url, base_url):
            continue
        if _destructive_navigation(url):      # a caller's seed path
            result.suppressed_navigation.add(url)
            continue
        await _crawl_page(crawl, url, depth)

    log.info("feature_workflow: crawled %s as %r -- %d steps, %d forms submitted, %d captured",
             base_url, role, result.steps, result.forms_submitted, len(result.captured))
    return result


@dataclass
class _FeatureCrawl:
    """One crawl_features walk: its settings, its BFS queue and what it has seen."""
    result: FeatureCrawlResult
    base_url: str
    role: str
    headers: dict
    fetch_fn: Any
    allowed_hosts: list[str] | None
    submit_forms: bool
    max_depth: int
    max_captured: int
    origin: str
    queue: list[tuple[str, int]]
    seen_get: set[str] = field(default_factory=set)
    seen_form: set[tuple] = field(default_factory=set)


async def _crawl_send(crawl: _FeatureCrawl, method, url, body, extra_headers=None):
    """One request through fetch_fn; None when out of scope or it failed (recorded)."""
    if not scope_lock.host_in_scope(url, crawl.allowed_hosts):
        return None
    try:
        request_headers = dict(crawl.headers or {})
        request_headers.update(extra_headers or {})
        return await crawl.fetch_fn(method, url, request_headers, body)
    except Exception as e:  # boundary: one bad request must not sink the walk
        crawl.result.errors.append(f"{method} {url}: {e.__class__.__name__}")
        return None


def _crawl_capture(crawl: _FeatureCrawl, method, url, body, resp, extra_headers=None) -> None:
    if len(crawl.result.captured) >= crawl.max_captured:
        return
    request_headers = dict(crawl.headers or {})
    request_headers.update(extra_headers or {})
    crawl.result.captured.append(HttpExchange(
        url=url, method=method, request_headers=request_headers,
        request_body=body or "",
        response_status=getattr(resp, "status_code", None),
        response_headers=dict(getattr(resp, "headers", {}) or {}),
        response_body=getattr(resp, "text", "") or "",
        analyst_note=f"feature_workflow crawl as '{crawl.role}' ({method})",
    ))


def _enqueue(crawl: _FeatureCrawl, url: str, depth: int) -> None:
    """Queue a page to read, or record it as seen and not requested."""
    if _destructive_navigation(url):
        crawl.result.suppressed_navigation.add(url)
    else:
        crawl.queue.append((url, depth + 1))


async def _crawl_page(crawl: _FeatureCrawl, url: str, depth: int) -> None:
    """GET one node, capture it, enqueue its links and submit its forms."""
    crawl.seen_get.add(url)
    resp = await _crawl_send(crawl, "GET", url, None)
    crawl.result.steps += 1
    if resp is None:
        return
    _crawl_capture(crawl, "GET", url, None, resp)
    body = getattr(resp, "text", "") or ""
    resp_headers = dict(getattr(resp, "headers", {}) or {})

    # Enqueue links (HTML anchors + JSON HATEOAS) for the next depth.
    if depth < crawl.max_depth:
        links = extract_links(body, url) if _looks_html(resp_headers, body) else []
        links += extract_json_links(body, url)
        for link in links:
            if link.startswith(crawl.origin) and link not in crawl.seen_get:
                _enqueue(crawl, link, depth)

    # Submit forms found on this page (the workflow-driving step).
    if crawl.submit_forms and _looks_html(resp_headers, body):
        for form in extract_forms(body, url):
            if form.state_change():
                crawl.result.suppressed_navigation.add(f"{form.method} {form.action}")
                continue
            sig = form.signature()
            if sig in crawl.seen_form:
                continue
            crawl.seen_form.add(sig)
            if form.method == "GET":
                _enqueue_get_form(crawl, form, depth)
                continue
            await _submit_form(crawl, form, depth)


def _enqueue_get_form(crawl: _FeatureCrawl, form: FormAction, depth: int) -> None:
    """A GET form is really a filtered navigation -> enqueue."""
    target = form.action
    q = form.body()
    if q:
        target = target + ("&" if "?" in target else "?") + q
    if depth < crawl.max_depth and target.startswith(crawl.origin):
        _enqueue(crawl, target, depth)


async def _submit_form(crawl: _FeatureCrawl, form: FormAction, depth: int) -> None:
    """Submit one non-GET form with benign defaults, capture it, follow its result page."""
    sub_body = form.body()
    enctype = form.enctype or "application/x-www-form-urlencoded"
    # `form.body()` is URL encoded.  Advertising that body as
    # multipart without a boundary makes otherwise valid forms fail
    # with 400 (notably Academy comment workflows).  For multipart
    # forms that contain no actual file control, normalize the live
    # submit and captured replay shape to URL encoding.  File-bearing
    # forms keep their declared type and remain for the upload path.
    has_file = any((f.type or "").lower() == "file" for f in form.fields)
    if enctype.lower().startswith("multipart/form-data") and not has_file:
        enctype = "application/x-www-form-urlencoded"
    form_headers = {"Content-Type": enctype}
    sub_resp = await _crawl_send(crawl, form.method, form.action, sub_body, form_headers)
    crawl.result.steps += 1
    if sub_resp is None:
        return
    crawl.result.forms_submitted += 1
    _crawl_capture(crawl, form.method, form.action, sub_body, sub_resp, form_headers)
    # follow the result page (a create usually redirects/renders the object)
    loc = _redirect_location(sub_resp, form.action)
    if loc and depth < crawl.max_depth and loc.startswith(crawl.origin) and loc not in crawl.seen_get:
        _enqueue(crawl, loc, depth)


def _redirect_location(resp, fallback: str) -> str | None:
    status = getattr(resp, "status_code", None)
    headers = getattr(resp, "headers", {}) or {}
    loc = next((v for k, v in headers.items() if k.lower() == "location"), None)
    if status and 300 <= status < 400 and loc:
        return urljoin(fallback, loc)
    return None


def run_context_fetch_fn(run_context, session_ref: str | None, *,
                         validator_name: str = "feature_workflow"):
    """Production fetch adapter backed by one invocation's Executor."""
    from types import SimpleNamespace
    from harness.run_context import TypedRequest

    async def _fetch(method, url, req_headers, body):
        safe_headers = {k: v for k, v in (req_headers or {}).items()
                        if k.lower() not in ("authorization", "cookie", "proxy-authorization")}
        outcome = await run_context.executor().execute(
            TypedRequest((method or "GET").upper(), url, headers=safe_headers,
                         body=body or None),
            capability=validator_name, session_ref=session_ref)
        if not outcome.ok:
            raise RuntimeError(f"transport declined: {outcome.outcome}")
        return SimpleNamespace(status_code=outcome.status, text=outcome.body,
                               headers=outcome.headers)

    return _fetch
