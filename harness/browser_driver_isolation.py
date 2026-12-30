"""What another website gets of a page of the target (validators.browser_isolation).

Part of the browser driver, on top of browser_driver_probe: PlaywrightDriver.page_probe opens the
browser and hands its contexts to `IsolationProbe`. The other website is a page at a random name,
answered inside the browser: another site, not only another port. It opens the target in a
frame, in a window, by a script tag and as an image, and notes what a page there can see.

The login goes along only as a browser would send it. `VisitorRouter` holds the identity's cookies
in the browser's own jar, with the attributes the target gave them, and sends the ones the browser
names on each request, never the captured headers. A context without cookies is a visitor who is not
signed in.

The browser itself applies SameSite, X-Frame-Options, frame-ancestors, COOP and nosniff to what the
router hands it. Three things live in its network layer, which the router stands in for, so they
are applied here: Cross-Origin-Resource-Policy, opaque response blocking (`refused_by_network`) and
the Sec-Fetch headers. test_browser_isolation_network compares them with a native load.

Nothing acts: a request that is not a read is noted and dropped, and from the moment of a click
on, every request is. Page data never leaves this module: text and values are kept as digests.
No Playwright import; never imports the browser_driver facade.
"""
from __future__ import annotations

import asyncio
import json
import re
import secrets
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Iterable
from urllib.parse import urlsplit

from harness import destructive_urls, withheld_values
from harness.browser_driver_policy import _quietly, is_cancelled
from harness.browser_driver_probe import (
    _MAX_NOTED, _SCRIPT_REQUESTS, Interceptor, PageObservation, PageProbe, PageRequest, ProbeContext, _digest,
    answer_fields)
from harness.browser_driver_router import _cookie_pair, _IdentityRouter
from harness.browser_driver_uploads import _HELD_READS
from harness.run_context_scope import ScopePolicy

# A click that only signs in or out, searches or sets a preference is no harm worth a finding.
_SMALL_ACT = re.compile(r"(?:^|[/_-])(?:log-?_?(?:in|out|off)|sign-?_?(?:in|out|off|up)|register|search|sessions?|theme|"
                        r"lang(?:uage)?|locale|consent|cookies?|track(?:ing)?|analytics|metrics|telemetry|events?|"
                        r"heartbeat|ping)(?:$|[/_.-])", re.I)
FRAME_WIDTH, FRAME_HEIGHT = 1200, 2000      # nothing of a page this high needs scrolling to
_MAX_LINES = 400
_ERROR_PAGE = "chrome-error:"
_KEPT = "kept from the other site by"

# ---------------------------------------------------------------------------
# Our page
# ---------------------------------------------------------------------------

_OTHER_PAGE = """<!doctype html><title>isolation check</title><style>body{margin:0}</style><body><script>
const seen = {messages: 0, left: false, blurred: false};
let source = null;
addEventListener('message', e => { if (source && e.source === source) seen.messages++; });
addEventListener('securitypolicyviolation', e => { if (e.effectiveDirective === 'frame-src') seen.left = true; });
addEventListener('blur', () => { seen.blurred = true; });
const wait = ms => new Promise(done => setTimeout(done, ms));
function frame(url, sandbox) {
  const f = document.createElement('iframe');
  f.style.cssText = 'border:0;display:block;width:%(width)dpx;height:%(height)dpx';
  if (sandbox) f.setAttribute('sandbox', sandbox);
  return new Promise(done => {
    f.onload = () => done(true);
    f.src = url;
    document.body.append(f);
    source = f.contentWindow;
  });
}
function tag(kind, url) {
  const el = document.createElement(kind);
  let threw = false;
  const note = () => { threw = true; };
  addEventListener('error', note);
  return new Promise(done => {
    el.onload = () => done(kind === 'img' ? `shown ${el.width}x${el.height}` : threw ? 'ran with an error' : 'ran');
    el.onerror = () => done('refused');
    el.src = url;
    if (kind === 'script') document.body.append(el);
  }).finally(() => removeEventListener('error', note));
}
function openWindow(url) { source = window.open(url, '_blank'); }
function windowSigns() {
  let frames = -1;
  try { frames = source.length; } catch (e) { /* the browser does not say */ }
  return {closed: source.closed, frames, messages: Math.min(seen.messages, 1)};
}
function frameSigns() {
  return {frames: source.length, messages: Math.min(seen.messages, 1), left: seen.left,
          focus: seen.blurred || document.activeElement instanceof HTMLIFrameElement};
}
const fields = [];
function walk(value, path, depth, met) {
  if (fields.length >= 300) return;
  if (value && typeof value === 'object') {
    if (depth > 6 || met.has(value) || value instanceof Node || value === window) return;
    met.add(value);
    for (const k of Object.keys(value).slice(0, 60)) {
      let inner;
      try { inner = value[k]; } catch (e) { continue; }
      walk(inner, path.concat(Array.isArray(value) ? '[]' : k), depth + 1, met);
    }
  } else if (typeof value === 'string' || typeof value === 'number')
    fields.push([path, String(value)]);
}
async function readScript(url, plan) {
  const calls = [], roots = new Set();
  const made = (path, last) => {
    const names = path.split('.');
    let at = window;
    names.slice(0, -1).forEach((name, i) => {
      if (!i && !(name in window)) roots.add(name);
      if (at[name] === undefined || at[name] === null) at[name] = {};
      at = at[name];
    });
    const name = names[names.length - 1];
    if (names.length === 1 && !(name in window)) roots.add(name);
    if (at[name] === undefined) at[name] = last;
  };
  for (const path of plan.callbacks) made(path, (...args) => { calls.push([path, args]); });
  for (const path of plan.objects) made(path, {});
  const before = new Set(Object.getOwnPropertyNames(window));
  const how = await tag('script', url);
  await wait(50);
  for (const [path, args] of calls.slice(0, 20)) walk(args, [path + '()'], 0, new Set());
  const names = Object.getOwnPropertyNames(window).filter(n => !before.has(n));
  for (const name of new Set([...names, ...roots])) walk(window[name], [name], 0, new Set());
  for (const name of plan.names) {
    if (names.includes(name) || roots.has(name)) continue;
    try { walk((0, eval)(name), [name], 0, new Set()); } catch (e) { /* not there */ }
  }
  return {how, fields};
}
</script>""" % {"width": FRAME_WIDTH, "height": FRAME_HEIGHT}

# Read in the target's own frame, which a page of another site cannot do: it tells what a person
# would see there. The text goes no further than this module.
_STATE_JS = """max => {
  const lines = new Set();
  const add = text => { for (const line of String(text || '').split('\\n')) {
    const t = line.trim().replace(/\\s+/g, ' ');
    if (t.length > 1 && lines.size < max) lines.add(t.slice(0, 300)); } };
  add(document.body ? document.body.innerText : '');
  for (const el of document.querySelectorAll('input, textarea, select'))
    if (!['password', 'hidden', 'submit', 'button', 'reset', 'image', 'checkbox', 'radio'].includes(el.type)) add(el.value);
  return Array.from(lines);
}"""

# The buttons a person could click now: on top at their middle, visible, enabled.
_CONTROLS_JS = """() => {
  const found = [];
  const all = document.querySelectorAll('button, input[type=submit], input[type=image], input[type=button], [role=button]');
  for (const el of Array.from(all).slice(0, 200)) {
    const r = el.getBoundingClientRect(), x = r.left + r.width / 2, y = r.top + r.height / 2;
    const style = getComputedStyle(el);
    if (el.disabled || r.width < 6 || r.height < 6 || x < 0 || y < 0 || x > innerWidth || y > innerHeight) continue;
    if (style.visibility !== 'visible' || style.pointerEvents === 'none') continue;
    let opacity = 1;
    for (let at = el; at; at = at.parentElement) opacity *= parseFloat(getComputedStyle(at).opacity || '1');
    if (opacity < 0.1) continue;
    const top = document.elementFromPoint(x, y);
    if (!top || !(top === el || el.contains(top))) continue;
    const form = el.form, acts = el.formAction && el.hasAttribute('formaction') ? el.formAction : form ? form.action : '';
    const type = (el.type || '').toLowerCase(), submits = !!form && (type === 'submit' || type === 'image');
    const method = (el.getAttribute('formmethod') || (form ? form.method : '') || '').toLowerCase();
    if (form && form.querySelector('input[type=password]') && form.querySelectorAll('input').length < 5) continue;
    found.push({x, y, posts: submits && method === 'post', submits, name: [el.tagName, type, el.name || '', el.id || '',
      (el.value || el.innerText || '').trim().slice(0, 80), submits ? method + ' ' + acts : ''].join('|')});
  }
  return found.sort((a, b) => (b.posts - a.posts) || (a.submits - b.submits)).slice(0, 40);
}"""

# ---------------------------------------------------------------------------
# The browser's network layer, for loads a page of another site asks for
# ---------------------------------------------------------------------------

_JS_TYPE = re.compile(r"(?:application|text)/(?:x-)?(?:java|ecma|j|live)script(?:1\.\d)?")
_JSON_TYPE = re.compile(r"application/(?:[\w.-]+\+)?json|text/(?:x-)?json")
_XML_TYPE = re.compile(r"(?:text|application)/(?:[\w.-]+\+)?xml")
_NEVER_SNIFFED = re.compile(
    r"application/(?:gzip|x-gzip|x-protobuf|protobuf|zip|pdf|msexcel|mspowerpoint|msword|vnd\.(?:ms-|openxml)[\w.-]+|"
    r"vnd\.apple\.mpegurl|dash\+xml|x-protobuffer|vnd\.google\.protobuf|signed-exchange)|text/(?:csv|event-stream)|"
    r"multipart/(?:byteranges|signed)|audio/mpegurl")
_IMAGE_BYTES = re.compile(rb"GIF8|\x89PNG\r\n\x1a\n|\xff\xd8\xff|RIFF....WEBP|BM|\x00\x00[\x01\x02]\x00", re.S)
_HTML_START = re.compile(rb"(?:<!--.*?-->[^\r\n]*[\r\n]\s*)*<(?:!doctype html|script|html|head|iframe|h1|div|font|table|a|style|title|b|"
                         rb"body|br|p)[\s>]", re.I | re.S)
_JSON_START = re.compile(rb"\s*\{\s*(?:\"(?:[^\"\\]|\\.)*\"\s*:)", re.S)
_GUARDED_JSON = re.compile(rb"\)\]\}'|\{\}&&|(?:for|while)\s*\((?:;;|1|true)\)", re.I)


def refused_by_network(headers: dict, body: bytes, kind: str) -> str:
    """Why a browser's network layer keeps this answer from a script tag or an image of another
    site, or "". `kind` is the request's resource type; frames and windows are not subject to it."""
    if kind not in ("script", "image", "stylesheet", "media", "other"):
        return ""
    lower = {k.lower(): v for k, v in headers.items()}
    if (lower.get("cross-origin-resource-policy") or "").strip() in ("same-origin", "same-site"):
        return "Cross-Origin-Resource-Policy"
    mime = (lower.get("content-type") or "").split(";", 1)[0].strip().lower()
    nosniff = (lower.get("x-content-type-options") or "").split(",", 1)[0].strip().lower() == "nosniff"
    blocked = "opaque response blocking"
    if _NEVER_SNIFFED.fullmatch(mime):
        return blocked
    if mime == "image/svg+xml" or mime == "text/css":
        return ""
    start = body[:1024].removeprefix(b"\xef\xbb\xbf").lstrip()
    plain, data = mime == "text/plain", bool(_JSON_TYPE.fullmatch(mime))
    markup, xml = mime == "text/html", bool(_XML_TYPE.fullmatch(mime))
    if nosniff and (plain or data or markup or xml):
        return blocked if body else ""
    if _IMAGE_BYTES.match(start):
        return ""
    if mime and (_JSON_START.match(start) or _GUARDED_JSON.match(start) or _HTML_START.match(start)
                 or start.startswith(b"<?xml")):
        return blocked
    return ""


@dataclass(frozen=True)
class _Asked:
    """Who asked for the request that is being answered."""
    url: str
    kind: str                       # Playwright's resource type
    dest: str
    site: str                       # Sec-Fetch-Site
    top: bool                       # the navigation of a window, not of a frame
    foreign_top: bool               # the window it happens in shows our page
    ours: bool = False              # our page asked for it, not the target's
    referer: str | None = None      # a redirected navigation keeps the first one's

    @property
    def lax(self) -> bool:
        """Whether a cookie with SameSite=Lax goes along with a further hop of it."""
        return self.top or not self.foreign_top


_ASKED: ContextVar[_Asked | None] = ContextVar("isolation_asked", default=None)
_DESTS = {"document": "document", "stylesheet": "style", "xhr": "empty", "fetch": "empty"}


def _trustworthy(url: str) -> bool:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    return parts.scheme == "https" or host in ("localhost", "::1") or host.startswith("127.") or host.endswith(".localhost")


class RefusedByNetwork(Exception):
    """The browser would not hand this answer to the page that asked."""


class _NotesCookies(_IdentityRouter):
    """Notes how the target sets its cookies."""

    def __init__(self, **kw) -> None:
        super().__init__(**kw)
        self.set_cookies: list[str] = []

    def _response_headers(self, response, url: str) -> dict:
        if ScopePolicy.origin_of(url) == self.run_origin and len(self.set_cookies) < 50:
            self.set_cookies += [v for k, v in response.headers.multi_items() if k.lower() == "set-cookie"]
        return super()._response_headers(response, url)


class VisitorRouter(_NotesCookies):
    """Sends what a visitor's browser would send: its own choice of cookies, no captured
    credential. `headers` may name the captured User-Agent and Accept-Language, no more."""

    other: "OtherSite"
    context: Any
    obs: Any

    def _who(self, request) -> _Asked:
        navigation, frame = bool(request.is_navigation_request()), None
        try:
            frame = request.frame
        except Exception:  # boundary: Playwright names no frame for the first request of a new window
            frame = None
        try:
            parent = frame.parent_frame if frame is not None else None
            top = frame
            while top is not None and top.parent_frame is not None:
                top = top.parent_frame
            asker = frame.url if frame is not None else ""
            if not asker.startswith("http") or asker.startswith(_ERROR_PAGE):
                asker = parent.url if parent is not None else self.other.url
            foreign_top = top is None or not top.url.startswith("http") or self.other.owns(top.url)
        except Exception:  # boundary: a frame that is gone; taken for the stranger's own request
            parent, asker, foreign_top = None, self.other.url, True
        kind = (request.resource_type or "").lower()
        first = self._hops.pop(request.url, None) if navigation else None
        if first is not None:
            return _Asked(request.url, kind, first.dest, first.site, first.top, first.foreign_top, first.ours, first.referer or "")
        same = ScopePolicy.origin_of(asker) == ScopePolicy.origin_of(request.url)
        site = "same-origin" if same else "same-site" if (
            urlsplit(asker).scheme, ScopePolicy.host_of(asker)) == (
            urlsplit(request.url).scheme, ScopePolicy.host_of(request.url)) else "cross-site"
        dest = "iframe" if navigation and parent is not None else _DESTS.get(kind, kind or "empty")
        return _Asked(request.url, kind, dest, site, navigation and parent is None, foreign_top,
                      self.other.owns(asker),
                      dict(request.headers).get("referer") if navigation else None)

    async def handle(self, route, request) -> None:
        asked = self._who(request)
        token, before = _ASKED.set(asked), len(self.obs.blocked_requests)
        try:
            await super().handle(route, request)
        finally:
            _ASKED.reset(token)
        # The harness may not go there; a visitor's browser would. What our page sees then is no sign.
        if asked.ours and not self.obs.not_followed:
            self.obs.not_followed = next((b for b in self.obs.blocked_requests[before:]
                                          if not b.startswith(_KEPT)), "")

    async def install(self, context) -> None:
        self._hops: dict[str, _Asked] = {}
        await super().install(context)

    async def _cookies(self, url: str, exact: bool, request_headers: dict, hop_cookies: dict) -> dict:
        """What the browser itself names for this request. A further hop of a redirect, which it
        does not see, gets what its jar holds for that address under the same rule."""
        asked = _ASKED.get()
        jar = await self.context.cookies([url])
        if asked is not None and url == asked.url:
            named = {k.lower(): v for k, v in request_headers.items()}.get("cookie", "")
            strict = {c["name"] for c in jar if c.get("sameSite") == "Strict"} if asked.site == "cross-site" else set()
            pairs = [p.strip().partition("=") for p in named.split(";") if "=" in p]
            return {name: value for name, _, value in pairs if name not in strict}
        allowed = {"None"} | ({"Lax"} if asked is not None and asked.lax else set()) | (
            {"Strict"} if asked is not None and asked.site != "cross-site" else set())
        cookies = {c["name"]: c["value"] for c in jar if c.get("sameSite") in allowed}
        if "Lax" in allowed:
            cookies.update(hop_cookies.get(ScopePolicy.host_of(url), {}))
        return cookies

    async def _send(self, url: str, method: str, request_headers: dict, body, hop_cookies: dict):
        asked, headers = _ASKED.get(), {k: v for k, v in request_headers.items() if not k.lower().startswith("sec-fetch-")}
        if asked is not None:
            if asked.referer is not None:       # "" when the first request had none
                headers.pop("referer", None)
                if asked.referer:
                    headers["referer"] = asked.referer
            if _trustworthy(url):
                mode = "navigate" if asked.dest in ("document", "iframe") else (
                    "cors" if asked.dest in ("empty", "font") else "no-cors")
                headers.update({"sec-fetch-site": asked.site, "sec-fetch-mode": mode, "sec-fetch-dest": asked.dest})
                if asked.site == "cross-site" and not asked.top:
                    headers["sec-fetch-storage-access"] = "active"
        response = await super()._send(url, method, headers, body, hop_cookies)
        if asked is not None and asked.site == "cross-site" and asked.dest not in ("document", "iframe"):
            why = refused_by_network(dict(response.headers), response.content, asked.kind)
            if why:
                self._blocked(f"{_KEPT} {why}")
                raise RefusedByNetwork(why)
        return response

    async def _fulfill_navigation_hop(self, route, request, fulfilled: dict, next_url: str) -> None:
        """The next hop is still the first page's navigation: who asked, its referrer and the
        redirect's own opener policy stay."""
        asked = _ASKED.get()
        if asked is not None:
            self._hops[next_url.split("#", 1)[0]] = asked
        headers = {"content-type": "text/html; charset=utf-8", "cache-control": "no-store"}
        headers.update({k: v for k, v in fulfilled.items() if k in ("set-cookie", "cross-origin-opener-policy")})
        target = json.dumps(next_url).replace("<", "\\u003c")
        await route.fulfill(status=200, headers=headers,
                            body=f"<!doctype html><script>location.replace({target})</script>")


class OwnRouter(_NotesCookies):
    """The captured identity on the target's own site."""


# ---------------------------------------------------------------------------
# One load
# ---------------------------------------------------------------------------

@dataclass
class IsolationObservation(PageObservation):
    """What one load showed: digests, names and counts, never page text."""
    own_site: bool = False
    lines: set[str] = field(default_factory=set)            # digests of the lines a person would see
    literals: set[str] = field(default_factory=set)         # digests of the values the raw answer holds
    set_cookies: list[str] = field(default_factory=list, repr=False)    # of the target's origin; never evidence
    framed: bool = False                                    # the frame shows the target
    took_the_window: bool = False                           # the framed page went for the whole window
    controls: set[str] = field(default_factory=set)         # digests of the buttons that take a click
    clicked: str = ""                                       # the button whose click made `act`
    act: str = ""                                           # "POST /path": what the click would have sent
    writes: set[str] = field(default_factory=set)           # every write that was held
    not_followed: str = ""                                  # why the harness did not go where our page led
    signs: dict[str, Any] = field(default_factory=dict)     # what a page of another site can see

    def evidence_fields(self) -> dict:
        return {"url": self.url, "opened_from": "its own site" if self.own_site else "another site",
                "load_error": self.load_error, "navigation_status": self.navigation_status,
                "requests_sent": self.requests_sent, "framed": self.framed,
                "took_the_window": self.took_the_window, "lines_of_text": len(self.lines),
                "buttons": len(self.controls), "held_click": self.act, "held_writes": sorted(self.writes)[:20],
                "fields_read": sorted(self.answers), "signs": self.signs,
                "kept_by_the_browser": [b for b in self.blocked_requests if b.startswith(_KEPT)][:5]}


class OtherSite:
    """Our page's address: a random name nobody has, at the target's scheme. It has the parts of
    SenderPage the interceptor asks for; no port is held, because nothing could answer the name."""

    def __init__(self, target_url: str) -> None:
        scheme = urlsplit(target_url).scheme
        self.url = f"{scheme}://agb{secrets.token_hex(8)}.example/{secrets.token_hex(16)}"
        self.lookalikes: dict[str, str] = {}
        self.expected = ""
        self.policy = ""        # the Content-Security-Policy of the page that is opened next

    @property
    def urls(self) -> list[str]:
        return [self.url]

    def owns(self, url: str) -> bool:
        return ScopePolicy.origin_of(url) == ScopePolicy.origin_of(self.url)

    def close(self) -> None:
        """Nothing is held."""


class Seat(Interceptor):
    """What one load may not do. From a click on (`click_held`), no request leaves at all."""

    obs: IsolationObservation
    sender: Any
    click_held = False

    async def intercept(self, route, request) -> bool:
        method, navigation = (request.method or "GET").upper(), bool(request.is_navigation_request())
        if self.sender.owns(request.url):
            await self._own_page(route, request, method, navigation)
            return True
        acts = method not in _HELD_READS or (
            ((request.resource_type or "").lower() in _SCRIPT_REQUESTS or navigation)
            and not self._own_address(request.url) and destructive_urls.state_change(request.url) is not None)
        leaves = navigation and self._top_window(request) and not self.obs.own_site
        if leaves:
            self.obs.took_the_window = True
        if not (acts or leaves or self.click_held):
            return False
        if acts:
            self.obs.writes.add(f"{method} {urlsplit(request.url).path or '/'}")
        if len(self.obs.requests) < _MAX_NOTED:
            self.obs.requests.append(PageRequest(method, request.url, held=True))
        await _IdentityRouter._drop_held(route, request)
        return True

    async def _own_page(self, route, request, method: str, navigation: bool) -> None:
        if not (navigation and method == "GET" and request.url == self.sender.expected):
            self.obs.blocked_requests.append("a request to the harness's own page")
            await _quietly(route.abort())
            return
        self.sender.expected = ""
        headers = {"content-type": "text/html; charset=utf-8", "cache-control": "no-store",
                   "referrer-policy": "no-referrer"}
        if self.sender.policy:
            headers["content-security-policy"] = self.sender.policy
        await route.fulfill(status=200, body=_OTHER_PAGE, headers=headers)


_LITERAL = re.compile(r'"(?:[^"\\\n]|\\.){1,400}"|\'(?:[^\'\\\n]|\\.){1,400}\'|(?<![\w.])-?\d{1,20}(?:\.\d{1,10})?(?![\w.])')


def literal_digests(text: str) -> set[str]:
    """The digest of every string and number written in a script or in JSON."""
    found: set[str] = set()
    for match in _LITERAL.finditer(text):
        raw = match[0]
        if raw[0] in "\"'":
            inner = raw[1:-1]
            if raw[0] == "'":
                inner = inner.replace("\\'", "'").replace('"', '\\"')
            try:
                raw = json.loads(f'"{inner}"')
            except ValueError:
                raw = inner
        found.add(_digest(raw))
        if len(found) >= 5000:
            break
    return found


class IsolationContext(ProbeContext):
    """One browser context: the captured identity on its own site, or a visitor of ours."""

    sender: Any
    _obs: IsolationObservation

    async def prepare(self) -> None:
        await self.router.install(self.context)
        await self.context.route_web_socket("**/*", self._deny_websocket)
        self.context.on("dialog", self._on_dialog)
        self.context.on("request", lambda r: self._waiting.add(r))
        self.context.on("requestfinished", lambda r: self._waiting.discard(r))
        self.context.on("requestfailed", lambda r: self._waiting.discard(r))

    async def _watched(self, url: str, run: Callable[[Seat], Awaitable[None]], *, own_site: bool = False
                       ) -> IsolationObservation:
        obs = self._obs = self.router.obs = IsolationObservation(url, own_site=own_site)
        if is_cancelled(self.router.cancel):
            obs.cancelled, obs.load_error = True, "cancelled before navigation"
            return obs
        self._waiting.clear()
        seat = self.router.probe = Seat(obs, self.sender, self.router.run_origin)
        try:
            await asyncio.wait_for(run(seat), self.page_seconds)
        except TimeoutError:
            obs.load_error = f"not finished within {self.page_seconds:g} s"
        except Exception as e:  # boundary: error recorded on the result
            obs.load_error = f"{type(e).__name__}: {str(e)[:300]}"
        finally:
            self.sender.expected = ""
            for page in list(self.context.pages):
                await _quietly(page.close())
            obs.cancelled = obs.cancelled or is_cancelled(self.router.cancel)
            if obs.not_followed and not obs.load_error:
                obs.load_error = f"the address leads where this run may not go ({obs.not_followed})"
            obs.navigation_bodies.clear()
            obs.set_cookies = list(getattr(self.router, "set_cookies", ()))
        return obs

    # -- on its own site ---------------------------------------------------------------

    async def own(self, url: str) -> IsolationObservation:
        """Open `url` as the captured identity in a window of its own."""
        async def run(seat: Seat) -> None:
            obs = seat.obs
            page = seat.page = await self.context.new_page()
            await page.set_viewport_size({"width": FRAME_WIDTH, "height": FRAME_HEIGHT})
            response = await self.router.goto(page, url, int(self.page_seconds * 1000))
            obs.navigation_status = response.status if response else None
            obs.final_url = page.url
            await self._settle(page)
            obs.lines = {_digest(x) for x in await page.evaluate(_STATE_JS, _MAX_LINES)}
            obs.literals = set().union(*map(literal_digests, obs.navigation_bodies[-1:]))
        return await self._watched(url, run, own_site=True)

    # -- from the other site -----------------------------------------------------------

    async def _ours(self, seat: Seat, policy: str = "") -> Any:
        page = seat.page = await self.context.new_page()
        await page.set_viewport_size({"width": FRAME_WIDTH, "height": FRAME_HEIGHT})
        self.sender.policy, self.sender.expected = policy, self.sender.url
        await page.goto(self.sender.url, timeout=self.page_seconds * 1000, wait_until="load")
        return page

    async def framed(self, url: str, *, sandbox: str = "", click: str | None = None,
                     quiet: bool = False) -> IsolationObservation:
        """Open `url` in a frame of our page. `click` "" tries the buttons a person sees until one
        acts; a digest clicks that button only; None clicks nothing. `quiet` clicks nothing and
        waits as long as a click would have taken."""
        async def run(seat: Seat) -> None:
            obs = seat.obs
            page = await self._ours(seat)
            await page.evaluate("([u, s]) => frame(u, s)", [url, sandbox])
            await self._settle(page)
            shown = next((f for f in page.frames if f.parent_frame == page.main_frame), None)
            if shown is None or not shown.url.startswith("http"):
                return
            obs.framed, obs.final_url = True, shown.url
            obs.lines = {_digest(x) for x in await shown.evaluate(_STATE_JS, _MAX_LINES)}
            controls = await shown.evaluate(_CONTROLS_JS)
            obs.controls = {_digest(c["name"]) for c in controls}
            if quiet:
                await self._settle(page)
                await page.wait_for_timeout(self.wait_ms)
            elif click is not None:
                await self._click(seat, page, [c for c in controls if click in ("", _digest(c["name"]))][:5])
        return await self._watched(url, run)

    async def _click(self, seat: Seat, page, controls: list[dict]) -> None:
        """Click each button until one would act. Every request is held from here on."""
        seat.click_held = True
        for control in controls:
            before = set(seat.obs.writes)
            await page.mouse.click(control["x"], control["y"])
            await page.wait_for_timeout(max(150, min(self.wait_ms, 600)))
            new = sorted(w for w in seat.obs.writes - before if not _SMALL_ACT.search(w.partition(" ")[2]))
            if new:
                seat.obs.clicked, seat.obs.act = _digest(control["name"]), new[0]
                return

    async def script(self, url: str, plan: dict[str, list[str]]) -> IsolationObservation:
        """Load `url` by a script tag of our page and read what it leaves there."""
        async def run(seat: Seat) -> None:
            page = await self._ours(seat)
            read = await page.evaluate("([u, p]) => readScript(u, p)", [url, plan])
            seat.obs.signs = {"script": read["how"]}
            ours = self.sender.url
            seat.obs.answers = answer_fields([[ours, read["fields"]]], ScopePolicy.origin_of(ours), (), ())
        return await self._watched(url, run)

    async def embedded(self, url: str) -> IsolationObservation:
        """What our page can tell of `url` in a frame, as an image and by a script tag."""
        async def run(seat: Seat) -> None:
            origin = urlsplit(self.router.run_origin)
            page = await self._ours(seat, f"frame-src {origin.scheme}://{origin.netloc}")
            await page.evaluate("u => frame(u, '')", url)
            await self._settle(page)
            signs = {f"frame: {k}": v for k, v in (await page.evaluate("() => frameSigns()")).items()}
            for kind, name in (("img", "image"), ("script", "script")):
                signs[name] = await page.evaluate("([k, u]) => tag(k, u)", [kind, url])
            seat.obs.signs = signs
        return await self._watched(url, run)

    async def window(self, url: str) -> IsolationObservation:
        """What our page can tell of `url` in a window it opened."""
        async def run(seat: Seat) -> None:
            page = await self._ours(seat)
            async with page.expect_popup(timeout=self.page_seconds * 1000) as opened:
                await page.evaluate("u => { openWindow(u); }", url)
            popup = await opened.value
            await popup.wait_for_load_state("load", timeout=self.page_seconds * 1000)
            await self._settle(page)
            seat.obs.signs = {f"window: {k}": v for k, v in (await page.evaluate("() => windowSigns()")).items()}
        return await self._watched(url, run)


# ---------------------------------------------------------------------------
# The login as the browser holds it
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CookieRule:
    """How the target set one cookie, as far as it decides where the cookie goes."""
    same_site: str = ""         # Strict | Lax | None | "" (not said: a browser takes Lax)
    secure: bool = False
    http_only: bool = False
    path: str = "/"
    kept: bool = True           # a browser refuses SameSite=None without Secure


def cookie_rules(set_cookies: Iterable[str]) -> dict[str, CookieRule]:
    """{cookie name: its rule} of Set-Cookie lines; the last one that sets a value counts."""
    rules: dict[str, CookieRule] = {}
    for line in set_cookies:
        name, _value, deletes = _cookie_pair(line)
        if not name or deletes:
            continue
        parts = {k.strip().lower(): v.strip() for k, _, v in (a.partition("=") for a in line.split(";")[1:])}
        same = {"strict": "Strict", "lax": "Lax", "none": "None"}.get(parts.get("samesite", "").lower(), "")
        secure = "secure" in parts
        if same == "None" and "partitioned" in parts:
            same = "Lax"        # its own jar per site it is embedded in: only a window finds the login
        path = parts.get("path", "")
        rules[name] = CookieRule(same, secure, "httponly" in parts, path if path.startswith("/") else "/",
                                 kept=same != "None" or secure)
    return rules


class IsolationProbe(PageProbe):
    """What PlaywrightDriver.page_probe yields for browser_isolation."""

    def __init__(self, target_url: str, **kw) -> None:
        super().__init__(target_url, **kw)
        self.sender.close()                     # no loopback port: ours is a name of its own
        self.target_url = target_url
        self.sender = OtherSite(target_url)     # type: ignore[assignment]

    async def own_context(self, headers: dict | None) -> IsolationContext:
        """The captured identity, as every other browser check sends it."""
        return await self._made(self._make_router(headers, OwnRouter))

    async def visitor(self, headers: dict, rules: dict[str, CookieRule] | None) -> IsolationContext:
        """Somebody who opens our page: signed in with the capture's cookies whose rule is known, or
        (`rules` None) not signed in."""
        plain = {k: v for k, v in headers.items() if k.lower() in ("user-agent", "accept-language")}
        router: Any = self._make_router(plain, VisitorRouter)
        router.other = self.sender
        router.withheld = withheld_values.withheld_reason(self.target_url, headers) if rules else ""
        made = await self._made(router)
        jar = visitor_cookies(self.target_url, headers, rules or {})
        if jar:
            await made.context.add_cookies(jar)
        return made

    async def _made(self, router) -> IsolationContext:
        context = await self._new_context()
        self._open.append((context, router))
        made = IsolationContext(context, router, self.sender, page_seconds=self.page_seconds,
                                wait_ms=self.wait_ms, watch_key=self._watch_key)
        await made.prepare()
        return made


def visitor_cookies(url: str, headers: dict, rules: dict[str, CookieRule]) -> list[dict]:
    """The capture's cookies for the browser's jar, each with its own rule."""
    named = next((v for k, v in headers.items() if k.lower() == "cookie"), "") or ""
    jar = []
    for part in named.split(";"):
        name, eq, value = part.strip().partition("=")
        rule = rules.get(name)
        if not eq or rule is None or not rule.kept:
            continue
        jar.append({"name": name, "value": value, "domain": urlsplit(url).hostname or "", "path": rule.path,
                    "secure": rule.secure, "httpOnly": rule.http_only,
                    **({"sameSite": rule.same_site} if rule.same_site else {})})
    return jar
