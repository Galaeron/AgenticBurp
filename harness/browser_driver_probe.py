"""Page probes for validators.browser_messages and client_injection: one page at a time in a
browser context, what its script did, what stands in its tree, and messages sent to it from a
page of ours at another origin.

Part of the browser driver: PlaywrightDriver.page_probe opens the browser and the contexts
(the only place that may), and hands them to `PageProbe`. Every request of the target still
goes through the identity router; `Interceptor` sits in front of it and only ever says no:

- our own page has a random address on a loopback port this module holds, so no other program
  can have it. For a handler that checks the origin badly it has a second one, at a host name
  that only looks like the target's. Both are answered here, in the browser: nothing is sent
  to either, and nothing listens on the port. A page is answered once per load, and only as
  the top navigation the probe itself makes; any other request to our origins is dropped;
- a request that is not a read is noted and dropped, and so is a script's read of an
  address that acts when read (destructive_urls);
- the top window's navigation to a host the probe watches for is noted and dropped, and so is
  any request that only our own markup can have caused (`bait`: a random host or path word).

Page data never leaves this module: a message the page answers with is kept as field names
with a digest of each value. No Playwright import; never imports the browser_driver facade.
"""
from __future__ import annotations

import asyncio
import hashlib
import html
import json
import re
import secrets
import socket
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Iterable
from urllib.parse import urlsplit

from harness import destructive_urls
from harness.browser_driver_policy import _quietly, is_cancelled
from harness.browser_driver_router import _IdentityRouter
from harness.browser_driver_uploads import _HELD_READS
from harness.run_context_scope import ScopePolicy
from harness.security import is_credential_header

_SCRIPT_REQUESTS = frozenset({"xhr", "fetch"})
_MAX_NOTED = 200
_MESSAGE_GAP_MS = 60
_ANSWER_WAIT_S = 5.0
_LOWEST_PORT = 10_081      # Chromium refuses some ports; the highest of them is 10080

_MARKER = re.compile(r"(?:alert:)?\d{10,14},https?://[\w.:\[\]-]{1,260}")    # "<product>,<origin>"

# Runs in every frame before the page's own script: which functions the window registers for
# messages, how many of our messages arrived, and which fetches leave the cookies out.
_WATCH_JS = """(() => {
  const state = {handlers: [], arrived: 0, omitted: []};
  const born = new Set(Object.getOwnPropertyNames(window));
  state.native = name => born.has(name) || name in Window.prototype;    // before any script of the page
  Object.defineProperty(window, %(key)s, {value: state});
  // A proxy keeps the name, length and "[native code]" text of the function it stands for.
  const watch = (fn, apply) => new Proxy(fn, {apply});
  const bound = new WeakMap();    // a bound function -> the function it was made from
  state.source = f => {
    while (bound.has(f)) f = bound.get(f);
    return f;
  };
  Function.prototype.bind = watch(Function.prototype.bind, (bind, fn, args) => {
    const made = Reflect.apply(bind, fn, args);
    if (args.length < 2) bound.set(made, fn);     // more arguments move the event: not readable
    return made;
  });
  const add = EventTarget.prototype.addEventListener;
  add.call(window, 'message', e => { if (%(senders)s.includes(e.origin)) state.arrived++; }, true);
  EventTarget.prototype.addEventListener = watch(add, (plain, target, args) => {
    if (args[0] === 'message' && args[1] && (target || window) === window && state.handlers.length < 20)
      state.handlers.push(args[1]);
    return Reflect.apply(plain, target, args);
  });
  const plain = window.fetch;
  if (plain) window.fetch = watch(plain, (fetch, self, args) => {
    const [input, init] = args;
    try {
      const how = (init && init.credentials) || (input && input.credentials);
      if (how === 'omit' && state.omitted.length < 50)
        state.omitted.push(new URL((input && input.url) || input, document.baseURI).href);
    } catch (e) { /* the page's own call decides what is wrong with it */ }
    return Reflect.apply(fetch, self, args);
  });
})();"""

_READ_WATCH_JS = """key => {
  const state = window[key];
  if (!state) return null;
  const all = state.handlers.slice();
  if (window.onmessage) all.push(window.onmessage);
  const text = f => {
    try { return Function.prototype.toString.call(state.source(typeof f === 'function' ? f : f.handleEvent)); }
    catch (e) { return ''; }
  };
  return {handlers: Array.from(new Set(all)).map(f => text(f).slice(0, 20000)),
          arrived: state.arrived, omitted: state.omitted};
}"""

_SENDER_PAGE = """<!doctype html><title>message check</title><script>
const answers = [];
let target = null;
addEventListener('message', e => {
  if (e.source !== target || answers.length >= 50) return;
  let data = e.data;
  if (typeof data === 'string') { try { data = JSON.parse(data); } catch (_) { /* text */ } }
  const fields = [];
  const walk = (value, path, depth) => {
    if (fields.length >= 60) return;
    if (value && typeof value === 'object') {
      if (depth < 5) for (const k of Object.keys(value).slice(0, 30))
        walk(value[k], path.concat(Array.isArray(value) ? '[]' : k), depth + 1);
    } else fields.push([path, typeof value === 'string' ? value : JSON.stringify(value)]);
  };
  walk(data, [], 0);
  answers.push([e.origin, fields]);
});
function openTarget(url) { target = window.open(url, '_blank'); }
function send(message, origin) { target.postMessage(message, origin); }
</script>"""


@dataclass(frozen=True)
class PageRequest:
    """One request the page's script or a form of it asked for."""
    method: str
    url: str
    header_names: tuple[str, ...] = ()   # credential headers the page itself set
    held: bool = False                   # noted and dropped, never sent
    cookies_omitted: bool = False        # fetch(..., {credentials: 'omit'})


@dataclass
class PageObservation:
    """What one load showed. `answers` maps a field name to the digests of its values."""
    url: str
    load_error: str = ""
    cancelled: bool = False
    requests_sent: int = 0
    navigation_status: int | None = None
    final_url: str = ""
    console: list[str] = field(default_factory=list)
    dialogs: list[str] = field(default_factory=list)
    requests: list[PageRequest] = field(default_factory=list)
    stopped_navigations: list[str] = field(default_factory=list)   # hosts
    blocked_requests: list[str] = field(default_factory=list)
    navigation_bodies: list[str] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    handlers: list[str] = field(default_factory=list)
    messages_sent: int = 0
    messages_arrived: int = 0
    answers: dict[str, set[str]] = field(default_factory=dict)
    baited: list[str] = field(default_factory=list)      # requests for our random hosts or words, dropped
    answered: set[str] = field(default_factory=set)      # which of the `marks` a raw answer held
    seen: dict = field(default_factory=dict)             # what the caller's `inspect` script returned

    @property
    def loaded(self) -> bool:
        return not self.load_error and not self.cancelled and self.requests_sent > 0

    def evidence_fields(self) -> dict:
        """The record kept as evidence: no page source and no page data. Of what the page logged
        or showed, only text of a marker's form is kept; the rest is counted."""
        def told(texts: list[str]) -> dict:
            return {"count": len(texts), "markers": [t for t in texts if _MARKER.fullmatch(t)][:20]}
        looked = {"baited_requests": self.baited[:10], "marks_in_answers": sorted(self.answered),
                  "seen": self.seen} if self.seen else {}
        return {**looked, "url": self.url, "final_url": self.final_url, "load_error": self.load_error,
                "navigation_status": self.navigation_status, "requests_sent": self.requests_sent,
                "console": told(self.console), "dialogs": told(self.dialogs),
                "requests": [f"{r.method} {r.url}{' (held)' if r.held else ''}"
                             for r in self.requests[:40]],
                "stopped_navigations": self.stopped_navigations[:10],
                "message_handlers": len(self.handlers), "messages_sent": self.messages_sent,
                "messages_arrived": self.messages_arrived, "answer_fields": sorted(self.answers)}


class SenderPage:
    """Our page's addresses, each with a random path: on a loopback port held for the probe's
    life, and at two names built around the target's own (`lookalikes`) for a handler that
    looks for the target's name anywhere in the origin, at its end or at its start."""

    def __init__(self, target_url: str) -> None:
        refused: list[socket.socket] = []
        try:
            while True:
                held = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                held.bind(("127.0.0.1", 0))
                if held.getsockname()[1] >= _LOWEST_PORT:
                    break
                refused.append(held)
        finally:
            for one in refused:
                one.close()
        self._held = held
        self.url = self._page(f"http://127.0.0.1:{held.getsockname()[1]}")
        self.lookalikes = self._lookalikes(target_url)
        self.expected = ""       # the one address the probe itself is opening now

    @staticmethod
    def _page(origin: str) -> str:
        return f"{origin}/{secrets.token_hex(16)}"

    def _lookalikes(self, target_url: str) -> dict[str, str]:
        """{"ends": page, "starts": page}; none for an address that is no name."""
        parts = urlsplit(target_url)
        host, word = (parts.hostname or "").lower(), "agb" + secrets.token_hex(4)
        if not host or ":" in host or host.rsplit(".", 1)[-1].isdigit():
            return {}
        port = f":{parts.port}" if parts.port else ""
        return {"ends": self._page(f"{parts.scheme}://{word}{host}{port}"),
                "starts": self._page(f"{parts.scheme}://{host}.{word}.example{port}")}

    @property
    def urls(self) -> list[str]:
        return [self.url, *self.lookalikes.values()]

    def owns(self, url: str) -> bool:
        return ScopePolicy.origin_of(url) in {ScopePolicy.origin_of(u) for u in self.urls}

    def close(self) -> None:
        self._held.close()


class Interceptor:
    """What one load may not do; asked by the router before its own decision."""

    def __init__(self, obs: PageObservation, sender: SenderPage, run_origin: str,
                 watched: Iterable[str] = (), bait: Iterable[str] = (), marks: Iterable[str] = ()) -> None:
        self.obs, self.sender, self.run_origin = obs, sender, run_origin
        self.watched = frozenset(h.lower() for h in watched)
        self.bait, self.marks = frozenset(w.lower() for w in bait), tuple(marks)
        self.page: Any = None       # the page under test
        self.stopped = asyncio.Event()      # a watched navigation was stopped: the load has its answer

    async def intercept(self, route, request) -> bool:
        """True when the request was answered or dropped here."""
        method = (request.method or "GET").upper()
        navigation = bool(request.is_navigation_request())
        if self.sender.owns(request.url):
            await self._own_page(route, request, method, navigation)
            return True
        if self.bait and self._baited(request.url):
            if len(self.obs.baited) < _MAX_NOTED:
                self.obs.baited.append(request.url)
            await _IdentityRouter._drop_held(route, request)
            return True
        if navigation and self.watched and self._top_window(request):
            host = (urlsplit(request.url).hostname or "").lower()
            if host in self.watched:
                self.obs.stopped_navigations.append(host)
                await _IdentityRouter._drop_held(route, request)
                self.stopped.set()
                return True
        scripted = (request.resource_type or "").lower() in _SCRIPT_REQUESTS
        held = method not in _HELD_READS or (
            (scripted or navigation) and not self._own_address(request.url)
            and destructive_urls.state_change(request.url) is not None)
        if (scripted or held) and len(self.obs.requests) < _MAX_NOTED:
            self.obs.requests.append(PageRequest(
                method, request.url, held=held,
                header_names=tuple(sorted(n for n in request.headers if is_credential_header(n)))))
        if held:
            await _IdentityRouter._drop_held(route, request)
        return held

    def _baited(self, url: str) -> bool:
        """A request for one of the bait words as the first label of its host, or as its whole path."""
        parts = urlsplit(url)
        return (parts.hostname or "").split(".", 1)[0] in self.bait or parts.path.strip("/").lower() in self.bait

    def note_answer(self, body: bytes) -> None:
        """Which of the marks an answer of the target holds, before any script of the page saw it:
        as they are, or written as character references or script escapes."""
        if self.marks:
            text = body.decode("latin-1")
            spelled = html.unescape(re.sub(r"\\(?:u00|x)([0-9a-fA-F]{2})", lambda m: chr(int(m[1], 16)), text))
            self.obs.answered.update(m for m in self.marks if m in text or m in spelled)

    async def _own_page(self, route, request, method: str, navigation: bool) -> None:
        if navigation and method == "GET" and request.url == self.sender.expected:
            self.sender.expected = ""
            await route.fulfill(status=200, body=_SENDER_PAGE, headers={
                "content-type": "text/html; charset=utf-8", "cache-control": "no-store",
                "referrer-policy": "no-referrer"})
            return
        self.obs.blocked_requests.append("a request to the harness's own page")
        await _quietly(route.abort())

    def _own_address(self, url: str) -> bool:
        return url.split("#", 1)[0] == self.obs.url.split("#", 1)[0]

    def _top_window(self, request) -> bool:
        try:
            return self.page is not None and request.frame == self.page.main_frame
        except Exception:  # boundary: Playwright accessor on a gone frame; not the page's own window
            return False


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


_FIELD_NAME = re.compile(r"[A-Za-z_][\w-]{0,40}|\[\]")
_POST_CALL = re.compile(r"postMessage\s*\(([^;]{0,600})")
_QUOTED = re.compile(r"""(["'`])((?:\\.|(?!\1).){1,200})\1""")


def answer_fields(answers: list, origin: str, sent: Iterable[str], sources: Iterable[str]) -> dict[str, set[str]]:
    """{field name: digests of its values} of the answers that came from `origin`. Left out:
    empty values and flags, what we sent ourselves, and text written in a postMessage call
    of the page's source. A key that is no plain name may be data itself: "(key)"."""
    ours = {v for v in sent if len(v) >= 3}
    written = {m[2] for text in sources for call in _POST_CALL.findall(text)
               for m in _QUOTED.finditer(call)}
    out: dict[str, set[str]] = {}
    for came_from, fields in answers:
        if ScopePolicy.origin_of(came_from) != origin:
            continue
        for path, value in fields:
            text = value or ""
            if text in ("", "null", "true", "false", "undefined") or text in written \
                    or any(v in text for v in ours):
                continue
            name = ".".join(p if _FIELD_NAME.fullmatch(str(p)) else "(key)" for p in path) or "(text)"
            out.setdefault(name, set()).add(_digest(text))
    return out


def _strings(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, str) and value[:1] == "{":
        try:
            return _strings(json.loads(value))
        except ValueError:
            return [value]
    return [value] if isinstance(value, str) else []


class ProbeContext:
    """One browser context with its identity; loads one page at a time in it."""

    def __init__(self, context, router: _IdentityRouter, sender: SenderPage, *,
                 page_seconds: float, wait_ms: int, watch_key: str) -> None:
        self.context, self.router, self.sender = context, router, sender
        self.page_seconds, self.wait_ms, self.watch_key = page_seconds, wait_ms, watch_key
        self._obs = PageObservation("")
        self._waiting: set[Any] = set()     # requests of the page with no answer yet

    async def prepare(self) -> None:
        self.router.script_sources = []
        await self.router.install(self.context)
        await self.context.route_web_socket("**/*", self._deny_websocket)
        origins = [f"{u.scheme}://{u.netloc}" for u in map(urlsplit, self.sender.urls)]
        await self.context.add_init_script(_WATCH_JS % {
            "key": json.dumps(self.watch_key), "senders": json.dumps(origins)})
        self.context.on("console", self._on_console)
        self.context.on("dialog", self._on_dialog)
        self.context.on("request", lambda r: self._waiting.add(r))
        self.context.on("requestfinished", lambda r: self._waiting.discard(r))
        self.context.on("requestfailed", lambda r: self._waiting.discard(r))

    async def _deny_websocket(self, socket_route) -> None:
        self._obs.blocked_requests.append("WebSocket denied by browser proof policy")
        await socket_route.close()

    def _on_console(self, message) -> None:
        if len(self._obs.console) < _MAX_NOTED:
            self._obs.console.append(message.text[:2000])

    async def _on_dialog(self, dialog) -> None:
        if len(self._obs.dialogs) < _MAX_NOTED:
            self._obs.dialogs.append(f"{dialog.type}:{dialog.message[:2000]}")
        await _quietly(dialog.dismiss())

    async def load(self, url: str, *, watched: Iterable[str] = (), bait: Iterable[str] = (),
                   marks: Iterable[str] = (),
                   inspect: tuple[str, Callable[[PageObservation], dict]] | None = None) -> PageObservation:
        """Open `url` as the captured identity and wait; nothing is sent to the page. `inspect`: a
        script that reads the finished page, and what makes its argument from the observation."""
        async def run(seat: Interceptor) -> None:
            await self._load(seat, inspect)
        return await self._bounded(url, watched, run, bait, marks)

    async def message(self, url: str, messages: list, *, sender: str = "") -> PageObservation:
        """Open `url` from our own page and send it `messages`, in order (none: listen only).
        `sender` is the address of our page, one of SenderPage.urls (default: the port's)."""
        async def run(seat: Interceptor) -> None:
            await self._message(seat, messages, sender or self.sender.url)
        return await self._bounded(url, (), run)

    async def _bounded(self, url: str, watched: Iterable[str],
                       run: Callable[[Interceptor], Awaitable[None]], bait: Iterable[str] = (),
                       marks: Iterable[str] = ()) -> PageObservation:
        obs = self._obs = self.router.obs = PageObservation(url)
        if is_cancelled(self.router.cancel):
            obs.cancelled, obs.load_error = True, "cancelled before navigation"
            return obs
        self._waiting.clear()
        seat = self.router.probe = Interceptor(obs, self.sender, self.router.run_origin, watched,
                                                     bait, marks)
        try:
            await asyncio.wait_for(self._until_stopped(seat, run), self.page_seconds)
        except TimeoutError:
            obs.load_error = f"not finished within {self.page_seconds:g} s"
        except Exception as e:  # boundary: error recorded on the result
            # A page that leaves while it loads interrupts its own load: that is the observation.
            if not obs.stopped_navigations:
                obs.load_error = f"{type(e).__name__}: {str(e)[:300]}"
        finally:
            self.sender.expected = ""
            for page in list(self.context.pages):
                await _quietly(page.close())
            obs.cancelled = obs.cancelled or is_cancelled(self.router.cancel)
        return obs

    async def _settle(self, page) -> None:
        """Let the page work for `wait_ms`, and longer (at most _ANSWER_WAIT_S) while an answer
        it asked for is still on its way, plus a moment to use it."""
        await page.wait_for_timeout(self.wait_ms)
        until = asyncio.get_running_loop().time() + _ANSWER_WAIT_S
        late = bool(self._waiting)
        while self._waiting and asyncio.get_running_loop().time() < until:
            await asyncio.sleep(0.05)
        if late:
            await page.wait_for_timeout(min(self.wait_ms, 200))

    @staticmethod
    async def _until_stopped(seat: Interceptor, run: Callable[[Interceptor], Awaitable[None]]) -> None:
        """Run the load to its end, or until a watched navigation was stopped: a page that leaves
        while it loads never finishes loading."""
        work, stopped = asyncio.ensure_future(run(seat)), asyncio.ensure_future(seat.stopped.wait())
        try:
            await asyncio.wait({work, stopped}, return_when=asyncio.FIRST_COMPLETED)
            if work.done():
                work.result()
        finally:
            work.cancel()
            stopped.cancel()
            await asyncio.gather(work, stopped, return_exceptions=True)

    async def _load(self, seat: Interceptor,
                    inspect: tuple[str, Callable[[PageObservation], dict]] | None = None) -> None:
        page = seat.page = await self.context.new_page()
        response = await self.router.goto(page, seat.obs.url, int(self.page_seconds * 1000))
        seat.obs.navigation_status = response.status if response else None
        await self._settle(page)
        await self._read_page(page, seat.obs)
        if inspect is not None:
            script, argument = inspect
            seat.obs.seen = await page.evaluate(script, {**argument(seat.obs), "key": self.watch_key}) or {}

    async def _message(self, seat: Interceptor, messages: list, sender: str) -> None:
        obs, limit = seat.obs, int(self.page_seconds * 1000)
        ours = await self.context.new_page()
        self.sender.expected = sender
        await self.router.goto(ours, sender, limit)
        async with ours.expect_popup(timeout=limit) as opened:
            await ours.evaluate("url => { openTarget(url); }", obs.url)
        page = seat.page = await opened.value
        await page.wait_for_url(lambda u: u != "about:blank", timeout=limit, wait_until="load")
        await self._settle(page)
        if ScopePolicy.origin_of(page.url) != self.router.run_origin:
            raise RuntimeError("the page left its own origin; nothing was sent to it")
        for message in messages:
            if is_cancelled(self.router.cancel):
                break
            await ours.evaluate("([m, origin]) => { send(m, origin); }", [message, self.router.run_origin])
            obs.messages_sent += 1
            await ours.wait_for_timeout(_MESSAGE_GAP_MS)
        if messages:
            await self._settle(ours)
        await self._read_page(page, obs)
        obs.answers = answer_fields(await ours.evaluate("() => answers"), self.router.run_origin,
                                    _strings({str(i): m for i, m in enumerate(messages)}),
                                    obs.scripts + obs.handlers)

    async def _read_page(self, page, obs: PageObservation) -> None:
        obs.final_url = page.url
        obs.scripts = [body for _url, body in self.router.script_sources or []] + obs.navigation_bodies
        seen = await page.evaluate(_READ_WATCH_JS, self.watch_key)
        if not isinstance(seen, dict):
            return
        obs.handlers = [h for h in seen["handlers"] if isinstance(h, str)]
        obs.messages_arrived = int(seen["arrived"])
        omitted = set(seen["omitted"])
        obs.requests = [PageRequest(r.method, r.url, r.header_names, r.held, r.url in omitted)
                        for r in obs.requests]


class PageProbe:
    """What PlaywrightDriver.page_probe yields: contexts of one browser, one page at a time."""

    def __init__(self, target_url: str, *, new_context: Callable[[], Awaitable[Any]],
                 close_context: Callable[[Any], Awaitable[None]],
                 make_router: Callable[[dict | None], _IdentityRouter],
                 page_seconds: float, wait_ms: int) -> None:
        self._new_context, self._close_context, self._make_router = new_context, close_context, make_router
        self.page_seconds, self.wait_ms = page_seconds, wait_ms
        self.sender = SenderPage(target_url)
        self._watch_key = "_" + secrets.token_hex(8)
        self._open: list[tuple[Any, _IdentityRouter]] = []

    async def context(self, headers: dict | None) -> ProbeContext:
        """A fresh context that acts as `headers`' identity (None: nobody)."""
        router = self._make_router(headers)
        context = await self._new_context()
        self._open.append((context, router))
        made = ProbeContext(context, router, self.sender, page_seconds=self.page_seconds,
                            wait_ms=self.wait_ms, watch_key=self._watch_key)
        await made.prepare()
        return made

    async def aclose(self) -> None:
        try:
            for context, router in self._open:
                await _quietly(self._close_context(context))
                await _quietly(router.aclose())
        finally:
            self.sender.close()
