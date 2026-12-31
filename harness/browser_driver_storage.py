"""What a page keeps in the browser, and what its script policy and its worker let in
(validators.browser_storage).

Part of the browser driver, on top of browser_driver_tunnel: PlaywrightDriver.storage_probe starts the
browser whose only way out is the tunnel and hands its contexts to `StorageProbe`. Its network is the
browser's own, so its cache, its stores and its service workers work as they do for a person, and
every request of a page or a worker is decided by the identity router.

`TunnelSeat` stands in front of the router and only ever says no, with one exception a caller has
to arm: the logout of a login the check made itself, and only one
that ends that session alone; or one sign-in through the page's own form (browser_driver_login).
It answers two kinds of address here, in the browser, and never sends them: our own scripts, at a random
name nobody has, and an empty page at a random path of the target's origin, from which its stores can be read.

A stored value leaves this module only in `Stored.value`, which has no place in a record: evidence
names the kind of store, the key and a digest. Page text is kept as digests of its lines.
No Playwright import; never imports the browser_driver facade.
"""
from __future__ import annotations

import asyncio
import json
import re
import secrets
import tempfile
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from harness import destructive_urls, listed_accounts
from harness.browser_driver_isolation import _STATE_JS, CookieRule, visitor_cookies
from harness.browser_driver_login import FormLogin
from harness.browser_driver_policy import _quietly, is_cancelled
from harness.browser_driver_probe import _digest, PageObservation
from harness.browser_driver_router import _IdentityRouter
from harness.browser_driver_tunnel import BrowserTunnel, TunnelKeys, TunnelRouter, context_options
from harness.browser_driver_uploads import _HELD_READS
from harness.run_context_scope import ScopePolicy

_MAX_LINES = 400
_MAX_STORED = 400
_LOGOUT_SECONDS = 5.0
_ANSWER_SECONDS = 5.0
_WORKER_SECONDS = 8.0          # what a worker that has our script gets to answer, on a slow machine
_PLAIN_NAME = re.compile(r"[A-Za-z_/][\w.:/-]{0,60}|\[\]")
_LONG_WORD = re.compile(r"[A-Za-z0-9]{17,}|\d{5,}")
_LOGOUT = re.compile(r"log[-_ ]?(?:out|off)|sign[-_ ]?out|abmelden|ausloggen|session/(?:end|destroy)|"
                     r"(?=.*(?:token|session|oauth)).*revoke", re.I)
# Words of a logout that ends more than the session it is sent with: the operator's would go too.
_WIDE = frozenset("all every everywhere everything other others devices sessions global globally "
                  "alle allen alles überall ueberall andere anderen geräte geräten geraete geraeten sitzungen".split())
_WIDE_JOINED = re.compile(r"(?:log|sign)[-_ ]?(?:out|off)[-_ ]?(?:of)?(?:all|every|other|global)", re.I)

# Before any script of a page: the function our markers call, and which workers the page asks for.
_WATCH_JS = """(() => {
  const state = {ran: [], workers: [], asked: []};
  Object.defineProperty(window, %(key)s, {value: state});
  Object.defineProperty(window, %(mark)s, {value: n => { if (state.ran.length < 50) state.ran.push(String(n)); }});
  const box = window.ServiceWorkerContainer && ServiceWorkerContainer.prototype;
  if (!box) return;
  const plain = box.register;
  box.register = new Proxy(plain, {apply(fn, self, args) {
    try {
      if (state.workers.length < 20) state.workers.push({
        script: new URL(String(args[0]), document.baseURI).href,
        scope: args[1] && args[1].scope ? new URL(args[1].scope, document.baseURI).href : ''});
    } catch (e) { /* the page's own call decides what is wrong with it */ }
    const made = Reflect.apply(fn, self, args);
    if (state.asked.length < 20) state.asked.push(made.catch(() => null));
    return made;
  }});
})();"""

# Everything script can read of the origin's stores, as [store, key, [path], text]. Session storage
# belongs to one tab, so it is there only in the page itself.
_STORES_JS = """async max => {
  const out = [];
  const walk = (store, key, path, value, depth) => {
    if (out.length >= max || value === null || value === undefined) return;
    if (typeof value === 'string') {
      const text = value.trim();
      if (depth < 6 && /^[\\[{"]/.test(text)) {
        try { return walk(store, key, path, JSON.parse(text), depth + 1); } catch (e) { /* plain text */ }
      }
      out.push([store, key, path, value.slice(0, 8000)]);
    } else if (typeof value === 'object') {
      if (depth > 5 || value instanceof ArrayBuffer || ArrayBuffer.isView(value) || value instanceof Blob
          || (window.CryptoKey && value instanceof CryptoKey)) return;
      for (const k of Object.keys(value).slice(0, 60))
        walk(store, key, path.concat(Array.isArray(value) ? '[]' : k), value[k], depth + 1);
    } else if (typeof value === 'number') out.push([store, key, path, String(value)]);
  };
  for (const [name, box] of [['localStorage', () => localStorage], ['sessionStorage', () => sessionStorage]])
    try { for (const k of Object.keys(box()).slice(0, 100)) walk(name, k, [], box().getItem(k), 0); } catch (e) { /* denied */ }
  try {
    for (const {name} of (await indexedDB.databases()).slice(0, 10)) {
      const db = await new Promise((ok, no) => { const r = indexedDB.open(name); r.onsuccess = () => ok(r.result); r.onerror = r.onblocked = no; });
      for (const store of Array.from(db.objectStoreNames).slice(0, 10)) {
        const at = db.transaction(store).objectStore(store);
        const get = r => new Promise((ok, no) => { r.onsuccess = () => ok(r.result); r.onerror = no; });
        const [keys, rows] = await Promise.all([get(at.getAllKeys(null, 50)), get(at.getAll(null, 50))]);
        rows.forEach((row, i) => walk('IndexedDB', name + '/' + store, [typeof keys[i] === 'string' ? keys[i] : '[]'], row, 0));
      }
      db.close();
    }
  } catch (e) { /* none, or not readable */ }
  try {
    for (const name of (await caches.keys()).slice(0, 10)) {
      const box = await caches.open(name);
      for (const request of (await box.keys()).slice(0, 20)) {
        const answer = await box.match(request);
        if (answer) walk('Cache Storage', new URL(request.url).pathname, [], (await answer.text()).slice(0, 200000), 0);
      }
    }
  } catch (e) { /* none */ }
  return out;
}"""

# The controls that read as a logout, by the address they lead to first, else by their text. Which one
# is pressed is decided in Python (`ends_every_session`).
_LOGOUT_JS = """key => {
  const word = /log[-_ ]?(out|off)|sign[-_ ]?out|abmelden|ausloggen/i, first = [], second = [];
  for (const el of document.querySelectorAll('a[href], button, input[type=submit], input[type=button], [role=button]')) {
    const form = el.form, r = el.getBoundingClientRect();
    if (el.disabled || r.width < 4 || r.height < 4) continue;
    const to = el.href || el.getAttribute('formaction') || (form && form.getAttribute('action')) || '';
    const said = [el.innerText || el.value || '', el.getAttribute('aria-label') || '', el.title || '', el.id || '', el.name || ''].join(' ');
    if (word.test(to)) first.push([el, to, said]); else if (word.test(said)) second.push([el, to, said]);
  }
  window[key].outs = first.concat(second);
  return window[key].outs.map(([el, to, said]) => [to, said]);
}"""

# Asks every worker this origin has here for our mark.
_ASK_WORKERS_JS = """async ([key, wait]) => {
  const answers = [], state = window[key];
  await Promise.race([Promise.all(state ? state.asked : []), new Promise(done => setTimeout(done, 3 * wait))]);
  const all = navigator.serviceWorker ? await navigator.serviceWorker.getRegistrations() : [];
  for (const reg of all.slice(0, 5)) {
    const worker = reg.active || reg.waiting || reg.installing;
    if (!worker) continue;
    const said = await new Promise(done => {
      const line = new MessageChannel();
      line.port1.onmessage = e => done(String(e.data).slice(0, 100));
      worker.postMessage('agb', [line.port2]);
      setTimeout(() => done(''), wait);
    });
    answers.push({scope: reg.scope, script: worker.scriptURL, said});
  }
  return answers;
}"""

_REGISTER_JS = """async ([script, wait]) => {
  try {
    const reg = await navigator.serviceWorker.register(script);
    const worker = reg.installing || reg.waiting || reg.active;
    if (worker && worker.state !== 'activated') await Promise.race([
      new Promise(done => worker.addEventListener('statechange', () => { if (/activated|redundant/.test(worker.state)) done(); })),
      new Promise(done => setTimeout(done, wait))]);
    return '';
  } catch (e) { return String(e.name || 'refused'); }
}"""


@dataclass(frozen=True)
class Stored:
    """One text in a store of the browser. `value` is for one use: asking the target whether it works."""
    store: str                      # localStorage | sessionStorage | IndexedDB | Cache Storage
    key: str
    value: str = field(repr=False)

    @property
    def digest(self) -> str:
        return _digest(self.value)[:16]

    @property
    def place(self) -> str:
        return f"{self.store} {self.key!r}"


@dataclass
class StorageObservation(PageObservation):
    """What one visit showed: names, digests and counts."""
    lines: set[str] = field(default_factory=set)            # digests of the lines a person would see
    account: set[str] = field(default_factory=set)          # `lines` as they were before a logout
    stored: list[Stored] = field(default_factory=list, repr=False)
    asked: list[str] = field(default_factory=list)          # addresses the browser asked the network for
    held: list[str] = field(default_factory=list)           # "POST /path": noted and dropped
    policy: str = ""                                        # the page's own Content-Security-Policy
    ran: set[str] = field(default_factory=set)              # what our marker function was called with
    fetched: set[str] = field(default_factory=set)          # which of our own scripts were asked for
    workers: list[dict] = field(default_factory=list)       # {script, scope}: what the page registers
    answers: list[dict] = field(default_factory=list)       # type: ignore[assignment]  # what each worker said
    signed_out: str = ""                                    # how the logout went, or "" when it did not
    only_wide: bool = False                                 # the logout there is ends every session of the account
    way: str = ""                                           # how the page was opened again
    asked_again: bool = False                               # the target was asked for it then
    placed: bool = False                                    # an element of our name stands in the page
    refused: str = ""                                       # the browser's word for a worker it did not take
    with_password: list[Stored] = field(default_factory=list, repr=False)       # texts that hold the typed password

    def evidence_fields(self) -> dict:
        return {"url": self.url, "load_error": self.load_error, "navigation_status": self.navigation_status,
                "requests_sent": self.requests_sent, "lines_of_text": len(self.lines),
                "stored": sorted({f"{s.place} sha256:{s.digest}" for s in self.stored})[:40],
                "held": self.held[:20], "marker_ran": sorted(self.ran)[:10], "own_scripts_fetched": sorted(self.fetched),
                "workers": self.workers[:5], "worker_answers": self.answers[:5], "signed_out": self.signed_out,
                "opened_again": self.way, "target_asked_again": self.asked_again,
                "blocked_requests": self.blocked_requests[:10]}


class TunnelSeat:
    """What one visit may not do; asked by the router before its own decision."""

    def __init__(self, obs: StorageObservation, router: TunnelRouter, probe: "StorageProbe") -> None:
        self.obs, self.router, self.probe = obs, router, probe
        # Armed by a caller that may end the session it made: (gate capability, case).
        self.logout: tuple[str, str] | None = None
        self.logged_out = asyncio.Event()
        self.sign_in: FormLogin | None = None       # one sign-in through the page's form

    async def intercept(self, route, request) -> bool:
        method, url = request.method, request.url.split("#", 1)[0]
        ours = self.probe.answer(url)
        if ours is not None or self.probe.owns(url):
            if ours is None:
                self.obs.blocked_requests.append("a request to the harness's own name")
                await route.abort()
                return True
            if ScopePolicy.origin_of(url) != self.router.run_origin:
                self.obs.fetched.add(urlsplit(url).path)
            kind, body = ours
            await route.fulfill(status=200, body=body, headers={
                "content-type": kind, "cache-control": "no-store", "access-control-allow-origin": "*"})
            return True
        if self.sign_in is not None and await self.sign_in.decide(self, route, request):
            return True
        self.obs.asked.append(url)
        ends = self._ends_session(method, url)
        if ends and self.logout is not None and not ends_every_session(url, body=request.post_data_buffer):
            await self._log_out(route, request)
            return True
        if ends and self.logout is not None:
            self.obs.only_wide = True
        acts = method not in _HELD_READS or (ends and url != self.obs.url.split("#", 1)[0]) or (
            url != self.obs.url.split("#", 1)[0] and request.resource_type in ("document", "fetch", "xhr")
            and destructive_urls.state_change(url) is not None)
        if acts:
            if len(self.obs.held) < 50:
                self.obs.held.append(f"{method} {urlsplit(url).path or '/'}")
            await _IdentityRouter._drop_held(route, request)
        return acts

    def note_answer(self, body: bytes) -> None:
        """Nothing is looked for in raw answers."""

    def _ends_session(self, method: str, url: str) -> bool:
        path = urlsplit(url).path
        return (ScopePolicy.origin_of(url) == self.router.run_origin and bool(_LOGOUT.search(path))
                and method in ("GET", "HEAD", "POST", "PUT", "DELETE"))

    async def _log_out(self, route, request) -> None:
        """The logout the page itself offers, of a session the check made."""
        capability, case_ref = self.logout or ("", "")
        self.logout = None
        response = await self.send_own(route, request, "logout", capability, case_ref)
        if isinstance(response, str):
            return
        if response.status_code < 400:
            self.obs.signed_out = f"{request.method} {urlsplit(request.url).path} answered {response.status_code}"
        else:
            self.obs.blocked_requests.append(f"the logout answered {response.status_code}")
        self.logged_out.set()

    async def send_own(self, route, request, what: str, capability: str, case_ref: str, *,
                       own_login: bool = False) -> Any:
        """The one act of a visit, a logout or a login. It passes scope, policy and budget as a page's own request,
        and the gate as a write of the check. `own_login` marks the declared login a
        check typed: it may go to a listed login's address, for a listed account only with its own declared password.
        The answer, which the page has too, or why there is none."""
        gate, method = self.router.gate, request.method
        if gate is None or not gate.config.allow_mutating_replay:
            refused = f"a {what} needs validators.allow_mutating_replay"
        else:
            verdict = gate.authorize(validator_name=capability, method="POST", url=request.url, finding_id=case_ref)
            refused = "" if verdict.allowed else verdict.reason
        run = self.router.run_context if own_login else None
        if not refused and run is not None:
            refused = listed_accounts.refusal(run, capability, request.url, request.post_data_buffer)
        if not refused:
            decision = await self.router._decide_send(request.url, "GET" if method == "GET" else method, "fetch", False,
                                                      dict(request.headers), request.post_data_buffer, **({"own_login": True} if run is not None else {}))
            refused = "" if decision.allow else decision.reason
        if refused:
            self.obs.blocked_requests.append(f"the {what} was not sent: {refused}")
            await _IdentityRouter._drop_held(route, request)
            return f"the {what} was not sent: {refused}"
        self.obs.requests_sent += 1
        try:
            response = await self.router._send(request.url, method, dict(request.headers), request.post_data_buffer, {})
        except Exception as e:  # boundary: a logout that was not answered is no logout, and a login no login
            self.obs.blocked_requests.append(f"the {what} was not answered ({type(e).__name__})")
            await route.abort()
            return f"the {what} was not answered ({type(e).__name__})"
        await route.fulfill(status=response.status_code, body=response.content,
                            headers=self.router._response_headers(response, request.url))
        return response


def _wide(text: str) -> bool:
    spread = re.sub(r"([a-zäöü])([A-ZÄÖÜ])", r"\1 \2", unquote(text))
    return bool(_WIDE & set(re.split(r"[^a-zäöüß]+", spread.lower())) or _WIDE_JOINED.search(spread))


def ends_every_session(address: str, said: str = "", body: bytes | str | None = None) -> bool:
    """Whether a logout names more than its own session: in its address, its text or its body."""
    split = urlsplit(address)
    if _wide(f"{split.path} {split.query}") or _wide(said):
        return True
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else body or ""
    try:
        fields = _pairs(json.loads(text))
    except ValueError:
        fields = parse_qsl(text, keep_blank_values=True) or [("", text)]
    # A long value is a token, not a word; and `all=false` asks for the opposite.
    return any((_wide(name) and value.strip().lower() not in ("false", "0", "no", "off", "none", "null"))
               or (len(value) <= 40 and _wide(value)) for name, value in fields)


def _pairs(value: Any, name: str = "") -> list[tuple[str, str]]:
    if isinstance(value, dict):
        return [x for k, v in value.items() for x in _pairs(v, str(k))]
    if isinstance(value, list):
        return [x for v in value for x in _pairs(v, name)]
    return [(name, str(value))]


def _name(text: str) -> str:
    """A key as a report may show it: a name that looks like data is cut to its kind."""
    return text if _PLAIN_NAME.fullmatch(text) and not _LONG_WORD.search(text) else "(name not shown)"


class TunnelContext:
    """One browser context with its own tunnel and identity."""

    def __init__(self, probe: "StorageProbe", context, router: TunnelRouter, tunnel: BrowserTunnel) -> None:
        self.probe, self.context, self.router, self.tunnel = probe, context, router, tunnel

    async def visit(self, url: str, steps: Callable[[Any, StorageObservation, TunnelSeat], Awaitable[None]] | None = None,
                    *, rewrite: Callable[[str, dict, bytes], bytes] | None = None, seconds: float = 0) -> StorageObservation:
        """Open `url`, let it work, read it, and then do what the caller wants with the open page."""
        obs = StorageObservation(url)
        if is_cancelled(self.router.cancel):
            obs.cancelled, obs.load_error = True, "cancelled before navigation"
            return obs
        self.router.obs, self.router.rewrite = obs, rewrite
        seat = self.router.probe = TunnelSeat(obs, self.router, self.probe)
        limit = seconds or self.probe.page_seconds
        try:
            await asyncio.wait_for(self._visit(obs, seat, steps), limit)
        except TimeoutError:
            obs.load_error = f"not finished within {limit:g} s"
        except Exception as e:  # boundary: error recorded on the result
            obs.load_error = f"{type(e).__name__}: {str(e)[:300]}"
        finally:
            for page in list(self.context.pages):
                await _quietly(page.close())
            obs.cancelled = obs.cancelled or is_cancelled(self.router.cancel)
            obs.blocked_requests += self.tunnel.refused
            self.tunnel.refused = []
        return obs

    async def _visit(self, obs: StorageObservation, seat: TunnelSeat, steps) -> None:
        page = await self.context.new_page()
        page.on("dialog", lambda d: asyncio.ensure_future(_quietly(d.accept())))
        response = await self.tunnel.goto(page, obs.url, timeout=self.probe.page_seconds * 1000, wait_until="load")
        obs.navigation_status, obs.final_url = (response.status if response else None), page.url
        if response is not None:
            obs.policy = (await response.all_headers()).get("content-security-policy", "")
        await self.settle(page)
        await self.read(page, obs)
        if steps is not None:
            await steps(page, obs, seat)

    async def settle(self, page) -> None:
        """Let the page work, and longer while an answer it asked for is on its way (at most _ANSWER_SECONDS)."""
        await page.wait_for_timeout(self.probe.wait_ms)
        until = asyncio.get_running_loop().time() + _ANSWER_SECONDS
        late = bool(self.tunnel.working)
        while self.tunnel.working and asyncio.get_running_loop().time() < until:
            await asyncio.sleep(0.05)
        if late:
            await page.wait_for_timeout(min(self.probe.wait_ms, 200))

    async def read(self, page, obs: StorageObservation) -> None:
        obs.lines = await self.shown(page)
        obs.placed = await page.evaluate("name => !!document.querySelector(name)", self.probe.mark)
        state = await page.evaluate("key => window[key] || null", self.probe.key)
        if isinstance(state, dict):
            obs.ran |= {str(n) for n in state["ran"]}
            obs.workers = [w for w in state["workers"] if isinstance(w, dict)]

    @staticmethod
    async def shown(page) -> set[str]:
        return {_digest(x) for x in await page.evaluate(_STATE_JS, _MAX_LINES)}

    async def stores(self, page) -> list[Stored]:
        rows = await page.evaluate(_STORES_JS, _MAX_STORED)
        return [Stored(store, ".".join([_name(str(key)), *(_name(str(p)) for p in path)]), str(value))
                for store, key, path, value in rows]

    async def empty_page(self) -> Any:
        """A page of the target's origin that nobody was asked for."""
        page = await self.context.new_page()
        await self.tunnel.goto(page, self.probe.empty_url, timeout=self.probe.page_seconds * 1000, wait_until="load")
        return page

    async def workers_say(self, page, seconds: float = 1.0) -> list[dict]:
        return await page.evaluate(_ASK_WORKERS_JS, [self.probe.key, int(seconds * 1000)])

    # -- a logout, and what is left ----------------------------------------------------

    async def after_logout(self, url: str, capability: str, case_ref: str, *, look_again: bool) -> StorageObservation:
        """Open `url`, press the logout the page offers, then read the stores (`stored`) or
        (`look_again`) open the page again without asking for it: `lines` is what it shows then."""
        async def steps(page, obs: StorageObservation, seat: TunnelSeat) -> None:
            seat.logout = (capability, case_ref)
            before = obs.account = set(obs.lines)
            offered = await page.evaluate(_LOGOUT_JS, self.probe.key)
            own = next((i for i, (to, said) in enumerate(offered) if not ends_every_session(to, said)), None)
            if own is None:
                obs.only_wide = bool(offered)
                obs.blocked_requests.append("the page offers no logout of one session only")
                return
            await page.evaluate("([key, i]) => { window[key].outs[i][0].click(); }", [self.probe.key, own])
            try:
                await asyncio.wait_for(seat.logged_out.wait(), _LOGOUT_SECONDS)
            except TimeoutError:
                pass
            seat.logout = None
            await self.settle(page)
            if not obs.signed_out and not obs.blocked_requests and before - await self.shown(page):
                obs.signed_out = "the page signed out by itself, without a request"
            if not obs.signed_out:
                return
            if look_again:
                await self._open_again(page, obs, url)
            else:
                obs.stored = await self.stores(page)
        return await self.visit(url, steps, seconds=2 * self.probe.page_seconds)

    async def look_again(self, url: str) -> StorageObservation:
        """The same as after_logout(look_again=True) for a visitor who never signed in."""
        async def steps(page, obs: StorageObservation, seat: TunnelSeat) -> None:
            await self._open_again(page, obs, url)
        return await self.visit(url, steps, seconds=2 * self.probe.page_seconds)

    async def _to_empty(self, page) -> None:
        """To our empty page. The page a logout leads to may only now arrive and take our step's place: then once more."""
        for left in (2, 1, 0):
            try:
                await self.tunnel.goto(page, self.probe.empty_url, timeout=self.probe.page_seconds * 1000)
                return
            except Exception as e:  # boundary: any other error goes on to the visit's own handler
                if not left or "interrupted by another navigation" not in str(e):
                    raise
            await page.wait_for_load_state("load", timeout=self.probe.page_seconds * 1000)

    async def _back(self, page) -> bool:
        """One step back; False when the browser shows its own error page there. It does so for the answer of a POST, the
        logout, that it did not keep and does not ask for twice; the account's page lies behind it."""
        try:
            await page.go_back(timeout=self.probe.page_seconds * 1000, wait_until="load")
            return True
        except Exception as e:  # boundary: any other error goes on to the visit's own handler
            if "ERR_CACHE_MISS" not in str(e):
                raise
        # Until its error page is there the browser still stands on the page we came from: a step from there leads here again.
        until = asyncio.get_running_loop().time() + self.probe.page_seconds
        while page.url.startswith("http") and asyncio.get_running_loop().time() < until:
            await asyncio.sleep(0.02)
        return False

    async def _open_again(self, page, obs: StorageObservation, url: str) -> None:
        """By the back button, then in a new tab; the first way that does not ask the target counts."""
        wanted = url.split("#", 1)[0]
        obs.account = obs.account or set(obs.lines)
        await self._to_empty(page)

        async def tried(way: str, at) -> bool:
            await self.settle(at)
            obs.way, obs.asked_again = way, wanted in obs.asked
            obs.lines = await self.shown(at)
            return not obs.asked_again
        obs.asked.clear()
        for _ in range(4):
            if not await self._back(page):
                continue
            if page.url.split("#", 1)[0] == wanted:
                if await tried("back button", page):
                    return
                break
            if not page.url.startswith("http"):
                break
        obs.asked.clear()
        tab = await self.context.new_page()
        await self.tunnel.goto(tab, url, timeout=self.probe.page_seconds * 1000, wait_until="load")
        await tried("new tab", tab)


class StorageProbe:
    """What PlaywrightDriver.storage_probe yields."""

    def __init__(self, target_url: str, *, new_context: Callable[..., Awaitable[Any]],
                 open_profile: Callable[..., Awaitable[Any]], make_router: Callable[..., Any], keys: TunnelKeys,
                 page_seconds: float, wait_ms: int) -> None:
        self._new_context, self._open_profile, self._make_router, self._keys = new_context, open_profile, make_router, keys
        self.target_url, self.page_seconds, self.wait_ms = target_url, page_seconds, wait_ms
        split = urlsplit(target_url)
        self.origin = f"{split.scheme}://{split.netloc}"
        self.own_host = f"agb{secrets.token_hex(8)}.example"
        self.empty_url = f"{self.origin}/agb{secrets.token_hex(12)}"
        self.key, self.mark = "_" + secrets.token_hex(8), "agb" + secrets.token_hex(6)
        self._own: dict[str, tuple[str, str]] = {
            self.empty_url: ("text/html; charset=utf-8", "<!doctype html><title>empty</title>")}
        self._anywhere: dict[str, tuple[str, str]] = {}
        self._open: list[tuple[Any, TunnelRouter, BrowserTunnel]] = []

    # -- our own addresses -------------------------------------------------------------

    def owns(self, url: str) -> bool:
        return ScopePolicy.host_of(url) == self.own_host

    def answer(self, url: str) -> tuple[str, str] | None:
        at = url.split("?", 1)[0]
        return self._own.get(at) or next((v for start, v in self._anywhere.items() if at.startswith(start)), None)

    def script(self, text: str, path: str = "") -> str:
        """The address of a script of ours, answered in the browser. `path`: the whole path it has
        to stand at (a relative address resolved against our host)."""
        url = f"{urlsplit(self.target_url).scheme}://{self.own_host}{path or '/' + secrets.token_hex(8) + '.js'}"
        self._own[url.split("?", 1)[0]] = ("text/javascript; charset=utf-8", text)
        return url

    def script_anywhere(self, text: str) -> str:
        """The same for every address that starts with it: a page may put something behind ours."""
        start = f"{urlsplit(self.target_url).scheme}://{self.own_host}/{secrets.token_hex(8)}"
        self._anywhere[start] = ("text/javascript; charset=utf-8", text)
        return start

    # -- contexts ----------------------------------------------------------------------

    async def context(self, headers: dict | None, *, set_cookies: dict[str, CookieRule] | None = None) -> TunnelContext:
        """A fresh context as `headers`' identity, added outside the browser. With `set_cookies` its
        cookies are put into the browser's jar instead, as the target set them."""
        named = dict(headers or {})
        jar = visitor_cookies(self.target_url, named, set_cookies) if set_cookies else []
        if set_cookies:
            named = {k: v for k, v in named.items() if k.lower() != "cookie"}
        router, tunnel = await self._way_out(named)
        context = await self._new_context(**context_options(tunnel))
        made = await self._made(context, router, tunnel)
        if jar:
            await context.add_cookies(jar)
        return made

    async def _way_out(self, headers: dict) -> tuple[TunnelRouter, BrowserTunnel]:
        router = self._make_router(headers, TunnelRouter)
        return router, await BrowserTunnel(router.handle, self._keys).start()

    async def _made(self, context, router: TunnelRouter, tunnel: BrowserTunnel) -> TunnelContext:
        self._open.append((context, router, tunnel))
        await router.install(context)
        await tunnel.prime(context, self.origin)
        await context.add_init_script(_WATCH_JS % {"key": json.dumps(self.key), "mark": json.dumps(self.mark)})
        return TunnelContext(self, context, router, tunnel)

    async def kept(self, url: str, headers: dict, sign_in: FormLogin | None = None) -> StorageObservation:
        """Open `url` in a browser with a profile of its own, close that browser, start it again on the
        same profile and read the origin's stores from an empty page. `stored` holds what stayed, and
        what the first page had in its session storage."""
        # With `sign_in` the page's own login form is used first; texts that hold the typed password are only named.
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
            router, tunnel = await self._way_out(headers)
            first = await self._made(await self._open_profile(profile, **context_options(tunnel)), router, tunnel)

            async def steps(page, obs: StorageObservation, seat: TunnelSeat) -> None:
                if sign_in is not None:
                    seat.sign_in = sign_in
                    await sign_in.fill_in(page, self.key, first.settle)
                    if not sign_in.sent:
                        return
                obs.stored = [s for s in await first.stores(page) if s.store == "sessionStorage"]
            obs = await first.visit(url, steps, seconds=2 * self.page_seconds)
            await self._shut(self._open.pop())
            if not obs.loaded or is_cancelled(router.cancel) or (sign_in is not None and not sign_in.sent):
                return obs
            router, tunnel = await self._way_out({})
            again = await self._made(await self._open_profile(profile, **context_options(tunnel)), router, tunnel)
            try:
                seat = router.probe = TunnelSeat(StorageObservation(self.empty_url), router, self)
                router.obs = seat.obs
                obs.stored += await asyncio.wait_for(again.stores(await again.empty_page()), self.page_seconds)
            except Exception as e:  # boundary: error recorded on the result
                obs.load_error = f"the browser did not start again: {type(e).__name__}"
            await self._shut(self._open.pop())
        if sign_in is not None:
            obs.stored, obs.with_password = sign_in.without_password(obs.stored)
        return obs

    # -- the script policy -------------------------------------------------------------

    async def with_marker(self, url: str, headers: dict, insert: Callable[[str], str]) -> StorageObservation:
        """Open `url` with `insert` applied to its HTML on the way in, in a fresh context."""
        context = await self.context(headers)
        wanted = url.split("#", 1)[0]

        def rewrite(at: str, answer: dict, body: bytes) -> bytes:
            return insert(body.decode("utf-8", "replace")).encode() if at.split("#", 1)[0] == wanted else body
        return await context.visit(url, rewrite=rewrite)

    # -- the worker --------------------------------------------------------------------

    async def worker_of(self, url: str, headers: dict, script: str = "", *, carries: bool = False
                        ) -> StorageObservation:
        """Which workers live in a fresh context after `url` was opened, or (`script`) after an empty page
        of the origin registered that address; each is asked for our mark. A worker that says nothing is asked
        again, for longer, when it may be ours: our script was fetched, or `script` carries it itself."""
        context = await self.context(headers)

        async def steps(page, obs: StorageObservation, seat: TunnelSeat) -> None:
            if script:
                obs.refused = await page.evaluate(_REGISTER_JS, [script, 4000])
            obs.answers = await context.workers_say(page)
            if (carries or obs.fetched) and obs.answers and not any(a["said"] for a in obs.answers):
                obs.answers = await context.workers_say(page, _WORKER_SECONDS)
        obs = await context.visit(self.empty_url if script else url, steps, seconds=self.page_seconds + 2 * _WORKER_SECONDS)
        if script and not obs.load_error:
            obs.requests_sent = max(1, obs.requests_sent)       # the empty page is ours; the worker may be cached
        return obs

    # -- the end -----------------------------------------------------------------------

    @staticmethod
    async def _shut(one: tuple[Any, TunnelRouter, BrowserTunnel]) -> None:
        context, router, tunnel = one
        await _quietly(context.close())
        await _quietly(tunnel.aclose())
        await _quietly(router.aclose())

    async def aclose(self) -> None:
        for one in self._open:
            await self._shut(one)


def insert_at(html: str, markup: str, place: str = "") -> str:
    """`markup` where an injection would stand: instead of `place` when the page holds it, else right
    after <body>, or at the start of a page without one."""
    if place and place in html:
        return html.replace(place, markup, 1)
    body = re.search(r"<body\b[^>]*>", html, re.I)
    at = body.end() if body else 0
    return html[:at] + markup + html[at:]


__all__ = ["StorageObservation", "StorageProbe", "Stored", "TunnelContext", "TunnelSeat", "insert_at"]
