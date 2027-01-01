"""Two parts of browser_storage: whether a page's script policy stops what an injection would leave
(AV-CLNT-CSP-01), and whether a script of a stranger can become the site's service worker (AV-CLNT-SW-01).

The policy. The driver puts one marker into the page's HTML on its way into the browser, as an injection
would, in the forms the policy may leave open. Where a parameter of the captured address comes back as
markup, that is the place, and the target itself was sent a harmless empty tag only. Without such a place
the marker goes to the start of the body, and the result stays an observation that says so. Shown when
the marker runs while the same policy stops the plain inline marker; a policy that does not even stop
that one is the header check's business.

The worker. An address that takes the worker's script, or a script it imports, from the request is asked for one of
ours, which is answered inside the browser. Shown when a worker that knows our number is registered in our own
throw-away context. Nothing is stored on the server, and the context is thrown away. CWE-829: the site
takes a script from outside its control into the one that answers for all its pages.
"""
from __future__ import annotations

import secrets
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from harness.browser_driver_storage import insert_at
from harness.run_context_scope import ScopePolicy

from . import storage_reading as reading
from .probe_inputs import captured
from .random_order import READ_REPEATS, follows, shuffled

POLICY, WORKER = "script_policy_gap", "service_worker_script"
MAX_FORMS = 6
MAX_INPUTS = 4


def _numbers() -> tuple[str, str]:
    """An expression, and the text of its value, which nothing but running it shows."""
    a, b = (secrets.randbelow(80_000) + 10_007 for _ in range(2))
    return f"{a}*{b}", str(a * b)


def _where(url: str) -> str:
    split = urlsplit(url)
    return f"{split.scheme}://{split.netloc}{split.path}"


# -- 3. the script policy --------------------------------------------------------------

async def _place(s: Any) -> tuple[str, str]:
    """(address, parameter) where a parameter of the captured address comes back as markup, else the address
    itself and ""."""
    names = dict.fromkeys(k for k, _ in parse_qsl(urlsplit(s.exchange.url).query, keep_blank_values=True))
    for name in list(names)[:MAX_INPUTS]:
        url = reading.with_value(s.exchange.url, name, f"<{s.probe.mark}>")
        obs = await s.take(s.probe.with_marker(url, s.headers, str))
        if obs.placed and 200 <= (obs.navigation_status or 0) < 300:
            return url, name
    return s.exchange.url, ""


async def script_policy(v: Any, s: Any):
    first = await s.take(s.probe.with_marker(s.exchange.url, s.headers, str))
    html = first.navigation_bodies[-1] if first.navigation_bodies else ""
    scripts = reading.page_scripts(html)
    policy = reading.directives(first.policy or scripts.policy)
    if not 200 <= (first.navigation_status or 0) < 300:
        return v._open(POLICY, f"the address now answers {first.navigation_status or 'nothing'}")
    if reading.script_rule(policy) is None:
        return v._nothing(POLICY, "the page sends no script policy to test (the header check reports that)")
    url, parameter = await _place(s)
    place = f"<{s.probe.mark}>" if parameter else ""
    expression, value = _numbers()
    call = f"{s.probe.mark}({expression})"
    plain = f"<script>{call}</script>"

    async def load(markup: str):
        return await s.take(s.probe.with_marker(url, s.headers, lambda page: insert_at(page, markup, place)))
    stopped = await load(plain)
    if value in stopped.ran:
        return v._nothing(POLICY, "the policy does not even stop a plain inline script (the header check reports that)")
    again = reading.page_scripts(stopped.navigation_bodies[-1] if stopped.navigation_bodies else "")
    own_scripts = await _own_scripts(s, scripts)
    forms = reading.open_forms(
        policy, again, call, our_script=s.probe.script, earlier_nonces=scripts.nonces, own_scripts=own_scripts,
        jsonp=[(u, n) for u, n in reading.jsonp_addresses([s.exchange, *captured(s.run)])
               if s.run.scope.in_scope(u) and "'strict-dynamic'" not in (reading.script_rule(policy) or [])])[:MAX_FORMS]
    for form in forms:
        obs = await load(form.markup)
        if value not in obs.ran:
            continue
        where = _where(s.exchange.url)
        if not parameter:
            return v._lead(POLICY, f"the script policy of {where} would not stop an injection by {form.name}: {form.why}",
                           "No place to inject was found: the harness put its marker at the start of the page's body inside "
                           "the browser. The marker ran; written as a plain inline script, the policy stopped it.")
        return await _policy_proof(v, s, load, form, plain, value, parameter, where, first)
    return v._nothing(POLICY, "the script policy stopped the marker in each form tried"
                      + (f" ({', '.join(f.name for f in forms)})" if forms else " (it leaves none of the known forms open)"),
                      control_outcome="control_held")


async def _own_scripts(s: Any, scripts: reading.PageScripts) -> str:
    """The text of the scripts the policy trusts, as captured; the page's inline ones as they are."""
    known = {c.url.split("#", 1)[0]: c.response_body or "" for c in captured(s.run)}
    from urllib.parse import urljoin
    return "\n".join([scripts.inline, *(known.get(urljoin(s.exchange.url, one), "") for one in scripts.sources[:20])])


async def _policy_proof(v, s, load, form, plain: str, value: str, parameter: str, where: str, first):
    if why := s.room_for(2 * READ_REPEATS):
        return v._lead(POLICY, f"the script policy of {where} let a marker run once by {form.name}; {why}")
    last: dict[bool, Any] = {}
    turns = iter(shuffled(READ_REPEATS))

    async def runs() -> bool:
        last[True] = await load(form.markup)
        return value in last[True].ran

    async def held() -> bool:       # half of them the plain inline marker, half no marker at all
        last[False] = await load(plain if next(turns) % 2 else "")
        return value not in last[False].ran
    if not await follows(runs, held):
        return v._lead(POLICY, f"the script policy of {where} let a marker run by {form.name}, and not each time")
    return v._proven_by_pages(s, v._result(
        POLICY, "confirmed",
        f"The script policy of {where} does not stop an injection in {parameter!r}: {form.name}",
        f"The parameter {parameter!r} comes back as markup (the target was sent an empty tag). There the browser "
        f"driver put a marker that only computes a product. {form.why[:1].upper()}{form.why[1:]}: it ran in {READ_REPEATS} of "
        f"{READ_REPEATS} loads. Written as a plain inline script, which the policy stops, or left out, it ran in none of "
        f"{READ_REPEATS}, in random order.", severity="medium"), baseline=first, attack=last[True], controls=(last[False],))


# -- 4. the service worker -------------------------------------------------------------

async def service_worker(v: Any, s: Any):
    first = await s.take(s.probe.worker_of(s.exchange.url, s.headers))
    if not first.workers:
        return v._nothing(WORKER, "the page registers no service worker")
    one = first.workers[0]
    script, scope = one["script"], one["scope"] or _where(one["script"]).rsplit("/", 1)[0] + "/"
    known = f"The page registers {_where(script)} for {scope}."
    if ScopePolicy.origin_of(script) != ScopePolicy.origin_of(s.exchange.url):
        return v._nothing(WORKER, "the browser takes no service worker of another origin", known)
    expression, value = _numbers()
    body = f"self.addEventListener('message',e=>e.ports[0].postMessage(String({expression})))"
    ours = s.probe.script_anywhere(body)

    async def opened(url: str):
        return await s.take(s.probe.worker_of(url, s.headers))

    async def registered(url: str):
        return await s.take(s.probe.worker_of(s.exchange.url, s.headers, url, carries=body in unquote(url)))
    silent = ""         # an input whose worker has our script and never answered

    def ours_and_silent(obs, url: str) -> bool:
        return (body in unquote(url) and bool(obs.answers)) or (
            bool(obs.fetched) and any(ours in unquote(a.get("script", "")) for a in obs.answers))
    # An address of the page itself that decides about the worker: a link is enough.
    for name, _value in parse_qsl(urlsplit(s.exchange.url).query, keep_blank_values=True)[:MAX_INPUTS]:
        url = reading.with_value(s.exchange.url, name, ours)
        if _speaks(obs := await opened(url), value):
            return await _worker_proof(v, s, opened, url, s.exchange.url, value, known, first, by_link=True, what=(
                f"the parameter {name!r} of {_where(s.exchange.url)}"))
        if ours_and_silent(obs, url):
            silent = f"the parameter {name!r} of {_where(s.exchange.url)}"
    # The worker's own address, or a JSONP address: a script on the page has to register it.
    tries = [(reading.with_value(script, n, ours), f"the parameter {n!r} of {_where(script)}")
             for n, _ in parse_qsl(urlsplit(script).query, keep_blank_values=True)[:MAX_INPUTS]]
    tries += [(reading.with_value(u, n, body + "//"), f"the JSONP address {_where(u)}")
              for u, n in reading.jsonp_addresses([s.exchange, *captured(s.run)])
              if ScopePolicy.origin_of(u) == ScopePolicy.origin_of(s.exchange.url)]
    for url, what in tries:
        if _speaks(obs := await registered(url), value):
            return await _worker_proof(v, s, registered, url, script, value, known, first, by_link=False, what=what)
        if ours_and_silent(obs, url):
            silent = what
    if silent:
        return v._open(WORKER, f"by {silent} the service worker loaded a script of ours, and it never answered", known)
    return v._nothing(WORKER, "no address in scope that was tried puts a script of ours into the site's service worker",
                      known, control_outcome="control_held")


def _speaks(obs, value: str) -> bool:
    return any(a.get("said") == value for a in obs.answers)


async def _worker_proof(v, s, load, url: str, harmless: str, value: str, known: str, first, *, by_link: bool, what: str):
    if why := s.room_for(2 * READ_REPEATS):
        return v._lead(WORKER, f"a script of ours became the service worker once, by {what}; {why}", known)
    last: dict[bool, Any] = {}
    scopes: set[str] = set()

    async def ours() -> bool:
        obs = last[True] = await load(url)
        scopes.update(a["scope"] for a in obs.answers if a.get("said") == value)
        return _speaks(obs, value)

    async def plain() -> bool:
        obs = last[False] = await load(harmless)
        return bool(obs.answers) and not _speaks(obs, value)
    if not await follows(ours, plain):
        return v._lead(WORKER, f"a script of ours became the service worker by {what}, and not each time", known)
    how = ("Opening a link is enough." if by_link else
           "Somebody who can run one script on the site can register it, and it stays when that hole is closed.")
    return v._proven_by_pages(s, v._result(
        WORKER, "confirmed",
        f"A stranger's script can become the service worker of {', '.join(sorted(scopes))}: {what} decides what it loads",
        f"{known} With an address of the harness in its place, answered inside the browser, the worker that was registered in "
        f"a throw-away browser context answered with a number only our script computes, {READ_REPEATS} of {READ_REPEATS} "
        f"times; with the captured value never in {READ_REPEATS}, in random order. {how} Nothing was stored on the server.",
        severity="medium" if by_link else "low", severity_cap="medium" if by_link else "low"),
        baseline=first, attack=last[True], controls=(last[False],))
