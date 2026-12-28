"""Pages for browser_messages: each flaw, and pages that look like it and are safe.

Used by test_browser_messages (served as they are) and by the clean twin (the safe ones, and
one flaw per part). A page is a string; `{other}` in one stands for a second origin.
"""
from __future__ import annotations

import json


def _handler(body: str, extra: str = "") -> str:
    return (f"<!doctype html><title>Widget</title><div id=out></div>{extra}<script>\n"
            f"const out = document.getElementById('out');\n{body}\n</script>")


_WRITES = "out.innerHTML = e.data.html;"
_ACCOUNT = json.dumps({"email": "alice@shop.example", "plan": "gold-7731"})

# A message from any origin runs script.
MESSAGE_FLAWS = {
    "no_check": _handler(f"addEventListener('message', e => {{ {_WRITES} }});"),
    "onmessage": _handler("window.onmessage = function (event) { out.innerHTML = event.data; };"),
    "contains": _handler("addEventListener('message', e => {\n"
                         f"  if (!e.origin.includes(location.hostname)) return;\n  {_WRITES}\n}});"),
    "ends_with": _handler("addEventListener('message', e => {\n"
                          f"  if (!e.origin.endsWith(location.host)) return;\n  {_WRITES}\n}});"),
    "json_typed": _handler(
        "function draw(part) { out.innerHTML = '<b>' + part.html + '</b>'; }\n"
        "addEventListener('message', function (ev) {\n"
        "  let msg; try { msg = JSON.parse(ev.data); } catch (_) { return; }\n"
        "  if (msg.type === 'hello') { out.textContent = msg.name; }\n"
        "  if (msg.type === 'render') { draw(msg.payload); }\n});"),
    "switch_eval": _handler(
        "addEventListener('message', ({data}) => {\n  const {kind, code} = data;\n"
        "  switch (kind) { case 'ping': break; case 'run': eval(code); break; }\n});"),
    "pattern_from_start": _handler("addEventListener('message', e => {\n"
                                   f"  if (!/^http:\\/\\/localhost/.test(e.origin)) return;\n  {_WRITES}\n}});"),
    "index_zero": _handler("addEventListener('message', e => {\n"
                           "  if (e.origin.indexOf(location.protocol + '//' + location.hostname) === 0) {\n"
                           f"    {_WRITES}\n  }}\n}});"),
    # Reads like a check of the end; only the other name passes.
    "either": _handler("const mine = 'http:' + '/' + '/' + location.hostname;\n"
                       "addEventListener('message', e => {\n"
                       f"  if (e.origin.slice(0, mine.length) !== mine) return;\n  {_WRITES}\n}});"),
    "bound_method": _handler("class Widget {\n  constructor() { addEventListener('message', this.on.bind(this)); }\n"
                             "  on(e) { out.innerHTML = e.data.html; }\n}\nnew Widget();"),
    "goes_there": _handler("addEventListener('message', e => { if (e.data.url) location.href = e.data.url; });"),
}

# Look-alikes: nothing a foreign page sends runs.
MESSAGE_SAFE = {
    "origin_exact": _handler("addEventListener('message', e => {\n"
                             f"  if (e.origin !== 'https://partner.example') return;\n  {_WRITES}\n}});"),
    "origin_list": _handler("const known = ['https://a.example', 'https://b.example'];\n"
                            "addEventListener('message', e => {\n"
                            f"  if (!known.includes(e.origin)) return;\n  {_WRITES}\n}});"),
    "checks_source": _handler("const pane = document.getElementById('pane');\n"
                              "addEventListener('message', e => {\n"
                              f"  if (e.source !== pane.contentWindow) return;\n  {_WRITES}\n}});",
                              "<iframe id=pane srcdoc='<p>pane'></iframe>"),
    "as_text": _handler("addEventListener('message', e => { out.textContent = e.data.html; });"),
    "parses_only": _handler("let seen = 0;\naddEventListener('message', e => {\n"
                            "  try { if (JSON.parse(e.data).type === 'render') seen++; } catch (_) { }\n});"),
    # Another company's frame, with a careless handler of its own.
    "foreign_frame": _handler(
        "addEventListener('message', e => { for (const f of document.querySelectorAll('iframe'))"
        " f.contentWindow.postMessage(e.data, '*'); });",
        "<iframe sandbox='allow-scripts' srcdoc=\"<div id=o></div><script>addEventListener('message',"
        " e => { document.getElementById('o').innerHTML = e.data.html || e.data; });</script>\"></iframe>"),
    # Logs numbers and asks for addresses of its own accord.
    "busy": _handler(
        "addEventListener('message', e => { out.textContent = 'got ' + e.data.html; console.log(e.data); });\n"
        "setInterval(() => { console.log(String(Math.floor(Math.random() * 1e12))); }, 40);"),
}

# Nothing ran, and the handler gives nothing to build a message from: no verdict.
MESSAGE_UNREAD = {
    "bound_with_more": _handler("function on(kind, e) { if (e.data.t === 'x7') out.textContent = e.data.v; }\n"
                                "addEventListener('message', on.bind(null, 'chat'));"),
    "handed_on": _handler("const parts = [e => { if (e.data.t === 'x7') out.textContent = e.data.v; }];\n"
                          "const run = parts[0]; const table = {go: run};\n"
                          "addEventListener('message', e => table.go(e));"),
}

ANSWERS = _handler(  # the user's data, to whoever asks
    "addEventListener('message', async e => {\n  if (e.data.type !== 'profile') return;\n"
    "  const user = await (await fetch('/account')).json();\n"
    "  e.source.postMessage({type: 'profile', user}, '*');\n});")
ANSWERS_SIZE = _handler(  # a frame's height and the time, to whoever asks
    "addEventListener('message', e => {\n  if (e.data.type !== 'size') return;\n"
    "  e.source.postMessage({type: 'size', height: 420, at: performance.now()}, '*');\n});")

_ID = "const id = new URLSearchParams(location.search).get('id');\n"


def _page(script: str) -> str:
    return f"<!doctype html><title>Item</title><div id=out></div><script>\n{script}\n</script>"


# An address part moves the page's own request to another path.
PATH_FLAWS = {
    "marks_read": _page(_ID + "fetch('/api/items/' + id + '/read', {method: 'POST', body: '{}'});"),
    "from_path": _page("const id = decodeURIComponent(location.pathname.split('/').pop());\n"
                       "fetch('/api/items/' + id, {method: 'DELETE'});"),
    "from_hash": _page("const id = new URLSearchParams(location.hash.split('?')[1]).get('id');\n"
                       "fetch('/api/items/item-' + id, {method: 'PUT', body: '{}'});"),
}
PATH_LEADS = {
    "only_reads": _page(_ID + "fetch('/api/items/' + id);"),
    "no_login": _page(_ID + "fetch('/api/items/' + id, {method: 'POST', credentials: 'omit'});"),
}
PATH_SAFE = {
    "encoded": _page(_ID + "fetch('/api/items/' + encodeURIComponent(id), {method: 'POST'});"),
    "listed": _page(_ID + "fetch('/api/items/' + (['5', '6'].includes(id) ? id : '5'), {method: 'POST'});"),
    "in_body": _page(_ID + "fetch('/api/items/5', {method: 'POST', body: JSON.stringify({id})});"),
}

_NEXT = "const next = new URLSearchParams(location.search).get('next') || '/home';\n"
_SAME_ORIGIN = ("const there = new URL(next, location.href);\n"
                "if (there.origin === location.origin) ")

# The page's script goes where its address says.
REDIRECT_FLAWS = {
    "slash_only": _page(_NEXT + "if (next.startsWith('/')) location.replace(next);"),
    "clicks_link": _page(_NEXT + "if (/^(https?:|\\/)/.test(next)) { const a = document.createElement('a');"
                                 " a.href = next; document.body.append(a); a.click(); }"),
}
REDIRECT_TO_SCRIPT = _page(_NEXT + "location = next;")
REDIRECT_SAFE = {
    "own_origin": _page(_NEXT + _SAME_ORIGIN + "location.assign(there.href);"),
    "leaving_step": _page(_NEXT + "const a = document.createElement('a'); a.href = next;"
                                  " a.textContent = 'You are leaving the shop. Continue?';"
                                  " document.getElementById('out').append(a);"),
    # Goes away by itself, to an address of its own.
    "wanders": _page(_NEXT + "location = 'https://w' + Math.floor(Math.random() * 1e9) + '.example/';"),
}
ACCOUNT = _ACCOUNT
