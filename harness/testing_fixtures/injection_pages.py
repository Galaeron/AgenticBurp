"""Pages for client_injection: each flaw, and pages that look like it and are safe.

The libraries here are small stand-ins, named after the way of writing they copy: none of the
real ones is in this repository. `{q}` in a page is where the server puts the value of ?q= as it
came; `{q_text}` the same escaped. Used by test_client_injection and by the clean twin.
"""
from __future__ import annotations

import html
import re
from urllib.parse import parse_qs, urlsplit

_READ_Q = "const q = new URLSearchParams(location.search).get('q') || '';\n"
_OUT = "<div id=out></div>"


def _page(body: str, script: str = "") -> str:
    return f"<!doctype html><title>Shop</title>{body}" + (f"<script>\n{script}\n</script>" if script else "")


def render(page: str, address: str) -> str:
    """The page as the server sends it for `address`."""
    query = parse_qs(urlsplit(address).query, keep_blank_values=True)
    return render_value(page, query.get("q", [""])[0])


def render_value(page: str, q: str) -> str:
    return (page.replace("{q_text}", html.escape(q)).replace("{q}", q)
            .replace("{product}", _product(q)))


def _product(q: str) -> str:
    """What a server that computes would put there."""
    return re.sub(r"\{\{(\d+)\*(\d+)\}\}", lambda m: str(int(m[1]) * int(m[2])), q)


# Stand-in for a library with text templates: {{a*b}} below its root, not inside v-pre.
_BRACES = """window.Vue = {version: 'stand-in', options: {delimiters: %s}};
const mount = root => {
  const [open, close] = window.Vue.options.delimiters || ['{{', '}}'];
  const walk = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  for (let n = walk.nextNode(); n; n = walk.nextNode()) {
    if (n.parentElement.closest('[v-pre],[ng-non-bindable],textarea')) continue;
    n.data = n.data.split(open).map((part, i) => {
      if (!i || !part.includes(close)) return i ? open + part : part;
      const [code, ...rest] = part.split(close), sum = code.match(/^\\s*(\\d+)\\*(\\d+)\\s*$/);
      return (sum ? String(sum[1] * sum[2]) : open + code + close) + rest.join(close);
    }).join('');
  }
};
"""
VUE = _BRACES % "null"
VUE_SQUARE = _BRACES % "['[[', ']]']"
# Stand-in for a library whose expressions stand in attributes.
ALPINE = """window.Alpine = {version: 'stand-in'};
const start = root => { for (const el of root.querySelectorAll('[x-data][x-text]')) {
  const sum = el.getAttribute('x-text').match(/^(\\d+)\\*(\\d+)$/); if (sum) el.textContent = sum[1] * sum[2]; } };
"""
HTMX = """window.htmx = {version: 'stand-in'};
for (const el of document.querySelectorAll('[hx-get][hx-trigger=load]')) {
  const m = (el.getAttribute('hx-vals') || '').match(/^js:\\{(\\w+):(\\d+)\\*(\\d+)\\}$/);
  if (m) fetch(el.getAttribute('hx-get') + '?' + m[1] + '=' + m[2] * m[3]); }
"""

TEMPLATE_FLAWS = {
    "reflected": _page("<div id=app><p>Results for {q_text}</p></div>", VUE + "mount(document.getElementById('app'));"),
    "from_script": _page("<div id=app></div>", VUE + _READ_Q + "const app = document.getElementById('app');\n"
                         "app.textContent = 'Results for ' + q; mount(app);"),
    "own_delimiters": _page("<div id=app><p>{q_text}</p></div>", VUE_SQUARE + "mount(document.getElementById('app'));"),
    "in_attribute": _page("<div id=app>{q}</div>", ALPINE + "start(document);"),
    "in_request": _page("<div id=app>{q}</div>", HTMX),
}
TEMPLATE_SAFE = {
    "v_pre": _page("<div id=app><p v-pre>{q_text}</p></div>", VUE + "mount(document.getElementById('app'));"),
    "non_bindable": _page("<div id=app><p ng-non-bindable>{q_text}</p></div>", VUE + "mount(document.getElementById('app'));"),
    "text_binding": _page("<div id=app>{{1*1}} <b></b></div>", VUE + _READ_Q + "mount(document.getElementById('app'));\n"
                          "document.querySelector('b').textContent = q;"),
    "textarea": _page("<div id=app><textarea>{q_text}</textarea></div>", VUE + "mount(document.getElementById('app'));"),
    "no_library": _page("<p>{q_text}</p>"),
    # Computes whatever looks like a sum, in delimiters or not.
    "calculator": _page(_OUT, VUE + _READ_Q + "document.getElementById('out').textContent ="
                        " q.replace(/[{}()]/g, '').replace(/(\\d+)[*:](\\d+)/g, (_, a, b) => a * b);"),
    # Answers a sum in brackets too, but not a colon.
    "calculator_star": _page(_OUT, VUE + _READ_Q + "document.getElementById('out').textContent ="
                             " q.replace(/[{}()]/g, '').replace(/(\\d+)\\*(\\d+)/g, (_, a, b) => a * b);"),
}
TEMPLATE_SERVER = {
    "server_computes": _page("<div id=app><p>{product}</p></div>", VUE + "mount(document.getElementById('app'));"),
    "server_api_computes": _page(_OUT, VUE + "fetch('/sum' + location.search).then(r => r.text())"
                                 ".then(x => { document.getElementById('out').textContent = x; });"),
}

# A small copy of the parsers that build nested names: a[b][c]=v
_NESTED = """const parse = (text, into) => {
  for (const pair of text.replace(/^[?#]/, '').split('&')) {
    const [name, value] = pair.split('=').map(decodeURIComponent);
    const keys = name.split(/\\]\\[|\\[|\\]/).filter(Boolean);
    let at = into;
    for (const k of keys.slice(0, -1)) at = GET(at, k);
    if (keys.length) SET(at, keys[keys.length - 1], value);
  }
  return into;
};
"""
_PLAIN = _NESTED.replace("GET(at, k)", "(at[k] = at[k] || {})").replace(
    "SET(at, keys[keys.length - 1], value)", "at[keys[keys.length - 1]] = value")
_MAPS = _NESTED.replace("GET(at, k)", "(at.has(k) ? at : at.set(k, new Map())).get(k)").replace(
    "SET(at, keys[keys.length - 1], value)", "at.set(keys[keys.length - 1], value)")
_NO_PROTO = _NESTED.replace("GET(at, k)", "(at[k] = at[k] || Object.create(null))").replace(
    "SET(at, keys[keys.length - 1], value)", "at[keys[keys.length - 1]] = value")
POLLUTION_FLAWS = {
    "query": _page(_OUT, _PLAIN + "parse(location.search, {});"),
    "fragment": _page(_OUT, _PLAIN + "parse(location.hash, {});"),
    "constructor_only": _page(_OUT, _PLAIN.replace("let at = into;", "if (keys.includes('__proto__')) continue;\n    let at = into;")
                              + "parse(location.search, {});"),
}
POLLUTION_SAFE = {
    "no_prototype": _page(_OUT, _NO_PROTO + "parse(location.search, Object.create(null)); parse(location.hash, Object.create(null));"),
    "map": _page(_OUT, _MAPS + "parse(location.search, new Map()); parse(location.hash, new Map());"),
    "flat": _page(_OUT, "const all = Object.fromEntries(new URLSearchParams(location.search));"),
    # Gives every object any name that stands in its address, whatever is around it.
    "any_name": _page(_OUT, "for (const w of (location.search + location.hash).match(/agb[0-9a-f]+z/g) || [])\n"
                      "  Object.prototype[w] = (location.href.split(w + ']=')[1] || '').split('&')[0];"),
}

_CLEAN = ("const clean = text => { const d = new DOMParser().parseFromString(text, 'text/html');\n"
          "  for (const el of d.body.querySelectorAll('*')) { if (!KEEP.includes(el.nodeName)) { el.remove(); continue; }\n"
          "    for (const a of Array.from(el.attributes)) if (!ATTRS.includes(a.name)) el.removeAttribute(a.name); }\n"
          "  return d.body.innerHTML; };\n")


def _cleaner(keep: str, attributes: str) -> str:
    return _CLEAN.replace("KEEP", str(keep.split())).replace("ATTRS", str(attributes.split()))


_NAMED = _cleaner("A B I", "id name href title") + _READ_Q + "document.getElementById('out').innerHTML = clean(q);\n"
CLOBBER_FLAWS = {
    "script_address": _page(_OUT, _NAMED + "const cfg = window.shopConfig || {url: '/static/a.js'};\n"
                            "const s = document.createElement('script'); s.src = cfg.url; document.body.append(s);"),
    "self_default": _page(_OUT, _NAMED + "window.assetBase = window.assetBase || '/static';\n"
                          "fetch(assetBase + '/list.json').catch(() => 0);"),
    "sink": _page(_OUT + "<img id=logo alt=logo>", _NAMED + "if (typeof brandLogo !== 'undefined')"
                  " document.getElementById('logo').setAttribute('data-src', brandLogo);"),
    "as_text": _page(_OUT + "<p id=note></p>", _NAMED + "const {title} = window.banner || {title: 'Hello'};\n"
                     "document.getElementById('note').textContent = title;"),
}
CLOBBER_SAFE = {
    "defined_first": _page(_OUT, "window.shopConfig = {url: '/static/a.js'};\n" + _NAMED
                           + "fetch(window.shopConfig.url).catch(() => 0);"),
    "ids_removed": _page(_OUT, _cleaner("A B I", "href") + _READ_Q + "document.getElementById('out').innerHTML = clean(q);\n"
                         "const cfg = window.shopConfig || {url: '/static/a.js'}; fetch(cfg.url).catch(() => 0);"),
    "ids_prefixed": _page(_OUT, _NAMED + "for (const el of document.querySelectorAll('#out [id]')) el.id = 'user-' + el.id;\n"
                          "const cfg = window.shopConfig || {url: '/static/a.js'}; fetch(cfg.url).catch(() => 0);"),
    # Asks for every link in the page ahead of time, whatever its name.
    "prefetches": _page(_OUT, _NAMED + "const cfg = window.shopConfig;\n"
                        "for (const a of document.querySelectorAll('#out a')) fetch(a.href, {mode: 'no-cors'}).catch(() => 0);"),
}
CLOBBER_LEADS = {
    "only_checked": _page(_OUT, _NAMED + "if (window.debugMode) console.log('debug');"),
    "wants_text": _page(_OUT, _NAMED + "const cfg = window.shopConfig;\n"
                        "if (cfg && typeof cfg.url === 'string') fetch(cfg.url).catch(() => 0);"),
}

_WRITE = _READ_Q + "document.getElementById('out').innerHTML = clean(q);"
MARKUP_FLAWS = {       # page -> (what is named, severity)
    "form": (_page(_OUT, _cleaner("B FORM INPUT", "action name") + _WRITE), "a form", "medium"),
    "button": (_page("<form id=login action=/login><input name=user><div id=out></div></form>",
                     _cleaner("B BUTTON", "formaction name") + _WRITE), "a button that redirects", "medium"),
    "style": (_page(_OUT, _cleaner("B STYLE", "") + _WRITE), "a style sheet", "low"),
    "style_attribute": (_page(_OUT, _cleaner("B EM", "style") + _WRITE), "a style attribute", "low"),
    "frame": (_page(_OUT, _cleaner("B IFRAME", "title") + _WRITE), "a frame", "low"),
}
MARKUP_LEADS = {
    "keeps_bold": _page(_OUT, _cleaner("B I", "") + _WRITE),
    "markdown": _page(_OUT, _cleaner("B I A IMG", "href alt") + _WRITE),
    "loose_button": _page(_OUT, _cleaner("B BUTTON", "formaction name") + _WRITE),     # in no form: sends nothing
    "everything": _page(_OUT, _READ_Q + "document.getElementById('out').innerHTML = q;"),     # dom_xss'
    "everything_from_server": _page("<div>{q}</div>"),                                          # browser_xss'
}
MARKUP_SAFE = {
    "as_text": _page("<p>{q_text}</p>"),
    "comment": _page("<!-- {q} -->"),
    "attribute": _page("<div title=\"{q}\"></div>"),
    "textarea": _page("<textarea>{q}</textarea>"),
    "sandboxed": _page("<iframe id=f sandbox='allow-same-origin'></iframe>", _READ_Q + "document.getElementById('f').srcdoc = q;"),
    "template": _page("<template>{q}</template>"),
    "ignores": _page(_OUT, _READ_Q + "document.getElementById('out').textContent = q.length;"),
}
ESCAPED_TEXTAREA = _page("<textarea>{q_text}</textarea>")      # the raw one can be closed: XSS
