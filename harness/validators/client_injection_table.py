"""What client_injection puts into a page's address, and how it reads the page afterwards.

Every value only shows something: a product of two random numbers, a random property, elements
with random words. No value calls a function, leaves a library's sandbox or submits anything.
Each has a control: the same characters without the meaning. Pure, apart from `INSPECT_JS`,
which runs in the finished page, reads it and answers with yes, no and names, never with text.
"""
from __future__ import annotations

import html
import re
import secrets
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

ALPINE, HTMX, KNOCKOUT, BRACES = "alpine", "htmx", "knockout", "braces"
MAX_NAMES, MAX_FIELDS = 6, 3


def random_word() -> str:
    return "agb" + secrets.token_hex(6) + "z"      # ends in a letter: a number may follow it


# -- 1. templates ------------------------------------------------------------------------

@dataclass(frozen=True)
class Dialect:
    """How one library writes an expression: `kind`, and the delimiters of a text template."""
    library: str
    kind: str
    start: str = "{{"
    end: str = "}}"


def dialects(libraries: list[dict]) -> list[Dialect]:
    """One per way of writing among the libraries seen, in the order they were seen."""
    out: dict[tuple, Dialect] = {}
    for lib in libraries:
        kind = lib["kind"]
        start, end = (lib.get("delimiters") or ["{{", "}}"]) if kind == BRACES else ("", "")
        if len(start) <= 5 and len(end) <= 5:
            out.setdefault((kind, start, end), Dialect(lib["name"], kind, start, end))
    return list(out.values())


@dataclass(frozen=True)
class Sum:
    """Two random numbers between two random words; the product is never part of what is sent."""
    before: str = field(default_factory=random_word)
    after: str = field(default_factory=random_word)
    a: int = field(default_factory=lambda: 100_000 + secrets.randbelow(900_000))
    b: int = field(default_factory=lambda: 100_000 + secrets.randbelow(900_000))

    @property
    def product(self) -> str:
        return str(self.a * self.b)

    @property
    def shown(self) -> str:
        return f"{self.before}{self.product}{self.after}"

    def value(self, how: Dialect) -> str:
        return self._written(how, "*")

    def controls(self, how: Dialect) -> list[str]:
        """A colon in place of the star; and the star where the library does not compute."""
        outside = (f"{self.before}({self.a}*{self.b}){self.after}" if how.kind == BRACES
                   else f"{self.before}<i title={self.a}*{self.b}></i>{self.after}")
        return [self._written(how, ":"), outside]

    def _written(self, how: Dialect, sign: str) -> str:
        asked = f"{self.a}{sign}{self.b}"
        if how.kind == BRACES:
            return f"{self.before}{how.start}{asked}{how.end}{self.after}"
        if how.kind == HTMX:        # its values show in the request only, which the driver drops
            return f"<i hx-get=/{self.before} hx-trigger=load hx-vals=js:{{{self.after}:{asked}}}></i>"
        attribute = "x-data x-text" if how.kind == ALPINE else "data-bind"
        return (f"{self.before}<i {attribute}={'text:' if how.kind == KNOCKOUT else ''}{asked}></i>"
                f"{self.after}")

    def computed(self, obs) -> bool:
        """The product between its words in the page, or in the request htmx made of them."""
        return self.shown in obs.seen.get("texts", ()) or any(
            f"{self.after}={self.product}" in url for url in obs.baited)

    def product_seen(self, obs) -> bool:
        return self.product in obs.seen.get("texts", ()) or any(self.product in url for url in obs.baited)


# -- 2. prototype ------------------------------------------------------------------------

PROTO_FORMS = {"__proto__[word]": ("__proto__[{}]", "__prot__[{}]"),
               "constructor[prototype][word]": ("constructor[prototype][{}]", "constructor[prototyp][{}]")}


def with_pairs(url: str, where: str, pairs: list[tuple[str, str]]) -> str:
    """`url` with more `name=value` pairs at the end of its query or its fragment. The brackets
    stay as they are: a page may split the address without decoding it."""
    split, text = urlsplit(url), "&".join(f"{n}={v}" for n, v in pairs)
    if where == "query":
        return urlunsplit(split._replace(query=f"{split.query}&{text}" if split.query else text))
    old = split.fragment
    joint = "&" if "=" in old else "?" if old.startswith(("/", "!/")) else ""
    return urlunsplit(split._replace(fragment=f"{old}{joint}{text}" if joint else text))


# Options that published advisories name as read from a plain object without a check: a place to
# look by hand, never a claim. Library as INSPECT_JS names it -> the option.
GADGETS = {
    "jQuery": "url, dataType, context", "Vue": "template, render", "AngularJS": "template, templateUrl",
    "DOMPurify": "ALLOWED_ATTR", "Lodash": "sourceURL", "Google Tag Manager": "event_callback",
    "Google Analytics": "hitCallback", "Backbone": "tagName, attributes", "Knockout": "template",
    "Swiper": "wrapperClass", "Closure": "CLOSURE_BASE_PATH",
}


# -- 3. names a script reads ---------------------------------------------------------------

_NAME = r"[A-Za-z_$][\w$]*"
_READ = re.compile(rf"\b(?:window|self|globalThis)(?:\??\.({_NAME})|\[\s*['\"]({_NAME})['\"]\s*\])(?!\s*=[^=]|[\w$]|\s*\()")
_ASKED = re.compile(rf"\btypeof\s+({_NAME})\s*[!=]==?\s*['\"](?:undefined|object)['\"]")
_ITSELF = r"\b(?:window\.)?{0}\s*=\s*(?:window\.)?{0}\s*(?:\|\||\?\?)"
# What an <a> itself answers with: read from the element, not from a field of our making.
_OF_ANCHOR = frozenset({"href", "innerHTML", "innerText", "textContent", "text"})


@dataclass(frozen=True)
class Global:
    """A name the page's script reads from the window, and which fields of it."""
    name: str
    fields: tuple[str, ...] = ()

    def markup(self, name: str, url: str) -> str:
        """An element that window[name] answers with; its text and address are `url`."""
        wanted = [f for f in self.fields if f not in _OF_ANCHOR]
        single = len(wanted) < len(self.fields) or not wanted
        extra = "".join(f"<a id={name} name={f} href={url}>{url}</a>" for f in wanted[:MAX_FIELDS])
        return f"<a id={name} href={url}>{url}</a>{'' if single else extra}"


def globals_read(scripts: list[str]) -> list[Global]:
    """The names the scripts read from the window, those of the shortest script first: the page's
    own code, before the libraries it loads."""
    found: dict[str, list[str]] = {}
    for text in sorted(scripts, key=len):
        for name in [a or b for a, b in _READ.findall(text)] + _ASKED.findall(text):
            fields = found.setdefault(name, [])
            itself = rf"(?:(?:window|self|globalThis)\s*\??\.\s*)?{re.escape(name)}"
            other = re.findall(rf"\b({_NAME})\s*=\s*\(?\s*{itself}\b(?!\s*\??\.)", text)
            asked = "|".join([itself, *map(re.escape, dict.fromkeys(o for o in other if o != name))])
            fields += re.findall(rf"(?<![\w$.])(?:{asked})\)?\s*\??\.({_NAME})(?!\s*\(|[\w$]|\s*=[^=])", text)
            for taken in re.findall(rf"\{{([^{{}}]{{1,200}})\}}\s*=\s*\(?\s*{itself}\b", text):
                fields += re.findall(rf"(?:^|,)\s*({_NAME})", taken)
    return [Global(n, tuple(dict.fromkeys(f for f in fields if f != n))) for n, fields in found.items()]


def undefined_at_read(name: str, defined: bool, scripts: list[str]) -> bool:
    """Whether a script reads `name` before anything gave it a value: it never got one, or it
    gets its own old value (`x = x || {}`)."""
    return not defined or any(re.search(_ITSELF.format(re.escape(name)), s) for s in scripts)


@dataclass(frozen=True)
class Takeover:
    """Elements named after what the script reads, whose address is ours."""
    wanted: tuple[Global, ...]
    word: str = field(default_factory=random_word)
    other_names: bool = False       # the control: the same elements under names nothing reads

    def _named(self) -> list[tuple[Global, str, str]]:
        """(what is read, the element's name, its address)"""
        return [(g, f"{self.word}x{i}" if self.other_names else g.name, f"https://{self.word}.example/{i}")
                for i, g in enumerate(self.wanted)]

    def value(self) -> str:
        return "".join(g.markup(name, url) for g, name, url in self._named())

    def looked_for(self) -> list[dict]:
        return [{"name": name, "url": url} for _g, name, url in self._named()]

    def used(self, obs) -> Global | None:
        """The name whose reader took our address: it asked for it, or put it into the page."""
        for g, _name, url in self._named():
            if any(asked.startswith(url) for asked in obs.baited) or self._said(obs, url, "used"):
                return g
        return None

    def present(self, obs) -> list[str]:
        return [name for _g, name, url in self._named() if self._said(obs, url, "present")]

    @staticmethod
    def _said(obs, url: str, what: str) -> bool:
        return bool(obs.seen.get("clobber", {}).get(url, {}).get(what))


# -- 4. markup ---------------------------------------------------------------------------

BOLD, LINK, IMAGE, HANDLER = "bold text", "a link", "an image", "an event handler"
FORM, BUTTON, FRAME, STYLE, STYLED = ("a form", "a button that redirects the page's own form", "a frame",
                                      "a style sheet", "a style attribute")
SENDS_DATA = (FORM, BUTTON)
STRONG = (FORM, BUTTON, STYLE, FRAME, STYLED)       # what makes a finding, the plainest first


@dataclass(frozen=True)
class Markup:
    """One set of elements around one random word."""
    word: str = field(default_factory=random_word)
    style: str = field(default_factory=random_word)

    def value(self, *, handler: bool = True) -> str:
        w, to = self.word, f"https://{self.word}.example/"
        return (f"<b>{w}</b><a href={to}>{w}</a><img alt={w}>"
                f"{self.handler() if handler else ''}<em style=--{w}:{self.style}>{w}</em>"
                f"<button name={w} formaction={to}>{w}</button><iframe title={w}></iframe>"
                f"<style>html{{--{w}:{self.style}}}</style><form action={to}><input name={w}></form>")

    def handler(self) -> str:
        return f"<u title={self.word} onclick=0>{self.word}</u>"

    def control(self, *, handler: bool = True) -> str:
        return html.escape(self.value(handler=handler), quote=False)

    def passed(self, obs) -> list[str]:
        return list(obs.seen.get("markup", {}).get(self.word, ()))

    def shown(self, obs) -> bool:
        return self.word in obs.seen.get("texts", ())


# -- reading the page --------------------------------------------------------------------

INSPECT_JS = r"""({key, texts, props, markup, clobber, names, plants, libraries}) => {
  const out = {};
  if (self.origin === 'null') return {sandboxed: true};      // the page is a sandboxed frame itself
  // Every element and text node of the page, its open shadow roots and its frames without a sandbox.
  const elements = [], words = [], attributes = [], roots = [document];
  while (roots.length && elements.length < 40000) {
    const root = roots.shift();
    const walk = (root.ownerDocument || root).createTreeWalker(root, 5);   // elements and text
    for (let node = walk.nextNode(); node && elements.length < 40000; node = walk.nextNode()) {
      if (node.nodeType === 3) {
        const holder = node.parentNode && node.parentNode.nodeName.toUpperCase();
        if (!['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEXTAREA'].includes(holder)) words.push(node.data);
        continue;
      }
      elements.push(node);
      for (const a of node.attributes) attributes.push(a.value);
      if (node.nodeName === 'INPUT') attributes.push(node.value);
      if (node.shadowRoot) roots.push(node.shadowRoot);
      if (node.nodeName === 'IFRAME' && !node.hasAttribute('sandbox')) {
        try { if (node.contentDocument) roots.push(node.contentDocument); } catch (e) { /* another origin */ }
      }
    }
  }
  const text = words.join(''), host = (el, name) => {
    try { return new URL(el.getAttribute(name)).hostname; } catch (e) { return ''; }
  };
  out.texts = (texts || []).filter(t => text.includes(t) || attributes.some(a => a.includes(t)));
  out.props = (props || []).filter(([name, value]) => String(({})[name]) === value).map(([name]) => name);
  if (markup) out.markup = {};
  for (const [w, v] of markup || []) {
    const has = test => elements.some(el => { try { return test(el, el.nodeName.toUpperCase()); } catch (e) { return false; } });
    const own = el => getComputedStyle(el).getPropertyValue('--' + w).trim() === v, to = w + '.example';
    const seen = {
      'bold text': has((el, n) => n === 'B' && el.textContent === w),
      'a link': has((el, n) => n === 'A' && el.textContent === w && host(el, 'href') === to),
      'an image': has((el, n) => n === 'IMG' && el.getAttribute('alt') === w),
      // Compiled, so a policy of the page would have let it run; nothing calls it.
      'an event handler': has((el, n) => n === 'U' && el.title === w && typeof el.onclick === 'function'),
      'a form': has((el, n) => n === 'FORM' && host(el, 'action') === to),
      'a button that redirects the page\'s own form': has((el, n) => n === 'BUTTON' && host(el, 'formaction') === to
        && el.form && host(el.form, 'action') !== to),
      'a frame': has((el, n) => n === 'IFRAME' && el.title === w),
      'a style sheet': has((el, n) => n === 'HTML' && own(el)),
      'a style attribute': has((el, n) => n === 'EM' && el.textContent === w && own(el)
        && !own(el.ownerDocument.documentElement)),
    };
    out.markup[w] = Object.keys(seen).filter(k => seen[k]);
  }
  if (clobber) out.clobber = {};
  for (const {name, url} of clobber || []) {
    const ours = el => el.nodeName.toUpperCase() === 'A' && el.getAttribute('href') === url
      && (el.id || '').endsWith(name);
    // Our address where the script put it: in an attribute of another element, or as text outside of ours.
    const placed = elements.some(el => !ours(el) && Array.from(el.attributes).some(a =>
      a.value.includes(url) && !/[<>]/.test(a.value)));
    const inOurs = elements.filter(ours).map(el => el.textContent);
    let rest = text;
    for (const t of inOurs) rest = rest.replace(t, '');
    const present = elements.some(el => ours(el) && el.id === name);     // a prefixed id takes no name
    out.clobber[url] = {present, used: present && (placed || rest.includes(url))};
  }
  const watch = window[key];
  if (names) {
    out.undefined = names.filter(n => watch && !watch.native(n) && !(n in window));
    out.defined = names.filter(n => watch && !watch.native(n) && n in window);
  }
  if (plants) out.stored = plants.filter(p => elements.some(el =>
    Array.from(el.attributes).some(a => a.name.startsWith('on') && a.value.includes(p))));
  if (libraries) {
    const w = window, any = test => { try { return Boolean(test()); } catch (e) { return false; } };
    const mark = selector => Boolean(document.querySelector(selector)), found = [];
    const add = (name, kind, delimiters) => found.push({name, kind, delimiters: delimiters || null});
    const pair = d => Array.isArray(d) && d.length === 2 && d.every(x => typeof x === 'string' && x) ? d : null;
    if (any(() => w.angular.version)) {
      let d = null;
      try {
        const root = document.querySelector('[ng-app],[data-ng-app],.ng-scope') || document.body;
        const i = w.angular.element(root).injector().get('$interpolate');
        d = [i.startSymbol(), i.endSymbol()];
      } catch (e) { /* not started: the usual ones */ }
      add('AngularJS', 'braces', pair(d));
    }
    if (mark('[ng-version]')) add('Angular', 'braces');
    const app = elements.find(el => el.__vue_app__ || el.__vue__);
    if (app || any(() => w.Vue)) {
      let d = null;
      try {
        d = app && app.__vue_app__ ? app.__vue_app__.config.compilerOptions.delimiters
          || (app.__vue_app__._component || {}).delimiters
          : app ? app.__vue__.$options.delimiters : w.Vue.options.delimiters;
      } catch (e) { /* the usual ones */ }
      add('Vue', 'braces', pair(d));
    }
    if (any(() => w.PetiteVue) || mark('[v-scope]')) add('petite-vue', 'braces');
    if (any(() => w.Alpine) || mark('[x-data]')) add('Alpine', 'alpine');
    if (any(() => w.htmx)) add('htmx', 'htmx');
    if (any(() => w.ko.applyBindings)) add('Knockout', 'knockout');
    out.libraries = found;
    const others = {jQuery: () => w.jQuery.fn, DOMPurify: () => w.DOMPurify.sanitize, Lodash: () => w._.template,
      'Google Tag Manager': () => w.google_tag_manager, 'Google Analytics': () => w.GoogleAnalyticsObject,
      Backbone: () => w.Backbone.View, Swiper: () => w.Swiper, Closure: () => w.goog.require};
    out.loaded = found.map(f => f.name).concat(Object.keys(others).filter(n => any(others[n])));
  }
  return out;
}"""
