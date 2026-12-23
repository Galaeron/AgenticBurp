"""What click exploration may click: the script that lists a view's click candidates, and the
rule that refuses a destructive or state-changing one. Pure: both the SPA walk
(spa_navigation) and the browser drivers read this one rule.
"""
from __future__ import annotations

import re

# Read by page.evaluate(): the elements a user could click that are not links
# (links are views, followed by the walk), in document order, each with a
# selector that names it alone and the text/attribute hints the denylist reads.
# An element counts when it is a button, a button-like role, has an inline click
# handler, is a summary or an anchor without a real href, or is a list item,
# row, card or focusable element styled with a pointer cursor (the visible trace
# a script click handler leaves). Hidden and zero-size elements do not count.
# With a selector argument it describes only the elements that selector names.
CLICK_CANDIDATES_JS = r"""(only) => {
  const out = [];
  const esc = v => (window.CSS && CSS.escape) ? CSS.escape(v) : String(v).replace(/[^\w-]/g, '\\$&');
  const unique = s => { try { return document.querySelectorAll(s).length === 1; } catch (e) { return false; } };
  const attr = (e, n) => (e.getAttribute(n) || '').slice(0, 200);
  const selectorOf = e => {
    if (e.id && unique('#' + esc(e.id))) return '#' + esc(e.id);
    const tag = e.tagName.toLowerCase();
    for (const a of ['data-testid', 'data-test', 'data-cy', 'aria-label', 'name', 'title']) {
      const v = e.getAttribute(a);
      if (v && v.length <= 120) {
        const s = tag + '[' + a + '="' + v.replace(/["\\]/g, '\\$&') + '"]';
        if (unique(s)) return s;
      }
    }
    const parts = [];
    let n = e;
    while (n && n.nodeType === 1 && n !== document.body && n !== document.documentElement) {
      if (n !== e && n.id && unique('#' + esc(n.id))) { parts.unshift('#' + esc(n.id)); break; }
      let i = 1, s = n;
      while ((s = s.previousElementSibling)) if (s.tagName === n.tagName) i++;
      parts.unshift(n.tagName.toLowerCase() + ':nth-of-type(' + i + ')');
      n = n.parentElement;
    }
    if (n === document.body) parts.unshift('body');
    return parts.join(' > ');
  };
  const roles = ['button', 'tab', 'menuitem', 'option', 'switch', 'treeitem'];
  const routeAttr = /^(routerlink|ng-reflect-router-link|data-href|data-route|to)$/i;
  const pick = 'button, input[type=button], [role], [onclick], summary, a, li, tr, mat-card, [tabindex]';
  let nodes = [];
  try { nodes = document.querySelectorAll(only || pick); } catch (err) { return []; }
  for (const e of nodes) {
    if (out.length >= 300) break;
    if (only && !e.matches(pick)) continue;
    const tag = e.tagName.toLowerCase();
    const role = attr(e, 'role').toLowerCase();
    const href = e.hasAttribute('href') ? attr(e, 'href') : null;
    if (tag === 'a' && href !== null && !/^\s*(#!?\s*$|javascript:)/i.test(href)) continue;
    if ([...e.attributes].some(a => routeAttr.test(a.name))) continue;
    if (role && !roles.includes(role) && !e.hasAttribute('onclick') && tag !== 'button') continue;
    const explicit = tag === 'button' || tag === 'input' || tag === 'summary' || tag === 'a'
      || e.hasAttribute('onclick') || roles.includes(role);
    const style = getComputedStyle(e);
    if (!explicit && style.cursor !== 'pointer') continue;
    const r = e.getBoundingClientRect();
    if (!(r.width > 0 && r.height > 0) || style.visibility === 'hidden' || style.display === 'none') continue;
    const data = [...e.attributes].filter(a => a.name.startsWith('data-'))
      .map(a => a.name + ' ' + a.value).join(' ').slice(0, 200);
    out.push({selector: only || selectorOf(e), tag: tag, role: role, type: attr(e, 'type').toLowerCase(),
              text: (e.innerText || e.value || '').trim().replace(/\s+/g, ' ').slice(0, 160),
              aria: attr(e, 'aria-label'), title: attr(e, 'title'), id: e.id || '',
              cls: (typeof e.className === 'string' ? e.className : attr(e, 'class')).slice(0, 200),
              name: attr(e, 'name'), href: href || '', data: data, onclick: attr(e, 'onclick'),
              in_form: !!e.closest('form'),
              disabled: !!e.disabled || attr(e, 'aria-disabled') === 'true'});
  }
  return out;
}"""

# Words that mark a control as destructive or state-changing, matched as whole
# words of its text, aria-label, title, id, class, name, data-* attributes, inline
# handler and href (camelCase and -_./ split first). Such a control is never
# clicked. A write a permitted click still issues is held, never sent
# (browser_driver._IdentityRouter.click_hold).
_CLICK_DENY = re.compile(
    r"\b(?:delete|remove|erase|destroy|purge|wipe|trash|discard|"
    r"log ?out|log ?off|sign ?out|unsubscribe|unregister|deactivate|disable|revoke|terminate|"
    r"close account|pay|payment|checkout|check out|place order|order now|buy|purchase|"
    r"submit|send|post|save|apply|confirm|approve|reject|decline|transfer|withdraw|deposit|"
    r"donate|reset|clear|empty|cancel|add to (?:basket|cart|bag|wishlist)|add|create|"
    r"upload|download|install|uninstall|print|block|ban|kick|archive|restore|publish|"
    r"unpublish|vote|upvote|downvote|like|unlike|follow|unfollow|subscribe|update|rate|"
    r"report|flag|refund|redeem|claim|reorder|mark)\b", re.IGNORECASE)
_CAMEL = re.compile(r"([a-z0-9])([A-Z])")
_HINT_SEPARATORS = re.compile(r"[-_./#:()\[\]{}'\";,=]+")


def click_hints(desc: dict) -> str:
    """The words a click candidate shows or carries, lowercased and split."""
    raw = " ".join(str(desc.get(k) or "") for k in
                   ("text", "aria", "title", "id", "cls", "name", "data", "onclick", "href"))
    return " ".join(_HINT_SEPARATORS.sub(" ", _CAMEL.sub(r"\1 \2", raw)).lower().split())


def click_label(desc: dict) -> str:
    """A short label: the aria-label, title or text, else the selector."""
    for key in ("aria", "title", "text"):
        value = " ".join(str(desc.get(key) or "").split())
        if value:
            return value[:60]
    return str(desc.get("selector") or "")[:60]


def click_refusal(desc: dict) -> str:
    """Why this click candidate is never clicked, or "" when it may be."""
    if not str(desc.get("selector") or "").strip():
        return "no selector names it"
    if desc.get("disabled"):
        return "disabled"
    if desc.get("in_form"):
        return "inside a form (forms are never submitted here)"
    kind = str(desc.get("type") or "").lower()
    if kind in ("submit", "reset", "file", "image"):
        return f"a {kind} control"
    m = _CLICK_DENY.search(click_hints(desc))
    if m:
        return f"destructive or state-changing ({m.group(0).lower()})"
    return ""
