# P17: injection that only the browser can show

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). For authorised tests of targets in scope only. Everything new is off by default.
Lessons of the earlier batches: "Proof", below.

## Problem
`browser_xss` and `dom_xss` look for script that runs. Four neighbours stay unseen because no script of ours runs, or because the
page's own library does it: a template the browser computes, a prototype polluted from the address, an element that takes the place of a
script's variable, and markup or CSS that is let through where scripts are not.

## Build: one check, `validators.client_injection` (off), on `BrowserDriver.page_probe` (`browser_driver_probe.py`)
Reads only. Values go into inputs the capture shows: query, fragment, and a stored value only if `stored_xss` already wrote it in this run.
1. **Client-side template** (CWE-1336). Only where a loaded library that computes templates is seen in the page (Angular, AngularJS, Vue, Alpine, htmx, petite-vue and the like). A
   product of two random numbers between random words, in that library's delimiters. No escape from a sandbox, no function call. Proven when the *rendered* text holds the product and
   the *raw answer* of the server does not (it does: that is `ssti`).
2. **Client-side prototype pollution** (CWE-1321). `__proto__[word]=value` and `constructor[prototype][word]=value` in query and fragment, `word` random. Proven when a fresh `{}` in the
   page has the property. The result says what was shown: the page can be polluted; a way to use it is a lead (names of known gadgets found in loaded libraries), never claimed.
3. **DOM clobbering** (CWE-79 family; choose the closest number and say why). Only where markup is let through and a script of the page reads a global that nothing defined. Proven when
   an element with that name makes the script read *our* value: a request held by the driver, or a changed sink. The element alone in the page is a lead.
4. **Markup and CSS without script** (CWE-80). An inert element, a form whose target is ours, a `style` with a random custom property. Proven when the browser's own tree holds the element
   *as an element* (or the computed style has the value), outside of a sandboxed frame. Low by default; a form or a link that sends typed data elsewhere is medium. Nothing is submitted.

## Proof
- Attack and control follow `random_order.follows`, `READ_REPEATS` a side on reads, new random words each time, each load in a fresh context. The first misfit ends it.
- Controls: the same characters without the meaning (delimiters with a colon in place of the star; `__prot__`; an element with another name; escaped markup).
- A page that shows, stores or logs the text, or that answers by chance or by turns, stays unconfirmed. Test each with several hundred cases without waiting, with a **fixed seed** for the
  order, so that no test fails now and then by design.
- The page's own behaviour with an ordinary value is loaded first; what is there already is no finding.
- By design: a rich-text field or a markdown page that lets `<b>` through is a lead with the list of what passes, unless a form, a frame or style passes too.
- A result names its own class; what `browser_xss`, `dom_xss` or `ssti` would confirm is a lead that names them.

## Limits
`max_pages` a run (20 like `browser_messages`, shared if both are on: say which you chose), at most 6 loads to examine an input, one at a time. Scripts' own requests that are not reads are
held. Needs `active_enabled`. Forced off by passive-only. Each number in config.yaml.

## Look-alikes that stay unconfirmed (tests and clean twin)
Text escaped by the library (`v-pre`, `ng-non-bindable`, text binding); a calculator; a sanitizer that keeps `<b>`; a sandboxed frame; a page that parses the query with `Object.create(null)` or
a Map; one that defines the global before it reads it; the marker inside a comment, an attribute or a `<textarea>`; a server that computes the product.

## Tests
Real Chromium against pages on 127.0.0.1. Use the real libraries only if they are already in the repository or its lock files; otherwise a small stand-in, named as such in the handoff. The
verifier tries the real ones. New rows in the catalog, class table, golden fixtures (additions only). Off: the same requests as before, compared.

If a safety system stops you, stop, push what is finished, and report it. Do not rephrase and do not try another way.
