# P11: flaws that exist only inside the browser

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). Everything new is off by default and needs a browser.

## Problem
`dom_xss` follows the address into the page. Three other ways in are not looked at: messages from another window
(`postMessage`), an address part that becomes part of a request the page sends (client-side path traversal), and an address part that
the page's script navigates to. `open_redirect` sees only `Location` headers.

## Build
One check, `validators/browser_messages_validator.py`, or three small ones when that keeps each under the size limits, on the
existing driver with its scope rules. One switch, `validators.browser_messages.enabled`, false.
1. **Messages.** First listen: which handlers does the page register, and what do they read? Only then send, from a page of ours at a
   **different origin** (served by the harness on another port of its own; the target is never asked to serve it). Message shapes come from
   what the handler reads (type names, JSON or text), at most 12 per page. Proof: our computed marker runs in the target's page, as in
   `dom_xss`. Also reported, at a lower level and named as such: a page that answers with data to any origin, proven by receiving
   it; the data is shown by its field names only.
2. **Path in the page's own requests.** Put a random segment, then the same with a step up, into each address part that shows up in a request
   the page sends. Proof: the browser's request goes to another path of the same origin than the one the page builds, and the control
   with an encoded or plain value does not. By itself this is a lead; it is a finding when that request carries the user's credentials or token
   header **and** changes something, seen by method. The request is **held in the driver and not sent** when it is not a read.
3. **Navigation by script.** The page itself goes to our random address from an address part (`location`, `assign`, `replace`, a
   link it clicks). Proof: the driver sees the top window's navigation to exactly that host, and not with a harmless value. The
   navigation is stopped before it leaves. A `javascript:` address that runs our marker is DOM XSS: hand it to that class, do not report it twice.

## Never
Send anything outside the scope; register a service worker; keep a listener after the page; read stored values of the page beyond the
names of its keys; press buttons to make a handler appear.

## Controls
Every proof: the same steps with a harmless value in the same browser context, and a second fresh context. A page that navigates, requests or
logs by itself at random must not confirm: what counts is our random word at our time.

## Look-alikes that stay unconfirmed (tests and clean twin)
A handler that checks the origin, exactly or by a fixed list; one that checks `event.source`; one that writes as text; one that parses and
ignores; an origin check by "contains" or "ends with" is a real flaw: positive fixture. A path that is encoded, or matched against a list; a
redirect only to the own origin; a page that shows a "you are leaving" step; a frame of another company with its own handlers.

## Limits
At most 6 page loads per part and 20 pages in a run, one page at a time, 15 s per page; what was left out is said in the result.
Without a browser: not tested, with the reason.

## Tests
Real Chromium on 127.0.0.1 with two ports as two origins, a time limit that holds on slow Windows machines, and a test that no request leaves
those two addresses. Off: the same requests as before.
