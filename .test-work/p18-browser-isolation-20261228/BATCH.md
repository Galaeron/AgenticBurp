# P18: what another website can read or trigger, shown in a real browser

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). For authorised tests of targets in scope only. Everything new is off by default.
This is the first half of the plan's P18. Storage secrets, CSP bypass, service workers and browser cache poisoning come in a batch of their own: do not build them here.

## Problem
Missing headers are reported (`csp`, `security_headers`), which says nothing about whether it matters. Nobody opens the page from a second website and looks.

## Build: one check, `validators.browser_isolation` (off), on `browser_driver.py` and `browser_driver_probe.py`
The second website is a page the driver answers inside the browser, as `browser_messages` does (`SenderPage`): another site, not only another port. Nothing listens, nothing leaves.
1. **Framing** (CWE-1021). The page is opened in a frame of the other site, with the run identity's login as the browser would really send it (`SameSite` respected, third-party cookies as
   Chromium does today: write down which). Proven when the framed page shows the signed-in state **and** a control that acts (a button or form that writes) is visible and would receive
   the click. The click is held: nothing is sent. A framed page without login or without such a control stays the header finding it is.
2. **XSSI** (CWE-1275 or the closest: say why). Captured GETs that answer with a script or with JSON a script tag can load. Proven when a page of the other site, loading it by a script tag, reads a value
   that belongs to the run identity (a callback, a global, an array setter only if today's browser still allows it) and does not get it without the login.
3. **XS-Leaks** (CWE-203 family). Only signals a page of another site really gets: number of frames, load or error event, redirect or not, size by a public API, `postMessage` seen, focus.
   Compares two states of the same address that the run can make itself: signed in or not, or an object of this identity against one that does not exist. No timing in this batch.
   Proven when the signal follows the state. The result names the question a stranger can answer ("is this visitor signed in", "does this visitor own order 41"), and its severity follows from
   that: signed in or not is informational.

## Proof
- `random_order.follows`, `READ_REPEATS` a side, each time in a fresh context, first misfit ends it. The states are attack and control.
- Second control: the same address opened from its own site gives what the capture gave; a page that fails for everybody proves nothing.
- `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, `Sec-Fetch-Site`, `X-Frame-Options`, `frame-ancestors` and `SameSite` are not judged by reading them: the browser decides.
- Pages that answer by chance or by turns: several hundred cases without waiting, with a **fixed seed** for the order, so that no test fails now and then by design.
- Values of a user are compared as digests; evidence says which field, never its value.

## Limits
Reads only, never a click that is sent, never an address that acts when read. `max_pages` a run (say whether it is shared with `browser_messages`), at most 6 loads to examine a page or address. Needs
`active_enabled` and a run identity with a login; without one "not tested", with the reason. Forced off by passive-only. Each number in config.yaml.

## Look-alikes that stay unconfirmed (tests and clean twin)
A framed page that shows only the login form; a widget meant to be framed; a frame-buster by script that works (and one that does not: a finding); a public script or JSONP with the same answer for everybody; JSON
behind `)]}'` or served with `nosniff` as JSON; a page whose frame count changes by itself; a login state shown to nobody because of `SameSite=Lax`; a 404 page that is the same for a foreign and a missing object.

## Tests
Real Chromium, two sites on 127.0.0.1 and names the driver answers. New rows or classes in the catalog and class table, golden fixtures (additions only). Off: the same requests as before, compared.

If a safety system stops you, stop, push what is finished, and report it. Do not rephrase and do not try another way.
