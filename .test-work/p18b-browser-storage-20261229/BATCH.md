# P18b: what a page keeps in the browser, and whether its script policy holds

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). For authorised tests of targets in scope only. Everything new is off by default. The second half of the plan's P18; the first half's HANDOFF.md says what the driver can do. Merge its branch first.

## Build, each with its own switch (off), in the real browser through the existing driver
1. **Secrets in storage** (CWE-922). After a page of the run identity has loaded: localStorage, sessionStorage, IndexedDB, Cache Storage. A finding: a credential that **works** (the token alone, in a session of its own, reads a captured page of that account) and lies where script can read it and stays after the browser was closed. One in sessionStorage, or one whose
   use was not shown, is an observation. Read through the redaction the project has: kind, key name and a digest; the value nowhere.
2. **Logout** (CWE-613 family). What is still there after the captured logout, and does it still work.
3. **Script policy that does not hold** (CWE-693). Not from the header's text alone. The driver puts one harmless marker into the page's own HTML as an injection *would* (only where the run already has a reflected or stored place, or as a hypothetical that the result names as such), in the forms the policy leaves open: a JSONP or script-gadget address on an
   allowed host **in scope**, a missing `base-uri`, a nonce that is the same on two loads, `strict-dynamic` with a loader that takes our name, a wildcard. Proven when the marker runs while the same policy stops the plain inline marker. Without a real place to inject it stays an observation: "the policy would not stop it".
4. **Service worker** (CWE-829 or the closest: say why). Where the page registers one: which scope, does its script address take a value from the request (`importScripts`, a query value), can an upload or a JSONP address in scope serve as one. Proven only when a worker **with our marker** is registered in our own throw-away browser context. Never in another browser, nothing
   is stored on the server.
5. **Browser cache** (CWE-525). A page of the account that is shown again from the cache after logout (back button, a new tab, offline): proven when the account's text is there without a request to the server.

## Proof
`random_order.follows`, `READ_REPEATS` a side, each in a fresh context, first misfit ends it; the control is the same page in the state where it must not work (logged out, policy intact, own marker missing). Pages that answer by chance or by turns: several hundred cases without waiting, fixed seed.

## Limits
Reads only; the captured logout of a login the check made itself, never of the operator's session. A page limit shared with the other browser checks if that is how P17 and P18 did it. `active_enabled`; forced off by passive-only. Each number in config.yaml.

## Look-alikes that stay unconfirmed (tests and clean twin)
A public API key; a CSRF token; a token in storage that the server refuses; an encrypted blob; a refresh token bound to a key the page cannot export; a nonce that changes; a worker with a fixed script; a cached page without account text; `no-store` that works.

## Tests
Real Chromium, sites on 127.0.0.1. New rows or classes, golden fixtures (additions only). Off: the same requests as before, compared.

If a safety system stops you, stop, push what is finished, and report it. Do not rephrase and do not try another way.
