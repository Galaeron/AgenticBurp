# P18 (first half) handoff: what another website can read or trigger

Branch `claude/p18-browser-isolation`, from `923d5e9a` (the checkout handed out, `58a4ccba`, did not hold the brief),
merged with `claude/tender-darwin-8xspa9` at `a4421305` (P17). Final code: `c669262b`. All three parts are built, as one check behind one switch.

## What is there
- `harness/browser_driver_isolation.py`: the other website (`OtherSite`), a visitor whose cookies live in the browser
  (`VisitorRouter`), the three network rules the driver has to apply itself, and one load of each kind.
- `harness/validators/browser_isolation_validator.py`: the three parts, their controls, the limits.
  `isolation_reading.py`: what is read from a capture first (names in a script, an id no object has).
- Small hooks in files others use: `page_probe(probe_type=)`, `_IdentityRouter._cookies` (moved out of `_send`, unchanged),
  `Records.owned_by_caller`, `run_context_cookies.note_attributes` (how a cookie is set, never its value).
- `validators.browser_isolation` (off): `max_pages` 40 (at most 100), `page_timeout` 15 s (the most), `wait_ms` 800.
- Classes `framed_action` (CWE-1021), `script_inclusion` (CWE-1275), `cross_site_leak` (CWE-203). Rows AV-CLNT-FRAME-01,
  WSTG-CLNT-13, AV-CLNT-LEAK-01 in `coverage_model_catalog_isolation.py`; the manifest has 105 requirements.
- CWE-1275 for script inclusion: in every proven case the browser sent the login cookie to a script tag of another site, which it
  does for `SameSite=None` only. That is the weakness 1275 names, and setting it right closes each case.
- Clean twin: group `isolation`, pages `embed`, `snippet`, `glimpse`.

## Requests per case (page loads; each also fetches what the page itself reads). Writes: none, ever
| Case | Loads |
|---|---|
| off | as without the check (a test compares them) |
| no login, or a login in a header | 0 |
| nobody saw how the login cookie was set | 1 |
| framing: the browser refuses / nothing acts, or a lead / a flaw | 2 / 3 / 21 |
| framing: the page goes for the whole window | the same again in a sandboxed frame, 2 more |
| script: nothing to read / the same for everybody / a flaw | 2 / 3 / 19 |
| leaks: signed in or not: no sign / a sign in the page / in a window only | 5 / 19 / 21 |
| leaks: an object: no sign / a sign in the page / in a window only | 6 / 20 / 22 |

A leak load that is not a window asks for the address three times: in a frame, as an image, by a script tag. 40 loads cover about
two findings. The limits are `page_loads.py`'s, as for the other browser checks; the count of a run is the check's own.

## What Chromium does today (159, as installed), measured
- **Third-party cookies are sent**: a frame, a script tag and an image of another site carry a cookie with `SameSite=None;
  Secure`. `Lax` and "not set" go with a window the other site opens, `Strict` with nothing. A `Partitioned` cookie is treated
  like `Lax`: found in a window, not in a frame.
- With answers the driver hands over, the browser itself applies SameSite, `X-Frame-Options`, `frame-ancestors`, `nosniff` for
  scripts and `Cross-Origin-Opener-Policy`.
- A script in a frame of another site cannot take the window without a click, so `top.location = ...` alone is no protection.
- A setter on `Array.prototype` or `Object.prototype`, or a constructor of our own, does not see a JSON literal (tried by hand; the same
  setters did see an assignment), so a JSON array gives a script tag nothing. No such way is built.

## Choices and deviations
- **"The browser decides" does not hold for three things**, because they live in the network layer the router stands in for:
  `Cross-Origin-Resource-Policy`, opaque response blocking and `Sec-Fetch-*`. The driver applies them for loads of the other
  site. `test_browser_isolation_network.py` loads 166 answers twice, by Chromium's own network and through our rule, and
  wants the same result for each: a new Chromium that decides otherwise turns it red. Told to the orchestrating session.
- **How the login cookie was set must have been seen**: in the capture, in any answer of this run (a declared login gives one)
  or in the page's own answer. Else "not tested". The engagement's stored captures redact `Set-Cookie`, so the run now
  notes name and attributes of every cookie it is given. Where two answers differ, the narrower rule counts.
- A cookie that may be the login and whose rule is unknown is not sent; a negative is then "not decided" and names it.
- **Framing wants more than the brief**: the button must not be there without the login (a newsletter form is a lead), and two
  more loads, signed in and not clicked, must send nothing, so that a timer of the page is not taken for the click.
- From the click on, reads are held too. Signing in or out, searching, a language or consent choice and telemetry are no act.
- **The owner's question** is asked only for an object `authz.owners` or this run's own records give to the run identity and to
  nobody else. Half of its controls ask for the same object without the login: a sign that stays says only that it exists.
- The signed-in state and the values must also show on the address's own site, where it must answer with the captured status.
- An address that redirects a visitor out of the scope is "not decided": the harness does not go there, so what the page would
  show is unknown.
- Signs: frames, load or error, image size, `postMessage`, focus, a redirect to another origin inside the scope, and a window
  that was cut off. "Redirect or not" on the same origin is not a sign of its own.
- An address is tested once per form (`/orders/1` and `/orders/2` are one), an owned object apart from the rest.
- `docs/WRITE_CHECKS.md` is unchanged: the check never writes. `execution_planes.py`, named in the contract, no longer exists.
- The golden fixtures gained entries for the new labels and rows. Decoded and compared: no recorded decision or route changed.
  `confirmed_golden.json` moved in its cell counts only.
- A model label "XSSI" goes to the XSS check on the engagement path, because that rule takes every label with "xss" in it. It did
  before; changing it would change what a run sends with this check off. The coverage drive runs the check either way.

## What the driver can do now, for the second half (P18b)
- `page_probe(probe_type=...)` yields a probe of your own class; `IsolationProbe` shows how. It gives `own_context(headers)` (the
  captured identity on its own site) and `visitor(headers, rules)` (the login as real cookies in the browser's jar, or nobody).
- **Storage:** nothing reads it yet. Each context is fresh and thrown away. A page opened with `own_context` runs its scripts and
  fills localStorage, sessionStorage, IndexedDB and Cache Storage as usual, and `IsolationContext.own` is the place to read them from.
  "Stays after the browser was closed" needs `storage_state` or a second context, which nothing does today.
- **Cookies are not in the browser with `own_context`**: the router adds them outside. For what a logout leaves in the jar, use
  `visitor`; its cookies follow the target's `Set-Cookie`, and `cookie_rules` reads the attributes.
- **Service workers cannot run now.** `page_probe` opens each context with `service_workers="block"`, and requests a worker makes do not
  pass the route, so they would leave without scope, gate or budget. That has to be solved first, not only switched on.
- **The browser cache is not in play.** Every answer is handed over by the route, which turns the HTTP cache off as far as known; not
  measured here. Back/forward cache was not looked at either. Measure both against a native load on 127.0.0.1 first:
  `test_browser_isolation_network.py` shows how to compare the two.
- `Seat.click_held` holds everything after a click. A captured logout has to get through, so it needs a way of its own.
- Page text leaves the driver as digests only (`_STATE_JS`, `lines`): enough to ask whether the account's text is still there.

## Checks
- **Full suite: by the verifier on the combined commit.** Mine were stopped, twice for a merge or a fix of my own and the last,
  on `a7b6c242`, at the verifier's word. That one had shown one failure by then, and it was mine:
  `test_coverage_shared_class_attribution.test_catalog_is_sound`. I had given the label "ui redressing" to `framed_action`; it belongs to
  the header check (WSTG-CLNT-09). Fixed in `c669262b`, **after** `a7b6c242`: that commit has to be merged as well.
- On `c669262b`, each in its own process, all passed: `test_coverage_shared_class_attribution`, `test_browser_isolation_rules` (31),
  `test_browser_isolation_caller` (4), `test_wstg_catalog_ids`, `test_owner_decisions_rvr` (16), the three golden tests. On the same content before the commit: 46
  modules about coverage, catalog, classes, scores, ownership, run context, configuration and documents.
- On `a7b6c242`, all passed: `test_browser_isolation` (4), `_reads` (17), `_network` (2), `test_clean_twin_isolation` (3; with every
  active check 155 s), `test_clean_twin`, `test_orchestrator_precondition` (74), and the 22 modules of smoke, each in its own process.
  The command `python -m harness.suite smoke` itself, with its coverage gate at the end, was not run to its end on the final code.
- `ruff check .`, `mypy`, `tools/import_rules.py`, `python -m harness.config_settings_gen --check` on `c669262b`: no findings.
- 48 deliberate breaks on `a7b6c242`, one at a time: 47 are caught. The other has no effect: without the check that a button is on
  top, the browser's own click lands on what covers it.
- Chance: 300 pages that answer by a coin and 300 that take turns, for each part, with a fixed seed: none confirmed.

## Not tested
Windows; a live target; a browser over CDP; an `https` target (the other site then has an `https` address too).

## Known gaps
- An act that needs a read first (a page that fetches a token and then writes) is not seen, because the read is held after the click.
  So is a button below the first 2,000 pixels, one that needs a field filled in, or an act of more than one click.
- A page that hides itself in a frame by script is not tried again in a sandboxed frame; only one that goes for the window is.
- Script: functions the script defines are not called; a callback parameter the capture does not show is not guessed.
- Leaks: style sheets, media, downloads, `fetch` and element ids are not used as signs. Nor is an `<object>` element, which falls back
  on an error status where an `<img>` does not (the verifier's idea). After a sign that did not hold, no other is tried.
- Basic authentication, which a browser does send along, counts as a login in a header.

## Proposed changelog lines
- With `validators.browser_isolation` (off), captured addresses are opened from a page of another website in the browser: a click in a
  frame that would write, the user's data read by a script tag, and signs that tell whether a visitor is signed in or owns an object.
  The target receives page loads only; the click is held.
- New classes `framed_action`, `script_inclusion` and `cross_site_leak`, and three catalog rows.
- A run remembers how the target sets its cookies (name and attributes, never the value).
- Test: three clean-twin pages with look-alikes, and a comparison of the driver's network rules with Chromium's own.

## Questions for the owner
1. May an operator state in the configuration how the login cookie is set, for a target whose `Set-Cookie` no run sees? Today that is
   "not tested".
2. Is `max_pages` 40 right for a first trial? It covers about two findings; a clean address takes 2 to 6.
