# P17 handoff: injection that only the browser can show

Branch `claude/p17-client-injection`, from `3f3c4b72` (the tip that holds the brief), with
`claude/tender-darwin-8xspa9` at `923d5e9a` (P13, P15) merged in. All four parts are built, as one
check behind one switch.

## What is there
- `harness/validators/client_injection_validator.py`: the four parts, their controls, the limits.
- `harness/validators/client_injection_table.py`: every value that is sent and its control, how a script's names are read,
  and the script that reads the finished page (`INSPECT_JS`: yes, no and names, never page text).
- `harness/validators/page_loads.py`: the load limits, moved out of `browser_messages_validator.py`; both checks use it.
- `harness/browser_driver_probe.py`: a load can now look at the finished page, drop requests that only our own markup can
  cause (`bait`), and note which of our numbers stood in a raw answer (`marks`). No second probe was written.
- `validators.client_injection` (off): `max_pages` 20 (at most 100), `page_timeout` 15 s (the most), `wait_ms` 1200.
- Classes `client_template_injection` (CWE-1336), `client_prototype_pollution` (CWE-1321), `dom_clobbering` (CWE-79),
  `html_injection` (CWE-80). Rows WSTG-CLNT-15, AV-CLNT-PROTO-01, WSTG-CLNT-16, WSTG-CLNT-03; the manifest has 102 with P13's and P15's.
- CWE-79 for clobbering: it has no number of its own, 79 is what published advisories for it carry, and the cause is the same
  (a stranger's markup is put into the page).
- `coverage_model_catalog.py` stood at 1,200 lines: the browser rows, P11's three too, are now in
  `coverage_model_catalog_browser.py`.
- Clean twin: group `injected`, pages `results`, `facets`, `banner`, `comment`.

## Requests per case (page loads; each also fetches what the page itself reads). Writes: none, ever
| Case | Loads |
|---|---|
| off | as without the check (a test compares them) |
| first load of a page, its own values | 1, shared by all four parts |
| templates: no library / nothing computed / a flaw | 0 / 1 per way of writing, at most 3 / 1 to 3, and 16 |
| prototype: nothing / in the fragment / in the query | 2 / 1 and 16 / 2 and 16 |
| clobbering: no such name read / nothing or a lead / a flaw | 0 / 1 / 1 and 16 |
| markup: nothing arrives / text or a lead / a flaw | 2 / 1 / 1 or 2, and 16 |
| the server answers our values with another status | each input by itself too, at most 6 loads a part |

A page without any flaw takes 4 to 9 loads for all four parts, when no status changes. The default of 20 loads covers about one finding in a run.

## Choices and deviations
- **Budget.** Its own, not shared with `browser_messages`. A hit with fewer than 16 loads left is a lead and says so; a result
  names the inputs left out. Agreed with the orchestrating session, as are the next two.
- **Event handlers pass too:** markup is then a lead that names `dom_xss`, or `browser_xss` when the raw answer holds it. Seen
  without running anything: the browser compiled a handler (`onclick=0`) that nothing calls. Templates and clobbering
  still confirm as their own class; clobbering says when handlers pass.
- **A stored value is only ever a lead:** its control would be another write. `stored_xss` now notes on the run which payloads
  it left on the target; pages opened anyway are searched for them.
- **Attributes count as rendered** for a template (`<input value="{{...}}">` is the usual place), not only text.
- **htmx has no text template.** Its values are computed for a request, so the proof is the product in that request, which the
  driver drops. Alpine, htmx and Knockout write in attributes, so there markup has to pass as well.
- **The names for the prototype go into the query as the brief says**, so the server receives them too. The fragment goes first,
  and when that shows the flaw the server never gets them. Name and value are random and mean nothing.
- Second control for templates, not in the brief: the star outside the delimiters. A calculator passes the colon.
- All inputs get their values in one load. A page that breaks on that without another status is not examined input by input.
- `.test-work/.../BATCH.md` asks for the look-alike of a marker in a `<textarea>`: for markup it stays unconfirmed. A template
  computed inside a `<textarea>` counts, because the library did compute it.
- The golden fixtures gained entries for the new labels and rows. Decoded and compared: no recorded decision or route changed.
  `confirmed_golden.json` moved in its cell counts only.
- With the switch off, one thing differs from before: the four labels are now known classes, as with every new class.
- `docs/WRITE_CHECKS.md` is unchanged: the check never writes.

## Libraries
None of the real ones is in the repository or its lock files, so the tests use small stand-ins (`injection_pages.py`: `VUE`,
`VUE_SQUARE`, `ALPINE`, `HTMX`, a nested-name parser and a sanitizer). By hand, outside the repository, on loopback, with the
npm packages of today: AngularJS, Vue 3 (also with its own delimiters), Vue 2, petite-vue, Alpine, htmx, Knockout,
`jquery-deparam` and DOMPurify (markup and clobbering) confirmed; `ng-non-bindable`, `v-pre`, a Vue text binding, DOMPurify with
`b` and `a` only (a lead) and DOMPurify with `SANITIZE_NAMED_PROPS` did not. Same verdicts on the merged code, `4855f74`.

## Checks
All on the final code, `4855f74`; only this file changed after it.
- `python -m harness.suite full --strict-skips`: **exit 0**, 1,699 s; 718 modules, 11,343 tests, 10 skipped (Windows, and one
  live shell test), 0 modules failed; native 38 passed; evaluation 445 and 60 passed. It holds every touched test module.
- An earlier full run on `37446c9`, before the merge: exit 1, 2 of 709 modules failed. Both were mine and are fixed: a
  look-alike page that no longer knew our random words, and `_send_and_fulfill` in the browser router, two lines over its
  baseline (`test_function_complexity_ratchet`; the hook is now in `_send`).
- `python -m harness.suite smoke`: exit 0, 302 tests. `harness.test_orchestrator_precondition`: OK.
- `ruff check .`, `mypy`, `tools/import_rules.py`, `python -m harness.config_settings_gen --check`, `tools/error_policy.py`,
  `tools/history_refs.py`: no findings.
- 37 deliberate breaks, one at a time: 35 are caught. The other two have no effect: the check's entry in the factory's list of
  legs that are off by default (the shipped `enabled: false` decides), and leaving script and style text out of the search for a
  product (a product in there came with the server's answer, which is looked at first). In the first round five more had
  survived; four needed a better test, and one showed that templates in a `<textarea>` were missed: repaired.
- Pages that answer by chance, by turns or always: 300 cases for each of the four classes and each kind of page, with a fixed
  seed for the order; none confirmed.

## Not tested
Windows; a live target; a browser over CDP; a real Angular (2+) application, which compiles no templates in the browser as a rule.

## Known gaps
- Fields two levels deep (`cfg.api.url`), names read from `document`, and scripts from another origin are not read for clobbering.
- A library that a bundle hides from the window and that leaves no mark in the page is not seen.
- Values are not put into path segments; they name the page.
- A page that shows its content only after a click.

## Proposed changelog lines
- With `validators.client_injection` (off), captured pages are opened in the browser to find templates the page's library computes,
  prototypes polluted from the address, elements that take the place of a script's variable, and forms, frames or styles let
  through where scripts are not. The target receives page loads only; nothing is submitted.
- New classes `client_template_injection`, `client_prototype_pollution`, `dom_clobbering` and `html_injection`, and four catalog rows.
- Test: four clean-twin pages with look-alikes for each of them.

## Questions for the owner
None open.
