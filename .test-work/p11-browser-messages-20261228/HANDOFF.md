# P11 handoff: flaws that exist only inside the browser

Branch `claude/p11-browser-messages`, from `414b66b3`. All three parts are built, as one check behind one switch.

## What is there
- `harness/validators/browser_messages_validator.py`: the three parts, their controls, the limits.
- `harness/validators/message_shapes.py`: reads a handler's source (fields, compared values, JSON, the functions it hands the
  message to) and builds the messages. `address_parts.py`: the parts of an address and how one is replaced.
- `harness/browser_driver_probe.py`: loads one page, listens, sends messages, holds what must not leave.
  `PlaywrightDriver.page_probe` starts the browser; the identity router asks the probe first (`router.probe`).
- `validators.browser_messages` (off): `max_pages` 20 and `page_timeout` 15 s are also the most it accepts; `wait_ms`.
- Classes `web_messaging` (CWE-346) and `client_request_path` (CWE-352); redirects are `open_redirect`, a `javascript:` address
  is `dom_xss`. Rows WSTG-CLNT-11, AV-CLNT-PATH-01, AV-CLNT-REDIRECT-01; the manifest has 92 requirements.
- Docs: USER_MANUAL section 3, ARCHITECTURE, SEVERITY, HOW_IT_WORKS, CONTROL_OUTCOME_INVENTORY, the WSTG review.
- Clean twin: pages `inbox`, `parcel`, `onward` in a group of their own (`test_clean_twin_messages.py`).

## Requests per case (page loads; each also fetches what the page itself reads). Writes: none, ever
| Case | Loads |
|---|---|
| off | as without the check (a test compares them) |
| messages: no handler / nothing ran / a flaw | 1 / 2, or 3 when the handler reads the origin / 5 or 6 |
| messages: the page answers: not the user's data / the user's | 3 to 14, most end after 3 to 5 / 13 to 15 |
| request path: no part to change / not in a request / encoded / moved | 0 / 1 / 3 / 5 |
| redirect: only a fragment / not followed / followed | 1 / 2 / 5 |

A flaw in every part of one page takes 15 or 16 loads, so 20 loads cover two to four pages of a run; one page
that answers with the user's data uses most of them.

## Choices and deviations
- **Our own page is not served over the network.** Its address is on a loopback port the driver holds, so nobody else can have it,
  and the driver answers it inside the browser. Nothing listens. The page is given out only for the navigation the probe
  itself makes; a target that asks for our origin (fetch, frame) gets nothing (`DriverTests`).
- **Lookalike sender addresses, not in the brief.** An origin check by "ends with" cannot be passed from a loopback port. To a
  handler that reads the origin, messages go from two names built around the target's (`agb1a2bshop.example`,
  `shop.example.agb1a2b.example`), answered in the browser too. The likelier one goes first: the second form for `startsWith`, a
  pattern with `^`, a scheme, or `indexOf(...) === 0`. For a target that is an IP address there is none.
- Bound methods are read: the probe notes which function `bind` was given. `bind`, `addEventListener` and `fetch` are replaced by
  proxies, so the page still sees their name, length and "[native code]". A handler bound with more arguments is not read.
- A handler that cannot be read, or hands the whole message to a function that was not found, and ran nothing: `inconclusive`.
- A message is posted to the target's exact origin, not to `*`.
- The data a page answers with is a low finding only when it follows the login: the values seen first are fixed, then the page
  is opened 6 times with and 6 times without the login, in secret random order (`random_order.follows`), each time in a fresh
  context. The first misfit ends it. A value that does not depend on the login passes at most once in 924 tries, a random choice
  between two values once in 4,096; that holds per field. These 12 loads may go over the 6 of a part, never over `max_pages`. Everything else
  a page answers is a lead, also when too few loads are left. Values are compared as digests and not stored.
- Values that read as an act (`logout`, `deleteItem`) are not sent. A script's GET to an address that acts when read is held.
- A moved write counts as carrying the login when the capture has cookies and the page does not leave them out, or when the
  page sets a token header itself. A captured bearer token the page never sends does not count.
- Path segments that name the page (`items` in `/items/5`) are not changed; the result lists them as left out.
- Evidence keeps marker text only; other text a page logs is counted, not stored.
- `execution_planes.py`, named in the contract, no longer exists. `docs/WRITE_CHECKS.md` is unchanged: the check never writes.
- The two golden fixtures gained entries for the new labels and rows. A comparison showed no existing entry changed.
  `confirmed_golden.json` moved in its cell counts only: three more rows give 24 more cells there.
- WSTG-CLNT-04 now names its own labels, because a second row has its class: a bare `open_redirect` stays with it.
- The clean twin's active run of this group leaves the `csp` leg out: the pages send no policy, which `csp` reports correctly.

## Checks
- `python -m harness.suite full --strict-skips` on `e0c8aec9`: exit 1, 1,416 s; 688 modules, 10,715 tests, 10 skipped, 4 modules
  failed. Three were mine and are fixed: `test_confirmed_golden`, `test_coverage_shared_class_attribution`, `test_coverage_split`.
  `test_unlabelled_secrets` missed its one-second limit (1.12 s) on the busy machine; it passes alone and was not touched.
- Second round, after the verifier's review, on the final code `55884690` (it holds `claude/tender-darwin-8xspa9` at `fc07a870`):
  `python -m harness.suite full --strict-skips`: **exit 1**, 1,545 s; 698 modules, 10,952 tests, 10 skipped, 1 module failed; native
  38 passed; evaluation 445 and 60 passed. The one is `test_record_ids.test_a_megabyte_of_ids`: 1.02 s against its limit of 1.0 s,
  This branch changes neither the test nor what it tests. Alone on this machine it failed 6 of 6 times here and 5 of 6 on
  `fc07a870` without this branch (1.00 to 1.18 s): the machine sits at the limit. Not changed.
- `python -m harness.suite smoke` on the same commit: exit 0, 302 tests. `harness.test_orchestrator_precondition`: OK.
- `ruff check .`, `mypy`, `tools/import_rules.py`, `python -m harness.config_settings_gen --check`: no findings.
- 59 deliberate breaks on the final code, one at a time: 58 are caught. The other has no effect: the check's entry in the
  factory's list of legs that are off by default, which the shipped `enabled: false` already decides. In the first round three had
  survived, and one of my own tests was red and hid some results; both are repaired.

## Not tested
Windows; a live target; a browser over CDP. An `https` target was tried by hand on loopback (all three sender addresses reach the
handler, only the "ends with" one passes it); no test in the suite does that.

## Known gaps
- A handler registered only after a click, or reached only from a frame around the page (`event.source === parent`).
- A handler whose code cannot be read gets three plain text messages only; the result is then no verdict.
- A page that sends the visitor without a login to another origin: the load without the login fails, so its answer to a
  signed-in window stays undecided.
- A page with `Cross-Origin-Opener-Policy` cannot be messaged from a window; the result says so and is no verdict.
- Two address parts that work only together, and a step of more than one level.

## Proposed changelog lines
- With `validators.browser_messages` (off), captured pages are opened in the browser to find message handlers that take messages
  from any origin, address parts that move the page's own requests to another path, and redirects by the page's script. The
  target receives page loads only; writes and redirects are stopped in the browser.
- New classes `web_messaging` and `client_request_path`, and three catalog rows.
- Test: three clean-twin pages with ten look-alikes for messages, request paths and redirects.

## Questions for the owner
None open. The verifier settled both: `max_pages` stays 20 for the first trial, and CWE-352 stays.
