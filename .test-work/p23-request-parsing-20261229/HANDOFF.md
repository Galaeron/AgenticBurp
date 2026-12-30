# P23 handoff: requests that two servers cut differently

Branch `claude/r8a-request-parsing`, from `27fdcc8c`. P23 is built. **P26 is not begun.**

## Exact next step
A fresh session, same branch: read AGENTS.md, CURRENT_STATE.md, CONTRACT.md, BATCH.md and this file, then build P26 in the
order of the brief (padding oracle, weak values, HTTP/2 pseudo-headers, parser disagreement). For P26.3 use
`wire_raw.KeptConnection(http2=True)`: it writes regular headers as given; `_ask_h2` still writes the four pseudo-headers from
the checked URL, so add the way to give other ones there, with the policy asked about every address they name.
`testing_fixtures/two_servers.py` is the front and back for the tests.

## What there is
| Switch (`validators.http_request_smuggling`) | Check, class | Proof |
|---|---|---|
| `http2_downgrade` | `desync_http2`, h2_downgrade_smuggling | H2.CL, H2.TE, line break: our next request on the same connection is answered for the hidden random address, 9 of 9, and in none of 8 rounds with the right length |
| `ignored_length` | `desync_length`, ignored_length_smuggling | CL.0: the same, 9 of 9 and 0 of 8 (half filler of the same length, half the hidden GET sent openly) |
| `early_answer` | `desync_length` | 0.CL, only after an early answer was seen with the body held back: 6 of 6 and 0 of 5; the first round tries the double form as well |
| `request_capture` (practice) | `request_capture` | our marker from a second connection: capture by a page that shows a request header, and the response queue; 4 of 4 and 0 of 3 each |

All CWE-444, all off, all in the passive-only force-off list, each with its own entry in `mutating_ceiling_by_check`.

## Files
- New: `validators/desync_leg.py`, `desync_http2_validator.py`, `desync_length_validator.py`, `request_capture_validator.py`,
  `coverage_model_catalog_desync.py`, `testing_fixtures/two_servers.py`, `testing_fixtures/clean_twin_framing.py`,
  `test_desync_checks.py`, `test_desync_drive.py`, `test_desync_chance.py`, `test_clean_twin_framing.py`.
- Extended: `wire_raw.py` (`KeptConnection`: several requests on one connection, HTTP/2 headers as given, a held body; each hidden
  request passes scope, policy and gate by itself; `screen` sees an answer before anything is recorded), `practice_targets.py`,
  factory, categories, CWE, CVSS, catalog, tracker tables, guardrails, issues, writeups, config (yaml, schema, stub), docs.
- Golden: capability +3 decisions and +651 rows, routing +75 registry routes. Compared as data: no old entry changed its meaning. Coverage summary: counts only.
  Pinned: 140 to 143 requirements; three legs with a page and no vulnerable form in the clean twin.

## Requests and writes for one address (measured on the test pair)
| Case | Requests | Writes |
|---|---|---|
| H2.CL / H2.TE / line break confirmed | 89 / 94 / 99 | 17 / 18 / 19 |
| HTTP/2, nothing there | 17 | 3 |
| CL.0 confirmed | 100 | 18 |
| 0.CL confirmed | 62 | 20 (with the one try of CL.0) |
| length, nothing there | 10 | 2 |
| shared connection seen | 6 (by the count) or 8 | 0 or 1 |
| request capture confirmed | 61 to 88, a few more when the repair is seen late | at most 20 |
| request capture, nothing there | 14 | 3 |

## Deviations
1. **"One connection at a time"**: a round holds two connections of ours open, because the look for a shared connection needs the
   second one. Rounds never overlap, and no two requests are on their way at once.
2. **"Before each round the check looks whether the connection is ours alone."** Before anything is hidden this can be seen only where
   the server behind counts (`Keep-Alive: max=`). Otherwise the first hidden request shows it: our second connection asks right
   after it, so it is the likeliest to be hit. On a busy front server that shares its connections, somebody else can still get
   one 404 in that moment. The config comment and WRITE_CHECKS.md say so.
3. **0.CL needs one more proof than the brief names.** Two servers that both read the odd length answer our next request in just the
   same way. So the hidden GET says `Connection: close`: a front server that saw it ends the connection, and only one that did not
   see it still answers on it. Checked in every round but the first; without a front server that obeys it, a lead.
4. **CL.0 on a single server** gives the same answers as with two. It confirms, but says so, is capped at medium, and does not
   speak of two servers (question 1).
5. The control for CL.0 cannot be "the right length", as its length is right already: see the table above.
6. 0.CL: a front server that adds headers of its own moves the cut and is not found.
7. The capture check uses CL.TE, CL.0 and H2.CL. It hides a GET only, so it captures a request line, never a body or a cookie.
8. Its repair after a queue round goes out even after a foreign answer stopped it, else the connection would stay one answer behind.
9. The clean twin has look-alikes only; its one HTTP server cannot disagree with itself. The flawed pair is `two_servers.py`.

## Checks
Python 3.13.18, dependencies of `harness/requirements.lock` in a venv.
- `python -m harness.suite full`, once, on the code before the last fixes: **exit 1**. 786 modules, 12,007 tests, 302 skipped, 10 modules failed;
  the `testing/` tests failed as well (one test).
  - Mine, fixed afterwards in the commit that holds this text: test_coverage_split, test_dev_extra_and_testing_doc, test_safety_gate,
    test_write_accounting, test_confirmed_golden, testing/test_class_table. All were lists that had to name the new checks, a send helper
    that hid its arguments, and a count in a golden file (+24 cells, 3 rows on 8 endpoints).
  - Not from this batch: test_browser_experiments (20 tests), test_upload_depth_drive, test_clean_twin_storage_scripts and
    test_clean_twin_uploads (1 each) fail on exactly the same tests at `27fdcc8c` here; test_suite_skips fails there too. This container's
    browser does not match the pinned Playwright, and browser tests are among the skipped ones.
- After the fixes: each of the six above, every other touched module in its own process, `python -m harness.suite smoke`,
  `python -m unittest harness.test_orchestrator_precondition` and all of `testing/`: exit 0. **The full suite was not run again.**
- `ruff check harness`: clean. `mypy`: no error. `tools/import_rules.py`: violations=0.
- **Chance.** Whole checks against servers without a flaw, whose wrong answers are the ones the check waits for (`test_desync_chance`:
  by chance, by turns, with failing reads). 2,000 tries each of 9 servers: HTTP/2, length, capture 0; queue 2, both with one server.
  The server that fits best, more tries: 0.CL when only forms are answered wrongly 17 of 30,000; queue 6 of 15,000; capture 1 of
  15,000. All under 1 in 1,000. The shipped test takes 300 tries a server and allows 3, because the checks draw their own orders.
- **A race found and fixed.** After a repair the page was read before the front server had seen that the connection behind had ended:
  9 of 100 runs of the capture check ended with a wrong LEFT CHANGED. Now it waits for two good reads in a row: 0 of 600.

Broken on purpose, one at a time in a copy; a test of `test_desync_checks` failed each time: the control ignored; the
`Connection: close` proof left out; the practice rule not asked; the hidden request not checked; a foreign answer kept; the look at
the second connection left out.

## Not tested
- A green full suite, and the browser tests (see above).
- No live target, no TLS with ALPN (the HTTP/2 tests speak it in cleartext), no real front server product, no Windows run.
- Python 3.13 here; CI runs 3.14.

## Questions for the owner
1. May CL.0 confirm where a second server was not shown? Recommendation: yes, as built (medium, worded for one server): a browser of
   somebody else can be made to send it.
2. Deviation 2: enough for real targets? Recommendation: yes, while the switches stay off and are used by agreement only.

## Changelog lines
- New checks, off by default: requests that two servers cut differently (HTTP/2 rewritten to HTTP/1.1, CL.0, 0.CL with double desync),
  and on practice targets one client's request read or answered by another (`validators.http_request_smuggling`).
