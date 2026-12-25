# P01 handoff: clean-twin false-positive test

Branch `claude/p01-clean-twin`, from `2ee3f959`. No product code changed.

## What is there
- `harness/testing_fixtures/clean_twin.py`: how to add a page (15 lines), the register, `NO_PAGE` with a reason
  for each leg that has no page. The pages are in `clean_twin_<topic>.py`, the server in `clean_twin_core.py`.
- 62 pages in nine groups. 53 have a vulnerable form, chosen per page: `Twin(vulnerable=["orders"])`.
- `OverClaimingModel` and `OVER_CLAIMS` in `testing_fixtures/fake_model.py`: 82 high-confidence claims per
  capture, on the real model client. Every agent is asked; every leg with a page is claimed.
- `harness/test_clean_twin.py` (register guard, twin switch, planted always-confirming leg, drive-only legs) and
  one `test_clean_twin_<group>.py` per group: all safe at the shipped defaults (nothing sent, nothing
  confirmed), all safe with every active check and write, and each vulnerable form in turn.
- Of 65 legs, 48 have a page and 17 a reason: 9 are off by default, the rest cannot confirm, or cannot be
  shown on a plain-HTTP loopback address.
- The unit tier collects the modules by itself; the three slowest are named in `suite_parallel.SLOW_FIRST`.

## Requests and writes
All to the twin on 127.0.0.1, in temporary stores. Passive runs send nothing (asserted). A safe page with
everything on takes 30 to 850 requests, the pages with a path-shaped value about 2,300 to 3,600.

## Deviations from the brief
- Ten test modules, not one: a single one would take about 20 minutes.
- A vulnerable form is analysed with only its own legs and claims. With everything on, other checks use up a
  one-shot page (a voucher, a password change) first. "No other page confirms" is checked within its group.
- Outside the browser group a small stand-in renders pages. The browser group uses Chromium when installed.
- `crypto` is switched off in the runs: the twin is plain HTTP, and the leg says so correctly.
- `security_headers`, `error_handling` and `content_exposure` take no model finding, so the tests hand them
  every page's capture directly, not through the orchestrator.
- `csrf` and `http_request_smuggling` have a safe page only. The 2FA step-up case of `business_flow` has no page.
- The engagement path (discovery, worklist, coverage drive) is not run over the twin; every run is `analyze()`.

## Second branch
`claude/p01-clean-twin-pending` adds four safe pages that are confirmed today: `signin-200`, `session-200`,
`cart-200`, `partner-login`. `test_clean_twin_noisy` fails there until the running fix batch is combined.

## Checks
Linux, Python 3.13, Chromium present. Ruff, mypy and the import rules pass. Each clean-twin module passed in its
own process (18 to 234 s with several running side by side). `python -m harness.suite full`: still running when
this was committed; the result follows in the next commit.

## Proposed changelog lines
- Test: a clean-twin shop (62 safe look-alike pages, 53 with a vulnerable form) and an over-claiming model.
  No safe page may be confirmed or exported as proven; each vulnerable form must be.
- Test: a new validator needs a clean-twin page or a written reason.

## Questions for the owner
1. Run an engagement over the twin as well, nightly? Recommended: yes, as its own batch.
2. Give each off-by-default leg its page in the batch that switches it on? Recommended: yes; the guard asks for it.
