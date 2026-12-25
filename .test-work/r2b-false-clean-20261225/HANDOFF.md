# R2B: "clean" only after a real test (2026-12-25)

Branch `claude/r2b-false-clean`, from `d0cd21c2` with `b010105` (clean-twin app) and `a81795de` merged. One new setting:
`validators.http_request_smuggling.raw_wire`, off. No other default, ceiling or budget changed.

## Behaviour now

| Area | Now |
|---|---|
| 2FA disable (`business_flow`) | Confirms when the application accepted the tampered request, the status reads "off", and both happen again once 2FA is back on. It cannot be turned back on: confirmed once, with lower confidence, and the text says so. |
| SQL boolean probe | A differing pair is repeated three times each, in an order the case draws; the evidence names it. One send that disagrees, is refused or does not fit a write's ceiling: a lead. The evidence says how often a write was sent and what it may have left behind. |
| SQL, nothing tested | Every probe turned away, a scan that sent nothing, a request without an input: inconclusive or skipped, never negative. A literal `*` is plain text, so the named parameter is tested. |
| Rate limit | 429 counts as a status or next to `status`, `code`, `error`, `HTTP`; digits inside a token do not. |
| Agent families | A full family fits the prompt limits. A prompt cut to the context window briefs every member (equal shares); a section left out no longer takes the next member's heading with it. |
| Model replies | Each finding and component is validated alone. The summary names what was left out, without quoting it; the run is marked degraded. A reply with no valid finding is a failure that says the model answered in the wrong form. |
| Cross-identity | A refusal counts once the other session is shown to work: it differs from the anonymous answer in its status or in stable words, or one page of the identity's own still opens for it and not without it. Else inconclusive, with the advice to declare a session probe. A refused write (401 or 403) needs the same read, after the restore check, unless its words name the account's role or another owner; no anonymous write is sent. |
| Header injection | Sent as the captured identity. A probe that ends at the login, a 401/403 or a limiter is no negative. The named parameter is among the five tested. |
| Reflected XSS | The named query parameter is loaded first with every payload; without a name each gets a turn. A cut list or an input outside the query is reported as such. |
| Injection inputs (nine checks) | Nested JSON values, GraphQL variables, multipart text fields. Left out and named: arguments inside a GraphQL document, XML and binary bodies, inputs past the limits (depth 8, 200 inputs). |
| Race, TOCTOU | A dispatched burst uses the HTTP/2 single-packet send where the target speaks it. |
| Request smuggling | With `raw_wire` on: confirms only when a well-formed POST of the same bytes, in the same order, does not show the change; a bare 404 must also follow four probes of four. Off: the same probes as before. |
| Crawler, form reader, page mining, recon | Relative links resolve against `<base href>` and the address a redirect ended at. A base inside a comment, script, style, template, textarea or title is text; one malformed link is left out and the others are kept. |

New modules: `document_base`, `validators/request_inputs`, `validators/probe_refusal`,
`validators/cross_identity_session`. New fixtures: `testing_fixtures/dispatch.py` (one finding through the real
dispatcher), `testing_fixtures/payload_answers.py`.

## Extra requests and writes per check

| Check | Before | Now |
|---|---|---|
| 2FA disable, confirmed | 2 writes | 4 writes; the ceiling must allow 4 (2 without a captured enable request) |
| SQL boolean probe, per parameter | 2, or 4 when the pair differs | 2, or up to 8; it stops at the first disagreement. PUT, PATCH and DELETE repeats count against the case's ceiling |
| Cross-identity, per refused identity | 0 | 0 when the status differs; else up to 4 GETs |
| Header injection, reflected XSS, nine injection checks | caps of 5, 8 and each check's own | same caps |
| Smuggling (`raw_wire` on) | up to 13 | up to 13, plus 2 or 3 for a hit that names the address, up to 15 for a bare 404 |
| Families, replies, links | none | no extra model calls; the crawl's own limits |

## Existing tests changed (agreed with the coordinating session unless marked)

- SQL doubles answer by payload instead of by position; 4 became 8 sends (`test_sqlmap_validator`,
  `test_sqlmap_points`, `test_validator_measured_impact`, `test_issue_accounting`, `test_impact_facts`).
- Cross-identity doubles ask a stranger to log in (401) and refuse a known account (403); each file has the
  identical-refusal case next to it.
- `test_validators`: a scan that sent nothing is inconclusive.
- Not asked separately: `test_smuggling_wire` switches `raw_wire` on, and its request count went from 4 to 6 (the
  control). `test_safety_gate` lists `request_inputs.py` as reviewed: it only reads the method.
  `test_agent_routing_caller` lets its fake sqlmap print the real negative verdict, and `test_writeups` keeps the 403 for
  strangers; no assertion changed in either.

## New tests

`test_family_claims`, `test_rate_limit_marker`, `test_sqlmap_untested`, `test_session_refusal`,
`test_query_probe_callers`, `test_request_inputs`, `test_document_base`, and cases in `test_business_flows`,
`test_smuggling_wire`, `test_b1_write_authz`. Clean-twin pages `2fa` and `profile-email`; the tokens of `signin-limit`
hold the digits 429.

## What is weaker or left

- An application that answers strangers and known accounts alike, with no session probe and no captured page of the
  identity, gives no held control.
- Per-parameter coverage cases still address top-level JSON keys only; nested inputs are covered by the
  request-level check.
- A multipart request with a file sends the file again with every probe.

## Follow-ups

- `plane_arms.py`: give the Burp plane's boolean pair the same repeat order.
- Run a clean twin of the smuggling and race legs over HTTP/2 when `raw_wire` is tried on an owned target.

## Checks

Linux, Python 3.13.18, Chromium present, 4 CPUs, on the merge with `a81795de` (`1079598`):
- `python -m harness.suite smoke`: exit 0, 302 tests.
- `python -m harness.suite full`: **exit 1**. Unit tier 654 modules, 10,115 tests, 12 skipped, 5 modules failed,
  1,115 s; native 38 passed; evaluation 453 (18 skipped) and 60 passed.
  - `test_clean_twin_flows`, page `voucher`: open here. It fails the same way without this batch's changes; the
    coordinating session has the change for it on the combined tree.
  - `test_sqlmap_steps`, `test_agent_routing_caller`, `test_writeups`: caused by this batch, fixed after the run.
  - `test_cancel_lost`: failed with an unlocked anyio 4.16.0, with and without this batch; passes with the locked
    4.14.2.
- After the fixes: those four modules and five more SQL and structure modules pass, each in its own process. The full
  suite was not run again.
- `ruff check .`, `mypy`, `tools/import_rules.py`, the settings stub and the API contract: no findings. Locally `mypy`
  stops on `read_bodies.py:50` (a comment that begins with `# type:`, there before this batch); it was run with
  that one comment reworded in a copy.
- New safe pages `2fa` and `profile-email`: 6 runs each, two at a time, nothing confirmed.
- 34 conditions removed one at a time: 33 fail a test. The other, the refusal check on the identity's own page, is
  covered by a second guard (`access_shown`) that refuses the same answers.
- The `*` handling was tried against sqlmap 1.10.12 on a loopback page: without it the named parameter got no
  request, with it all of them.

After the review, on top of `0e5d98a`: the link-base reader and the refused write above, with the modules that use them,
`ruff`, `mypy` and the import rules; no second full run.

Not tested: Windows, a live target, a real model, HTTP/2 over TLS.

## Proposed CHANGELOG lines (Unreleased, Fixed)

- A check that tested nothing no longer reads as "not detected": SQL injection, header injection, reflected XSS,
  cross-identity access and the checks on request bodies say what was not tested.
- Injection checks reach nested JSON, GraphQL variables and multipart fields.
- 2FA disable and SQL boolean confirmations are repeated and must hold every time.
- Cross-identity: an expired second session no longer counts as access correctly restricted.
- Agent families: no member's findings are lost to the prompt's size, and one malformed item of a reply costs only itself.
- Relative links follow `<base href>` and redirects.
- Race and TOCTOU bursts use the single-packet send. Request smuggling needs a control to confirm, and its exact
  framing is behind `validators.http_request_smuggling.raw_wire` (off).
