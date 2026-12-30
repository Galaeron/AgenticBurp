# P20 handoff: the password-reset flow and the run's mailbox

Branch `claude/r7a-reset-and-mail`. Finished; P14 is not begun and goes to a fresh session. Everything new is off.

## Files
- `harness/mail_sink.py`: the SMTP receiver, the `.eml` folder, the Mailpit reader, and `mailroom(run)`: one mailbox and one budget of
  mails a run. P14 uses `room.ready()`, `room.slot()` right before each request that makes the target send, `room.wait_for(address, since, fits)`.
  `Mail.headers` holds each header unfolded and decoded, in order, so an injected one is a header of its own there.
- `harness/validators/reset_flow_validator.py` (the leg), `reset_flow.py` (walk, proofs, putting back), `reset_known.py` (shapes).
- `reset_token_validator.py`: samples from the mailbox when the captured request asks for a declared address; same rules for a verdict.
  Its texts no longer quote sampled tokens.
- `run_context.closers`: closed with the run. `run_context_send.host_name_refusal`: the `reset_flow` check alone may send a random
  `.invalid` name as Host, without credentials, to the address of a URL in scope.
- `probe_leg.Sender.request(cleanup=)`: an undo goes out after a cancel. Five catalog rows `AV-RESET-*`, five classes, their tables,
  pages `recover-*` in the clean twin, golden fixtures (additions only).

## Writes and mails
The table is in `docs/WRITE_CHECKS.md`: link 14, reuse 18, swap 20, without token 19, outlives a change 20, each at most and only where the
flaw is confirmed; then up to 3 undo requests an account (4 and a mail without an account page). Mails 14, 1, 4, 1, 3 to 5: 25 for all
classes where the account page is captured, so the shipped 12 leave some undone, and the result says which.

## Odds
- Poisoned link: a random 64-bit host read in the mail; three with it, three plain, in a random order.
- Logins by turns (two or three servers, one lets anybody in; by login or by request): 0 of 8,000 confirmed. The order never alternates
  strictly, and the deciding logins stand at chosen places among all requests. Without the rule on the order a test fails.
- A login that lets anybody in half the time by chance: at most 1 in 290 by calculation (without token), 4 of 2,000 measured. More logins
  would go over the hard limit of 20 writes a finding.
- Four and more servers in turns, and turns that count only some requests, were not measured.

## The borrowed account
- After a plain refusal of the request that sets a password there is no login. Never more than 2 wrong logins in a row on a sound application:
  tried with a server that locks at 3, with every class and many orders; it ends unlocked with its own password.
- Exceeded only here: in the proof of swap, "outlives a change", and "without token" when only the made-up token works, a third wrong login follows
  two controls if a way that already worked stops working. The 20 writes have no room for a right login before it.
- A login that accepts any password: the password goes back by the normal route, the result says "was set again, and could not be verified
  because this login accepts any password", and `password_restored` is false in its data.
- `RunContext.aclose` goes on when a closer raises, and logs it.

## Deviations
- `random_order.random_order` with the two rules above instead of `follows`.
- The older token after a newer one, and the stated expiry, are notes in the results of "outlives" and "reuse". A token that works after its
  stated end is a lead (seen once), never a finding.
- Swap needs the captured request to name the account, and has no clean-twin page (the twin declares one login); its look-alikes are in
  `test_reset_flow.py`. An account named by an id is known only from a JWT's `sub`.
- Requests that set a password go out without the browser's cookies: a flow that keeps its state in a cookie, or needs an anti-CSRF token, ends undecided.
- Codes and tokens shorter than 6 characters are not read. A password in a query string is never sent.
- The mailbox does not check who sends a mail. Use the receiver on 127.0.0.1 or in a closed network.

## Results (Python 3.14.6, Linux, Playwright 1.63.0)
- `python -m unittest harness.<module>`, each in its own process, all exit 0: test_mail_sink (19 tests), test_reset_flow (27),
  test_reset_flow_chance (4), test_reset_flow_drive (2), test_clean_twin, test_clean_twin_reset, test_clean_twin_reset_tokens,
  test_safety_gate, test_transport_inventory, test_no_orphan_test_files, test_unsafe_agent_network_census,
  test_coverage_shared_class_attribution, the three golden modules, the catalog, class, factory, chaining, configuration, severity, OAuth
  flow, guardrail, write accounting and run context modules, test_api_contract, test_orchestrator_precondition.
- `python -m harness.suite smoke`: exit 1, 302 tests, 1 failure, the one named below.
- ruff, mypy, import rules, error policy, history refs, the settings stub: clean.
- Labels before and after (`test_validator_routing_golden`): no recorded route moved; `reset_token` leaves out the two new labels that contain its phrase.
- Off: the drive sends the same requests as with the shipped configuration, compared, and the mailbox is never opened.

Broken on purpose, each caught by a test: the made-up token as control; the refusal of a login; whose session it is; the rule on the order;
the gate; putting back; the link compared by its text; cutting the token out of texts.

## Not tested
A live target, a real Mailpit (a stand-in of its two addresses was used), a real mail server, Windows. The full suite: the orchestrating session runs it.

## Known failure that is not from this batch
`test_smoke_shape_precondition` (XXE) fails on `ffae1238` alone too: its configuration gives `xxe` 6 writes and the check now needs 8. It
belongs to the write-ceiling work.

## Changelog lines
- Added: `mail_sink`, a mailbox of the run (SMTP receiver, `.eml` folder or Mailpit) for declared addresses only; off by default.
- Added: `validators.reset_flow`, the whole password-reset flow with accounts of the run: poisoned link, token used twice, for another
  account, after a password change, or not needed at all; off by default.
- Changed: `reset_token` reads mailed tokens where the run has a mailbox, and no longer quotes tokens in its texts.

## Questions for the owner
1. Should `mail_sink.max_mails` stay 12? With 25 all five classes fit in one run.
