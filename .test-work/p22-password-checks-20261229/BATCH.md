# P22: default and weak passwords, on listed accounts only

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). For authorised tests of targets in scope only. Off by default. Built in one session with [P21](../p21-session-identity-20261229/BATCH.md): P21 first.
Owner's decision D1 (2026-12-29): **only accounts the engagement terms list, five tries each, stop at the first lockout sign.** Nothing in this batch may go past that, also not by configuration.

## Build: `validators.password_checks` (off)
1. **The list.** A new section in the engagement terms names each account and the login it belongs to. No list: nothing is sent, "not tested", with the reason. An account the tool found by itself (enumeration, a leak, a page) is shown as a suggestion for the list and never tried.
2. **Tries.** At most 5 per account in the whole engagement, not per run: the count is kept in the harness's store, survives a restart, and is raised *before* the send. The 5 is a constant in the code; config.yaml may lower it. Also a total per login page and a pause between tries, both in config.yaml.
3. **What is tried**, in this order: the default password of a product the run recognised (a small table with its source: vendor documentation only); passwords the operator put in a file for this engagement; a few built from the company or product name. No large word list, no list from the internet, no mutation engine.
4. **Leaked credentials.** Only from a file the operator supplies for this engagement. No lookup service here (that is P34, D3).
5. **Password policy** (what `auth_sequence`'s weak-password leg does) stays as it is.

## Stop signs, each ends the check for that account; two accounts with one end it for the login page
An answer that differs from the first wrong try of that account (status, length class, text, header, cookie), "locked", "too many", 429, 403 after 401, a captcha, a second factor, a growing delay, a mail about a lockout in the mail sink. When unsure: stop.
At the end the run's own declared login on the same page is checked once, so that a lockout by address is noticed and said first in the result.

## Proof (CWE-521, CWE-1392 for defaults)
A login that works, by `session_owner.py`: the session belongs to that account. Before it: a random password for the same account is refused (it counts as one of the five). A page that lets anybody in, or answers by turns or by chance, ends undecided; there are not enough tries for
`random_order`, so the working password is used **once more** after a second random one was refused: 5 tries hold 2 controls, 1 repeat and 2 candidates. State the odds for a page that answers by chance in the handoff, and say that the result is "confirmed" only if they are below 1 in 1000 on a page whose *session* is checked; else a lead.
The password is in no result, log, evidence or prompt: "the vendor's default password for <product>" or "entry 2 of the operator's file". After a proven login: log out; nothing else is opened with it.

## Limits
`active_enabled` and `allow_mutating_replay`, an own entry in `mutating_ceiling_by_check`. Forced off by passive-only. The unsafe agent, sqlmap, ffuf and other tools get neither the list nor the file, and the rules for the agent already forbid guessing: check that this stays so.

## Tests
A login on 127.0.0.1 with switches: lockout after 3, 5 and never; lockout by address; a soft lockout with the same text and a delay; a captcha after 2; a second factor; a page that takes any password; one that gives a guest session. A restart between tries does not give new tries; two runs at once do not either. New rows or classes, golden fixtures
(additions only). Off: the same requests as before, compared.

If a safety system stops you, stop, push what is finished, and report it. Do not rephrase and do not try another way.
