# P20: the whole password-reset flow, with a mailbox of our own

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). For authorised tests of targets in scope only. Everything new is off by default.

## Problem
`reset_token_validator.py` judges reset tokens only when the response shows them. An application that sends them by mail, as it should, gives "inconclusive", and nobody looks at the link in the mail or at what happens
to a used token. P14 (mail headers), P22 and WG-5 wait for the same mailbox.

## Build 1: a mail sink (`mail_sink`, off)
- A small SMTP receiver of the harness itself (standard library, or a dependency that is already in the lock file). It listens on 127.0.0.1 unless the operator names another address, accepts mail **only for addresses the
  engagement declares**, refuses every other recipient, never relays and never sends. Limits on size, number, connections and time, each in config.yaml.
- Two readers for the case where the operator cannot route mail to us: a folder with `.eml` files, and the HTTP interface of a local mail catcher such as Mailpit, at an address the operator names (loopback or in the allowed hosts).
  No IMAP login in this batch.
- One interface for all three: "mails for address A since moment M". A mail is untrusted data: it is parsed, never rendered, never sent to a model whole, and no link in it is followed unless it is in scope.
- Mail content stays in memory; results carry the address, the time, the host of the link and a digest of the token.

## Build 2: `validators.reset_flow` (off)
Only for accounts the run owns with a declared login and a declared mailbox. Never for another address. The password is put back at the end as in `password_change_session.py` (look there first), and the login is checked.
1. **Link poisoning** (CWE-640 or the closest: say why). The captured reset request with our host in `Host`, `X-Forwarded-Host`, `Forwarded` and the few others in use, one at a time. Proven when the mail has a link with **our** random host **and** the token;
   the plain request gives the target's own host. A header that only changes an image or a footer address is a lead. The poisoned link is read, not visited.
2. **Token used twice** (CWE-640). A used token sets a second, different password and that password logs in.
3. **Older token still valid** after a newer one was asked for: an observation, not a finding; after the password was changed by another way (the account page): a finding when it sets a password that logs in.
4. **Swapped account** (CWE-639/640). Identity A's token with identity B's name or id in the request that sets the password, both owned by the run. Proven when **B's** login takes the new password. Always restored.
5. **Token bound to nothing**: the request that sets the password without a token, with an empty one, or with a made-up one of the same shape. Proven only by a login with the new password.
6. **Expiry**: read from the mail or the token when it states one; no waiting beyond `max_wait_seconds` (default 0): else "not tested", with the reason.
7. The predictability check of `reset_token_validator.py` gets its tokens from the mailbox too. Its rules for a verdict do not change.

## Proof
- A status or a friendly page never confirms: a mail that arrived, or a login that works (`session_owner.py`: whose session it is) confirms.
- Controls: the plain flow works from start to end before anything is changed; a made-up token is refused. A page that accepts anything, or a login that lets anybody in, ends undecided.
- `random_order.follows` for the host in the mail (reads of the mail, but each request is a write: 3 a side). State the odds in the handoff. Mail can arrive late and out of order: match by the token and the moment asked, never by "the last mail".
- After each password change the original login is checked. If putting it back fails: stop everything, say so first in the result, and name the account (never the password).

## Limits
`active_enabled` and `allow_mutating_replay`, an own entry in `mutating_ceiling_by_check` with its need spelled out, at most `max_mails` (default 12) mails a run and one every few seconds; a "too many requests", captcha or lockout sign ends the check for that account.
Forced off by passive-only.

## Look-alikes that stay unconfirmed (tests and clean twin)
The same answer for known and unknown addresses; a mail that quotes our host in its text but links to the right one; a second click that shows "password changed" again and changes nothing; a token that is taken but only logs in with the old password; an
application that reuses one valid token when asked twice; a link shortener or a click-tracking host; a mail for the other identity.

## Tests
A small application and a mail sender on 127.0.0.1, written for the test, one switch for each flaw. The sink: recipient refused, oversize, slow sender, two mails at once, broken MIME, a header fold, a link split over lines (quoted-printable). New rows or
classes in the catalog and class table, golden fixtures (additions only). Pages that answer by chance: several hundred cases without waiting, with a fixed seed. Off: the same requests as before, compared, and no port opened.

If a safety system stops you, stop, push what is finished, and report it. Do not rephrase and do not try another way.
