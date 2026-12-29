# P21: whose session, whose name, which identifier

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). For authorised tests of targets in scope only. Everything new is off by default. Seven small checks; finish and push them one by one, in this order. Say in the handoff which are not done.

## Look first
`auth_sequence_*.py` (fixation, logout, second factor), `session_owner.py` (whose session a login gave), `identity_drift_validator.py` (two addresses, one account), `reset_token_validator.py` (`analyze_tokens`), `password_change_session.py`,
`idor_read_validator.py`, the cookie rows of the catalog (WSTG-SESS-02). Extend; no second copy. P17, P18 and P19 work at the same time: do not touch the browser probe or the OAuth check.

## Build, each with its own switch (off)
1. **Session puzzling** (WSTG-SESS-08, CWE-841 or the closest: say why). A visitor's new session walks a captured flow that stores a name in the session (reset step one, registration step one, a wizard) for an account **the run owns**, and then reads a captured page
   of that account. Proven when the page answers as that account, and a new session without the first step is refused.
2. **Several sessions at once** (WSTG-SESS-11). Two logins of one run identity, both used. Two valid sessions are normal: an observation only, a finding only when the engagement terms say that one session is the rule.
3. **Identifiers that can be computed** (CWE-340). UUID version 1 and 7, ULID, ObjectId, Snowflake and plain counters, recognised passively in what the run captured. Alone an observation. A finding needs proof: from objects **the run made itself**, compute the id of
   another object of a second run identity and read it, where `idor_read` or the like shows that the id is all it takes. At most `max_candidates` (default 50) reads, all inside the span between two of our own objects; never a sweep. An answer for a stranger's object: stop, report the id's
   digest, keep nothing.
4. **Names** (WSTG-IDNT-05). Look-alikes: does the registration take a name that only looks like the run's own (Unicode look-alike, zero-width sign, trailing blank, case)? `identity_drift` covers "the same account"; this one is "a second account that looks the same". Proven when both exist and
   a captured page shows the second name so that it cannot be told apart (compare the code points and the normalised, displayed form; no screenshot needed). It writes one account; removed where a captured delete exists, else named in the result.
5. **Cookie prefixes** (CWE-1275/614 family: say why). `__Host-` and `__Secure-` cookies whose attributes break the rules in RFC 6265bis (passive), and a session cookie without prefix where a sibling host in scope can set one: a lead only.
6. **CAPTCHA** (CWE-804 or the closest). A captured, protected request of the run: with its answer a second time, with the answer left out, with an empty and a made-up one. Proven when the protected action *happens* (a login that works, an object that exists) with the made-up one or the repeated
   one, and an ordinary request without a captcha field is not the same action. **No solving, no recognition, no solving service.**
7. **Passkeys** (WebAuthn, CWE-287/294). Only with a key the test makes itself, registered by a run identity through the captured flow: a used challenge a second time, a changed origin or RP ID, the user-verified flag missing where the server asked for it, the signature counter going back (an
   observation), another identity's credential id. Proven by a login that works and is refused in the control. If the capture has no passkey flow: nothing is sent.

## Proof
- A status never confirms: a page that answers as the account (`session_owner.py`), an object that exists, a login that works.
- `random_order.follows`: `READ_REPEATS` for reads, 3 a side for writes. State the odds for each check. Pages that answer by chance or by turns: several hundred cases without waiting, with a fixed seed.
- A session, a token, a private key or a captcha answer is in no result, log, evidence or prompt; a test greps for them.

## Limits
`active_enabled` for every send, `allow_mutating_replay` for each write, own entries in `mutating_ceiling_by_check`, each number in config.yaml. A lockout sign, a "too many requests" or a second factor nobody declared ends the check for that identity. Forced off by passive-only.
Only identities and objects of the run.

## Look-alikes that stay unconfirmed (tests and clean twin)
A welcome page that shows the typed name to a visitor; a remembered name in the login form; a UUID v4 that by chance looks like v1; ids that can be computed while each read is refused; a name that is normalised or refused; a captcha asked for only after failures; a server that
answers 200 with "captcha wrong"; a passkey server with a counter of always zero (allowed).

## Tests
Small applications on 127.0.0.1, written for the test, one switch for each flaw; the WebAuthn part with `cryptography` from the lock file. From the specifications (RFC 9562, RFC 6265bis, WebAuthn level 2 or 3); if you cannot open one, say "from memory". New rows or classes in the
catalog and class table, golden fixtures (additions only). Off: the same requests as before, compared.

If a safety system stops you, stop, push what is finished, and report it. Do not rephrase and do not try another way.
