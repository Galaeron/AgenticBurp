# Write-path checks (`write_integrity`)

`harness/validators/write_integrity_validator.py` confirms six write-path flaw
classes by writing, reading back as every registered identity, and undoing the
write. It is active and inert by default: it runs only when
`validators.allow_mutating_replay` is on, and the run's gate admits each send.

| Class (coverage cell) | What is sent | Confirmed when | Negative control |
|---|---|---|---|
| `cross_identity_write` (AV-WRITE-XID-01) | the captured create with a `*Id` reference, or a path id, swapped for an object another registered principal owns; if that plain reference is refused, parameter pollution: the key duplicated in raw JSON (own value first, then foreign first) and an array form, each only when the ceiling still pays for its DELETE | the read-back stores the other principal's reference | the server refuses it, or binds the reference to the writer's own object |
| `forged_authorship` (AV-WRITE-AUTHOR-01) | an author/owner/user field set to another identity (or a fabricated one), on a create or on a PUT/PATCH of one object (snapshot, own-value control, forged write, written back) | the read-back stores the forged value | the server binds authorship to the session |
| `business_rule_tamper` (AV-WRITE-BIZ-01) | a quantity, rating, price or total set to -1, on a create or on an update of an existing object | the read-back stores -1 | the server refuses or normalizes it |
| `mass_assignment_create` (AV-MASSASSIGN-02) | the create plus role/admin/verified fields | the attack's read-back carries a privileged value the plain create's does not | the stored object ignores the fields |
| `create_validation` (AV-WRITE-VALID-01) | a duplicate of a unique email/username create, and a create with every string emptied | a second object is stored, or the read-back shows an emptied field | the duplicate and the empty create are refused |
| `unauthorized_update` (R11-5) | a PUT/PATCH of one object, first anonymous and then as the capture's own non-owner session, with one field (taken from the captured body, else from the snapshot) set to a marker; the object is snapshotted first and read back by its owner, else by an admin session | the owner's or admin's read-back carries the marker, on a route listed in `authz.protected_paths` (config or the engagement's `protected_paths`; anonymous writer) or an object `authz.owners` declares to someone the writer is not. A change anywhere else is a `supported` LEAD, never confirmed | the write is refused (`control_held`), or answers 2xx but the read-back is unchanged (`not_confirmed`) |

## How each run behaves

- `unauthorized_update` is also reached from `cross_identity`'s write leg: when that
  leg has no owner/baseline session for the capture, no restorable field in the
  captured write (for example a guessed `{name, value}` body), or no owner baseline
  object, it hands the PUT/PATCH to this check instead of skipping (unless
  `validators.write_integrity.enabled` is false). If this check cannot run either,
  the skip keeps the write leg's reason first. It needs a mutating ceiling of at least
  2 (write and write-back) and keeps one writer when the ceiling is below 3. Its
  confirmation carries `mechanism_classes` (`broken_access_control`, plus
  `missing_authentication` for an anonymous writer), so the R11-1 gate binds it only
  to those finding classes. The write-back is sent as the reader, then as each writer
  that got a 2xx, and verified equal to the snapshot.
- Every create case starts with a plain-create **positive control**. The control
  is DELETEd and its absence verified before any attack is sent, so a broken
  restore path costs one object, never an attack's.
- Every attack create is DELETEd and verified gone. An update tamper is restored
  to its snapshot and verified equal. Each write's restore outcome lands in the
  run's change log (`restored` / `restore_failed`) and in the result's evidence
  (`restore=sent; restored=...; restore_succeeded=true|false`).
- A restore that cannot be verified is an `error` result starting
  `RESTORE FAILED`, naming the object to remove by hand.
- A create runs only when its DELETE route is known: observed in the engagement
  (`state.endpoints`) or declared in `validators.write_integrity.restore_routes`.
  Otherwise the case is skipped, before any write, with the route it needs.
- A PUT/PATCH whose path does not end in an object id (and whose answer names none)
  has no object to snapshot or write back, so it is skipped and the result says why.
- Other principals' objects come from operator ownership declarations or from
  self-observed ownership (`authz.self_observed_ownership`).
- Owner opt-in, off by default (code default; not in config.yaml):
  `validators.write_integrity.allow_unrestorable_self_service_creates: true` lets the
  create cases run on an anonymous sign-up that sends a password and has no DELETE
  route. Its accounts are never deleted; every one is named in the result
  (`left_in_place`). On that path, a refused or unreadable sign-up is read back by
  logging in with the credentials it submitted, through a login route the run
  observed. Only when that login fails before the create, succeeds after it, and
  refuses a wrong password does the result say "stored despite HTTP <status>"; an
  account that already logs in before the create is inconclusive, never claimed.
- Discount-code reuse and expiry are not attempted here; the `business_flow` leg below
  covers forged, expired and another identity's codes.
- `sequence` hands a mass-assignment finding on a collection create
  (`POST` to a listing) to this leg, because it could never delete what it made.
- `verb_tamper`'s override POSTs use the same restore routes. An override the
  server ignores runs as a POST; a 201, a Location header or a body naming a new
  id is a negative for the bypass, never an observation. A 201/Location create is
  deleted and verified gone when its DELETE route is known, else named
  `LEFT IN PLACE` (result and change log) and the other override POSTs are
  withheld. An id named only by the body is never deleted on that alone. A path
  where the run already saw a POST create, with no DELETE route, gets no override
  POST (inconclusive, with the reason).

## Learning a request body (`hidden_bodies`)

Not a check: `engagement.hidden_inputs.bodies` (off) sends up to 6 writes per route to learn its JSON body from the
server's error messages ([USER_MANUAL](USER_MANUAL.md) section 3). It starts with `{}`, spends the ceiling
`mutating_ceiling_by_check.hidden_bodies` (6 by default, the undo included) and stops at the first accepted request.
An accepted POST stays in place, named in the change log. After a PUT or PATCH the object is read again whatever was
answered, written back when it differs, and checked; a failure is a `restore_failed` entry.

## Live trial (in `config.local.yaml`, never `config.yaml`)

```yaml
validators:
  active_enabled: true
  allow_mutating_replay: true
  mutating_ceiling_by_check: {write_integrity: 8}   # 4 per create+attack; 8 for create_validation
  write_integrity:
    restore_routes: ["DELETE /api/things/{id}"]       # any create route whose DELETE was not observed
authz:
  self_observed_ownership: true                      # or declare ownership per object
```

Register two non-privileged identities, so cross-identity and authorship checks
have another principal. Use a fresh target container: these checks create and
delete objects.

Tests: `harness/test_write_integrity.py` (generic loopback store; every class
confirmed and controlled, the refusals, a restore failure, and the registry,
confirmation and chain callers); `harness/test_oracle_gaps_write_integrity.py`
(parameter pollution against a split parser, PUT/PATCH authorship, the opt-in and
its login read-back, each with a negative control).

# Proof by delay on a POST (`validators.timing_proof`)

Off by default. A POST the gate counts as a write is asked to wait only with
`validators.allow_mutating_replay` and room for at least 19 requests in the ceiling of the check
that asks (`inband_injection`, `nosql`, `command_injection`); that check's own probes count too, so
in practice the ceiling must be 20 and the check must have sent none. The first four requests and
the last are the captured one; the others carry a statement that only waits. Nothing is deleted: a
POST that stores its input stores these too. PUT, PATCH, DELETE and sign-ins are never used.

# One call to our listener on a POST (`validators.ssti.execution_proof`, `validators.deserialization.execution_proof`)

Both are off. They replay the captured request, whatever its method, with a payload in one input. The payload's
only effect is that the target loads or looks up one address of our own listener; the inert twin has none.
A GET needs `allow_mutating_replay` too. A write also needs `mutating_ceiling_by_check.execution_proof`: 9 for one
template payload that is confirmed at `repeats: 3` (8, and the captured request once more, so that the last value the target got is its
own), 19 for an object (always 8 repeats a side), 1 more for each payload that was not called. The writes `ssti` made before (up to 8) count
towards the 20 a finding gets from all checks together, so a write may leave too few for an object. A payload is sent only when all of that still fits. If the captured request
could not be sent again, the finding says `RESIDUAL STATE`.

# What a check needs in the write ceiling

A request that is not a GET, HEAD or OPTIONS counts against the ceiling of its finding
(`validators.mutating_ceiling_by_check.<check>`, else the number in the table, else
`max_mutating_requests_per_finding`, 1 as shipped; the gate allows 20 at most). A check that needs more than is left says so before its first request, with the entry to set, and
sends nothing. Where it has more inputs than the ceiling pays for, it tests the first ones and names the rest.
A burst counts as the number of its copies. "As shipped" is the ceiling without an entry of your own: the most the check
sends with the settings of `config.yaml`. Your own entry always wins, also a lower one. If you raised a check's own number
above the shipped one (`burst_size`, `min_attempts`, `max_submissions`, `samples`, `email_race_rounds`), it needs an entry
of your own; the result names the number.

Each check has its own ceiling for a finding, and a second dispatch of the check gets no new one. All checks together send
at most 20 writes for a finding. No setting raises that: a check that no longer fits says that it was not tested, and why.
The check named like the class of the finding is started first.
A request that undoes an earlier one counts too, but is not held back: at the ceiling it still goes out, at most once
for each write the finding made.

| Check | Least on a write | As shipped | Made up of |
|---|---|---|---|
| `xxe` | 8; 1 for the in-band part alone | 1: the in-band part | the entity for a file; the entity for our listener; 3 repeats and 3 controls before a confirmation |
| `deserialization_oob` | 8 | 1: nothing is sent | two forms of the beacon for one value; 3 repeats and 3 controls. Each further value: 2 |
| `open_redirect` | 6 | 14: three parameters | four addresses for one parameter; the captured request and an on-origin address beside a confirmation. Each further parameter: 4 |
| `ssrf` | 5; 8 for two parameters | 9 | the in-band pair (first two parameters only); one address of our listener a parameter; the captured request and a closed port beside a confirmation |
| `reset_token` | 5 (`samples`) | 5 | one reset request a sample |
| `auth_sequence` | fixation 3, enumeration 4, weak password 3, logout 2, second factor 1, session id in the URL 1 | 8 | logins, or the registration and two logins of the account it made. A broad label runs several checks; each states its own need |
| `client_trust` | price or amount 1; another field on an object 2 + its tampered values; on a create 2 + 2 for each value | 10: a create and four values | the control, the tampered writes, the write-back or the removals |
| `file_upload` | 1 | 1 | the upload. The comparison with the upload policy the application declares: up to 2 more, or it is named as not done |
| `api_security` | 1 | 1 | the write with one more field (a create goes to `write_integrity`) |
| `sequence` | 1; 2 (shipped) with its restore | 2 | the write with the privileged fields; the write-back |
| `stored_xss` | 1 | 1 | one plant; more plants and the restore as the ceiling allows |
| `jndi_injection` | 8; 9 with both `modes` | 10 | one lookup a mode; 3 repeats and 3 controls before a confirmation; the captured request. Each further input: 1 a mode |
| `race_condition_validator` | the burst: `burst_size` (12), at most `max_burst_size`; the email race 2 a pair | 12 | the copies, the sequential repeat among them; up to 6 pairs of email changes |
| `toctou` | the burst: `burst_size` (12), at most `max_burst_size` | 12 | one single write, then the other copies together |
| `rate_limit` | `min_attempts` (12), at most `max_burst_size`; 1 more for a login of a run identity | 13 | the attempts; the real login after the wrong ones |
| `verb_tamper` | 3; 6 with `try_mutating_methods`; 3 more where a create can be deleted | 9 | a POST for each override header; PUT, PATCH, DELETE; the delete of what an override created. The reads run without it |
| `challenge_echo` | 2 | 4 (`max_submissions`) | a wrong value, then the echoed ones, with `active_submit` only |
| `nosql` | sign-in form 2; another write 10 an input | 2 | the operator login and its control; the operator differential on a write needs an entry of your own |
| `http_request_smuggling_validator` | 4; 10 with `raw_wire` | 20 | a POST a probe; with `raw_wire` 6 more for each probe that looks like a hit |

# Multi-step business flows (`business_flow`, R11-7)

`harness/validators/business_flow_validator.py` replays the run's own captured
flow on a run-owned identity, reads the resulting state back, and restores what it
can. It never uses knowledge of the target app: the settlement, the cart writes the
same identity made before it, the coupon or 2FA-disable write, and the captured GETs
that read the state back all come from `experiment_context["captured"]`.

| Row | Class | What it confirms |
|---|---|---|
| `WSTG-BUSL-10` | `payment_tamper` | The captured cart steps and settlement are replayed untampered (the control), then with a client-chosen amount (set to 1 or 0.01), a negative quantity or a nonexistent delivery id. Confirmed when the read-back (a new order's total, a balance delta) shows less was charged than the control, or a negative total. With no amount field, the payment field is dropped, then forged: confirmed only when a read-back shows a granted standing (tier, membership) and no balance debit. A new order alone is a lead (`supported`). |
| `AV-BUSL-COUPON-01` | `coupon_misuse` | A forged code (same shape, random), an expired code (declared, or a captured write answered 4xx with "expir") and another run identity's code (captured or declared) are applied to the captured coupon write. Confirmed when the basket or order read-back shows a discount, or a lower total, that it did not show before. Another identity's code seen only in the capture confirms nothing, since codes may be shared; it is a lead. A coupon carried by the settlement itself goes through the settlement comparison above. |
| `WSTG-BUSL-06` | `mfa_disable_stepup` | The captured 2FA-disable request is replayed with its password or TOTP field dropped, then wrong. Confirmed when the application accepted that request (a 2xx that does not say it refused), the status read-back shows 2FA off, and both happen again once 2FA is back on. When it cannot be turned back on there is no repeat: the confirmation says so and its confidence is lower. It needs a status read that shows 2FA enabled first, and a ceiling of 4 (two disables, two re-enables; 2 without a captured enable request); otherwise it writes nothing. |

## How it is gated

- It sends nothing unless `validators.active_enabled`, `validators.allow_mutating_replay`
  and an explicit `validators.mutating_ceiling_by_check.business_flow` are all set.
  The committed `config.yaml` sets none of them. The ceiling must pay for the whole
  plan (a control flow plus one tampered flow) before the first write.
- Only a run-owned identity acts: the capture's credentials must match a session the
  run registered. Ephemeral or foreign credentials skip the check. Every send goes
  through `RunContext.executor()` as that session.
- It never sends DELETE. One flow runs at a time per identity.

## Cart steps and variants (R11-7c)

- The cart steps are the actor's captured POST/PUT/PATCH writes before the first
  capture of the settlement, at most three (the latest). A write counts when its
  path is cart-shaped, or when the run's own captured read-backs show its effect: a
  read before and after it gains an entry carrying one of the write's (name, value)
  pairs, or a read only after it holds an entry carrying two. Auth, 2FA, coupon and
  settlement writes are never cart steps. An unrelated write is not replayed.
- Tampered variants take one per value family first (amount, quantity, delivery),
  then the rest, at most `max_variants` (default 2, hard cap 4); the ceiling bounds
  them again before each flow.
- A refused tampered settlement leaves its flow's cart items in the basket. The next
  settlement-step variant settles that basket without a refill, so it is never fuller
  than the control's. A cart-step variant stops there. Items a refused flow left are
  named `LEFT IN PLACE`.

## Settlement race (R11-7c, off by default)

`validators.business_flow.settlement_race: true` adds a race after a
`payment_tamper` check that did not confirm. It runs only on a flow with cart steps:

1. Fill the basket once and settle twice in sequence: the control shows how many
   entries, and how much balance, one filled basket allows.
2. Fill it once more and send `race_copies` (default 2, hard cap 5) concurrent
   settlements. The safety gate's `authorize_burst` sets the count, so
   `validators.max_burst_size` caps it; below 2 nothing is raced.
3. Confirmed only on the read-back: a read that gained exactly one entry in the
   control gains two or more, or a balance moves by more than the one sequential
   settlement moved it. Status codes decide nothing.

It needs a ceiling for `2 x cart steps + 2 + race_copies` writes on top of the
tamper flows (16 covers one cart step). It is skipped, and the reason named, when
the second sequential settlement also settles (the basket is not consumed), or when
no read-back shows one settlement.

Left open: a race on one balance or a one-time grant with no cart step (the
sequential control would consume it). There is no own catalog row; the race reports
under `WSTG-BUSL-10`.

## Restoring

- **Orders and grants.** A placed order, including the untampered control, cannot be
  undone without DELETE. It is named `LEFT IN PLACE` in the summary and recorded in
  the change log as a failed restore. So is a standing that a payment skip granted.
- **Coupons.** A code in the body is cleared by resending the write with the code
  emptied, or with the code the basket held before, and the clearing is verified on
  the read-back. A code in the path cannot be cleared without DELETE, so it is named.
- **2FA.** It is re-enabled by replaying the identity's own captured enable or setup
  request and verified on the status read. If the identity declares a TOTP secret
  (`role.login.totp_secret`), a 6-8 digit code field in that request gets a freshly
  computed RFC 6238 code. The secret and the codes are never logged or reported. If
  the run has no such request, has no secret, or the replay still fails, the summary
  says `2FA LEFT DISABLED on <identity>` and the change log records it. A setup that
  needs a fresh server-issued value (not only a code) stays disabled.
- **Race.** Orders the race's sequential control and concurrent copies placed are
  named `LEFT IN PLACE`, as are cart items a refused race left in the basket.

## Options (`validators.business_flow`)

- `read_backs`: extra `GET /path` reads of the settled state.
- `coupons`: `{expired: [...], by_identity: {<name>: <code>}}`. A declared code
  belonging to another identity may confirm.
- `mfa_status_reads`: extra 2FA status reads.
- `max_variants`: tampered variants per payment_tamper finding (default 2, hard cap 4).
- `settlement_race` (default false) and `race_copies` (default 2, hard cap 5).

Trial settings, in `config.local.yaml` only:

```yaml
validators:
  active_enabled: true
  allow_mutating_replay: true
  mutating_ceiling_by_check:
    business_flow: 8          # a 3-step cart + settlement: control + one tamper
```

Use a fresh target container: placed orders stay.

Tests: `harness/test_business_flows.py` (loopback shop). It covers:

- a positive and a matched negative for each flow, through the real dispatch;
- payment skip;
- the defaults sending nothing;
- no ceiling, or foreign credentials, sending nothing;
- an unrestorable 2FA disable named in the summary and in the change log;
- the capability gate;
- no DELETE, ever;
- R11-7c: a coupon carried by the settlement body (forged code confirms; checked codes
  hold, and the leftover basket is named); the settlement race (a racy shop confirms,
  a serialized one holds, switch off, burst ceiling 1 and a short ceiling send no race);
  a basket filled through a non-cart path found by its read-back, and an untraced write
  not replayed; variant spread and caps; 2FA re-enabled with a declared TOTP secret,
  and named left disabled with none or a wrong one, with the secret never printed.


# Server-side prototype pollution (`prototype_pollution`, WSTG-INJT-22, CWE-1321)

`harness/validators/prototype_pollution_validator.py` probes a captured JSON write of
merge/update style (PUT, PATCH, or a POST to an object; never a collection create or a
GET) once per endpoint per run. Pollution of `Object.prototype` lasts until the server
process restarts, so it uses one property whose only effect is response formatting:
`Object.prototype["json spaces"]` (Express's `res.json` indentation), set to 5, 7 or 9.

| Step | Sent | Required |
|---|---|---|
| baseline | GET the endpoint (else its parent) | a non-empty JSON body, compact; otherwise nothing is written |
| control | the captured body plus `{"agb_inert_<hex>": {"json spaces": N}}` | the read stays compact |
| probe | the captured body plus `{"__proto__": {"json spaces": N}}` | the read is indented by exactly N |
| revert | the captured body plus `{"__proto__": {"json spaces": 0}}`, sent whenever the probe was | the read is compact again |
| probe 2 | only when probe 1's read stayed compact and its revert restored the compact read: the captured body plus `{"constructor": {"prototype": {"json spaces": N}}}` | the read is indented by exactly N |
| revert 2 | the captured body plus `{"constructor": {"prototype": {"json spaces": 0}}}`, sent whenever probe 2 was | the read is compact again |

- Two shapes, in order: `__proto__`, then `constructor.prototype` (a merge that filters
  the `__proto__` key but follows `obj.constructor` -> `Object.prototype`). A `__proto__`
  confirmation never sends the second shape, and neither does any first read other than
  compact or exactly N (an unexpected indent, an unreadable or non-JSON read, a non-2xx
  status): the prototype state is then unknown, so the leg sends the first revert and
  stops with `inconclusive` naming the anomaly (raw `stopped`). A failed first revert
  also stops before the second shape.
  Same property, value N, inert-key control (sent once) and read for both shapes.
- Confirmed when the baseline, the control and one shape's probe and revert hold; the
  result names the shape that confirmed (summary, raw `confirmed_shape`, per-shape raw
  `shapes`). Neither shape changing the read is `not_confirmed`; anything else is
  `inconclusive`, naming the shape not tried and why.
- A revert that does not restore the compact read is named in the result
  (`RESTORE FAILED: Object.prototype["json spaces"] left at N (...; set through the
  <shape> shape) ...`), its limitation and the change log (`restore_failed`, one entry
  per probe write). The key stays on the prototype with the no-op value 0 even after a
  good revert (a merge cannot delete it).
- An inert key the merge stored on the object is named as left in place.
- Gates: `validators.active_enabled`, `validators.allow_mutating_replay` and
  `validators.mutating_ceiling_by_check.prototype_pollution >= 5` (the control, then a
  probe and a revert per shape), all checked before the first send, by the leg and by
  readiness (`capability_for_check`). A ceiling of 3 (enough for one shape only) is
  refused with nothing sent, not run without the second revert's budget. passive-only
  forces the two flags off. All sends use the run's transport. One attempt per endpoint
  per run covers both shapes.
- Not tried: other properties (status, content-type, spawn/shell/env options, anything
  that changes control flow), other key paths (for example a constructor reached
  through a class other than `Object`).

Tests: `harness/test_prototype_pollution.py` (a Python emulation of an Express merge).

# Email and account identity drift (`identity_drift`, WSTG-IDNT-02, CWE-289 or CWE-178)

`harness/validators/identity_drift_validator.py` asks whether two non-identical email
addresses can select the same account: one component (registration uniqueness) treats
them as different while another (the login lookup, the session binding) treats them as
the same. It reports the equivalence it observes and never names a normaliser or a
collation the evidence does not show. Off by default (`validators.identity_drift.enabled:
false`).

- **Identity.** Only a run-owned identity: a declared login (`role.login`, see
  `validators/owned_login.py`) whose user field is an email address. Its password stays
  in memory. Which principal a session is: the account `id` its self-read (whoami-style,
  the same rule `self_ownership.py` uses) names, else a hash of the exact stored address.
  A 2xx alone proves nothing.
- **Variants** (`max_variants`, default 4, hard cap 8), always on the identity's own
  domain: the IDNA A-label or U-label (only for an IDN), upper-case local part, one
  compatibility / case-fold character that normalises back (U+212A KELVIN SIGN for k,
  U+017F LONG S for s, else a fullwidth letter), a trailing dot, upper-case domain, a
  capitalised local part, the whole address upper-cased. No other domain is ever used.

| Phase | Sent | Decides |
|---|---|---|
| baseline | the declared login, then self-reads until one names an account | the original principal |
| A | the declared login with each variant and the identity's own password | which variants select the original (an observation only) |
| baseline | the declared login again | it still selects the original |
| positive control | the captured registration with a fresh `agb<hex>@<domain>` and a fresh password, then its login | a new, different principal; else phase B is unavailable |
| B, per variant | the captured registration with the variant and a fresh password Pv; then logins (ii) original + original password, (i) variant + Pv, (iii) original + Pv | (i), (ii) or (iii) holding confirms |
| restore | only after (iii): the run's captured change-password request, Pv back to the original | `Restored`, else `LEFT CHANGED` |
| baseline | the declared login (when nothing confirmed) | it still selects the original |

- **Registration capture.** The run's own: POST/PUT, a registration-like path (regist,
  signup, sign-up, create-account, join, enrol) or a POST to a users/accounts/members
  collection, an email field equal (case-insensitively) to the identity's address, a
  password field and a 2xx. Repeat/confirm password fields get the same fresh password;
  a separate username field gets a fresh value. Without such a capture phase B is
  unavailable.
- **Verdicts.** Confirmed `account_identity_confusion` when, after a variant
  registration, (i) the variant and its new password log in as the original principal,
  (ii) the original address and password no longer select it, or (iii) the original
  address and the new password select it; the leg stops at the first. A registration
  that accepted a variant phase A showed selecting the original, with none of (i)-(iii),
  is a LEAD (`supported`): a duplicate account by equivalence. A phase-A variant that
  logs in as a *different* existing account is a LEAD of its own (both accounts named
  by a hash only; phase B skips that variant). Otherwise `not_confirmed`.
- **CWE by cause** (owner, 2026-12-02): CWE-178 when every confirming address differs
  from the original by letter case alone, else CWE-289. Issue exports and SARIF still
  take the class's CWE-289.
- **No query-string passwords** (owner, 2026-12-02): a declared login, a registration
  or a restore capture whose query string carries a password is never replayed (it
  would reach the request logs); the leg reports the fixed `policy_other` guardrail.
  `password_change_session` follows the same rule, so on a target whose change-password
  request is a GET with the passwords in the query (Juice Shop) it does not run.
- **Gates.** `validators.active_enabled` for anything; the declared login is a POST, so
  `allow_mutating_replay` for phase A too (without it nothing is sent). Phase B needs an
  explicit `validators.mutating_ceiling_by_check.identity_drift >= 2` (the positive
  control and one variant; one more write is reserved for a restore when a change
  capture exists, the rest pay for variants) and the identity's domain in
  `validators.identity_drift.mail_domains` (registration can send mail; empty = phase B
  unavailable, reason recorded). Logins that may fail are bounded for the whole leg by
  `authorize_burst` (`validators.max_burst_size`); sends are paced by the transport, and
  a 429/503, Retry-After or lockout wording on a refusal stops the leg.
- **Residue.** No DELETE is sent: every created account (positive control, accepted
  variants) is named `LEFT IN PLACE` in the result and the run's change log. A password
  changed by (iii) is restored only through a captured change-password request that
  carries the passwords in its body; one that carries them in its URL is not used (the
  gate and the HTTP client log URLs), so the identity is named `LEFT CHANGED` and later
  logins of it in the run fail. A (ii) shadowing cannot be undone without a delete and is
  named `LEFT CHANGED` too.
- **Secrets.** Addresses, passwords and tokens never appear in a result or a log line;
  variants are named by their transformation, the identity by its run label. Evidence
  bodies are redacted by field name; `security.SECRET_FIELD_NAMES` now includes the
  repeat/confirm/new/current password spellings (`passwordRepeat`, `confirm_password`,
  ...).
- **Not covered** (`needs_follow_up` in the result, never a negative): password
  recovery, magic links and invitations need a mail sink (backlog WG-5).

Tests: `harness/test_identity_drift.py` (an account-store fixture with upsert, newest,
correct, distinct and oldest modes).


# Workflow misuse on declared workflows (`workflow_misuse`, AV-BUSL-WORKFLOW-01, CWE-841)

`harness/validators/workflow_misuse_validator.py` runs after the declared workflows
(`engagement.declared_workflows`, in `orchestrator_chain_legs.py`) for each one that
carries a `misuse` block. The block is the operator's oracle; nothing is guessed:

```yaml
misuse:
  end_state:                 # a GET that holds only when the flow completed for THAT object
    url_template: "https://shop.example/api/orders/{{order_id}}"
    session_ref: alice
    assertions: [{kind: json_pointer, expression: /status, expected: confirmed}]
  skippable: [pay]           # security-relevant prerequisites; only these are skip-tested
  once:                      # effects that must happen at most once, each with a counter
    - step: confirm
      counter: {url_template: "https://shop.example/api/me/points", json_pointer: /points}
  owner_bound: [confirm]     # only the workflow's principal may do these
  alternate_session_ref: bob # another run identity
  impact: {pay: payment}     # optional: a confirmed skip of `pay` is scored I:H
```

| Case | Sent | Required |
|---|---|---|
| positive control | the flow, then `end_state` | every step passes and `end_state` holds; else the leg is unavailable |
| prefix control | the flow without its final step, then `end_state` | `end_state` does not hold; else unavailable |
| skip | every step but one `skippable` (later steps keep the values still available), then `end_state` | confirmed when the final step is accepted and `end_state` holds; held when the final step (or an earlier one) is refused or `end_state` does not hold |
| repeat | counter, the `once` step, the rest of the flow, counter, the step again, counter | the first send must move the counter; confirmed when the repeat moved it again; held when the repeat is refused or it did not move |
| switch | the flow with the `owner_bound` step sent as `alternate_session_ref` (later steps as the owner), then `end_state` as declared | confirmed when the alternate's attempt is accepted and `end_state` holds; held when it is refused and `end_state` does not hold. A non-final step also needs the flow without it to stay short of `end_state` (the skip shape) |

- Second read (owner answer 2026-12-02): when a skip or switch case's `end_state` read
  holds, it is read once more; the variant confirms only when both reads hold. Gone (or
  unanswered) on the second read is `inconclusive` with that reason. The re-read is one
  GET (counted in the run's request budget, not the write ceiling): 5 sends for the
  example's confirmed skip, 6 for a confirmed switch.
- Declared impact (owner answers 2026-12-02 and 2026-12-24): `impact` maps a step to
  `payment`, `refund` or `privilege`. A confirmed skip, repeat or switch of that step adds
  "The operator declares the skipped step '<step>' a payment" (or repeated / switched, a
  refund / a privilege change) to its summary, whose CVSS fact `workflow_declared_impact`
  raises the proof vector to C:L/I:H (7.1). Without it the variant scores I:L (4.3).
- Each case is its own run of the flow on a fresh object; extracted values never cross
  cases. A 2xx with no read-back answer is a lead (`not_confirmed`, no control outcome),
  never a confirmation.
- Gates, checked before the first send: `validators.workflow_misuse.enabled` (false),
  `validators.active_enabled`, `validators.allow_mutating_replay` and an explicit
  `validators.mutating_ceiling_by_check.workflow_misuse`. The ceiling is per case and must
  cover its writes (non-GET steps plus cleanup steps; 5 for the example: the repeat).
  A case it does not pay for is not run; a control it does not pay for makes the leg
  unavailable. Every send goes through the workflow engine (the run's TargetTransport) as
  capability `workflow_misuse`.
- Cleanup: the workflow's own cleanup steps run after every case (the engine registers
  them once their prerequisite step passed and records each restore). Objects a case could
  not clean (no cleanup step declared, or it failed) are named `LEFT IN PLACE` in the
  verdict and the change log.
- The result is in the engagement's `workflows[*].misuse` (cases with sends and writes,
  verdicts); a confirmation or lead becomes a `workflow_circumvention` finding on the
  final step (skip) or the variant's own step (repeat, switch).

Tests: `harness/test_workflow_misuse.py` (a loopback order shop with two principals).

## Encoding parity (`validators.encoding_parity.enabled`, off by default)

A write that `sequence` (an update built from the object's read, or a captured-body PUT/PATCH
whose snapshot restore is available), `write_integrity` (`business_rule_tamper` on an update or
a create, `mass_assignment_create`, `forged_authorship` and `cross_identity_write` creates) or
`client_trust`
(a tamper on an update, or on a create it deletes) REFUSED in the captured body encoding is
retried as form, multipart or JSON (at most two), from `harness/validators/encoding_parity.py`:

- only when the body survives the encoding (`body_encoding.fidelity`: no null, boolean, empty
  object or array, array of objects, or bracketed key in a form or multipart body); a
  mass-assignment create carries only its privileged fields with a single form spelling;
- only after a parity control: the check's benign write in that encoding succeeds and reads
  back as the captured one did (every sent leaf stored, or not, the same way);
- confirmed only by the owning check's own read-back and judge; the summary keeps the check's
  wording and adds "refused as JSON (...), stored as form";
- every extra write is undone by the check's own restore (delete + verify gone, or write-back
  + verify), and counts against the check's `mutating_ceiling_by_check` entry. Extra mutating
  sends per input: `write_integrity` update tamper 2 per encoding (needs headroom 3 including
  the restore), create 4 per encoding (two creates, two deletes); `client_trust`
  (1 + tampers) per encoding on an update, twice that on a create, within its
  `mutating_ceiling_by_check.client_trust` entry or, with none, 2 more than the captured attempt
  used (the built-in default); `sequence` 2 per encoding. A `cross_identity_write` create needs
  headroom 3 + one delete per reader principal (its attack may land on another principal's
  object), and the retry sends the plain attack only, not the pollution variants.
- `sequence`'s captured-body path (PUT/PATCH) restores with the switch on or off (owner answer
  2026-12-24): the baseline read is the snapshot, written back in the captured encoding after
  the attack and verified (its settable fields equal the snapshot, no injected field left
  privileged). It needs `mutating_ceiling_by_check.sequence` >= 2 (the built-in default) and a
  body the read yields; without them the one write runs with no restore and no retry, and a
  confirmation says `LEFT CHANGED` with the fields to set back and why. The retry (switch on)
  injects only the fields the snapshot holds.

# Uniqueness race (`uniqueness_race`, AV-RACE-UNIQUE-01, CWE-362)

Off by default (`validators.uniqueness_race.enabled`). Question: is a unique field (email,
username, login, handle) checked in application code rather than by a unique index, so two
creates arriving together both insert? Class `uniqueness_race` (canonical `race_condition`;
WSTG-BUSL-05 is its external reference).

- **Input:** a captured POST create to a collection with a JSON body carrying a unique-looking
  field; the collection read is a GET of the same URL (write_integrity's location rule).
- **Gates:** `active_enabled`, `allow_mutating_replay`, an explicit
  `mutating_ceiling_by_check.uniqueness_race` (it pays for 2 control creates, N creates and a
  delete per object: 4 + 2N; N is lowered to fit) and `max_burst_size >= 2`
  (`authorize_burst`). Every write goes through the run's transport.
- **Order:** create with a fresh value U1 (the listing must show one), the same create again
  in sequence (must be refused or a no-op; two objects stop the case: that is write_integrity's
  `create_validation` finding), delete every U1 object and verify it gone, then
  `burst_size` (default 5) identical creates with a second fresh value U2 as one
  `execute_burst` (`transport.burst_sync`; the mode and spread are in the evidence).
- **Verdict:** two or more listed objects carrying U2 confirm; exactly one is the held control.
- **Restore:** in `finally`, every U2 object is DELETEd, its item read must answer 404/410 or
  empty, and a final listing must show none. A failure is a loud `error` naming the objects.
- **No DELETE route** (route inventory or `validators.write_integrity.restore_routes`): nothing
  is sent, except an anonymous self-service registration (unique email plus password) whose
  domain is on `validators.uniqueness_race.mail_domains` (empty: `identity_drift.mail_domains`);
  those accounts are named LEFT IN PLACE. Password fields always get a fresh random value.

Sends per input (restorable, all answered): POST 2 + N, DELETE 2 + N (one per object), GET 7
listings plus one item read per delete.

# One-time credential reuse (`one_time_credential`, AV-OTP-REUSE-01 / AV-REFRESH-REUSE-01)

Off by default (`validators.one_time_credential.enabled`). Acts only on a run identity's
declared login (`role.login`, on the capture's origin). Judged by an authenticated read: the
identity's health probe, else a captured /me-style GET, else `read_path`; that read must deny an
anonymous caller first. Gates: `active_enabled`, `allow_mutating_replay`, an explicit
`mutating_ceiling_by_check.one_time_credential`, and `max_burst_size >= 2` for the concurrent
parts (else they are not sent and the summary says so). Codes, tokens and passwords are never
logged or reported.

- **TOTP (`otp_reuse`, CWE-294; WSTG-ATHN-11):** needs `role.login.totp_secret` (optionally
  `totp_step`) and a captured second-factor POST (2fa/mfa/totp/otp path, a 6-8 digit code
  field). Each attempt is a fresh ephemeral session: the declared login, then the captured
  submission with the code and the first factor's same-named fields (a tmpToken). The first
  factor alone must not reach the read; a fresh code must (positive control); the same code on a
  second first-factor session (sequential reuse); then N first-factor sessions submit the next
  step's code together. More than one authenticated session from one code confirms; the second
  use refused is the held control (if the step rolled over first, inconclusive). The leg waits
  for a step boundary when fewer than `totp_margin_seconds` remain; it never guesses a code.
  POSTs: 4 + 2N.
- **Refresh (`refresh_token_reuse`, CWE-613; WSTG-SESS-07):** needs a captured refresh POST
  (`refresh_token` or `grant_type=refresh_token`) and a declared login whose answer carries a
  refresh token. Login (R0), refresh once (its access token must reach the read, and R1 must
  differ from R0, else inconclusive: not a rotating server), present R0 again (its access token
  reaching the read confirms), then R1 (refused afterwards: the server revoked the family, named
  as a positive property), then a fresh login and N concurrent refreshes of one token (more than
  one working access token confirms). After a family revocation the run's own session for the
  identity is re-read and refreshed through its login refresher, or named LEFT REVOKED.
  POSTs: 5 + N.

# Unenforced optimistic locking (`optimistic_lock`, AV-BUSL-LOCK-01, CWE-362)

`harness/validators/optimistic_lock_validator.py` checks that a write carrying a stale
version token is refused. It runs on a captured PUT or PATCH of one object (the path
ends in an id) whose request carried `If-Match` (etag mode) or whose JSON body holds a
top-level version field (`version`, `lock_version`, `revision`, `_rev`, `updatedAt`,
`row_version`, `object_version`; field mode). It acts only as the run identity that made
the capture (a registered, non-anonymous session with the capture's credentials), once
per object per run, under the per-object lock other write legs use.

| Step | Sent | Required |
|---|---|---|
| snapshot | GET the object | a JSON object with the token (the `ETag` header, or the field with a scalar value); else `skipped` as not applicable, nothing written |
| positive | the benign field := `agb-ol-<hex>-p` with the current version V1 | 2xx, the read shows the value and a NEW version V2; an unchanged token is not a concurrency token (`skipped`, not applicable); any other failure is `inconclusive` (`control_failed`) |
| attack | the field := `agb-ol-<hex>-a` with the stale V1 | confirmed when 2xx and the read shows the attack value; held when 412/409 (or a 4xx naming a version conflict) and the read still shows the positive value; anything else `inconclusive` |
| no token | only after a held attack and with a ceiling of 4: the field := `agb-ol-<hex>-n` with no `If-Match` / no version field | 2xx and stored is a LEAD (`not_confirmed`, raw `lead`, no control outcome, manual guidance); it confirms only when the path is in `token_required_paths`, or (If-Match mode, owner answer 2026-12-02) the engagement's capture shows the same origin answering 428 Precondition Required to a write sent with no If-Match (the API advertises the token; raw `token_advertised_by_428`) |
| restore | GET the current version, write the field back to its snapshot value with it, GET again | the object equals the snapshot (version, timestamp and etag keys ignored); else `LEFT CHANGED` in the result, its limitation and the change log |

- The benign field is a top-level string field of the read that the captured body also
  sends (or any settable field when the capture has no body): never an id, version,
  timestamp, credential, authority-shaped or hiding/locking field; descriptive names
  (`description`, `notes`, `title`, `name` ...) first. Other captured fields are sent at
  their snapshot values. All four planned writes are preflighted through the safety gate
  before the first is sent; the restore runs whenever any write was sent.
- Gates: `validators.optimistic_lock.enabled` (false), `validators.active_enabled`,
  `validators.allow_mutating_replay` and an explicit
  `validators.mutating_ceiling_by_check.optimistic_lock` >= 3 (positive, attack, restore;
  4 adds the no-token write). Checked before the first send by the leg and by readiness
  (`capability_for_check`). Every send goes through the run's TargetTransport.
- Coverage: the row applies to PUT/PATCH object endpoints; a capture with no token is
  marked not applicable at readiness (`protocol_inapplicable`), never a negative.
- Sends per object: 1 snapshot read; positive write and read; attack write and read;
  optional no-token write and read; restore: read, write, read. At most 4 writes, 9 sends.

Tests: `harness/test_optimistic_lock.py` (a loopback document store, ETag and field modes).

# SAML signature acceptance (`saml_signature`, WSTG-ATHN-12, CWE-347)

`harness/validators/saml_signature_validator.py` posts a captured, signed login of the operator's own test account
to the same service again. Each post opens a session of its own; only what that session reads decides.

| Post | Number | With `wrapping` |
|---|---|---|
| the captured message unchanged; the message without its assertion; without its signature; with changed content | 4 | same |
| the altered message alone, which must be refused | - | 1 |
| the signed original beside an altered copy: up to 3 arrangements, until one confirms | - | 3 |
| the captured message again, when an arrangement logged in | - | 1 |

- Gates: `validators.active_enabled`, `validators.allow_mutating_replay` and
  `validators.mutating_ceiling_by_check.saml_signature` >= 4. `validators.saml_signature.wrapping` (false) needs **9**;
  below that the first four run and the result says that wrapping was not tested.
- The altered copy keeps the captured subject and issuer. It differs in one display attribute (a name, a title, a
  town) that the account page shows; the copy holds a random value there. The page showing the random value means
  the service read the unsigned copy: confirmed. The captured value means it read the signed original: refused. Neither,
  or no such attribute: a lead.
- A service may copy the attribute into the account's profile. The last post puts the captured value back; when the
  page does not show that, the result says `LEFT CHANGED`.

Tests: `harness/test_saml_signature_leg.py`, `harness/test_saml_wrapping.py`.

# A call to the listener, repeated (`command_injection`, `xxe`, `deserialization_oob`)

A page that fetches every address in a text calls the one in a payload as well. So once a payload's address was called,
`harness/validators/call_proof.py` sends the payload and its controls in a random order, each with an address of its own. All of the
payload's must be called and none of a control's. Pages differ in which addresses they take, so there are two kinds of control, both sent:
the payload's words without a sign (`,curl -s <address>`; in XML an entity of plain text), and its very signs without a program
(`;<address>`; in XML the same words in a comment). For the pickle beacon it is a pickle that only holds the text.

- A GET: 8 of each. A write: 3 of each, so **6** more writes, counted against the check's
  `validators.mutating_ceiling_by_check` entry. A repeat the ceiling refuses leaves the result `inconclusive`.
- A control that was called is a lead for server-side request forgery, never a confirmation of the class.
- Where the value is handed to a program that itself fetches addresses, the control is called too, so a real injection there stays a
  lead; `validators.timing_proof` can still prove it.

Tests: `harness/test_call_proof.py`.

# Values that end up as code, as an option or as a page directive (`code_eval`, `argument_option`, `page_directives`)

`harness/validators/value_probe.py` holds what the three share. They read by default: a GET, or a POST the gate itself
calls a read. Any other POST, PUT or PATCH is a write and is sent only with `validators.allow_mutating_replay` and an entry
of the check's own in `validators.mutating_ceiling_by_check` with room for **19** requests; without them nothing is sent. HEAD
and DELETE are never replayed.

| Part of one input | Requests |
|---|---|
| the examination | at most 12 |
| the closing repeats, only for something about to be confirmed | 3 of the attack and 3 of its controls, in a random order (a read: 8 and 8) |
| the captured request, last | 1 |

- The ceiling is per finding, so 20 pays for one input of a write; the others are named as not tested.
- A PUT or PATCH always ends with the captured request, which puts the value back, whatever the result. When it is
  refused or not answered, the result says `LEFT CHANGED` and the change log `restore_failed`.
- A POST cannot be undone: the result says `LEFT CHANGED` and how many POSTs with test values were sent.
- The values store nothing but themselves: words, numbers, a version option, a directive, an address of the listener.

Tests: `harness/test_value_probes.py`, `harness/test_clean_twin_values.py`.

## Odd types and repeated names (`validators.type_confusion`, `validators.repeated_parameters`, `validators.parser_disagreement`, off by default)

All read. Two of their requests are writes to the gate and need `allow_mutating_replay` and an entry in
`mutating_ceiling_by_check`:

- a POST search, only when its capture shows one (`probe_inputs.not_a_search`): `type_confusion` needs 12,
  `repeated_parameters` 14, `query_injection` 15, `parser_disagreement` 20 (up to ten to look, five times each way to close). The closing repeats count, so 20 (the hard limit) gives the full proof;
- the declared login of an identity the run owns (`role.login`, JSON): `type_confusion` needs 16 and uses at most 20. Only
  the password field changes. It confirms only when the session it got is shown to be that account's: a JWT with the same
  `sub`, or the answer of `transport.session_probe.path` or of a captured GET of that identity (GETs, outside the
  ceiling). The answer has to name the account, be a `/me`, or differ for another identity of the run; else a lead. A right login goes out between the wrong ones and again at the end; when that
  last one fails, the result says `LEFT CHANGED` (the account may be locked). The sessions it opened are left to expire.

Tests: `harness/test_type_confusion.py`, `harness/test_repeated_parameters.py`, `harness/test_parser_disagreement.py`, `harness/test_query_more_languages.py`.

## The password-reset flow (`validators.reset_flow`, off by default)

`harness/validators/reset_flow_validator.py` walks the reset flow with accounts the run owns and the run's mailbox (`mail_sink`). It
needs `active_enabled`, `allow_mutating_replay`, `mail_sink.enabled` and a `mutating_ceiling_by_check.reset_flow` of **20**. Each class
counts against its own finding. The most it costs is where the flaw is confirmed; without one it ends much earlier.

| Class | Sent | Confirmed when | Control | Writes | Mails |
|---|---|---|---|---|---|
| `reset_link_poisoning` | the captured reset request with a random `.invalid` host of ours in one of seven headers | the mail's link has that host and carries a token in the same place as the plain mail's | the plain request: the target's own host | 14 | 14 |
| `reset_token_reuse` | the used token again, with another password | that password logs in | a made-up token of the same shape | 18 | 1 |
| `reset_account_swap` | one account's token with the other's name | the other's login takes the new password | a made-up token with that name | 20 | 4 |
| `reset_without_token` | no token, an empty one, a made-up one | the password logs in | a password nobody set | 19 | 1 |
| `reset_token_outlives_change` | a token asked for, the password changed on the account page, then the token | the token's password logs in | a made-up token once, and passwords nobody set | 20 | 3 (5 when nothing is found) |

On top come the undo requests: at most 3 for each changed account (the change, its login, and one login when it is unclear which password
holds), or 4 and a mail where no account page is captured. Where no login was refused before, one wrong password is tried first: a login that
takes it cannot show which password holds, and the result says "was set again, and could not be verified". An unused token stays valid until
the application ends it.

Lockout. After a plain refusal of the request that sets a password, no login follows: it could not confirm anything. A right login goes before a
third wrong one, and three controls never stand together. So a sound application gets at most 2 wrong logins in a row. In the proof of
`reset_account_swap` and `reset_token_outlives_change`, and of `reset_without_token` where only the made-up token works, the ceiling has no room
for that right login: a third wrong one follows two controls if a way that had worked before stops working.

Odds. The poisoned host is random (64 bits) and is read in the mail: chance cannot give it. A login counts only when it opens the session of
that very account. Three attacks and three controls go out in a secret random order that never alternates, with the deciding logins at chosen
places among all requests: two or three servers that take turns, one of which lets anybody in, cannot pass (measured: 0 of 8,000). A login that
lets anybody in half the time by chance passes 1 in 290 times at most (measured: 4 of 2,000).

Tests: `harness/test_reset_flow.py`, `harness/test_reset_flow_chance.py`, `harness/test_reset_flow_drive.py`, `harness/test_mail_sink.py`,
`harness/test_clean_twin_reset.py`, `harness/test_clean_twin_reset_tokens.py`.

## Finished OAuth flows (`validators.oauth.complete_flows`, off by default)

`harness/validators/oauth_flow_validator.py` signs in as an account the run owns, walks a client's authorization request to its
code (`oauth_walk.py`), and redeems codes in ways the right client never would (`oauth_finish.py`). Consent, sign-in, redemption
and revocation are POSTs.

- Gates: `validators.active_enabled`, `validators.allow_mutating_replay` and an entry
  `validators.mutating_ceiling_by_check.oauth_flow` of **16** at least (20 leaves room).
- The most it can cost:

  | Counted | Writes, at most |
  |---|---|
  | the examination of one client | 20 (the gate's limit; 14 measured) |
  | the proof of one finding | 20 (the gate's limit; 15 measured) |
  | one client in one run, the examination and all its proofs | `validators.oauth.max_writes`, 60 |
  | one run, with its 2 clients | 120 |
  | revocations, on top | 2 for each token the check was issued, 20 after the examination and 20 after each proof |

  The total is kept on the run, so another finding on the same client does not start it again. When it is used up, the open
  proofs end as leads that say so; taking a linked login off again is still sent.
- Accounts: only run identities with a declared login (`role.login`) or a stored session at the authorization server. Each signs in
  once a run at most. A failed login, a lockout, a captcha or a second factor ends the check for that account.
- Consent is given only when the page asks for no scope beyond the captured request's.
- A redirect address of ours is under `.invalid`, which resolves nowhere. The walk ends before a request leaves for any redirect
  address. The one exception is the account link, which finishes the client's own callback, in scope, in the second account's session.

| Part, one client | POSTs, at most | Other requests |
|---|---|---|
| sign-in | 1 | the pages on the way |
| the examination: `max_flows` (4) codes | 4 consents, 9 redemptions | 1 to 5 GETs a flow, 7 changed redirect addresses, up to 9 reads |
| proof of a redirect address | 6 consents | 6 flows |
| proof of a redemption (verifier, client, address) | 4 consents, 8 redemptions | 4 flows, 4 reads |
| proof of a second redemption | 4 consents, 11 redemptions | 4 flows, 4 reads |
| proof of a wider scope | 6 consents, 6 redemptions | 6 flows, 9 reads |
| proof of an account link | 3 consents, 3 unlink requests | 3 flows, 6 callbacks, 10 reads |
| revocation | 2 a token | - |

- Every token the run got is revoked where the server's document names a revocation address. Otherwise the result says how many stay
  valid and until when. Codes that were not redeemed are left to expire, and counted.
- The account link changes the second account. It is tried only when a captured request takes a linked login off again, which is sent
  after each link and checked on the account's page. When the page is not as it was before, the check stops and says `LEFT CHANGED`.
- Codes, tokens, passwords and verifiers are held in memory while the check runs. `harness/private_sends.py` keeps them out of the
  evidence, the ledger, the gate's log and the HTTP client's log; evidence of an answer is its status and which fields it had.

Tests: `harness/test_oauth_flow.py`, `harness/test_oauth_flow_chance.py`, `harness/test_oauth_flow_drive.py`,
`harness/test_private_sends.py`, `harness/test_clean_twin_oauth.py` (and `_codes`, `_rights`).

## Whose session, whose name, which identifier (`validators.session_identity`, off by default)

Seven checks, each with its own switch. All but `cookie_prefixes` need `validators.active_enabled`,
`validators.allow_mutating_replay` and an entry of their own in `validators.mutating_ceiling_by_check`. They use only
accounts with a declared login and objects the check made. A sign of a lockout, a "too many requests", a captcha or an
undeclared second factor ends the check. `passive-only` forces all writing ones off.

| Switch | Leg | Least ceiling | What it writes | What it leaves |
|---|---|---|---|---|
| `puzzling` | `session_puzzling` | 15 | one login, the captured first step at most fourteen times (seven with a name nobody has) | nothing; the application may send its reset mails |
| `parallel_sessions` | `parallel_sessions` | 2 | two logins | nothing |
| `computable_ids` | `computable_ids` | 6 | three objects | removed with a captured DELETE, else named |
| `lookalike_names` | `lookalike_name` | 7 | at most four registrations (the first that is taken is the last), two logins | the account is deleted with a captured DELETE of the own account, else named |
| `captcha` | `captcha_bypass` | 19 | at most sixteen logins, or thirteen creates and the removal of what they made | objects are removed as above |
| `passkeys` | `passkey` | 19 | at most 19 in the examination and 20 in the proof, each counted on its own | the keys are removed with a captured DELETE, else named |

`parallel_sessions` is a finding only with `engagement_terms.one_session_per_account: true`. `computable_ids` reads at most
`max_candidates` (50 at most) ids, all between two of its own objects. `captcha` solves nothing. `passkeys` signs with a key it
makes itself. Where a write decides (a step, a login, a create), it is repeated six times a side (five for creates, three to six for
passkeys) in a random order that never strictly alternates and at spread places among all requests. Every closing proof ends with 8 reads a side in a secret random order (1 in 12,870).

Tests: `harness/test_session_identity.py`, `harness/test_session_identity_accounts.py`, `harness/test_clean_twin_identity.py`.

## Default and guessable passwords (`validators.password_checks`, off by default)

WSTG-ATHN-02; CWE-1392 for a vendor's default, CWE-521 for another named password. Needs `validators.active_enabled`,
`validators.allow_mutating_replay` and `mutating_ceiling_by_check: {password_checks: 9}` at least. `passive-only` forces it off.

- **Who.** Only accounts in `engagement_terms.password_accounts` (`{login, account, email}`, `email` optional). Without the list
  nothing is sent. Accounts the run came across are suggested for the list, never tried; an account of the run is not guessed.
- **How often.** At most 5 tries for an account, for good, counted before each send in `harness/password_tries.db`. The rows are
  keyed hashes; the key is `harness/.password_tries_key`. No setting, restart, new list, host wipe or other engagement store gives
  more. If one of the two files is lost, nothing is tried. `max_tries_per_login` holds all accounts of a login page together.
- **Nobody else.** A request to the address of a listed login that names a listed account goes out for this check only: every
  transport of the run refuses it for all others (`harness/listed_accounts.py`), and they report "not tested". The declared login of a
  run identity, with its own password, still goes out.
- **What.** The documented default of a product the captures show, the operator's `password_file` (one password a line, or
  `account<TAB>password`), then the company's or product's name with the year or 123. At most two candidates for an account.
- **When it stops.** At the first answer that speaks of a lockout or a limit, 423, 429, `Retry-After`, a captcha, a second factor,
  a slower answer, a mail about it (`mail_sink`), or any wrong answer unlike the first. That ends the account for good; two
  accounts end the login page. At the end the run's own login is used once; if it fails, that is said first.

Writes for one account: at most 5 tries, 2 logins of the run's own account and 2 logouts. A session that signed in only reads the
page that names its account, and is logged out the way that page or a capture shows; otherwise the result says it was left open.

Tests: `harness/test_password_checks.py`, `harness/test_password_checks_chance.py`, `harness/test_clean_twin_passwords.py`.

# Values that change a mail, a mail command, an export or an output format (`mail_header`, `mail_command`, `export_formula`, `format_string`)

All four are off by default, each behind its own switch, and need `active_enabled`. For a write they need `allow_mutating_replay` and an
entry of their own in `mutating_ceiling_by_check`; without it nothing is sent.

| Check | Writes | Mails | What stays | Entry needed |
|---|---|---|---|---|
| `mail_header` | 1 (which fields reach a header), 2 or 3 a field, 6 for the proof: 8 to 16 | one a write for each declared recipient, one more for a Bcc | what the application keeps of each form that was sent (an invitation, a message); the result says how many | 9 |
| `export_formula` | 1 object to see the export, at most 6 with a sum behind a sign, 6 for the proof: 13 objects, and as many deletes, which count too | none | nothing: each object is deleted, those of the proof after the last of them; one that cannot be deleted is named (`LEFT CHANGED`) and no other is made | 20 |
| `mail_command` | none on a GET; on a POST search at most 12, 6 and 1 | none | nothing: only `NOOP`, `CAPABILITY` and `STATUS` are asked | 19, for a POST |
| `format_string` | none on a GET; on a write at most 12, 6 and 1 | none | a PUT or PATCH ends with the captured value; what a POST made is named (`LEFT CHANGED`) | 19, for a write |

- `mail_header` sends only a captured form in which every address is declared in `mail_sink.addresses`. Its Bcc is such an address too.
- `export_formula` deletes an object only when the answer, or the object's own page, shows the value the run just sent.
- No value holds a function, a link or a program. Format directives never write and never ask for more than 60 characters.

Tests: `harness/test_output_checks.py`, `harness/test_output_checks_chance.py`, `harness/test_output_checks_drive.py`,
`harness/test_clean_twin_outputs.py`.

## browser_storage (`login_form`, `logout`, `cached_pages`)

| Part | Logins | Logouts |
|---|---|---|
| `login_form`, whatever comes of it | 1 in a run, through the page's form | 0 |
| `logout`, nothing left / proven | 1 / 2 | 1 / 2 |
| `cached_pages`, nothing kept / proven | 1 / 9 | 1 / 9 |

- Only with the login an identity of the run declares, on the captured page's own origin. The session that is ended is the one the check
  just made; a captured session is never signed out. Nothing has to be restored.
- A logout of all devices, or of every session, is not used: it would end the operator's session too. Some applications end every
  session on any logout: the captured session is read again after each one, and when it no longer works the result says so
  and no further logout is made on that site in this run.
- `login_form` lets one request through: to the declared login's address, by its method, with the declared name and password. The same password
  to another address, in an address or a header, or a second time is held. A form with a captcha, a second factor or other fields is not
  filled in. After a refusal, a second factor or a sign of a lockout no part of this check signs in there again in the run. **The session it made
  stays signed in**; the result says so. The operator's captured session is read again afterwards.
- The logout is the page's own: its control is pressed in the browser, and the one request that names a logout passes the gate as a
  write of the check, whatever its method. Every other write of the page is held.
- Under `allow_mutating_replay` and `mutating_ceiling_by_check.browser_storage` (1 for `login_form`, 4 or 18 for the others); below that the part does not start.

Tests: `harness/test_browser_storage.py`, `harness/test_browser_storage_form.py`, `harness/test_browser_storage_cache.py`, `harness/test_browser_storage_rules.py`.

# What an uploaded file really does (`validators.upload_depth`)

All are off by default, each behind its own switch, and need `active_enabled`, `allow_mutating_replay` and an entry of their own in
`mutating_ceiling_by_check`; without it nothing is sent. An upload is a write and so is its removal. Each check uploads at most
`max_files` files in one run.

| Check | Where | Writes | What stays | Entry needed |
|---|---|---|---|---|
| `upload_photo` | any target in scope | 2 uploads, 2 removals | nothing | 4 |
| `upload_two_kinds` | any target in scope | 2 uploads, 2 removals | nothing | 4 |
| `upload_active` | practice targets only | 6 uploads, 6 removals | nothing | 12 |
| `upload_tools` | practice targets only | 2 uploads, 2 removals; with a call 10 and 10 | nothing | 4, and 20 to confirm |
| `remote_include` | practice targets only | none, it only reads | nothing | none |
| `upload_settings` | practice targets marked `resettable` | 7 uploads, 7 removals | nothing | 14 |
| `upload_archive` | practice targets marked `resettable` | 8 uploads (at most 10), a removal each | the unpacked files, unless they go with their archive | 16 (20 for a TAR) |
| `upload_race` | practice targets | 4 uploads (at most 6), a removal for each that is kept | nothing | 8 (12 when the application keeps the first kind) |

- A check starts only when a captured `DELETE` shows how an uploaded file goes away, or when the target is a practice target marked
  `resettable`. An id or address that the captures name, or that two files of the run share, is never deleted.
- A file that cannot be removed is named with its address first in the result (`LEFT CHANGED`), and no other is uploaded. That holds too when the target stops
  answering in the middle: a file is named unless a read shows that it is gone.
- A file that was served nowhere we looked is `REMOVAL NOT VERIFIED` when its `DELETE` was accepted, unless the address of the `DELETE`
  answered before and answers 404 or 410 after. No other is uploaded then either.

- `upload_settings` cannot put back a settings file that was there before, and a server can hide that one is there, whatever its address
  answers. So it needs `resettable`, and it never writes over one that can be read. Reset the target afterwards.
  Each of its nine states is read 8 times (about 110 requests for a confirmed run); the reads are no writes.
- `upload_archive` puts files one level above the folder, where no `DELETE` reaches: reset the target afterwards. An entry
  that was sent and not found again is named with the words "if the application unpacked it".

What an SSRF reaches (`validators.ssrf`, off): `reach_metadata`, `reach_services`, `reach_protocols` and `reach_filter` only read. A
captured write is sent as often as the check's entry in `mutating_ceiling_by_check` leaves: 15 is the least (4, then 5 a side, and
the captured request once), 20 the most. What a POST stored stays, and the result says so;
a PUT or PATCH ends with the captured value. Tests: `harness/test_ssrf_reach.py`, `harness/test_ssrf_reach_ways.py`.

Checks of messages (`validators.message_checks`, off):

| Check | Writes of one verdict | What stays |
|---|---|---|
| `soap_action` | at most 10 to look (each operation once an account, then crossed), then 5 a side: 20 | nothing: only operations whose names say that they read, or that `messages.read_messages` lists |
| `xml_value` | at most 5, then 5 a side, and the captured request once: 16 | a PUT or PATCH ends with the captured values; what a POST stored stays, and the result says so |
| `stream_event` | on a captured write the same 16; on a captured stream it only reads (at most 12, then 8 a side and the captured request) | what a POST stored; each event reached everybody who listened, and held two random words |

Each needs its own entry in `mutating_ceiling_by_check` with that number at least. Tests: `harness/test_message_checks.py`,
`harness/test_message_checks_drive.py`, `harness/test_clean_twin_protocols.py`.

Tests: `harness/test_upload_settings.py`, `harness/test_upload_archive.py`, `harness/test_upload_race.py`,
`harness/test_upload_depth_practice.py`, `harness/test_upload_active.py`, `harness/test_upload_tools.py`, `harness/test_remote_include.py`,
`harness/test_upload_photo.py`, `harness/test_upload_two_kinds.py`,
`harness/test_upload_depth_drive.py`, `harness/test_practice_targets.py`.

## Two servers that cut a request differently (`validators.http_request_smuggling`)

| Check | Where | Writes | What stays | Least entry |
|---|---|---|---|---|
| `desync_http2` | any target in scope, over HTTP/2 | a form for each of 3 forms, 16 more to confirm | nothing | 19 |
| `desync_length` | any target in scope | CL.0: 1, 17 more to confirm; 0.CL: 1 to see an early answer, 2, 16 more to confirm | nothing | 20 |
| `request_capture` | practice targets | at most 20 | nothing; a connection that could not be put in order is named first in the result (LEFT CHANGED) | 20 |

The forms go to an address that was captured with GET, without credentials, and carry no field of the application. The hidden request
is always a GET, and policy, scope and the gate decide about it like about any other. Use them only where the owner agreed to it: on a
front server that shares its connections between clients, one hidden request can reach somebody else before the check sees the
sharing. It stops then (`unsafe_to_repeat`), and it stops at any answer that is not its own, of which it keeps nothing.

## Applications with a language model (`validators.ai_applications`, `validators.prompt_canary.documents`, off by default)

A question to an assistant is a POST as a rule, so it counts as a write. What it leaves is a line in the conversation of the account that asked.

| Check | Writes | What stays | Least entry |
|---|---|---|---|
| `assistant_find` | 2 a field, `max_fields` fields | the questions | 2 |
| `assistant_instructions` | up to 4 ways to ask, 12 to confirm | the questions | 16 |
| `prompt_canary` with `documents` | at most 3 documents and 14 questions, then a DELETE for each document | the questions; a document that could not be deleted is named (LEFT IN PLACE) | 20 |
| `assistant_tools` | 13 for an address, 13 for an object, 2 for the names of its tools, each a case of its own | the questions | 15 |
| `outside_tool_garak` (`outside_tools.garak`) | 20 questions, only pinned ones | the questions | 20 |
| `mcp_server` | at most 16 messages: handshakes, lists, one unknown method, at most 3 calls | what a tool named in `engagement.ai_tools_allowed` does | 20 |

Nothing is placed without a captured DELETE for it. Tests: `harness/test_ai_applications.py`.
