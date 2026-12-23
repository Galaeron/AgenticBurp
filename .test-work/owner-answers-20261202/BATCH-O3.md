# O3: burst cancellation, workflow misuse, optimistic lock

Read `RULES.md` first. Background:
- `.test-work/race-sync-20261201/HANDOFF.md`
- `.test-work/workflow-misuse-20261201/HANDOFF.md`
- `.test-work/optimistic-lock-20261201/HANDOFF.md`

Worktree `.claude/worktrees/owner-o3`, branch `owner-o3`.

**Files you own:**
- the burst-sync transport module (`transport.burst_sync`: find it from the R1 HANDOFF)
- `harness/validators/workflow_misuse_validator.py` (O1 edits only where its guardrail is
  exported; avoid that spot)
- `harness/validators/optimistic_lock_validator.py`
- their config.yaml blocks
- new tests

## 1. Abandon a burst cancelled after priming (owner question 9)
A synchronized burst (`last_byte`, `single_packet`) first primes its connections, then releases
them. If the run is cancelled after priming, abandon the burst:
- close the primed connections and release nothing;
- record the burst as cancelled and unsent. The budget already spent stays spent.
- Test: a cancel landing between priming and release. The fixture sees zero completed requests,
  and the result says the burst was abandoned. The `gather` default is unchanged.

## 2. Skipped payment scores I:H when declared (owner question 13)
Today the proof vector is AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N (4.3) for every variant.
- When the operator's misuse block declares the skipped step's impact as a payment, a confirmed
  skip scores I:H (7.1). Use the declared-impact field the HANDOFF describes, or add a small
  documented one, such as `impact: payment`.
- Without the declaration, scoring is unchanged.
- Test both.

## 3. Read the end state twice (owner question 14)
Before confirming a variant, read `end_state` a second time.
- Confirm only when both reads show it.
- A state that is gone on the second read gives `inconclusive`, with the reason.
- Count the extra read in the leg's send budget and config comment.
- Tests: both reads show it, so confirmed; the second read lacks it, so inconclusive.

## 4. No-token write confirmable on a 428 (owner question 23)
- A write accepted without the If-Match token is confirmable without `token_required_paths`
  when the capture shows the same API answering 428 Precondition Required to a token-less write
  elsewhere. That 428 means the API advertises the token.
- The held control is unchanged.
- Tests:
  - a 428 elsewhere, giving a confirmation;
  - no 428 in the capture, which behaves as today (negative control).
