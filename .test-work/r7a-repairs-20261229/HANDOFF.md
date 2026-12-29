# Write accounting: every write of a check counts against its finding

Branch `claude/r7a-ceilings`, from `ffae1238` with `claude/tender-darwin-8xspa9` (`cb6badb8`) merged in.
The commits after `ffae1238` on the earlier branch belong to another session and are not here.

## What changed

1. **JNDI lookup check** (`61b7459f`). A recorded lookup is sent again before it confirms: 8 times a side for a
   read, 3 for a write, each with an address of its own, in a random order with the same address where nothing can
   be looked up. A lookup that the control shows too does not confirm.
2. **XXE check of the Burp plane** (`5545e08f`). The extension repeats the external entity after a first interaction,
   beside as many documents that hold the address and declare no external entity. The harness confirms only when
   every repeat was called and no control was; without that proof an interaction is a lead.
3. **Counting** (`2a105f85`, `5e528815`, `ffae1238`). Every client a check opens names its finding. A check that needs
   more writes than the ceiling leaves says so before its first request, names the entry and sends nothing; with more
   inputs than are paid for it tests the first and names the rest. An undo goes out at the ceiling too, once a write.
   A lead of the engagement graph counts under its case.
4. **Shipped ceilings** (this session). `DEFAULT_MUTATING_CEILING_BY_CHECK` has an entry for each check that needs more
   than one write, equal to the most it sends with the settings of `config.yaml`. An entry of the user's own always
   wins, also a lower one; `SafetyGateConfig.own_ceiling` tells the two apart where that matters (encoding parity).
   `client_trust` is 10: a create with the control and four values, each removed again.
5. **xxe** with the callback on and a ceiling of 1 to 7: the in-band part runs alone; the result is `inconclusive`, says
   that the callback part was not tested and names `mutating_ceiling_by_check.xxe >= 8`.
6. **The remaining checks** now count too: `challenge_echo`, `nosql` (sign-in form), `race_condition_validator`,
   `verb_tamper`, `rate_limit`, `toctou`, and `http_request_smuggling_validator`, which the source search found.
   A burst is counted copy by copy as it is sent (`authorize_burst` only decides its size). A burst that was admitted for
   one HTTP/2 connection and could not be sent is given back (`SafetyGate.give_back`), so its single requests are not
   refused. `rate_limit` sends at most 19 wrong passwords before the real login, `race_condition_validator` at most 10
   pairs of email changes, and the smuggling check leaves a hit a candidate when its control no longer fits.

7. **Two limits** (second part of this session). A check's writes count against its own ceiling for the finding, and the
   writes of all checks together against `HARD_MAX_MUTATING_REQUESTS_PER_FINDING` (20). `SafetyGate.mutating_headroom`
   returns the smaller of the two rests. A refusal says which limit was reached; for the finding's it has the guardrail
   code `finding_limit` and names no setting, since none raises it. An undo still goes out at either limit, at most once for
   each write of the finding. The counts are kept under a lock, because a tool's proxy counts from a thread of its own.
8. **Order**: `ValidatorRegistry.for_finding` puts the check named like the finding's class first (`toctou` for `toctou`).
   The confirmation phase then starts the checks of a finding side by side, so there the order decides who starts first,
   not who writes first: the 20 can run out in the middle of the later burst. Seen in the test of two checks at once:
   `toctou` sent its 12, and the race check judged the 8 copies that still went out, as a lead. One after another, the
   second check says before its first request that it was not tested. Making the phase do that is a change of its own.

The names, needs and shipped numbers are in the table of `docs/WRITE_CHECKS.md`.

## What a user must set now

- Nothing, to keep what ran before on a write, with two exceptions, both under `validators.mutating_ceiling_by_check`:
  `xxe: 8` for the callback part, and `deserialization_oob: 8` for the check at all.
- `nosql: 10` (20 for two inputs) for the operator differential on a write, as before.
- An entry of their own if they raised a check's own number above the shipped one: `burst_size` of the two race checks,
  `min_attempts`, `max_submissions`, `samples`, `email_race_rounds`. The result names the number.
- An entry they set earlier that is lower than the need now holds the check back; remove it or raise it.
- Nothing for a finding that several checks write to: each has its own ceiling. The 20 for all together cannot be raised;
  a check that no longer fits says it was not tested. A second dispatch of a check gets no new budget.

## Tests changed, and why

- `test_write_accounting`: the new checks in `CASES`; the source search covers sends through the run; the shipped table is
  pinned; as shipped every check runs with no write refused; xxe's in-band part; the real login; a create that is
  removed; the email race; a burst given back; the smuggling control; the second dispatch of case-7. The test that a check
  sends nothing below its need no longer uses the shipped ceiling, except for `deserialization_oob`.
- `test_write_accounting`, `SharedFindingTests`: a ceiling for each check; all together stopped at 20, also from threads and
  with two checks at once; what the refusal names; the undo; the order. The totals are read with `finding_writes`.
- `test_call_proof`: xxe with a ceiling of 7 sends the in-band document (was: nothing).
- `test_smoke_shape_precondition`: xxe 8 (was 6, below the check's need).
- `test_race_condition_dispatch`, `test_race_email_validator`, `test_timing_case`, `test_validator_measured_impact`: their
  stand-ins for the run or a login take the finding too.
- `test_validator_routing_golden`, its fixture: 84 routes list the same checks in the new order; no check came or went.
- `test_execution_proof`: the proof's own ceiling too low for one payload is now 8 (was 16, less what `ssti` had sent).
- In `61b7459f`, `5545e08f` and `5e528815`: the tests of the checks named there state the ceiling they need, or count
  the repeats; see those commits.

## Changelog lines

- Every write a check sends now counts against its finding's write ceiling, bursts by the number of their copies. A
  check that needs more than is left says so before its first request, with the entry to set. Each check has its own
  ceiling for a finding, and all checks together send at most 20 writes for it.
- Checks that need more than one write ship with a ceiling of their own (`docs/WRITE_CHECKS.md`). On a write, `xxe` needs
  `mutating_ceiling_by_check.xxe: 8` for its callback part and `deserialization_oob` needs 8 to run.
- `jndi_injection` and the Burp plane's XXE check repeat what they saw beside a control before they confirm. Findings
  confirmed earlier on one interaction are worth a retest.

## Results

Python 3.14.6, `harness/requirements.lock`, Playwright 1.63.0, Linux.

- 403 test modules, each in a process of its own (7629 tests): every module that names a check, a gate method or a file
  touched here, `test_no_orphan_test_files`, `test_unsafe_agent_network_census`, the size and complexity ratchets,
  `test_import_rules`, `test_api_contract`. Two failed on the final code for reasons named above (the order, the proof's own
  ceiling), their tests were changed, and they pass. `test_execution_protocol` has pytest tests only: 4 pass.
- `python -m harness.suite smoke`: exit 0.
- ruff, mypy, `tools/import_rules.py`, `harness.config_settings_gen --check`: clean.
- Not run here: the full suite (left to the orchestrating session) and the Java build and tests of `5545e08f`.
