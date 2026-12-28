# P15 handoff: more query languages, values of the wrong type, repeated parameters

Branch `claude/p15-more-queries`, from `24fbc2e5`, with `4043e7aa` (P16) merged in. Switches, all false: `validators.query_injection.more_languages`,
`validators.type_confusion.enabled`, `validators.repeated_parameters.enabled`. **Redis is left out**; why is below.

## What is there
- `query_injection_grammar.py`: JMESPath and PartiQL pairs, structured pairs for Elasticsearch and a DynamoDB scan filter.
  `query_injection_validator.py`: the closing proof for every family, old ones included; `more_languages`.
- `type_confusion_validator.py`: class `type_confusion` (CWE-1287), row `AV-TYPE-01`.
- `repeated_parameters_validator.py`: class `repeated_parameter` (CWE-235), row `WSTG-INJT-04`.
- Shared: `probe_leg.py` (gates, sender, result), `probe_inputs.py` (JSON fields, what counts as a search by POST, page size, limits),
  `foreign_records.py` (whose record an answer holds), `session_owner.py` (whose session a login gave). `RunContext.probed_inputs` counts inputs a run.
- `coverage_model_catalog_inputs.py`: the two new rows; the catalog file itself is at its 1,200 lines.
- Clean twin: group `inputs`, 19 pages, 7 with a flawed form; the three checks are on in all its active runs.

## How it proves
- **Languages.** The old matrix, then the closing proof: the true cell against the false cell or the twin, 8 a side in a secret random order.
  A structured value has no quote to swap, so its twin spells the operator wrong. Two more controls for operators that are meant: the
  application's own error lists the operator, or a lower-case `ne` widens too. A field that a capture shows holding an object gets none.
- **Types.** One of three: a record (or another identity's answer) the right type is refused; a check (401, 403, a failure answer)
  that a wrong value and a missing field do not pass and the odd type does; the owned login accepting an odd type in place of its password.
  The login's session must also be shown to be the account's: a JWT with the same `sub`, or a read the run knows
  (`transport.session_probe.path`, a captured GET of that identity) that answers it as it answers the right login, and not a visitor so.
  That read must belong to the account (it names it, is a `/me`, or answers another identity differently): a page every session is shown alike
  would let a guest pass. Without one, a lead that says what is missing. The first and the last session it got are both asked.
  A check passed with a right value the run knew is medium at most, and the evidence says so.
  Controls: the value in its right type, the odd value as text (for `0` also the empty text), the field left out.
- **Repeated names.** The wanted value alone does not give its data, the pair does. A record counts only when it carries data of its own: not an
  error, not a mask, not the caller's record under another id. State words and codes, times, empty and stand-in values, refusing text and
  the id repeated are never data; one other value that differs has to remain. A record whose only data is a state counts when it equals what its owner was served. Which value the application uses is in `raw_output` as `inputs[].reads`.
- "Somebody else's": `authz.owners`, the ownership ledger, an answer another run identity was served, or a value the address was seen
  refusing whose records carry it. Without any of these a repeated name is learned and reported as not tested.

## Requests per input
| Case | Requests |
|---|---|
| All off | as at the base commit, compared for 16 cases; a confirmation of `query_injection` adds its closing repeats |
| `query_injection`, old families, nothing found | 15 as before; confirmed 7 + 16 = 23 |
| `more_languages`, nothing found | 19 in a query, 23 in a JSON field; at most 24, then the input is "not decided" |
| `more_languages`, confirmed | at most 24 + 16 |
| `type_confusion`, nothing found / confirmed | 7 to 13 / 20 to 25; at most 24 + 16 |
| its login | 8 / at most 20, and 3 to 9 GETs that the write ceiling does not hold |
| `repeated_parameters`, nothing found / confirmed | 4 to 11 / 22 to 26; at most 24 + 16 |

One run asks 20 inputs for each of the three. On a POST everything fits the write ceiling, closing repeats included.

**Ceilings** (`mutating_ceiling_by_check`), with `allow_mutating_replay`: `query_injection` 15 at least (5 before),
`type_confusion` 12 for a search and 16 for a login, `repeated_parameters` 14. 20, the hard limit, for each is what I
recommend. Below the least, the input is reported as not tested, with the reason. `config.yaml` keeps the safe defaults.

## Deviations
- **Redis.** `ECHO`'s word is in an HTTP answer only when the page returns everything the socket gave. An application that reads one reply
  leaves the surplus reply on a kept connection, where it shifts every later answer, possibly to other visitors. The check could neither
  see nor undo that, so I left the part out, as the brief allows. Its look-alike (a value echoed with its line break) is left out with it.
- **POST searches** go out behind `allow_mutating_replay` and a ceiling, as the orchestrating session answered: the gate's classifier calls every
  POST but one GraphQL case a write. Only where the capture shows a search: HTTP 200, records out, nothing created, no writing word in the address.
- **Limits on what comes back.** JMESPath's true value slices to two other records. The other languages cannot limit inside a value; there the
  request's own page size is lowered to two records more than the baseline has. A request that names no page size gets the page the application gives.
- The new families' false cell goes out only after a true cell that broadened; it keeps an input within 24.
- The closing proof on a POST has 4 to 8 a side, on the login 4 to 6: the ceiling allows no more. At 4 a side, order alone is 1 in 70, on top of the matrix.
- The login changes the password field only. An odd user name could log in as an account the run does not own.
- A name that marks an account (`userId`) only ever takes the id of another run identity; a secret is touched only for a run identity's own request.
- Three request counts in `test_query_injection.py` rose from 7 to 23. No other assertion there changed.

## Known limits
- Elasticsearch: a value inside `term`, `prefix` or `wildcard` has no object that matches everything, so it is not found.
- An API that takes exactly the store's own comparison objects by design, and neither lists them nor sends them in a capture, looks the same as the flaw.
- `more_languages` on a JSON field that errors on everything can reach 24 before the last old family; the result says so.
- Type confusion: JSON only. `?id[]=` in a query belongs to `repeated_parameters` and to `authz_reads`' id variants.
- A login is recognised by a token or a declared cookie in a 2xx answer, not by a redirect.

## Where the syntax comes from
**From memory**, except JMESPath. I tried once to open jmespath.org, elastic.co, docs.aws.amazon.com and redis.io; this environment's network
refused each, and I looked for no other way. The JMESPath values were run through the `jmespath` 1.x Python library in five templates (plain, with
a projection, in `sort_by`, in a hash, in `length`). Least sure of: PartiQL's `IS NOT MISSING` on a quoted name inside a longer condition (a second
pair compares the property with itself), and libraries that take `{"NE": value}` rather than the long form (both are sent).

## Checks
Linux, Python 3.14.6, `harness/requirements.lock`:
- `python -m harness.suite full --strict-skips` on `aeb1697e`, the final code: exit 0, 1370s. 710 modules, 11204 tests, 10 skipped, 0 modules failed, 1333 s with 8 workers; native 38 passed;
  evaluation 445 and 60 passed. Three earlier runs ended with exit 1 (a fourth was stopped for the review); every cause is fixed: a new catalog part missing on its facade, a chance
  test without a seed, new tests that used the real store, two comments the history guard refuses, and a venv without Playwright.
- `ruff check .`, `mypy`, `tools/import_rules.py`, `harness.config_settings_gen --check`: no findings.
- Golden fixtures: capability 20,181 entries kept and 434 added, all of the two new rows; routing 60 added, all of the 20 new labels. None moved, compared with `4043e7aa`.
- 71 deliberate breaks, one at a time. 21 survived at first; 20 got a test. The last (computing the JSON fields while the switch is off) changes no
  request. One more showed a piece of code that did nothing (withholding the login's answer from evidence, which the transport allows one other
  check only); it is removed. The general redaction masks the token and the cookie; a test reads the stored evidence.
- Pages that answer by chance or by turns, 300 runs of each of 18 cases (old and new families, a POST search, both
  other checks, the login): none confirmed. The order has a fixed seed in the tests. With the secret order a page strictly by turns
  passed 2 of 24,000 runs, the 1 in 12,870 of `random_order`; without the proof 49 to 300 of the 300 pass.

## Not tested
A real store of any of the languages; Windows; a live target; a run with a real model; Chromium was not needed.

## Proposed changelog lines
- **`query_injection` could confirm a page that changes by itself**: it rested on two repeats. Every confirmation now follows the value over 8 repeats a
  side in a random order (16 more requests, only where something is about to be confirmed). A POST search needs a ceiling of 15.
- `validators.query_injection.more_languages` (off): JMESPath, DynamoDB's PartiQL, and the objects Elasticsearch and a DynamoDB scan filter take in place of a string.
- `validators.type_confusion` (off): one JSON field of a read, or the password field of an owned login, sent as another type. Confirmed only when that gets what the right type is refused.
- `validators.repeated_parameters` (off, WSTG-INJT-04): a value refused alone and given beside an allowed one. Also reports which of two values the application uses.

## Questions for the owner
None open. Answered: Redis stays out; a check passed without its value is a finding, medium at most.
