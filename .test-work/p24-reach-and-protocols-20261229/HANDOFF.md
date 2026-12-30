# P24 and P25: handoff

**P24 is built and tested alone, but not complete. P25 is not begun.** The session stopped at its context limit.

## Exact next step (a fresh session, same branch)
1. The off test and the coverage drive: a module like `harness/test_upload_depth_drive.py` for the four rows `AV-SSRF-*`. It has to show
   that (a) with the switches off the requests are those of a run without the checks, and (b) with a switch on, `ssrf` runs before the
   reach check of the same input, so that the check is not skipped. The order in a real run is **not proven yet**.
2. Look-alikes in the clean twin: a new group (`harness/testing_fixtures/clean_twin_reach.py`, `harness/test_clean_twin_reach.py`),
   with `reach_server.World` behind the pages; add the legs to the lists of `clean_twin_run.py` and the classes to `fake_model.OVER_CLAIMS`.
3. Tests that are missing: `engagement_terms.internal_addresses` from the config to a confirmation; `Collaborator.loopback_name` (its
   DNS answer) and the way of `reach_filter` that uses it; the greetings of SSH, SMTP and FTP (`reach_services`); a PUT that is put
   back; the lead "the port seems open"; evidence in the store without the body and without the AWS token.
4. Documents: the four rows in `docs/SEVERITY.md`, `docs/USER_MANUAL.md` (switches, ceilings, `internal_addresses`), a line in
   `docs/ARCHITECTURE.md`.
5. The full suite once. Then P24 is done and P25 can begin.

## What is there
Four checks below `validators.ssrf`, all off: `reach_metadata` (`cloud_metadata`), `reach_services` (`internal_services`),
`reach_protocols` (`other_protocols`), `reach_filter` (`filter_ways`). Each has a class, a row, a CWE, a profile, a mechanism and texts.
- `harness/reach_addresses.py`: the fixed list, one spelling of a host, and the rule. `run_context_send.admit_hop` asks it at every send.
- `harness/validators/reach_leg.py` (shared) and `reach_*_validator.py`; `value_probe.py` got hooks (`shaped`, `answer_note`,
  `write_repeats`, `writes_needed`, `write_room`), unchanged for the checks that do not set them.
- `harness/collaborator.py`: a redirect to the target's loopback, and a name of the operator's zone that means 127.0.0.1.
- `ssrf_validator.py` notes an input that called our listener; `engagement_terms.internal_addresses` is new and empty.
- Tests: `harness/test_ssrf_reach.py`, `harness/testing_fixtures/reach_server.py`.

## Requests and writes for one input
| Case | Requests |
|---|---|
| a captured read | at most 40, and 17 more before a confirmation |
| a captured write | 15 at least, 20 at most: up to 9, then 5 a side and the captured request once |
| `reach_filter` | one GET of the target's front page besides |
| not called by `ssrf` in this run, a ceiling below 15, or writes off | none |

## Deviations from the brief
- The sender refuses a metadata address outside the list for **every** check, also with the switches off, and so does a captured request
  that holds one. The other rules (file:, ports, protocols) hold for the four checks only; `path_traversal` keeps its files.
- Two made-up addresses are allowed as controls: `file:///no-such-file-<random>` and `/no-such-page-<random>` of a metadata service.
- A write takes 5 a side in an order that does not simply alternate. With 3 a side, `reach_metadata` confirmed 5 of 300 runs on
  servers that answer by chance or by turns.
- `gopher:`, `dict:` and `ftp:` call a port of our own only; just `gopher:` asks for the greetings of SSH, SMTP and FTP. They need a
  listener on this machine.
- The metadata and internal services of the tests are entries of an address map in the test server, not servers with ports of their own.
- `reach_filter` knows the target by its own front page on its own port. A target behind a mapped port or TLS stays undecided.

## Checks (Python 3.14.6, Linux)
| Command | Result |
|---|---|
| `python -m unittest harness.test_ssrf_reach` | 10 tests, OK |
| by chance and by turns, 4,000 runs each of `reach_metadata`, `reach_services`, `reach_filter` (reads and writes) | 0 confirmed |
| `python -m harness.suite smoke` | exit 0, 302 tests |
| `python -m unittest harness.test_orchestrator_precondition`, and the modules of the pinned lists, each alone | OK |
| `ruff check harness testing`, `python tools/import_rules.py`, `python -m harness.config_settings_gen --check` | clean, 0 violations, current |
| `python -m mypy` (2.5.0, not the CI version) | 6 errors, the same 6 on 27fdcc8c |

Golden files: the capability file has 868 new rows, the routing file 60 new routes, and no old one of either changed; in the confirmed
file only the counts of open cells changed. Not run: the full suite, the clean twin, Windows, any live target.

## Changelog lines
- New, off: what a confirmed SSRF reaches (`validators.ssrf`: `cloud_metadata`, `internal_services`, `other_protocols`, `filter_ways`).
- The sender refuses addresses of a cloud's metadata service, but for one harmless field each that `reach_metadata` reads.

## Questions for the owner
1. May the refusal of metadata addresses hold for all checks also when the new ones are off? Recommendation: yes; no check needs one.
2. Are the two made-up control addresses in order? Recommendation: yes; without them a page that refuses such addresses with a fixed text
   could be taken for the file or the field.
