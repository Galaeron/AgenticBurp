# P24 and P25: handoff

**P24 is complete. P25 is not begun**: the session reached its context limit when P24 was done.

## Exact next step (a fresh session, same branch): P25, one protocol after the other, each pushed before the next
What P25 finds in the code today (read, not built):
- **Captures.** `HttpExchange` holds one request and one answer, both as text. Neither the import (`session_import_readers.py`: HAR,
  Postman, Burp) nor the Burp extension delivers WebSocket messages; the extension knows the handshake only. HAR files of Chrome may hold
  them (`_webSocketMessages`), which no reader takes yet. A binary body arrives as `binary_unsupported`, so of gRPC only gRPC-web
  as text (base64) can come from a capture. A change of the extension needs a question first.
- **Inputs.** `validators/request_inputs.py` names the inputs of JSON, forms and multipart, and lists "the values of the XML body" and
  gRPC bodies as untested. The existing proofs send through `run_context.target_transport().execute(TypedRequest)`.
- **Sockets.** `admitted_socket.open_socket` is the one way to a socket of our own. It asks scope, policy, gate and budget once a
  connect; P25 needs that for each message too, and a write counts as one.

Proposed way: an adapter shows a message to the existing checks as an exchange with a JSON body of its fields, and a transport of its own
turns each request back into the message, sends it through the run's transport or an admitted socket, and gives the decoded answer
back. The checks stay as they are. Suggested order, cheapest first: SOAP (plain HTTP and text; only the XML fields are missing), server-sent
events, WebSocket messages, gRPC-web.

## What is there
Four checks below `validators.ssrf`, all off: `reach_metadata` (`cloud_metadata`), `reach_services` (`internal_services`),
`reach_protocols` (`other_protocols`), `reach_filter` (`filter_ways`). Each has a class, a row, a CWE, a profile, a mechanism and texts.
- `harness/reach_addresses.py`: the fixed list, one spelling of a host, and the rule. `run_context_send.admit_hop` asks it at every send.
- `harness/validators/reach_leg.py` (shared) and `reach_*_validator.py`; `value_probe.py` got hooks (`shaped`, `answer_note`,
  `write_repeats`, `writes_needed`, `write_room`), unchanged for the checks that do not set them.
- `harness/collaborator.py`: a redirect to the target's loopback, and a name of the operator's zone that means 127.0.0.1.
- `ssrf_validator.py` notes an input that called our listener; `engagement_terms.internal_addresses` is new and empty.
- **The order.** `injection_targets.RUNS_AFTER` names `ssrf` as the source of the four. It was not certain before: with a time budget, with
  several workers and where findings are confirmed, a reach check could start first and be skipped. Now the coverage drive
  (`coverage_tracker_drive._sources_first` and the pool) and `orchestrator_helpers.gather_sources_first` hold it back until `ssrf` has ended on
  the endpoint, for every identity. The order of all other checks is as before.
- **The rule on addresses** reads a request once: 1 MB of letters, base64, binary, "http://", escapes or brackets takes 0.1 to 1.2 s here. It knows
  the spellings of the review, and also: octal and decimal with leading zeros, numbers that run over, tabs and line breaks inside, XML and `%u`
  escapes, UTF-16, the first of two JSON members with one name, IPv6 inside a name. The module's text says what it cannot know.
- Tests: `harness/test_ssrf_reach.py` (checks and sender), `test_ssrf_reach_ways.py` (terms, greetings, our name server, PUT, the open port,
  the store), `test_ssrf_reach_drive.py` (drive, off test, order, switches), `test_clean_twin_reach.py`; `testing_fixtures/reach_server.py`,
  `clean_twin_reach.py`.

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
- The clean-twin pages do call our listener in both forms, or the reach checks would never run: `ssrf` confirms them, rightly, and nothing
  else may. All claims of the model run on one of the four pages (some 5,000 requests), the claims of the ssrf agent on all four.
- `reach_filter` knows the target by its own front page on its own port. A target behind a mapped port or TLS stays undecided.

## Checks (Python 3.13.18, Linux, the packages of the lock; 3.14 could not be had here)
| Command | Result |
|---|---|
| the touched test modules, each in processes of its own | OK |
| `python -m harness.suite smoke` | exit 0 |
| `python -m unittest harness.test_orchestrator_precondition` | OK |
| `ruff check`, `python tools/import_rules.py`, `python -m harness.config_settings_gen --check` | clean, 0 violations, current |
| `python -m mypy` (2.4.1) | no issues in 710 files, on a copy: on 3.13 it takes the comment "# type: ..." in `read_bodies.py` for a type, so one word was changed there |
| four rules taken out, one at a time (order, folding, metadata rule, the metadata check's bound) | a test fails each time |
| `python -m harness.suite full` on e488b80 | exit 1: 786 modules, 12,013 tests, 10 skipped, 4 modules failed (`test_catalog_validator_rows`, `test_function_complexity_ratchet`, `test_function_size_ratchet`, `test_rules_of_engagement_doc`) |
| those four after the repair, and every module the repair touches, each alone | OK; no limit or baseline was raised |
| the full suite again, after the repair | **running when this was written: no result yet** |

Not run: Windows, Python 3.14, any live target.

## Changelog lines
- New, off: what a confirmed SSRF reaches (`validators.ssrf`: `cloud_metadata`, `internal_services`, `other_protocols`, `filter_ways`).
- The sender refuses addresses of a cloud's metadata service, but for one harmless field each that `reach_metadata` reads.

## Questions for the owner
None open. Answered: the refusal of metadata addresses holds for every check, also with the switches off; the two made-up control addresses stay.
