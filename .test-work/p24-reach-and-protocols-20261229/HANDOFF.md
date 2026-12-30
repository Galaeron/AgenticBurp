# P24 and P25: handoff

**P24 is complete, with two repairs. P25: SOAP values and event streams are built; WebSocket messages and gRPC-web are not begun**
(context limit of the second session).

## Exact next step (a fresh session, same branch): WebSocket messages, then gRPC-web, each pushed before the next
**WebSocket messages.**
1. A switch `validators.messages.websocket` (off) and `max_messages` beside `soap`; add both to `message_settings.MessageSettings`, `config.yaml`,
   `config_schema.py` (the passive list) and `orchestrator.py`, then `python -m harness.config_settings_gen`.
2. A reader for `_webSocketMessages` of a HAR entry in `session_import_readers.read_har` (`_har_entry`): type, time, opcode, data.
3. An adapter shows one sent JSON message as an exchange: the handshake's URL, a JSON body of its fields, the messages that came after it as
   the answer. `run_context.TargetTransport._execute` is where one request becomes one answer: `event_streams.request` is hooked in there and
   shows the place. The message has to pass `run_context_send.admit_call` and `admit_hop` as a request with its own text as the body, so that
   scope, policy, listed accounts, the address rule, the gate and the budget see each one. Give it the method POST, so that it counts as a write.
4. The socket itself: `admitted_socket.open_socket`, which counts the connect. `websocket_validator._attempt_handshake` does the handshake only;
   frames (mask, ping, close, continuation, a size limit) are to be written. Python's `websockets` is in the lock and may do them over that socket.
5. Then the same message as another account, and after the logout, by the existing access checks.
Early check against real servers: npm `ws`, `socket.io` (its own framing: `42["event",{...}]`) and `graphql-ws` (`connection_init` first).

**gRPC-web.** Only the text form (base64) can come from a capture; a binary body arrives as `binary_unsupported`. Change a field only where the
wire type is certain (a length-delimited field that is valid UTF-8 and no message). Real servers: `sonora` with `grpcio`, or `@grpc/grpc-js` behind a proxy.

**Left out of SOAP and streams** (each needs a check of its own with class, row, CWE and golden files, and there was no room for it): SOAPAction and
body that disagree (CWE-436), XML injection into a value of our own account, operations from a WSDL, line breaks that make an event of their own.
No clean-twin page for SOAP or streams yet; the look-alikes are in `test_message_fields.py`.

**What the Burp extension would have to deliver** (nothing changed there): the messages of a socket with direction, time, type and the handshake
they belong to; the bytes of a binary body, as base64 with a mark, for gRPC and gRPC-web; the start of an event stream that has not ended.

## P25, what is there (`validators.messages`, all off, forced off by passive-only)
- `soap`: `harness/validators/soap_body.py`, asked by `request_inputs`. A field of a captured SOAP 1.1 or 1.2 body is an input for every existing
  check; the rest of the message goes out byte for byte. Header, attributes, empty elements and a message with a document type are no inputs and
  are named as untested. No adapter was needed. A SOAP POST counts as a write, unless the gate itself calls it a read.
- `event_streams`: `harness/event_streams.py`, hooked into the run's transport. A `text/event-stream` answer is read for `connection_seconds`, at
  most `max_stream_bytes`, and closed; the existing access checks then compare the events of two accounts. Every other answer is read as before.
  Not covered: a proof by delay and a synchronised burst read an answer as before.
- `harness/message_settings.py`: the switches; `bound()` for a test.
- Requests: none of their own. A field is one more input for a check, within the check's own limits.
- Tried against real software: SOAP with `spyne` (Python) and `soap` (npm): the injectable operation was confirmed on both, the one with bound values
  on spyne was not. Streams with `better-sse` (npm).

## Repairs of P24
- The sender reads every spelling also where a text holds tabs or line breaks, which go before each undoing of escapes.
- The addresses of a text are judged before they are read, and what is read is counted; the time test has four more kinds of text.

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

## Checks of P24 (first session; Python 3.13.18, Linux, the packages of the lock; 3.14 could not be had here)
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

The first session's repair of those four modules was merged with the second session's work: the touched modules, mypy, ruff and the
import rules are clean on the merge. The full suite on the merge was started; it has no result here yet.

## Checks of the second session (same machine, the packages of the lock, Playwright 1.63.0 to fit the Chromium here)
| Command | Result |
|---|---|
| `test_ssrf_reach`, `_ways`, `_drive`, `test_clean_twin_reach` | OK, after the repairs |
| the new spelling test without the repair | fails |
| `test_message_fields` and the neighbours (config, run_context, request_inputs, transport_inventory, passive) | OK |
| `test_orchestrator_precondition`, `ruff check`, `mypy` (2.4.1), `tools/import_rules.py`, the settings stub | clean |
| the smoke modules, four at a time, then the coverage gate | still running when this was written |
| `python -m harness.suite full` | still running when this was written |

Not run: Windows, Python 3.14, any live target.

## Changelog lines
- New, off: what a confirmed SSRF reaches (`validators.ssrf`: `cloud_metadata`, `internal_services`, `other_protocols`, `filter_ways`).
- The sender refuses addresses of a cloud's metadata service, but for one harmless field each that `reach_metadata` reads.

- New, off: the values of SOAP messages as inputs (`validators.messages.soap`), and event streams read for a while (`event_streams`).

## Questions for the owner
None open. Answered: the refusal of metadata addresses holds for every check, also with the switches off; the two made-up control addresses stay.
