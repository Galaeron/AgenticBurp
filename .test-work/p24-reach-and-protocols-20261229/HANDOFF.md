# P24 and P25: handoff

**P24 is complete, with two repairs. P25: SOAP values, event streams and WebSocket messages are built, the last also run through a whole
engagement. Every send has an end in time and size. gRPC-web, the three checks and the clean-twin pages are not begun** (context limit of the
fourth session).

## Exact next step (a fresh session, same branch), each pushed before the next
1. **gRPC-web.** Only the text form (base64, `application/grpc-web-text`) can come from a capture; a binary body arrives as `binary_unsupported`.
   A module beside `soap_body.py`, asked by `request_inputs` in the same places (`_soap`). Change a field only where the wire type is certain (a
   length-delimited field that is valid UTF-8 and no message); write the lengths of all enclosing messages and of the frame again. The answer has to be
   decoded for the proofs too. Real servers: `sonora` with `grpcio`, or `@grpc/grpc-js` behind a proxy.
2. **Three checks** of their own, each with class, row, CWE and golden files by the contract: SOAPAction and body that disagree (CWE-436; proof: the
   action's operation answers where the body's is refused, or the reverse; control: both agree; an operation that only reads), XML injection into a
   value of our own account (proof: a second element of ours is read back as a value of its own; control: the same text escaped), an event of our own
   in a stream by a line break (proof: our random event arrives as an event of its own; control: the same text without the break).
   `soap_body.mutate` escapes always, so the second needs a raw way in. Operations from a WSDL for the coverage list only if small.
3. **Look-alike pages** in the clean twin for messages: SOAP, streams, and a socket that repeats what it gets, one with bound values, one everybody
   may read. For now they are in `test_message_fields.py` and `test_socket_messages.py`.
   `test_socket_engagement.py` has the harness for whole runs (`engagement`) and for answers by chance (`Unsteady`): a check of messages
   that is new belongs in both.

**What the Burp extension would have to deliver** (nothing changed there): the messages of a socket with direction, time, type and the handshake
they belong to; the bytes of a binary body, as base64 with a mark, for gRPC and gRPC-web; the start of an event stream that has not ended.

## P25, what is there (`validators.messages`, all off, forced off by passive-only)
- `soap`: `harness/validators/soap_body.py`, asked by `request_inputs`. A field of a captured SOAP 1.1 or 1.2 body is an input for every existing
  check; the rest of the message goes out byte for byte. Header, attributes, empty elements and a message with a document type are no inputs and
  are named as untested. No adapter was needed. A SOAP POST counts as a write, unless the gate itself calls it a read.
- `event_streams`: `harness/event_streams.py`, hooked into the run's transport. A `text/event-stream` answer is read for `connection_seconds`, at
  most `max_stream_bytes`, and closed; the existing access checks then compare the events of two accounts. Every other answer is read as before.
  Not covered: a proof by delay and a synchronised burst read an answer as before.
- `websocket`: `harness/socket_messages.py` (a message as a request and back), `harness/socket_client.py` (the connection), the HAR reader in
  `session_import_readers.py`. A sent message gets an address of its own, `/live/~socket-message~/getOrder-3f9a2c11`; one that certainly only reads is
  a GET with its fields in the query, every other a POST and a write. The gate refuses such an address to every sender but the run's transport.
  - Certain to read: GraphQL queries and subscriptions, the opening messages of graphql-ws and socket.io, names in `read_messages` (empty).
  - The handshake, each opening message and the message pass `admit_hop` one by one, all before anything connects. `max_messages` (2000) a run,
    `connection_seconds`, `max_stream_bytes`. Pings are answered and not counted.
  - A token in the recording is withheld; the sending account's own takes its place, or nothing is sent.
  - One try costs the handshake, the opening messages and the message from `max_requests`, and up to a second (0.5 s of quiet, twice).
  - An answer: 200 with the messages, 204 for none, the status of a refused handshake, 401 or 403 for close codes that say so.
  - Tried against real servers: `ws`, `socket.io` (event, acknowledgement, namespace) and `graphql-ws`: the five injectable messages were confirmed, the
    one with bound values and the harmless mutation were not.
  - **Not covered**: messages in Burp's XML or Postman files; binary messages; opening messages past three; a login that travelled by long polling;
    proofs by delay and bursts over a socket; the check of other accounts compares reads with an id in a field, not writes. The logout check chooses
    its own page and never a message: only the transport was tested with a session that has ended (401). The handshake itself is still not
    imported. With more than one input a write reaches the 20 writes of one finding
    and says so.
- `harness/message_settings.py`: the switches; `bound()` for a test.
- Requests of SOAP and streams: none of their own. A field is one more input for a check, within the check's own limits.
- Tried against real software: SOAP with `spyne` (Python) and `soap` (npm): the injectable operation was confirmed on both, the one with bound values
  on spyne was not. Streams with `better-sse` (npm).

## Fourth session: an end for every send, and messages in a whole run
**`transport.max_seconds_per_answer` (60.0) and `transport.max_answer_bytes` (33554432)**, `harness/answer_limits.py`. The time holds for the
whole send, from its start to the last byte; the size for the body after its Content-Encoding is undone, counted while it is read, by a
decoder of our own that unpacks in small pieces (gzip, deflate, br, zstd, several in a row). Zero or less gives the default.
| Way of sending | How it is held |
|---|---|
| the run's clients (default, sessions, proof by delay, the browser's requests) | below httpx, in `_CancelSafeTransport` (`answer_limits.forward`); a proof by delay gets its own wait on top |
| `GatedAsyncClient` without a run | the same, by `limit_client` |
| the synchronised burst, both ways | each copy its own size; the time is the smaller of the run's timeout and the limit |
| `wire_raw`, HTTP/1.1 and HTTP/2 | writing and reading under one deadline; the old cut at 1 MB is gone |
| event streams | as before a while; the outcome now says that the stream had not ended |
| `socket_client` | the whole exchange, writing to a server that does not read included; a message past `max_stream_bytes` is an error |

What a cut answer means: outcome `error`, "the answer was cut ...", no status, no body, artifact `error:AnswerTooSlow` or `error:AnswerTooLarge`.
`CaseRun` keeps the cut answers of a dispatch, and `bind_case` turns a `not_confirmed` of that dispatch into `inconclusive`
(`answer_limits.judged`), for every check. A stream or socket read for a while has `ExecutionOutcome.cut`; there a control that held stands.

Left out, and why: `websocket_validator` and `crypto_validator` (one read of at most 4 KB, or a TLS handshake, under the socket's own total
timeout); `egress_proxy` (passes a tool's bytes on, keeps none, ends with the tool's own timeout); `mail_sink` (the operator's own catcher, has
a size limit); `collaborator` and the greeters of the reach checks (they are called, and have deadlines); model and advisory clients (no target).

**Messages in a whole run** (`test_socket_engagement.py`): from the capture through discovery and the coverage drive to the finding. The
injectable message is confirmed; bound values, the echo, and an order refused to the other account are not; off, no socket is opened.
Answers by chance, by turns, with noise, always an error, an echo now and then: 500 cases over five checks, none confirmed.
That led to four changes of behaviour:
- `inband_injection` on a write: the parser's error is repeated in a secret random order, and both proofs take five of each side. On a server
  with two answers by chance it confirmed 0 of 350 writes afterwards (with three of each side 1 of 350, with four 2 of 500; by calculation five gives about 3 in 10,000).
- One verdict of it on a write needs 18 writes, not 12: **an operator with `mutating_ceiling_by_check: {inband_injection: 12}` must raise it**,
  or the check skips and says so. It asks every input for the parser's error before it compares conditions.
- The name of a socket message (`type`, `action`, ...) is tried after its other fields.
- The discovery's GET of a message that is not certain to read is refused.

## Checks of the fourth session (Python 3.13.18, Linux, the packages of the lock, Playwright 1.63.0)
| Command | Result |
|---|---|
| `test_answer_limits` (dripping, endless, packed, never reading, slow but whole; every way of sending), also six at once | OK |
| about 155 neighbouring modules, each alone; four failed and were repaired (inventory, census, declared test imports, the new test server) | OK |
| `ruff check`, `mypy`, `tools/import_rules.py`, the settings stub, the size and complexity ratchets | clean |
| `python -m harness.suite full --strict-skips` on the commit of part 2 | no result: the session ended before it did; the fifth session's run covers it |

Not run: real servers that never end (only servers written for the test), Windows, Python 3.14, the smoke tier alone.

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
| the smoke modules, four at a time, then the coverage gate | no result: the session ended before it did |
| `python -m harness.suite full` | no result: the session ended before it did |

## Checks of the third session (WebSocket messages; Python 3.13.18, Linux)
| Command | Result |
|---|---|
| `test_socket_messages` and 15 neighbours (import, transport, gate, config, inventory, the four of P24), each alone | OK |
| `test_orchestrator_precondition`, `ruff check`, `mypy` (2.4.1), `tools/import_rules.py`, the settings stub | clean |
| `python -m harness.suite full` on f9b380f | exit 1, five modules: `test_engagement_stage_contracts`, `test_target_policy_every_channel`, `test_dev_extra_and_testing_doc`, `test_unsafe_agent_network_census`, and the time of `test_ssrf_reach`. All repaired since (953b9d8 and the fifth session); each passes alone |

`tools/import_rules_layers.txt`: `socket_client` joined the named cycle of the transport, as `transport_burst` had; no number was raised.

Not run: Windows, Python 3.14, any live target.

## Changelog lines
- New, off: what a confirmed SSRF reaches (`validators.ssrf`: `cloud_metadata`, `internal_services`, `other_protocols`, `filter_ways`).
- The sender refuses addresses of a cloud's metadata service, but for one harmless field each that `reach_metadata` reads.

- New, off: the values of SOAP messages as inputs (`validators.messages.soap`), and event streams read for a while (`event_streams`).
- New, off: captured WebSocket messages sent again on our own connections (`validators.messages.websocket`, `read_messages`, `max_messages`).

- New: every send has an end in time and size (`transport.max_seconds_per_answer`, `transport.max_answer_bytes`); a check that got a cut answer
  reports `inconclusive`.
- Changed: `inband_injection` needs 18 writes for a verdict on a write (was 12) and repeats its proofs five times a side.

## Questions for the owner
1. Is 18 writes for one verdict of `inband_injection` acceptable? Recommended: yes; with 12 the check confirms on chance more often than 1 in 1,000.
2. `second_order_plant` writes a body of its own field names to a socket message's address, which no socket server can read. Recommended: leave
   such addresses out of it, in the session that builds gRPC-web.
Answered before: the refusal of metadata addresses holds for every check, also with the switches off; the two made-up control addresses stay.
