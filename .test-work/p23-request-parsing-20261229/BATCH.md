# P23 and P26: how servers read a request, and weak cryptography

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). For authorised tests of targets in scope only. Everything new is off by default. Round 8, one session: P23 first, then P26.
Owner's decision D6 (2026-12-29): **reading or steering other people's requests (request capture, response queue) on practice targets only.** The rule is P27's one function over `engagement.practice_targets`, asked at every send; no setting turns it off.

## P23: requests that two servers cut differently
All bytes go out through `wire_raw.py` (scope, policy, gate, pinned address, budget, evidence). Extend it; no second sender. New: an HTTP/2 send whose headers are written as given, a connection that is kept for several requests, and a request whose body is held back. Each form has its own switch below `validators.http_request_smuggling`.
1. **HTTP/2 to HTTP/1.1** (H2.CL, H2.TE, a line break in a header value) (CWE-444).
2. **CL.0**: the server behind ignores the body length of an address that expects no body. **0.CL** and **double desync** as its continuation: only where an early answer is seen first.
3. **Request capture and response queue** (practice only). Two connections of ours; the second carries our marker. What comes back is searched for **our** marker only and thrown away: never kept, never written down, not even on a practice target.

Proof: the hidden request asks for an address of ours with a random part, and the answer to **our own next request on the same connection** (forms 1 and 2) is the answer to it. Never a proof from time alone: that is a lead. Control: the same bytes with a right length, and the same two requests one after the other (ordinary pipelining).
Before each round the check looks whether the connection is ours alone (a front end that reuses connections between clients: `unsafe_to_repeat`, lead only, stop). The hidden request is a GET that changes nothing. After each round the connection is emptied and closed. Any answer that is not ours: stop at once, say so in the first line of the result, keep nothing of it.

## P26: cryptography and parsers
1. **Padding oracle** (CWE-649/209: say why). A captured value that decodes to whole blocks and that the application reads back. Changed only in the last byte of the block before the last. A difference (status, text, length; time only as a lead) that follows **valid against invalid padding** and not the value itself. It shows that the oracle is there; **it decrypts nothing** and makes no value of its own.
2. **Weak cryptography in values** (CWE-327/330): ECB (two equal blocks from an input we control), a constant IV (same input twice, same start), a value that is a plain hash of a known field, a short or counted token. Read from captures and from values the run was given for its own accounts; no guessing of somebody's.
3. **HTTP/2 pseudo-headers** (CWE-444 family): `:path`, `:authority` or `:scheme` that disagree with `Host` or with each other. Proven when an address of the run that is refused in the ordinary way opens, by `access_shown.py`, and the answer is the protected page and not another one.
4. **Parser disagreement** (CWE-436): the same field twice in JSON, in a query, in a form; a duplicate `Content-Type`; a path that a front and a back read differently (`..;/`, encoded slashes, a trailing dot). Proven only by its effect on an object or page of the run's own accounts, not by a different error text.

## Limits
Off, low rate (`max_requests`, at least 0.2 s between rounds), own entries in `mutating_ceiling_by_check` for every POST. `active_enabled`; forced off by passive-only. One connection at a time. Each number in config.yaml. `random_order.follows`, `READ_REPEATS` for reads, writes as many a side as the 20 allow; turns and chance measured over several hundred seeds: no more than 1 in 1,000.

## Look-alikes that stay unconfirmed (tests and clean twin)
Ordinary pipelining; a server that closes after an error; a front end that sends each request on a connection of its own; a page that repeats its request; a slow server; random bytes instead of a cipher value; a signed cipher value (every change is refused alike); an application that says "invalid" for everything; both parsers taking the same one of two fields; a cache that answers.

## Tests
A front and a back written for the test on 127.0.0.1, one switch for each disagreement; HTTP/2 with the library the project already has. A third party on the test front end whose requests must arrive untouched in every test. New rows or classes, golden fixtures (additions only). Off: the same requests as before, compared.

If a safety system stops you, stop, push what is finished, and report it. Do not rephrase and do not try another way.
