# P23 and P26 handoff: how servers read a request, and weak cryptography

Branch `claude/r8a-request-parsing`, from `27fdcc8c`. P23 and all four parts of P26 are built, and `access_bypass` is repaired.

## Exact next step
P23 and P26 are ready for the verifier. The full suite ran once and its three failures are repaired; it has not run again on the last commit.

## P26.4: parser disagreement (`validators.parser_disagreement`, off; AV-PARSER-01; class `parser_disagreement`, CWE-436)
- **Body** of a POST search: a field twice in a JSON object (both orders, and once with the second name written with an escape), and two
  `Content-Type` headers (both orders) over one body that holds one value as JSON and the other as a form. **Path** of a GET: from the
  caller's own object to the other one with `..;/`, `..%2f`, `%2f..%2f` and `../`, and the other one with a trailing dot.
- The other object belongs to another identity of the run (`authz.owners`, the ownership ledger, or a capture of that identity). Without
  one nothing is sent.
- Proof, two readers: the other value alone is refused, the form gives its data, the same form with the other value in both places is
  refused. Then 8 of 8 against 8 (GET) or at least 5 of 5 against 5 (POST) in a secret random order; the controls are that form and the value alone.
  Where the form is given with the other value in both places too, it switches the check off: a lead.
- Requests: 0 when no such object is known; GET 7 with nothing there (two wanted values: 13), 20 to 24 confirmed; POST at most 9 with nothing there,
  17 to 20 confirmed. All count as writes for a POST; it needs a ceiling of 20 and starts with no less.
- Chance: 10 servers without the flaw (by chance, by turns of two to five, with failures, with noise), 400 tries each, path and body: 0 confirmations.
  The orders are fixed by seed. The flaw itself: 40 of 40 each.
- Real parsers on 127.0.0.1, each with a gateway in Express (Node) that checks: simdjson behind it (takes the first of two fields, Node the last):
  confirmed; cheroot behind it (takes the last of two `Content-Type`, Node the first): confirmed; PHP's own server (decodes and resolves
  `..%2f`): confirmed. Express behind Express: nothing, for all three.
- Broken on purpose, in a copy: the control ignored, the closing proof ignored, objects of accounts outside the run allowed, the value alone not
  asked, the gate left out: a test failed each time.

Deviations and limits:
1. Which of two values a parser takes is not learned with a harmless pair: that would use up the writes of the proof.
2. Top-level fields only; at most 3 inputs of a request; path parts that hold a digit (`/orders/41`, not `/users/ann`).
3. The forms with two `Content-Type` headers and `../` go out byte for byte (`wire_raw`), HTTP/1.1 only. Without a network of its own
   (recorded traffic) they are left out, and the result says so.
4. The clean twin has a flawed page and two look-alikes for the JSON form; paths and headers are in `test_parser_disagreement`.
5. `cross_identity` and others judge the same objects in the ordinary way; nothing is asked twice for that reason alone.

## `access_bypass`: the look, and the repair
- With two identities of **different roles** the refused one got its turn. With two accounts of **one role** and the allowed one first,
  the check did not run at all: the role then holds a list of answers, and the rule for "a refused read" did not read lists.
- Now it does (for `pseudo_headers` too), and `access_bypass` itself looks for a refused identity where its caller may read the page: at most 3
  more requests, only then. A refused caller costs the same 20 requests as before (counted before and after on the same page).
- `test_cipher_drive.AccessBypassDriveTests`: both orders, both cases, with a look-alike each. `verb_tamper` has a rule of its own with
  the same gap (`_has_denied_role`): left alone, as it was not asked; see the question below.

## Checks of the fifth session (Python 3.13.18, `requirements.lock`, `requirements-lint.txt`, playwright 1.63.0)
- `wire_raw`: a pseudo-header names an address in one form only; others are refused before a connection opens (tested with 41 forms).
- Touched modules and neighbours each in its own process, ruff, mypy, import rules: clean. Golden files compared as data: capability +217 rows,
  routing +15, nothing gone, nothing changed; confirmed: counts only. Requirements 147.
- `test_proof_class_binding` failed on a name of `weak_cipher` that no list held (from part 2): added to `categories.py`.
- Full suite: `python -m harness.suite full --strict-skips`, once, on the commit "access_bypass judges a refused page whichever identity
  comes first": **exit 1**: 792 modules, 12,072 tests, 10 skipped (all allowed), 3 modules failed; `testing/` 445 and `evaluation_integrity/` 60 passed.
  Repaired, each module green afterwards, with 21 neighbouring modules, ruff, mypy, import rules:
  - `test_coverage_shared_class_attribution`: "weak cipher" was a name of the TLS row and of the row from part 2. It belongs to the class
    `weak_cipher` now; the TLS row keeps "weak ciphers", "weak tls" and the others. A TLS finding labelled just "weak cipher" counts for part 2's row.
  - `test_desync_chance`: the made-up connection had no `renew`, which the capture check calls since the third session. Added; 0 to 3 of 300 as before.
  - `test_stage_reservations`: its catalogue drive has more than 100 cells now, and the test's own budget was 100; it is 200. No assertion changed.

## Question for the owner
Should `verb_tamper` also run where two accounts of one role got different answers? Recommendation: yes, in a batch of its own: it is on by
default, so runs would send more requests than today.

## P26.3: HTTP/2 pseudo-headers (`validators.pseudo_headers`, off; AV-H2-PSEUDO-01; class `pseudo_header_bypass`, CWE-444)
- A GET that one identity of the run is refused (401, 403) over ordinary HTTP/2 is asked for again as that identity: `:path` twice (both
  orders), a whole address in `:path`, an address in `:scheme`, a path in `:authority`, and another host name of the run's captures in
  `:authority` or in `Host` (at most two names).
- `wire_raw.Pseudo` and `KeptConnection.send(pseudo=)`: before a connection opens, every address the headers name (each path that is an address, and
  each scheme, authority or Host and path put together) passes scope, practice targets, the session's origins, request policy and gate. GET
  without a body only; no spaces or control characters; the evidence shows the headers as sent.
- Proof: `access_shown` against what another identity reads in the ordinary way, with the refusal, the start page and a missing address as
  refusals; then 8 of 8 against 8 controls in a secret random order (the ordinary request; the same form for a missing address, or the other
  name in every header). Without a reference: a lead. After one failed closing proof no other form is tried.
- Requests: 9 when nothing is there (two identities), 22 or a few more when confirmed, 60 at most. No writes.
- Chance: 8 servers (by chance, by turns, with lost answers), 300 tries each: 0 confirmations. The orders are fixed by seed.
- Real servers on 127.0.0.1 with a refused page and an application behind that serves it to everybody: nginx 1.24, HAProxy and Apache
  (h2c, mod_proxy): nothing found, rightly. HAProxy and Apache give most forms no answer; nginx answered all five.
- Broken on purpose, in a copy: the named addresses not checked, the controls ignored in the closing proof, the reference not asked for: a test
  failed each time. The single look at the control before the closing proof can go without a test failing: the closing proof asks the same.

Deviations from the brief:
1. `:scheme` is only tried with an address in it, not as `http` on an HTTPS connection.
2. A host name is tried only when a capture of the run has it, it is in scope and the session may be sent there.
3. A page that is refused to everybody has no reference and stays a lead.
4. The drive runs the check once for an address, so the check itself looks for a refused identity among the run's (at most 3 more).
5. The clean twin has a look-alike only: one server cannot disagree with itself. The flawed pair is in `test_pseudo_headers`.
6. No positive case on a real product: none of the three had the flaw. No TLS with ALPN: the tests speak HTTP/2 in cleartext.

Checks of the fourth session (Python 3.13.18): each touched module and its neighbours in its own process, test_orchestrator_precondition,
testing/test_class_table, ruff, mypy, import rules: clean. `python -m harness.suite smoke`: exit 0, 302 tests. Golden files compared as data: capability +217 rows, routing +21,
nothing gone, nothing changed. **Not run: the full suite**, which is due after part 4.

## P26.2: weak cryptography in values (`validators.weak_cipher`, off; AV-CRYPTO-01; class `weak_cipher`, CWE-327)
- Query parameters of a GET. **ECB**: one character 96 times gives three equal blocks in a row in a value of the answer (body or
  header), a random text never. **Constant IV**: one character changed in the middle of a text keeps the value's start and changes a whole
  block after it; other texts have another start. **Plain hash**: the captured value is md5, sha1 or sha2 of another field of the same
  request, and a random hash in its place is refused. Each 8 of 8 against 8 in a secret random order.
- Requests an input: 1 when no encrypted value comes back, 4 when nothing is found, 18 to 21 when confirmed. No writes.
- Values made by the standard libraries of Python (`cryptography`), Node, PHP, Ruby, Java and Go, 25 tries each: ECB and a constant IV 25
  of 25 each; a random IV, GCM and an HMAC 0 of 25 each.
- Chance: 15 pages that give a weak value now and then, 400 tries each: 0 confirmations. Every random part is fixed by seed.

Deviations from the brief:
1. **Short and counted tokens are not in it**: `reset_token` judges them already (counted, by time, too short, made from a known
   value), and `computable_ids` judges ids. So CWE-330 is not used here.
2. The hash is looked for among the other fields of the same request only (query and path), without a salt or two fields joined.
3. A stream cipher with a constant nonce (CTR) is not found: one changed character changes one byte, as in an encoding.
4. WSTG-CRYP-04 is an old name of the JWT row here, so the row has an internal id.
5. A text that is cut to less than about 60 characters is not judged.

## Repairs of this session, each with a test
- a. Blocks of 8: where the 16 changes for blocks of 16 are all answered alike, 8 more for blocks of 8 (26 requests in place of 18, for
  that case only). Found at each of 16 lengths on real 3DES; without the flaw nothing.
- b. Two or three changes that stand out are asked again with new random bytes. The random bytes of the tests are fixed.
- c. A hidden request counts as a request everywhere; the number of requests in the table for P23 below grows by one for each hidden request.
- d. `test_cipher_drive.py`: on, a finding; off, the same requests.
- e. "The connection has ended" on Apache: a child process of Apache that has served its number of connections, or is one too many,
  answers `Connection: close` on a kept connection. The capture check sent its second read on it. Reproduced with
  `MaxConnectionsPerChild 12`: 4 of 28 runs. Now the connection is opened anew, and an ordinary read whose connection ends just then is
  sent once more: 0 of 28. On that same setting 3 of 28 runs still end with "not answered the same way each time": HTTP/2 connections
  ended twice in a row. The CL.0 and HTTP/2 checks still stop when the connection ends within a round.

## P26.1: padding oracle (`validators.padding_oracle`, off; WSTG-CRYP-02; class `padding_oracle`)
- **CWE-649, not 209**: the message only shows the flaw. Without the message it is still there; with a checked signature it is gone.
- A query parameter of a GET whose value is hexadecimal or base64 of two or more whole blocks and no text. The last byte of the block before the last
  is changed in the 16 (8) ways of which one gives a plaintext ending in 01. One change alone must be answered in another way, then 8 of 8 against 8
  other changes, in a secret random order. Nothing is decrypted.
- Requests: 18 for an input with nothing there, 35 when confirmed. No writes.
- New: `validators/padding_oracle_validator.py`, `coverage_model_catalog_crypto.py`, `testing_fixtures/clean_twin_ciphers.py`, `test_padding_oracle.py`,
  `test_clean_twin_ciphers.py`. Golden: capability +217 rows, routing +15, no old row changed its meaning; coverage summary counts. Requirements 143 to 144.
- Chance: 12 servers without the flaw (by chance, by turns, with 429s), 400 tries each: 0 confirmations. The orders are fixed by seed.
- Confirms on real AES-CBC (`cryptography`) for each of the 16 lengths of padding.

Deviations from the brief:
1. The other bytes of the changed block are random in each request; the brief names the last byte only. Without that, an application where one other value
   exists (a stream cipher over a number) looks the same. It is also what finds a padding of one byte.
2. GET query parameters only. A form would need up to 36 writes, over the ceiling of 20. Cookies, headers and path parts are not asked.
3. Time is not looked at, not as a lead either.
4. Values of 32 bytes or more that divide by 16 are read as blocks of 16 first, then of 8 (repair a).
5. A page with changing short words is not judged; numbers and random words of 16 characters or more are ignored.

## Repairs of P23 in the second session (each with a test in `test_desync_checks`)
- HTTP/2 header names go out in lower case, all of them. The made-up front resets a stream that has a capital, as real ones do.
- `request_capture` without HTTP/2 leaves out only H2.CL and says so. A server that hangs up on the preface counts as one without HTTP/2.
- `ChanceTests.test_chance_and_turns` has orders fixed by seed; the allowed number is still 0.
- A hidden request counts as one in the run's budget, where it is really in the body that goes out. `max_requests` of the checks counts as before.
- Decided: CL.0 may confirm as built; deviation 2 below is accepted while the switches stay off.

Real front servers on 127.0.0.1 with the run's marker on (nginx 1.24, HAProxy with http-reuse never and always, Apache with mod_proxy and h2c), three
servers behind each: servers that agree, nothing. CL.0 confirmed through HAProxy without reuse; `unsafe_to_repeat` on the three that share. HTTP/2 is
judged on HAProxy and Apache (nothing found, rightly) and skipped on nginx, which had it off. `request_capture` confirmed on nginx and HAProxy with reuse. On
Apache it found nothing, and once ended with "Not tested: the connection has ended"; why was not looked into.

## Checks of the second session
Python 3.13.18, `requirements.lock`, `requirements-lint.txt`, playwright 1.63.0.
- Each touched module in its own process, `testing/` (445 passed), test_orchestrator_precondition, ruff, mypy, import rules: clean.
- `python -m harness.suite smoke`: exit 0. `python -m harness.suite full`, once, on `f640028`: exit 0:
  788 modules, 12,019 tests, 10 skipped, 0 modules failed; `testing/` 445 and `evaluation_integrity/` 60 passed. The browser tests ran here.

## Checks of the third session
Python 3.13.18, `requirements.lock`, `requirements-lint.txt`, playwright 1.63.0.
- Each touched module in its own process, test_orchestrator_precondition, ruff, mypy, import rules: clean.
- Golden files compared as data: capability +217 rows, routing +27, nothing gone and nothing changed.
- `python -m harness.suite smoke` and `full`: `python -m harness.suite full --strict-skips`, once, on the commit "access_bypass judges a refused page whichever identity
  comes first": **exit 1**: 792 modules, 12,072 tests, 10 skipped (all allowed), 3 modules failed; `testing/` 445 and `evaluation_integrity/` 60 passed.
  Repaired, each module green afterwards, with 21 neighbouring modules, ruff, mypy, import rules:
  - `test_coverage_shared_class_attribution`: "weak cipher" was a name of the TLS row and of the row from part 2. It belongs to the class
    `weak_cipher` now; the TLS row keeps "weak ciphers", "weak tls" and the others. A TLS finding labelled just "weak cipher" counts for part 2's row.
  - `test_desync_chance`: the made-up connection had no `renew`, which the capture check calls since the third session. Added; 0 to 3 of 300 as before.
  - `test_stage_reservations`: its catalogue drive has more than 100 cells now, and the test's own budget was 100; it is 200. No assertion changed.
- Not tested: a live target, Windows, Python 3.14, the clean twin with real front servers.

# P23
## What there is
| Switch (`validators.http_request_smuggling`) | Check, class | Proof |
|---|---|---|
| `http2_downgrade` | `desync_http2`, h2_downgrade_smuggling | H2.CL, H2.TE, line break: our next request on the same connection is answered for the hidden random address, 9 of 9, and in none of 8 rounds with the right length |
| `ignored_length` | `desync_length`, ignored_length_smuggling | CL.0: the same, 9 of 9 and 0 of 8 (half filler of the same length, half the hidden GET sent openly) |
| `early_answer` | `desync_length` | 0.CL, only after an early answer was seen with the body held back: 6 of 6 and 0 of 5; the first round tries the double form as well |
| `request_capture` (practice) | `request_capture` | our marker from a second connection: capture by a page that shows a request header, and the response queue; 4 of 4 and 0 of 3 each |

All CWE-444, all off, all in the passive-only force-off list, each with its own entry in `mutating_ceiling_by_check`.

## Files
- New: `validators/desync_leg.py`, `desync_http2_validator.py`, `desync_length_validator.py`, `request_capture_validator.py`,
  `coverage_model_catalog_desync.py`, `testing_fixtures/two_servers.py`, `testing_fixtures/clean_twin_framing.py`,
  `test_desync_checks.py`, `test_desync_drive.py`, `test_desync_chance.py`, `test_clean_twin_framing.py`.
- Extended: `wire_raw.py` (`KeptConnection`: several requests on one connection, HTTP/2 headers as given, a held body; each hidden
  request passes scope, policy and gate by itself; `screen` sees an answer before anything is recorded), `practice_targets.py`,
  factory, categories, CWE, CVSS, catalog, tracker tables, guardrails, issues, writeups, config (yaml, schema, stub), docs.
- Golden: capability +3 decisions and +651 rows, routing +75 registry routes. Compared as data: no old entry changed its meaning. Coverage summary: counts only.
  Pinned: 140 to 143 requirements; three legs with a page and no vulnerable form in the clean twin.

## Requests and writes for one address (measured on the test pair)
| Case | Requests | Writes |
|---|---|---|
| H2.CL / H2.TE / line break confirmed | 89 / 94 / 99 | 17 / 18 / 19 |
| HTTP/2, nothing there | 17 | 3 |
| CL.0 confirmed | 100 | 18 |
| 0.CL confirmed | 62 | 20 (with the one try of CL.0) |
| length, nothing there | 10 | 2 |
| shared connection seen | 6 (by the count) or 8 | 0 or 1 |
| request capture confirmed | 61 to 88, a few more when the repair is seen late | at most 20 |
| request capture, nothing there | 14 | 3 |

## Deviations
1. **"One connection at a time"**: a round holds two connections of ours open, because the look for a shared connection needs the
   second one. Rounds never overlap, and no two requests are on their way at once.
2. **"Before each round the check looks whether the connection is ours alone."** Before anything is hidden this can be seen only where
   the server behind counts (`Keep-Alive: max=`). Otherwise the first hidden request shows it: our second connection asks right
   after it, so it is the likeliest to be hit. On a busy front server that shares its connections, somebody else can still get
   one 404 in that moment. The config comment and WRITE_CHECKS.md say so.
3. **0.CL needs one more proof than the brief names.** Two servers that both read the odd length answer our next request in just the
   same way. So the hidden GET says `Connection: close`: a front server that saw it ends the connection, and only one that did not
   see it still answers on it. Checked in every round but the first; without a front server that obeys it, a lead.
4. **CL.0 on a single server** gives the same answers as with two. It confirms, but says so, is capped at medium, and does not
   speak of two servers (question 1).
5. The control for CL.0 cannot be "the right length", as its length is right already: see the table above.
6. 0.CL: a front server that adds headers of its own moves the cut and is not found.
7. The capture check uses CL.TE, CL.0 and H2.CL. It hides a GET only, so it captures a request line, never a body or a cookie.
8. Its repair after a queue round goes out even after a foreign answer stopped it, else the connection would stay one answer behind.
9. The clean twin has look-alikes only; its one HTTP server cannot disagree with itself. The flawed pair is `two_servers.py`.

## Checks of the first P23 session
Python 3.13.18, dependencies of `harness/requirements.lock` in a venv.
- `python -m harness.suite full`, once, on the code before the last fixes: **exit 1**. 786 modules, 12,007 tests, 302 skipped, 10 modules failed;
  the `testing/` tests failed as well (one test).
  - Mine, fixed afterwards in the commit that holds this text: test_coverage_split, test_dev_extra_and_testing_doc, test_safety_gate,
    test_write_accounting, test_confirmed_golden, testing/test_class_table. All were lists that had to name the new checks, a send helper
    that hid its arguments, and a count in a golden file (+24 cells, 3 rows on 8 endpoints).
  - Not from this batch: test_browser_experiments (20 tests), test_upload_depth_drive, test_clean_twin_storage_scripts and
    test_clean_twin_uploads (1 each) fail on exactly the same tests at `27fdcc8c` here; test_suite_skips fails there too. This container's
    browser does not match the pinned Playwright, and browser tests are among the skipped ones.
- After the fixes: each of the six above, every other touched module in its own process, `python -m harness.suite smoke`,
  `python -m unittest harness.test_orchestrator_precondition` and all of `testing/`: exit 0. **The full suite was not run again.**
- `ruff check harness`: clean. `mypy`: no error. `tools/import_rules.py`: violations=0.
- **Chance.** Whole checks against servers without a flaw, whose wrong answers are the ones the check waits for (`test_desync_chance`:
  by chance, by turns, with failing reads). 2,000 tries each of 9 servers: HTTP/2, length, capture 0; queue 2, both with one server.
  The server that fits best, more tries: 0.CL when only forms are answered wrongly 17 of 30,000; queue 6 of 15,000; capture 1 of
  15,000. All under 1 in 1,000. The shipped test takes 300 tries a server and allows 3, because the checks draw their own orders.
- **A race found and fixed.** After a repair the page was read before the front server had seen that the connection behind had ended:
  9 of 100 runs of the capture check ended with a wrong LEFT CHANGED. Now it waits for two good reads in a row: 0 of 600.

Broken on purpose, one at a time in a copy; a test of `test_desync_checks` failed each time: the control ignored; the
`Connection: close` proof left out; the practice rule not asked; the hidden request not checked; a foreign answer kept; the look at
the second connection left out.

## Not tested
- A green full suite, and the browser tests (see above).
- No live target, no TLS with ALPN (the HTTP/2 tests speak it in cleartext), no Windows run. (Real front servers: see the repairs above.)
- Python 3.13 here; CI runs 3.14.

## Questions for the owner (both answered, see above)
1. May CL.0 confirm where a second server was not shown? Recommendation: yes, as built (medium, worded for one server): a browser of
   somebody else can be made to send it.
2. Deviation 2: enough for real targets? Recommendation: yes, while the switches stay off and are used by agreement only.

## Changelog lines
- New checks, off by default: requests that two servers cut differently (HTTP/2 rewritten to HTTP/1.1, CL.0, 0.CL with double desync),
  and on practice targets one client's request read or answered by another (`validators.http_request_smuggling`).
- New check, off by default: an application that tells a wrong padding of an encrypted value from a right one (`validators.padding_oracle`).
- New check, off by default: values made with weak cryptography, that is ECB, a constant IV, or a checked value that is a plain hash of
  another field (`validators.weak_cipher`).
- New check, off by default: a refused page that opens when HTTP/2 pseudo-headers disagree with each other or with `Host`
  (`validators.pseudo_headers`).
- New check, off by default: one request that two parsers read differently, that is a JSON field twice, two `Content-Type` headers, or a
  path that climbs from one object to another (`validators.parser_disagreement`).
- `access_bypass` also judges a page that only a second account of the same role is refused, whichever identity comes first.
