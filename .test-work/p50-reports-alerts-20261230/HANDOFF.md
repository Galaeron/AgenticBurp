# P50 and P51: handoff

Branch `claude/r11a-reports-alerts`, from `83064e2`. P50 is `4487a2c`, P51 the commit that holds this file.

## Built

**P50, `harness/report_formats/`.** All formats come from `report_generator.export_issues_for_host` through `items.gather`.
- `junit`, `defectdojo`, `hackerone`, `bugcrowd`, `compliance`, `pdf`, `compliance-pdf`.
- Route `GET /report/export` (`server_routes_exports.py`), command `python -m harness.report_formats`, rows on the web page's Reports tab.
- Exit codes with `--fail-on`: 1 an open proven issue at that severity or higher; 3 nothing tested, or the newest run did not finish; 0 otherwise.
  4 is a PDF without Chromium, 2 a wrong argument.

**P51.**
- `alerts.py`, `alert_channels.py`: Slack, Discord, mail. Section `alerts`, off. State on the Settings tab and in `/ui/api/overview`;
  `python -m harness.alerts` sends a test message.
- `proof_pictures.py`: section `evidence_pictures`, off. `GET /evidence/pictures/{digest}`.
- `terminal_recording.py`: `python -m harness.terminal_recording --finding REF | --file JSON --out FOLDER`.

## Requests and writes
- To a target: none new. A test compares the requests of an XSS check with pictures off and on: the same.
- To outside services: only alerts, only when switched on. One POST or one mail per message and channel, three attempts at most.
- Writes to the store: one evidence blob for a picture, one for its address, one ledger event.

## Deviations and choices
1. DefectDojo gets unproven issues with severity Info, a title that says so and an id of their own, so that an issue proven later is a
   new entry. That a re-import keeps the severity of a finding it knows is read from its source, not tried.
2. "Closed" needs a retest that held for every proven place of the issue. The Markdown and SARIF reports still list such an issue.
3. The stored checks do not name their engagement. For a named engagement, clean results outside its own findings are counted and not
   shown as passes.
4. The compliance mapping is our own reading. ASVS sections and the 2025 Top 10 were compared with the published files. The numbers of
   PCI DSS, ISO 27001 and SOC 2 are from memory and were not compared with a source.
5. Pictures: reflected, DOM-based and stored XSS only. The checks that use other browser sessions (messages, client injection,
   isolation, storage, CSRF proof) take none.
6. All form fields are covered, not only password fields. A picture is also refused when the page shows a secret's shape.
7. Recordings show only what a record holds. Most outside tools' full output is not stored today; the unsafe agent's shell keeps the
   first 200 characters in its audit log.
8. Alerts use no proxy of the environment, so they do not arrive where one must be used.
9. No alert for a run that was interrupted because the server itself ended.
10. `browser_driver.py` was at its 1,200 lines: the cross-site proof's pure policy moved unchanged to `browser_driver_cross_site.py`.
11. The network census now also looks for `SMTP` and `SMTP_SSL`.

## Verification
- Full suite on Linux (`python -m harness.suite full`, once): **exit 1**. Unit tier 832 modules, 12,812 tests, 10 skipped, 5 modules failed;
  the pytest-native, coverage-gate and evaluation steps ran after it and show no failure. The five:
  - `test_target_policy_every_channel`: from this batch, `alert_channels.py` was missing in its list of raw connections. Added; that test
    passes now, the full suite was not run again.
  - `test_execution_proof_table` (`source_map/rules.py`) and `test_prompt_files` (`source_fix.md`): fail on the base `83064e2` too.
  - `test_browser_no_network` (`ClosingPageTests`, way `_cross_site`: one POST /tick arrived): failed once under full load. Alone it passed
    8 of 8 here and 8 of 8 on the base. Cause not found; this batch moved that proof's policy, unchanged, to another file.
  - `test_value_probes` (`test_calls_that_change_later`): failed once under full load, passed 3 of 3 alone. Cause not found.
  - The suite also reports that a test wrote the real `harness_state.db`. Its rows come from the setting-audit and source-fix tests; the
    new modules of this batch leave none.
  - Three new test modules got a temporary cache while the run was going; they pass on their own since.
- `python -m mypy --platform win32`: 2 errors, both in `testing_fixtures/fake_docker.py`, which this batch does not touch.
- The nine modules the session's brief names, the new modules, ruff, mypy, import rules, error policy, history refs, settings stub: pass.
- Eight conditions removed on purpose, one at a time (proof state, newer proof after a retest, code spans, redirect, proven only in
  alerts, STARTTLS, masking, a secret that cannot be covered): a test failed each time.

## Not tested
- DefectDojo's real importer: running its downloaded parser was blocked by the session's permission check. The test uses a list of
  fields copied by hand from its source.
- JUnit against a full XSD validator: the pinned Jenkins xUnit XSD is read by a small checker in the test (elements, attributes, parents).
- Real Slack, Discord, mail server, HackerOne, Bugcrowd or Jenkins. Windows. An asciinema player.
- An alert from a whole investigation run: the hook at a job's end and the alerts themselves are tested apart.

## Changelog lines
- Added: the report as JUnit XML, DefectDojo import, HackerOne and Bugcrowd texts, a compliance view and PDF (`GET /report/export`,
  `python -m harness.report_formats`).
- Added: alerts to Slack, Discord and mail (`alerts`, off).
- Added: a picture of the page that proved an XSS (`evidence_pictures`, off), and recorded tool output as asciinema files.
- Changed: the issue export's `member_evidence` rows carry `state`.

## Questions for the owner
1. Should an issue closed by a retest also be marked in the Markdown and SARIF reports?
2. Should the full output of outside tools be stored (redacted, limited), so that recordings show all of it?
