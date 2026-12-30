# P28 handoff: known platforms (P29 and P30 are not started)

Branch `claude/r8c-platforms`, from `27fdcc8c`. Switch: `validators.platform_packs.enabled`, false, and one switch a pack, all false.

## Exact next step
P29, in a fresh session: add `harness/platform_packs/wordpress.yaml` (then drupal, joomla, magento, prestashop, moodle), its switch in
`config.yaml`, its signs and answers in `testing_fixtures/platform_pages.py`, and its switch by name in
`_platform_packs` (`validators/factory.py`; test_config_readers asks for that), then `python -m harness.config_settings_gen`.
`test_platform_packs` walks through every item by itself. Then P30 the same way: spring_actuator, grafana, prometheus, jenkins,
github_enterprise, gitlab, vault. The pack folder's `__init__.py` explains the format.

What is there for them, and what is not:
- `proof: dump` (P30: heap dump) is built and tested with a pack inside the test; no shipped item uses it yet. It reads 64 bytes and closes.
- `proof: shown` without `header` (P29: a draft of the run's own account at a REST address) is written, but **no test runs it yet**.
- `count` tells the length of a list without names (P29: list of accounts). `observation: true` reports and never confirms.
- **Missing:** a version compared with the advisories the project already reads. `observation` only says that the page was there. P29 needs a
  small proof `version` in the engine: a captured number, and the lookup the project has. Nothing else in P29 or P30 should need code.
- An answer with a password field is never an item's page, so an open installer that asks for a password (WordPress, step 2) needs its first step.

## What is there
- `harness/platform_packs/`: ten packs, 19 items, and the loader, which refuses a pack without a control, two markers or a source.
- `harness/validators/platform_packs_validator.py`: recognition, six proofs (page, setting, echo, signed, shown, dump), limits, findings.
- `harness/platform_pack_run.py`: called once from the legs stage. Findings go straight to the result, not into the engagement's
  endpoints, so no other check sends to an open console. Report: `crawl_loop.platform_packs`.
- Transport: `TypedRequest.first_bytes` (the body is read so far and the connection closed); `platform_packs` may withhold answers.
- `run_observations.note_asked` / `asked_status`: the status of every address the run asked for by GET (at most 20,000).
- Class `platform_exposure` (CWE-497), row `AV-PLATFORM-01`, CVSS, write-up, manual. Requirements 140 to 141. The header item reports as
  `auth`, the two example keys as `crypto`. Each item's own CWE stands in its summary.

## Requests (no writes)
| Case | GETs |
|---|---|
| Off, no pack on, or `active_enabled` off | 0 |
| Platform not recognised | 0; with one sign and a fixed address 1 or 2 for each such address |
| Recognised | 1 random address a run, then 1 for each address of an item that is not there |
| Item confirmed | 17: one, then 8 and 8 controls in random order |
| Middleware bypass, confirmed | 18 or 19 |

At most 80 a pack, 240 a run. A 429, a block page or no answer ends the pack.

## Deviations
- **"Nothing is asked for twice" holds for missing addresses only.** One another check found to be 404 or 410 is not asked again. One that
  answered is asked, since the proof needs its own repeats without a login. In the other direction, other checks do not read our list.
- "A page known not to be it" is a captured 200 page of the application, else the root.
- An answer to every address with 200 is told in the report (`answers_everything`); it is the controls that stop a finding.
- Look-alikes are in `testing_fixtures/platform_pages.py`, not in the clean-twin app, which runs no check that goes once a run
  (reason in `clean_twin.NO_PAGE`, as for `public_backends`).
- No Django example key: Django makes a random one for each project. No settings file for the other platforms: `/.env` and its like are
  the content check's.
- `test_public_backends`: its stand-in observer got the new method `note_asked`, which is given method, address and status only.

## Known limits
- Markers were written from memory of the public documentation; no real installation was asked. Only Flask's cookie signature was compared
  with the real library (itsdangerous 2.2.0). Least sure: `trace.axd`, the Rails error page, the exact text of the H2 console.
- Go is recognised through its own debug addresses or a proxy's header; a Go server behind nothing with neither stays unrecognised.
- The heap of the target is not protected by `Range` alone: a server that ignores it starts the dump, then we close.

## Checks
Linux, Python 3.14.6, `harness/requirements.lock`:
- `python -m unittest harness.test_platform_packs`: OK, 25 tests, 36 s. It has every item right and wrong, the look-alikes, 300 seeds each
  of servers that answer by chance (half, most), by turns (two, three) and always: 0 confirmed; a whole engagement on, off and passive.
- One process each, OK: test_catalog_validator_rows, test_chaining, test_validator_factory, test_wstg_catalog_ids, test_validator_effects,
  test_clean_twin, test_safety_gate, test_validator_measured_impact, test_wheel_contents (1 skipped: setuptools), test_config_schema,
  test_orchestrator_precondition, test_run_context, test_public_backends, test_confirmed_golden, test_transport_inventory and both
  validator goldens. Capability golden compared decoded: 217 rows added, none changed. Routing: 15 added. Confirmed: only counts, +8 cells.
- ruff: clean. `tools/import_rules.py`: 0 violations. mypy (unpinned version): 6 errors, the same 6 as on the base commit.
- `python -m harness.suite full`: on `78ec07f0`, **exit 1**, 18 modules failed. One was this batch's
  (`test_config_readers`), fixed in `0cd4fad2`. The other 17 ran with Playwright 1.66.1, which does not find this machine's Chromium. With
  Playwright 1.63.0 all 18 pass on `0cd4fad2`, one process each. The full suite was **not** run a second time, and smoke alone did not finish
  within its time limit (its modules are part of full).

Not tested: Windows, a real installation of any platform, a built wheel (the pattern in `pyproject.toml` is checked, not the archive).

## Changelog lines
- `validators.platform_packs` (off): recognises Next.js, Django, FastAPI, NestJS, Spring Boot, Flask, ASP.NET, Rails, Go and PHP and confirms
  debug modes, open consoles, API descriptions, source maps, readable settings and example keys, each against its own control.

## Question for the owner
- An API description (`openapi.json`) that anyone can read confirms as **low**. Some publish it on purpose. Recommendation: make these three items
  observations (`observation: true`), as the project does for what may be intended.
