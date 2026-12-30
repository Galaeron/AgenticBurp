# P28, P29 and P30 handoff: known platforms (all three built)

Branch `claude/r8c-platforms`, from `27fdcc8c`. Switch: `validators.platform_packs.enabled`, false, and one switch a pack, all false.
P28 is `78ec07f0`..`441cb90a`; the four repairs and P29 are `db27c284`; P30 is the commit after it.

## Exact next step
Nothing is left to build. Verify the branch, then answer the questions at the end.

## What is there
- `harness/platform_packs/`: 23 packs, 78 items, data only. The folder's `__init__.py` explains the format.
- `harness/validators/platform_packs_validator.py`: recognition, seven proofs (page, setting, echo, signed, shown, dump, version).
- `harness/platform_pack_run.py`: called once from the legs stage. Findings go to the result, not into the engagement's endpoints.
- Class `platform_exposure`, row `AV-PLATFORM-01`. Report: `crawl_loop.platform_packs`. Manual: "Known platforms".

## The repairs in P28
- `signed`: each read is made by a new visitor without a cookie. The made-up server sets a cookie only for a request that brings none.
- `rails-info`: Rails version, Ruby version, Middleware and Application root; no database is needed.
- The three API descriptions are observations.
- `shown` without a header is tested. New: an item's `markers` must stand in the captured page and in the visitor's answer. Without that,
  every published page would have been a "draft" that anyone can read.

## New in the engine (P29, P30)
- `version`: a number from the page or a header, always an observation. It is compared (`advisory_snapshot.known_flaws`) with the operator's
  own file `github_advisories.snapshot_path` only: **no request leaves for it**. A number told without its last part ("5.1" against
  "< 5.1.3") counts as not comparable. The comparison goes by number alone; a distribution's own patches are not seen.
- `password_page`: an installer asks for a new password; without this mark a page with a password field stays a login page.
- `own_503`: a sealed Vault answers every unknown address with 503 in its own words. Any other 503 still ends the pack.

## Compared with real software (127.0.0.1, wrong and right setting; nothing was reported on the right one but versions)
| Pack | Software | Seen | From documentation only |
|---|---|---|---|
| wordpress | 7.2 | copy of the settings, installer, draft, log, accounts, version | directory list |
| drupal | 10.6.24 | copy of the settings, installer, accounts, version (while the installer is open) | draft, directory list, version of Drupal 7 |
| moodle | 5.1.10 | copy of the settings, installer and its version | version from `upgrade.txt` (told only before 4.5) |
| prestashop | 9.2.2 | copy of the settings the real installer wrote, version file; both served by a small PHP page, no whole shop | installer (compared with its source) |
| spring_actuator | Spring Boot 3.5.0 | heap dump, env, threads, mappings | last requests |
| prometheus | 3.17.0 | admin switch, configuration, targets, version | - |
| vault | 2.2.3 | never initialised, metrics, version | profiles |
| jenkins | **1.514 (old)** | script console, security off, version | first set-up, list of jobs, every page of a current Jenkins |
| grafana | 10.4.0, server only (no built front page) | data sources, dashboards, metrics, version | the signs of the front page (compared with its template) |
| nestjs | express-session, current | example key, and silent with a key of its own | - |
| joomla, magento, github_enterprise, gitlab | none | - | **everything** |

The real software changed three things: the signs of a WordPress and of a Moodle that is not installed yet, the 503 of a sealed Vault, and the
names of keys in the configuration of Prometheus. Moodle's `environment.xml` names later versions too, so it is only a sign and tells no version.

## Requests (no writes)
| Case | GETs |
|---|---|
| Off, no pack on, or `active_enabled` off | 0 |
| Platform not recognised | 0; with one sign and a fixed address 1 or 2 for each such address |
| Recognised | 1 random address a run, then 1 for each address of an item that is not there |
| Item confirmed or observed | 17: one, then 8 and 8 controls in random order |
| `shown`, confirmed | 18 or 19 |

At most 80 a pack, 240 a run. A 429, a block page, a 503 that is not the platform's own or no answer ends the pack.

## Deviations and limits
- **80 requests are four confirmed items.** On a site with everything wrong the last items (mostly the version) are not reached; the result
  says "the limit of requests". Items stand in the order of their weight.
- Only the usual addresses: Actuator under another base path, the addresses of Spring Boot 1, and other ports are not looked for.
- A copy of a settings file is read whole and thrown away; the evidence has the names of the keys. Of a heap dump 64 bytes are read.
- Look-alikes are in `testing_fixtures/platform_pages.py`, not in the clean-twin app, which runs no check that goes once a run.
- "Nothing is asked for twice" holds for missing addresses only (as in P28).
- The packages in the advisory file must be named as in the packs (`package:`), e.g. `wordpress/wordpress`, `drupal/core`.

## Checks
Linux, Python 3.14.6, `harness/requirements.lock`, mypy 2.4.1, Playwright 1.63.0:
- `python -m unittest harness.test_platform_packs`: OK, 38 tests. Every item right and wrong, the look-alikes, and 300 seeds each of servers
  that answer by chance, by turns, with noise and always, for `page`, `version` and `shown`: 0 confirmed.
- Broken on purpose in a copy, each caught by a test: the control, the cookie of an earlier visit, both marker rules of `shown`, the password
  rule, the 503 rule, the advisory file not handed over, `<` read as `<=`.
- 21 touched and neighbouring modules, one process each: OK. ruff and mypy clean, `tools/import_rules.py` 0 violations. Golden files unchanged.
- smoke and the full suite: running when this was written; the result follows.

Not tested: Windows, a whole PrestaShop, Joomla, Magento, GitLab or GitHub Enterprise, a current Jenkins, a built wheel.

## Changelog lines
- `validators.platform_packs` (off): recognises 23 platforms (frameworks, content and shop systems, operations tools) and confirms debug modes,
  open consoles and installers, readable settings, memory dumps, lists of accounts and example keys, each against its own control. API
  descriptions, open sign-ups and versions are observations; a version is compared with the operator's own advisory file only.

## Questions for the owner
1. A version is compared only when `github_advisories.snapshot_path` names a file; no such file ships. Recommendation: keep it so. The other way
   would send each platform's name to GitHub, as the component lookup of a captured page already does.
2. 80 requests a pack: enough, or 160? Recommendation: 160 for a pack, 240 a run as now, so that a badly set site is told whole.
