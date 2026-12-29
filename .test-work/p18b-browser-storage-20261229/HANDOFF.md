# P18b handoff: what a page keeps in the browser, and whether its script policy holds

Branch `claude/r7c-storage-and-uploads`, from `cb6badb8`. All five parts are built, one check, one switch each and one for the check.

## What is there
- `harness/browser_driver_tunnel.py`: the way out of this check's browser. A proxy port on 127.0.0.1 for each browser context, the
  only address that browser can reach. It hands every request to the identity router (scope, target policy, gate, admission, budget)
  and leaves redirects, cookies and the cache to the browser. HTTPS with a certificate whose key only this browser trusts.
- `harness/browser_driver_storage.py`: the visits. Writes are held; our own scripts and an empty page of the target's origin
  are answered in the browser; one logout can be armed.
- `harness/validators/browser_storage_validator.py` (storage, logout, cache), `browser_policy_parts.py` (script policy, worker), `storage_reading.py`.
- `validators.browser_storage` (off) with `stored_credentials`, `logout`, `cached_pages`, `script_policy`, `service_worker` (each off),
  `max_pages` 60 (at most 100), `page_timeout` 15 s (the most), `wait_ms` 800.
- Classes `stored_credential` (CWE-922), `credential_kept_after_logout` (613), `cached_account_page` (525), `script_policy_gap` (693),
  `service_worker_script` (829). Rows WSTG-CLNT-12, AV-CLNT-LOGOUT-01, WSTG-ATHN-06, AV-CLNT-CSP-01, AV-CLNT-SW-01; the manifest has 116 requirements.
- CWE-829 for the worker: the site takes a script from outside its control into the one that answers for all its pages.

## Service workers and the cache: what was measured, and why there is a port
- Playwright 1.63 does pass a worker's requests to the route (script, imports, install, activate, fetches), against what the first
  half's handoff says. That is Playwright's choice and an environment variable turns it off, so nothing here rests on it.
- With the route on, nothing is cached: "back" asked the server again for a page that a native browser takes from its cache.
- Behind the port both work as natively, over HTTP and HTTPS. So workers **are** switched on, for this check only.
  `test_browser_storage_tunnel` runs a worker that reads, writes, imports, asks another host, an excluded path and an address that acts:
  its reads arrive, its write is held, the others are refused, the budget counts each and stops them.
- `page_probe` and the other browser checks still block workers.
- The port asks for a random name and password, one pair a context. The browser is given them once on an address answered at the port, and
  then sends them with everything. Measured over HTTP and HTTPS, in a context and in a profile: page, prefetch, worker script, its
  imports and fetches, CONNECT. Playwright's own way (`proxy.username`) carries them as far but switches the cache off, so `prime` uses
  a DevTools session of its own. A 407 is never a page load and never an answer the check sees.
- A connected browser (CDP) is not used: "not tested". The back/forward cache is off, because Playwright starts Chromium without it.

## Requests per case
| Case | Page loads | Other reads | Logins and logouts |
|---|---|---|---|
| off, or a part off | 0 | 0 | 0 |
| storage: nothing like a credential / none works / proven | 1 | 0 / 3 to 13, and 1 to 2 for each text / 21 more or less | 0 |
| logout: nothing left / proven | 1 / 2 | 7 / about 28 | 1+1 / 2+2 |
| cache: asked again or no account text / proven | 2 / 18 | 4 / 12 | 1+1 / 9+9 |
| policy: none / holds / observation / proven | 1 / 3 to 12 / 3 to 9 / 16 more | 0 | 0 |
| worker: none / fixed / proven | 1 / 2 to 12 / 16 more | 0 | 0 |

A page load also fetches what the page itself reads. At most 12 loads to look at an address; a proof with too few loads left stays an observation.

## Odds
Each proof is `random_order.follows` with 8 a side: a site that does not read what is sent passes 1 in 12,870 times. 300 sites that answer by
a coin, 300 that take turns and 300 that show the sign always after a while, for each of the five parts, fixed seed: none confirmed.

## Choices and deviations
- **Script policy.** The marker is put in by the driver, as the brief says. A place counts only when the browser makes an element of our tag
  from the parameter. A place the run knows from a stored value is not used: nothing in a run records one in a form a check can read.
  Of script gadgets, only a trusted loader that takes an address from a `data-` attribute is tried, no template libraries. The observation without
  a place rests on one load with the marker and one with the plain inline marker, not on a full proof.
- **Worker.** An upload in scope as a worker is not tried: that would store a file. P27 may give it a place.
- **Storage** reads what a page load of the run identity leaves. An application that stores its token only when somebody fills in the login form
  shows nothing here: see the questions.
- **Logout.** Only one that ends its own session: a control, an address or a body that says all, everywhere, every, other, devices or sessions
  (or the German words) is not used, and is held if a page sends it. With only such a control the part is "not tested". `revoke` counts as a logout
  only with token, session or oauth in the path.
- After each logout the operator's captured session is looked at again (4 reads to learn a page of it, one after each logout). If it no longer
  works, the result says so and no further logout is made in this run on that site.
- A click that signs out without a request counts when the account's text leaves the page. A page that offers no logout is "not decided".
- A credential in sessionStorage is an observation even when it works; after a logout it counts, because the tab is still open.
- `cached_pages` reports low, `logout`, storage and policy medium, the worker low (medium when a link is enough).
- The golden files gained entries only. Compared decoded: 24,087 recorded decisions, none changed, 1,085 rows added; no route changed;
  `confirmed_golden.json` moved in its cell counts. 1,278 labels compared before and after: none changed, 22 added.
- `docs/WRITE_CHECKS.md` has the logins and logouts. `run_context_requests.WITHHOLDING_CAPABILITIES` gained this check: evidence keeps no answer
  that may print the credential.

## Checks
- Linux, Python 3.14.6, Playwright 1.63.0, on `c8f2f38c`, each module in its own process, four at a time: 316 modules (the ones of this batch, the
  goldens, the census, the orphan and class-attribution tests, `test_orchestrator_precondition` (74), and every module that names the catalog,
  the configuration, the classes, the browser driver or the documents). One failed for a reason of its own, `test_model_key_env`: a start of
  the browser did not name its environment at the call. Fixed in the commit after it; then that module, `test_browser_storage` (9),
  `_tunnel` (8) and `test_api_contract` (9) passed. `testing/test_score` and `test_nightly_precision` need `testing` as the start folder and pass there.
- `test_browser_storage` 50 s, `_scripts` 58 s, `_worker` 81 s, `_cache` 41 s, `_tunnel` 13 s, `_rules` 2 s, `_caller` 5 s; `test_clean_twin_storage` 195 s and
  `_scripts` 179 s, beside three other modules.
- `python -m harness.suite smoke`: exit code 0, its coverage check included.
- `ruff check .`, `mypy`, `tools/import_rules.py`, `config_settings_gen --check`, `api_contract --check`: no findings.
- 20 deliberate breaks, one at a time: 17 are caught. The other three have no effect alone, because another condition asks the same: the first
  look at an altered credential, the early stop for a policy that lets plain inline scripts run, and "the target was not asked again"
  inside the cache proof. That last one is caught when the same condition before the proof is taken out as well.
- The full suite was not run here; the orchestrating session runs it.

## Not tested
Windows; a live target; a site with a real certificate (HTTPS through the port is tested with a made-up name and answers of the test); WebRTC.

## Proposed changelog lines
- With `validators.browser_storage` (off), a browser with a working cache and service workers, whose every request passes the harness, shows: a
  credential in the browser's stores that works alone, one that outlives the logout, an account page that comes back from the cache after
  the logout, a script policy that lets an injection run, and a stranger's script as the site's service worker.
- New classes `stored_credential`, `credential_kept_after_logout`, `cached_account_page`, `script_policy_gap` and `service_worker_script`, five
  catalog rows, and two clean-twin groups.

## Questions for the owner
1. Should the check fill in the login form of the page with the declared login? Then it would see the token of an application that keeps it
   at login only (many single-page applications). Today it sees what a signed-in page load stores.
2. Is a proof with nine logins and nine logouts acceptable for `cached_pages`, or should fewer repeats do for this part?
