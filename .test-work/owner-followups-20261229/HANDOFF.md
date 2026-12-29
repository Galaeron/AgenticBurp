# Handoff: three follow-ups the owner decided on 2026-12-29

Branch `claude/r8-owner-followups`, from `f61bbc87`. All three are built; each with its tests in the same commit.

## 1. `validators.browser_storage.login_form` (off): sign in through the page's own form
- `harness/browser_driver_login.py`: which form is a plain login, typing, and which one request may leave.
  `harness/validators/browser_login_form.py`: when it runs, the page, what a refusal does, how the result is joined with the page load's.
  Small hooks in `browser_driver_storage.py` (`TunnelSeat.sign_in`, `send_own`, shared with the logout) and `browser_storage_validator.py`.
- The page is `role.login.page`, a new key of the declaration (it is a free mapping), else a captured page whose HTML has a password field.
- One attempt for a site in a run. After a refusal, a second factor or a lockout sign, `logout` and `cached_pages` do not sign in there either.
- One request leaves: the declared method and address, with the declared name and password in the body. An extra query name is
  accepted only when it is a way back (`next`, `returnUrl`). The password in an address or header, sent elsewhere or a second time is held,
  also when written as a form, JSON or base64 writes it.
- Playwright's error text quotes what was typed, so an error after typing is reported by its type only. A stored text that holds the
  password is left out of the digests; the result names its place as an observation.
- The proof is the existing one. The result says that the session it made stays signed in; it is not signed out.
- If the form's login ends the operator's captured session, the verdict stands, the result says so, and no further login is made there.

| Case | Page loads | Reads | Writes |
|---|---|---|---|
| not tested before the browser starts (switch, ceiling, no login, no page) | 0 | 0 | 0 |
| form not used (captcha, other fields, another address) | 1 | about 3 | 0 |
| refused | 1 | about 3 | 1 login |
| nothing kept works | 1 | about 8 | 1 login |
| proven | 1 | about 25 | 1 login |

## 2. `mail_sink.max_mails` 12 to 25
- `harness/test_mail_budget.py` runs the five reset classes and the mail header check in one run with the shipped number. On sound
  applications they take 15 and 7 and fit in either order. With every flaw at once they fit when the header check comes first (8 and 17).
- **They do not always fit.** With all five flaws the reset flow takes 17. The header check then has 8 left, wants 9 before it starts, and is
  "not tested" with that reason. The Bcc form of the header flaw takes up to 17 by itself.
- The pause (3 s), the ceilings and the least a check needs are unchanged and asserted.

## 3. `validators.browser_isolation.stated_cookies` (shipped empty)
- `harness/stated_cookies.py`: per origin and cookie name `same_site` (needed), `secure`, `partitioned`. Refused when the configuration is read:
  a path, a wildcard, an origin twice, an unknown key (so also a value), a combination no browser keeps.
- Used only for a cookie that may be the login and that nobody saw being set. A proof becomes `supported`, a negative "not decided".
- What was seen wins, also when it is seen only during the visits: then the result is "not decided" and names both. For that the
  visitor's router now notes `Set-Cookie` too.

## Checks
Linux, Python 3.14.6, Playwright 1.63.0, each module in its own process, four at a time.

- 57 modules: every one of this batch, the storage, isolation, reset, mail and output modules, their clean twins, the goldens, and the lists the
  brief names. 56 passed in the closing run. `test_no_orphan_test_files` failed because it could not see two test classes of
  `test_browser_isolation_stated`; their base class is now written out, and both modules pass (20 and 10 tests).
- `python -m harness.suite smoke` after that fix: exit code 0, 302 tests.
- No golden file changed.
- `ruff check .`, `mypy`, `tools/import_rules.py`, `config_settings_gen --check`, `api_contract --check`: no findings.

- 12 deliberate breaks, one at a time. 11 were caught at once. The twelfth (the first look at an altered credential) was missed; a page that
  opens for any token was added, and now it is caught.

## Not tested
Windows; a live target; HTTPS for the login form; a form inside a frame; a login in two steps (name first), which is "not tested" by design;
a page that sends the password hashed, likewise. The full suite was not run here.

## Known limits
- The coverage drive asks the storage row only for captured pages that carry a login, so `login_form` starts from such a page of the site.
- The captcha rule reads the whole page: one that only mentions a captcha is "not tested" too.
- Without a captured session that works, there is nothing of the operator's to look at again after the login; the result does not say so.

## Changelog lines
- `validators.browser_storage.login_form` (off): types a declared login once into the page's own login form and judges what the page then
  keeps, for applications that store their token only at login.
- `mail_sink.max_mails` is 25 (was 12): the reset flow's five classes and the mail header check fit in one run on a sound application.
- `validators.browser_isolation.stated_cookies`: the operator may state how a site sets its login cookie. What a run saw wins; a result that
  rests on the statement is a lead or not decided.

## Question for the owner
Should the reset flow and the header check fit in every case? That takes `max_mails` 34 (17 and 17).
