# P22 handoff: default and guessable passwords, on listed accounts only

Built as briefed, `validators.password_checks`, off by default. The branch also holds P14 and P18b (merged at the end).

## Files
- `harness/password_tries.py`: the count (5 an account, for good) and the stored stop signs.
- `harness/validators/password_checks_validator.py`: the check. `password_candidates.py`: vendor table, operator's file, built names.
- `engagement_terms.password_accounts`: `{login, account, email}`, `email` optional. Catalog row WSTG-ATHN-02.
- Tests: `test_password_checks.py`, `test_password_checks_chance.py`, `test_clean_twin_passwords.py`; fixtures `password_app.py`,
  `clean_twin_passwords.py`.

## Requests and writes for one account
| Case | Tries | Own login | Logouts |
|---|---|---|---|
| no list, no page that names whoever is signed in, no candidate, too few tries left | 0 | 0 | 0 |
| a sign at try n | n | 1 | 0 to 2 |
| nothing works | 2 or 3 | 1 | 0 |
| first candidate works | 5 | 2 | 2 |
| second candidate works | 5 | 1 | 2 |

Least ceiling: 9. Reads that judge are not in it: at most 12 before the first try, up to 5 before each try (its place, below), one
after each answer that gave a session, 16 closing reads.

## Order and odds
- First candidate works: random, candidate, random, random, own login, candidate. Second one: random, candidate, candidate, random,
  candidate. Neither fits servers that take turns by two or three logins. Every try stands at the same place (mod 6) among all
  requests, so turns by two or three requests give all tries the same server.
- A guest's session, or a page that names the account by luck: 1 in 12,870 at most (8 closing reads a side).
- In process, fixed seeds: 0 confirmed in 300 (page by luck) and 60 for each of four kinds of turns; 30 more each without an own login.
- A login that gives the account's real session for any password by luck: up to about 1 in 10. **Decided by the orchestrating
  session: this is confirmed**, because it is broken authentication too, and the evidence says that it would look the same.
- A lead: the first candidate works and the run has no own login there, or there is no try left for a third random password.

## Vendor table
Six entries (Grafana, RabbitMQ, Zabbix, SonarQube, MinIO, ActiveMQ), each with its address. Account and password were looked up on
2026-12-29 through search results that quote the vendor's own pages; the pages themselves were not opened. **From memory**: the
patterns that recognise a product (title, cookie, header). RabbitMQ and ActiveMQ often use HTTP Basic, which is not tried.

## Deviations
- The count is not in the engagement store but in a file of its own beside the legacy store (`harness/password_tries.db`, key in
  `harness/.password_tries_key`, both ignored by git). Decided with the orchestrating session: the terms name no engagement, so there is
  one count for good; another store, a host wipe or a closed engagement must not start a new one. No schema migration.
- Without one of the two files nothing is tried. Deleting both by hand starts a new count; nothing can prevent that.
- `max_tries_per_account` below 4 sends nothing: a proof needs four.
- A login with a one-time value (CSRF field) or a captcha is not tried. Only POST logins with a name and a password field.
- "Not tested" where no page names whoever is signed in; a JWT's own claims are not taken as proof.
- A listed account that is a run identity with a declared login is not guessed.
- A test pins which modules read the list or the file. The unsafe agent gets neither; its rules leave passwords to this check.
- One rule for all senders (`harness/listed_accounts.py`): a request to a listed login that names a listed account goes out for this
  check only, in `run_context_send.admit_hop`, `wire_raw` and the agent's page tool. A run identity's declared login goes out with its
  own password; another password for a listed account does not, the run's own accounts included.
- A declared login body given as a mapping goes out as its `content_type` says, in `owned_login` and in `session_freshness` (the same
  declaration). Without a `content_type` it is JSON, as before; tested.
- The off state is tested by the switch and by the clean twin at the shipped defaults (0 requests), not by comparing a whole
  engagement request by request.

## Broken on purpose
Fourteen conditions removed, thirteen noticed. The fourteenth (a listed name equal to a run identity's name, whose login uses another
name) is covered twice: without it, no page qualifies and nothing is sent.

## Labels
All labels compared before and after: only new ones (`default_credentials`, `default_password`, `guessable_password` and their spaced
forms). Goldens hold additions only: capability 28,427 rows unchanged, 217 new; routing 0 moved, 33 new.

## Results (Linux, Python 3.14.6, 4 processors)
After the review, on `993cbb3`: 80 touched modules, one process each, all pass (the run context, `auth_*`, `rate_limit*`, all of the
unsafe agent, wire, ratchets, facade, goldens); smoke 302 tests OK; ruff, mypy, import rules clean. Six more conditions broken on
purpose, all noticed. `test_proof_class_binding` was not in this run.

Before it, on the merged commit `3d360bc`:
- 69 touched, pinned and neighbouring modules, one process each: 68 pass, every module the brief names among them, also
  `test_orchestrator_precondition`, `test_api_contract`, both ratchets, `test_runtime_split_facade`, `test_security_and_changelog`.
- `test_proof_class_binding` fails, in `test_every_declared_label_is_a_class_or_listed`: labels P21 declares (`guessable_captcha`,
  `guessable_identifier`, `predictable_identifier`) are not listed. It fails in the same test module on `f2493058`, without P22.
- `python -m harness.suite smoke`: 302 tests OK. `testing.test_class_table`: OK. The clean twin's password module alone: 35 s.
- ruff, mypy, import rules, error policy, history references, settings stub: clean.
- `harness.coverage_manifest --check` was run without the evidence of a full run, so it says nothing here.

## Not tested
A live target, a real product of the table, a real lockout or mail service, Windows. The full suite: the orchestrating session runs it.

## Changelog lines
- `validators.password_checks` (off): a vendor's default password, an entry of the operator's file or a built name is tried on the
  accounts in `engagement_terms.password_accounts`, at most five tries each for good, and stops at the first sign of a lockout.
- `engagement_terms.password_accounts`: the accounts that check may use.

- Logins of a listed account belong to the password check: every other check reports "not tested" for them.
- A declared login body given as a mapping is sent form-encoded where its `content_type` says so.

## Questions
None open: one count for good was decided.
