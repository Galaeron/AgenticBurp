# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-13: review 2026-12-12, quick-win phase (REV-1, -7a, -8a, -11, -13a, -14a/b, -16a/b)
Branch `claude/friendly-cerf-p0nleg` from main `c1d0db3`; nothing merged to main.
What landed and what each open item needs: the "Status" table in
`reviews/2026-12-12-complexity-architecture/REVIEW.md`. CHANGELOG has REV-1, REV-11, REV-14, REV-16.

Behaviour changes to know:
- REV-1: `validators.<name>.enabled: false` now stops that leg on the engagement path too.
- REV-14b: the blind kit has no harness copy; hand the tester a wheel with it (testing/README.md).
- REV-16a/b: CI `lint` job (ruff 0.17.7); a per-function ratchet
  (`python -m harness.test_function_complexity_ratchet --write` after an intended change).
- REV-11: an API change needs `python -m harness.test_api_contract --write`, then `./gradlew test`.

Next (one batch per session; the review's status table orders them):
1. Owner: merge or review this branch; decide #10, #12, #13, #15, #20 (decisions listed in the table).
2. Ready batches: #2 one verdict model, #5 validator specs, #9 test seams (before #3, #4, #6).
3. Hermeticity: some validator tests try real connections to example.test:443 (the proxy here
   refused them). Find them with a socket guard; they should use a stub.

Still open from before (owner): check main's CI on #36's merge; before 2027-01-31, drop or renew
the tornado entries in `.github/pip-audit-allowlist.toml`.

Verification on the branch tip (Python 3.13.18 venv with `.[dev]`; JDK 17 + Gradle 8.7 wrapper):
- smoke exit 0 (241 tests, coverage gate); precondition 74 OK; native 38 passed; evaluation 452 OK
  (18 skipped) + 60 OK; `ruff check` clean; `./gradlew clean test shadowJar` 419 tests, 0 failures.
- full unittest tier on 8a240d2: exit 0, 7,533 OK, 8 skipped, 2,594 s (-67 vs 7b8eb71 = 72 tests of deleted ARC-10 modules removed, 5 ratchet/contract tests added)
- REV-1's commit alone: full tier 7,600 tests OK (8 skipped).
Not run: live runs, loading the jar in Burp, CI itself (first run of the `lint` job is on push).
