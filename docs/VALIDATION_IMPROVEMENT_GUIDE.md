# Validation improvement guide (for an implementing agent)

Written 2026-12-07 against `c1d0db3`. Every file, line and test named here was checked
in that checkout. If a name has moved, find it with `grep -n`; if it is gone, **stop**
(see [When to stop](#when-to-stop-and-ask)).

This guide is for a coding agent that should follow steps, not design. Each task
says what to change, where, which tests to write, how to check them, and when to
stop. The ideas come from a review of other open-source pentest agents; no code was
copied from them, and none may be.

## How to use this guide

1. Read [AGENTS.md](../AGENTS.md) first. Its safeguards win over anything here.
2. Do **one task per session**, in the order of the [task table](#tasks).
   Read only that task's section: `grep -n "^## VG-" docs/VALIDATION_IMPROVEMENT_GUIDE.md`,
   then read that range.
3. Create `.test-work/vg<N>-<short-name>-<yyyymmdd>/BATCH.md` with the task id and
   the steps you plan. End the session by writing `HANDOFF.md` in the same folder
   (template at the end) and overwriting [NOTES.md](../NOTES.md) (40 lines at most).
4. Do not do anything listed under [Owner decisions](#owner-decisions-do-not-implement),
   even if it looks small.

## Rules for every task

- Never read any `*ANSWER_KEY*` file (any letter case) or a blind target's `app.py`.
- `harness/config.yaml` keeps safe defaults. A new key goes in **disabled**. Never
  create, edit, stage or commit `harness/config.local.yaml`.
- Change only the files the task names, plus `.test-work/<batch>/` and `NOTES.md`.
  If you think another file must change, stop and ask.
- A precision change must make the verdict **more careful**, never less: a page you
  cannot interpret makes the check `inconclusive`. It never confirms and never
  counts as a held control (`control_held`).
- Every behaviour change needs a **caller-level test** (it goes through the real
  validator or transport, not only the helper) **and a negative control** (a test
  showing the old, correct behaviour still happens for the normal case).
- Do not edit or delete existing tests to make them pass. If one fails, your change
  is wrong or the task needs an owner decision: stop.
- Do not touch `harness/test_pipeline_gate.py`.
- Stage files by name (`git add path/one path/two`). Never `git add -A` or `git add .`.
- Commit messages end with a `Co-Authored-By:` trailer. Push only to the branch
  you were given. Do not open a pull request unless asked.

## Setup (once per machine)

From the repository root:

```sh
python -m pip install -r harness/requirements.lock
python -m pip install -e . --no-deps
```

If the first command fails with `Cannot uninstall pyparsing ... installed by debian`
(seen on a Debian-based container on 2026-12-07), run it again with
`--ignore-installed pyparsing` added.

Check: `python -c "import httpx, flask, werkzeug; print('ok')"` prints `ok`.

## Running tests without flooding your context

One module, verbose:

```sh
python -m unittest harness.test_intermediary_block -v
```

The full suite. Never read the whole log; it runs to megabytes. `*.log` is git-ignored.

```sh
python -m harness.suite full > .test-work/<batch>/full.log 2>&1; echo "exit=$?" > .test-work/<batch>/full.status
cat .test-work/<batch>/full.status
grep -n -E "^(FAIL|ERROR):|^Ran |^OK|^FAILED" .test-work/<batch>/full.log | tail -40
```

Also run `python -m harness.suite smoke` and
`python -m unittest harness.test_orchestrator_precondition` before you commit.
A failure you did not cause: run the same test on a clean checkout of the base
commit (`git stash`, run, `git stash pop`). If it fails there too, write it in
HANDOFF.md as pre-existing and carry on. Do not fix it.

## Tasks

| Id | What | Size | Main files |
|---|---|---|---|
| VG-0 | Fix two stale doc lines about the change list | tiny | `docs/LIMITATIONS.md`, `docs/USER_MANUAL.md` |
| VG-1 | A WAF/CDN block page is not an authorization denial | small | new `harness/intermediary_block.py`; `idor_read_validator.py`; `auth_sequence_support.py` |
| VG-2 | Validators declare their effects on the target as data | medium, mechanical | new `harness/validators/effects.py`; `base.py`; every validator module |
| VG-3 | Cross-negative matrix over the leg self-test fixture | small, test only | new `harness/test_leg_cross_negatives.py` |
| VG-4 | Park an origin after 429/503, honouring Retry-After (off by default) | medium | new `harness/adaptive_pacing.py`; `run_context.py`; `global_throttle.py`; `orchestrator.py`; `config.yaml` |

### Already in the code: do not build again

Some ideas from the review already exist here. If a task seems to need one of
these, use it; do not write a second one.

| Idea | Where it already is |
|---|---|
| Requests sent per check | `result.observed_sends`, set in `harness/orchestrator_chain_support.py` (`count_sends()`), read by `harness/execution_registry.py` (`_answered`) and `harness/coverage_tracker_tables.py` |
| Checks skipped, with why (budget, gate, scope) | `harness/run_handoff.py` `RunHandoff`: `skipped_legs` (capability, reason, count) |
| List of changes made to the target | `harness/run_handoff.py` `ChangeLog` -> `<run_id>.changes.json` |
| Paired negative control per leg | `harness/leg_self_test.py` (`LegCase.build_neg`) |
| N-of-N repeat oracle with proof capsule | `harness/oracle_framework.py` (off: `oracle.enabled: false`) |
| SARIF export | `/report/sarif` in `harness/server_routes_reports.py` |

---

## VG-0: fix the stale change-list lines

Both docs say there is no change list. There is one (`harness/run_handoff.py`, `ChangeLog`).

1. In `docs/LIMITATIONS.md`, find `tests can leave artifacts with no automatic cleanup or change-list.`
   Replace that sentence (it spans two lines) with:
   `tests can leave artifacts. Every non-read request the target accepted (2xx) is listed in the run's change log, <run_id>.changes.json beside the run manifest, when the run has an output directory (server investigation jobs do); only a workflow with a cleanup step restores anything.`
   Keep the existing line wrapping style (about 85 characters, two-space indent).
2. In `docs/USER_MANUAL.md`, find `there is no automatic cleanup — track and remove them manually.`
   Replace the end of that bullet with:
   `nothing removes them automatically. The run's change log (<run_id>.changes.json beside the run manifest) lists every non-read request the target accepted; use it to find and remove them by hand.`
   Wrap the file name in backticks in both files.
3. Check: `grep -n "change-list\|no automatic cleanup" docs/LIMITATIONS.md docs/USER_MANUAL.md` prints nothing.
   Run the tests that read these two docs:
   `python -m unittest harness.test_data_handling_docs harness.test_first_run_docs harness.test_readme_inventory harness.test_security_and_changelog`.
4. Commit only those two files. No code changes, so the full suite is not needed for VG-0.

---

## VG-1: a WAF/CDN block page is not an authorization denial

### Why

Three classifiers decide whether a response "denies" access:

- `_denial(status, body, location)` in `harness/validators/idor_read_validator.py` (about line 168);
- `_anonymous_denial(status, body, location)` in `harness/validators/auth_sequence_support.py` (about line 66);
- `_token_denial(resp, identifiers)` in the same file (about line 375); it calls
  `_anonymous_denial`, then also treats **any 2xx without the account's identifier** as a denial.

All of them read a 403 as "the application refused". A WAF or CDN in front of the
app (Cloudflare, Akamai, CloudFront, Imperva, Sucuri, F5, ModSecurity) also answers
403, or 200 with a challenge page, before the app sees the request. Two wrong results follow:

- IDOR: the anonymous control is "denied" by the WAF, so the object looks protected,
  which feeds a confirmation.
- Logout/token checks: after logout, the WAF page is read as "the session is denied",
  so the check returns `not_confirmed` with `control_held`, which **refutes** a real finding.

After this task, a block page is "not a denial", and the callers already turn "not a
denial" into `inconclusive`. Nothing new can confirm, and nothing new can refute.

### Step 1: the helper

Create `harness/intermediary_block.py` with exactly this content:

```python
"""VG-1: recognise a page written by a WAF, CDN or bot-defence layer, not the app.

A block page refuses the request before the application sees it, so it says
nothing about whether the application protects the object or the session. The
denial classifiers call `intermediary_block` first and treat a match as "not a
denial": the control then stays unproven (inconclusive), never held.

Signatures are vendor-specific strings only. Generic words ("forbidden",
"access denied", "blocked", "captcha") are deliberately absent: the
application's own denial pages use them. A missed block page keeps today's
behaviour; a false match only makes a check inconclusive.
"""
from __future__ import annotations

import re

_SCAN_CHARS = 8000

_SIGNATURES: tuple[tuple[str, re.Pattern], ...] = (
    ("Cloudflare", re.compile(
        r"cf-error-details|attention required! \| cloudflare|cloudflare ray id|_cf_chl_opt")),
    ("Akamai", re.compile(
        r"errors\.edgesuite\.net|reference(?:\s|&#32;)(?:#|&#35;)\d+(?:\.|&#46;)[0-9a-f]")),
    ("Amazon CloudFront", re.compile(r"generated by cloudfront \(cloudfront\)")),
    ("Imperva", re.compile(r"incapsula incident id|_incapsula_resource")),
    ("Sucuri", re.compile(r"sucuri website firewall")),
    ("F5 BIG-IP ASM", re.compile(
        r"the requested url was rejected\. please consult with your administrator")),
    ("ModSecurity", re.compile(r"generated by mod_security")),
)


def intermediary_block(body: str) -> str:
    """The vendor whose block page `body` is, or "" when it is not one."""
    text = (body or "")[:_SCAN_CHARS].lower()
    if not text:
        return ""
    for vendor, pattern in _SIGNATURES:
        if pattern.search(text):
            return vendor
    return ""
```

Do not add `cdn-cgi/challenge-platform`: Cloudflare injects that script into
normal pages too. Do not add CAPTCHA markers (`g-recaptcha`, `hcaptcha`): real
login pages use them.

### Step 2: call it from the classifiers

1. `harness/validators/idor_read_validator.py`
   - Add `from harness.intermediary_block import intermediary_block` next to the other
     `from harness...` imports (about line 54).
   - In `_denial`, make the first statement of the body:
     ```python
     if intermediary_block(body):
         return ""   # VG-1: a WAF/CDN page, not the application's answer
     ```
   - At the call site `denied = _denial(s_a, b_a, loc_a)` (about line 523), insert
     **before** it, at the same indentation:
     ```python
     blocker = intermediary_block(b_a)
     if blocker:
         candidate = candidate or (
             f"the unauthenticated control read of the foreign object answered HTTP {s_a} "
             f"with a {blocker} block page, written by an intermediary rather than the "
             f"application, so the object was not shown to be protected")
         continue
     ```
2. `harness/validators/auth_sequence_support.py`
   - Add the same import near the top.
   - In `_anonymous_denial`, right after the existing
     `from harness.missing_auth_probe import _LOGIN_PAGE` line, add the same
     two-line `if intermediary_block(body): return ""` guard.
   - In `_token_denial`, make the first statement:
     ```python
     if intermediary_block(resp.text or ""):
         return ""   # VG-1: before the 2xx-without-identifier rule below
     ```
     This one matters most: without it a 200 challenge page with no account name
     is read as "token revoked" and refutes the finding.

Do **not** change `harness/spa_navigation.py` (`_denial_in_place`, and the
`status >= 400` "guarded" rule near line 522). Changing how routes count as
guarded changes crawl coverage: that is an owner decision.

### Step 3: unit tests

Create `harness/test_intermediary_block.py` (plain `unittest`). Put the sample
bodies in module constants so the caller tests can import them:

```python
CLOUDFLARE_BLOCK = ('<!DOCTYPE html><title>Attention Required! | Cloudflare</title>'
                    '<div id="cf-error-details">Sorry, you have been blocked</div>'
                    '<span>Cloudflare Ray ID: 8a1b2c3d4e5f6a7b</span>')
CLOUDFLARE_CHALLENGE = ("<html><head><title>Just a moment...</title>"
                        "<script>window._cf_chl_opt={cvId:'3'}</script>")
AKAMAI_BLOCK = ('<HTML><HEAD>\n<TITLE>Access Denied</TITLE>\n</HEAD><BODY>\n<H1>Access Denied</H1>\n'
                'You don\'t have permission to access "http&#58;&#47;&#47;shop&#46;test&#47;orders&#47;2" '
                'on this server.<P>\nReference&#32;&#35;18&#46;4a3d3e17&#46;1699999999&#46;1a2b3c4d\n'
                '</BODY>\n</HTML>')
CLOUDFRONT_BLOCK = ("<H1>403 ERROR</H1><H2>The request could not be satisfied.</H2>"
                    "Request blocked. Generated by cloudfront (CloudFront) Request ID: abc==")
IMPERVA_BLOCK = "<html><body>Request unsuccessful. Incapsula incident ID: 1230004501234-123456</body></html>"
SUCURI_BLOCK = "<title>Sucuri WebSite Firewall - Access Denied</title>"
F5_BLOCK = ("<html><head><title>Request Rejected</title></head><body>The requested URL was "
            "rejected. Please consult with your administrator.<br>Your support ID is: 1234</body></html>")
MODSEC_BLOCK = ("<h1>Not Acceptable!</h1><p>An appropriate representation of the requested resource "
                "could not be found on this server. This error was generated by Mod_Security.</p>")
```

Tests to write (one `test_` method each, `subTest` for lists):

1. Each sample above returns its vendor (`"Cloudflare"` for both Cloudflare samples).
2. These application pages return `""`: `"Forbidden"`, `"Access denied"`,
   `"<h1>403 Forbidden</h1>"`, `"Please log in"`, a login form containing
   `<div class='g-recaptcha'></div>`, Apache's
   `"<p>You don't have permission to access /admin on this server.</p><address>Apache/2.4.58</address>"`,
   a page with `<script src='/cdn-cgi/challenge-platform/h/b/scripts/jsd/main.js'></script><h1>Sign in</h1>`,
   `"Order reference #12345 shipped"`, `""`, and `None`.
3. `_denial(403, CLOUDFLARE_BLOCK, "")` is `""` and `_denial(403, "Forbidden", "")` is
   `"HTTP 403"` (import `_denial` from `harness.validators.idor_read_validator`).
4. `_anonymous_denial(403, AKAMAI_BLOCK, "")` is `""` and
   `_anonymous_denial(403, "Forbidden", "")` is `"HTTP 403"`.
5. `_token_denial` with a fake response (`types.SimpleNamespace(status_code=200,
   text=SUCURI_BLOCK, headers={})`) and identifiers `{"alice"}` is `""`; with text
   `"<html>home</html>"` it is `"HTTP 200 without the account's identifier"`
   (negative control: the old rule still works).

### Step 4: caller-level tests

These go through the real validators. Add methods to existing classes; do not
change the existing methods.

1. **IDOR** - `harness/test_confirmation_soundness_rvd.py`, class `IdorResidualCallerTests`.
   Its helper `self._verdict(anon_status, anon_text=..., anon_headers=...)` runs the
   IDOR validator with the given anonymous-control answer. Model your test on
   `test_anonymous_500_is_not_authorization_denial`:
   ```python
   def test_waf_block_page_is_not_authorization_denial(self):
       from harness.test_intermediary_block import CLOUDFLARE_BLOCK
       report, _sent = self._verdict(403, anon_text=CLOUDFLARE_BLOCK)
       self.assertFalse(report.confirmed, report.summary)
       self.assertEqual(report.status, "inconclusive", report.summary)
       self.assertIn("Cloudflare block page", report.evidence)
       self.assertNotIn("so the object is protected", report.evidence)
   ```
   Negative control: the existing `test_healthy_denials_mark_the_object_protected`
   (plain `403 "Forbidden"` is still a denial) must stay green. Run the whole class.
2. **Cookie logout** - `harness/test_auth_logout_invalidation.py`, fixture `_LogoutApp`.
   - Add a keyword argument `block_after_logout: bool = False` to `_LogoutApp.__init__`,
     store it, and add `self.logged_out = False`.
   - In the handler's `/logout` branch, set `app.logged_out = True` (under the existing
     `lock`).
   - In the `/my-account` branch, after the "session is valid -> 200" line and before
     the `302` to `/login`, add: if `app.block_after_logout and app.logged_out`, answer
     `403` with `CLOUDFLARE_BLOCK` (import it from `harness.test_intermediary_block`).
   - New test, modelled on `test_server_side_invalidation_is_not_confirmed`:
     `app = self._app(invalidates=True, block_after_logout=True)`; run it the same way;
     assert no report is confirmed, the only status is `"inconclusive"`,
     `"Logout invalidation unproven"` is in the summary, and `control_outcome` is not
     `"control_held"`.
   - Negative control: `test_server_side_invalidation_is_not_confirmed` stays green
     (default `block_after_logout=False`).
   - The anonymous control runs **before** the logout in the validator, so it still
     gets the normal `302` to `/login`. If your new test fails with a summary that is
     not about the replay after logout, stop and write down the summary.
3. **Bearer token** - `harness/test_oracle_gaps_auth_tokens.py`, fixture `_TokenApp`.
   Do the same with a keyword `challenge_after_revoke: bool = False`: after the token
   is revoked, the account read with that token answers **200** with
   `CLOUDFLARE_CHALLENGE` instead of the current denial. Model the test on
   `test_advertised_revocation_that_revokes_is_a_negative`; assert status
   `"inconclusive"`, `"Logout invalidation unproven"` in the summary, and
   `control_outcome != "control_held"`. Negative control: the existing test stays green.
   If you cannot find where `_TokenApp` answers a revoked token in under 15 minutes,
   skip this sub-step and record that in HANDOFF.md; sub-steps 1 and 2 are enough to commit.

A trial of steps 1, 2 and sub-steps 1 and 2 above was run on 2026-12-07 and then
reverted: both new caller tests failed before the change (the logout one returned
`not_confirmed` with a held control, which is the bug) and passed after it, and the
existing tests in the five modules below stayed green.

### Step 5: verify and commit

```sh
python -m unittest harness.test_intermediary_block harness.test_confirmation_soundness_rvd harness.test_auth_logout_invalidation harness.test_oracle_gaps_auth_tokens harness.test_idor_read_validator -v
```

Then the full suite, smoke, and the precondition test (see
[Running tests](#running-tests-without-flooding-your-context)). Commit the new
module, the two changed validators and the four test files.

---

## VG-2: validators declare their effects as data

### Why

What a validator does to the target (reads only, writes, bursts, out-of-band
callbacks, a browser, an external tool, a run identity's credentials) is written
only in comments in `harness/validators/registry.py`. Make it a class attribute
that a test checks against the code. This task **declares**; it does not
**enforce** (refusing a check because of its effects is an owner decision).

### Step 1: the vocabulary

Create `harness/validators/effects.py`:

```python
"""VG-2: what a validator may do to the target, declared as data.

Labels describe the most a validator MAY do on some path, not what one run did.
This is a declaration checked by harness/test_validator_effects.py; nothing
enforces it at dispatch (an owner decision, docs/VALIDATION_IMPROVEMENT_GUIDE.md).
"""
SENDS_NOTHING = "sends_nothing"        # decides from the captured exchange only
READS = "reads"                        # sends GET/HEAD/OPTIONS to the target
WRITES = "writes"                      # may send a non-read method (POST/PUT/PATCH/DELETE)
USES_CREDENTIALS = "uses_credentials"  # sends a run identity's session or token
BURST = "burst"                        # sends many requests back-to-back on purpose
OUT_OF_BAND = "out_of_band"            # needs a callback/collaborator listener
BROWSER = "browser"                    # drives a headless browser
EXTERNAL_TOOL = "external_tool"        # runs a host tool or container (sqlmap, ...)

ALL_EFFECTS = frozenset({SENDS_NOTHING, READS, WRITES, USES_CREDENTIALS, BURST,
                         OUT_OF_BAND, BROWSER, EXTERNAL_TOOL})
```

### Step 2: the base attribute

In `harness/validators/base.py`, class `Validator` (about line 201), add after
`mechanism_version: str = "1"`:

```python
    # VG-2: what this validator may do to the target (harness/validators/effects.py).
    # Every concrete validator overrides it; harness/test_validator_effects.py checks it.
    effects: frozenset[str] = frozenset()
```

Do not change `mechanism_version` anywhere: declaring effects does not change a mechanism.

### Step 3: write the test first

Create `harness/test_validator_effects.py`:

```python
"""VG-2: every validator declares its effects, and the declaration agrees with
mechanical signals in its module's source."""
import importlib
import inspect
import pkgutil
import re
import sys
import unittest

import harness.validators as pkg
from harness import global_throttle
from harness.validators import effects as fx
from harness.validators.base import Validator

# (ClassName, label) -> why that source signal does not mean that label.
# Each reason cites the line that shows it. More than 5 entries: stop and ask.
_EXCEPTIONS: dict[tuple[str, str], str] = {}

_SIGNALS = (
    (fx.WRITES, re.compile(r"allow_mutating_replay")),
    (fx.BROWSER, re.compile(r"browser_driver")),
    (fx.OUT_OF_BAND, re.compile(r"collaborator|oob_server|callback_url|interactsh", re.I)),
    (fx.EXTERNAL_TOOL, re.compile(r"\bsubprocess\b|\bdocker\b")),
)


def _concrete_validators():
    for info in pkgutil.iter_modules(pkg.__path__):
        importlib.import_module(f"harness.validators.{info.name}")
    seen, out, stack = set(), [], list(Validator.__subclasses__())
    while stack:
        cls = stack.pop()
        if cls in seen:
            continue
        seen.add(cls)
        stack.extend(cls.__subclasses__())
        # Test modules define fake validators; only the package's own count.
        if cls.__module__.startswith("harness.validators.") and not inspect.isabstract(cls):
            out.append(cls)
    return sorted(out, key=lambda c: (c.__module__, c.__name__))


class ValidatorEffectsTests(unittest.TestCase):
    def test_enumeration_finds_the_validators(self):
        self.assertGreaterEqual(len(_concrete_validators()), 50)

    def test_every_validator_declares_known_effects(self):
        for cls in _concrete_validators():
            with self.subTest(validator=cls.__name__):
                self.assertTrue(cls.effects, "no effects declared")
                self.assertLessEqual(set(cls.effects), fx.ALL_EFFECTS)

    def test_sends_nothing_is_exclusive_and_passive(self):
        for cls in _concrete_validators():
            with self.subTest(validator=cls.__name__):
                if fx.SENDS_NOTHING in cls.effects:
                    self.assertEqual(cls.effects, frozenset({fx.SENDS_NOTHING}))
                    self.assertFalse(cls.active)
                if cls.active:
                    self.assertTrue(cls.effects & {fx.READS, fx.WRITES},
                                    "an active validator sends something")

    def test_source_signals_are_declared(self):
        for cls in _concrete_validators():
            source = inspect.getsource(sys.modules[cls.__module__])
            for label, pattern in _SIGNALS:
                if pattern.search(source) and (cls.__name__, label) not in _EXCEPTIONS:
                    with self.subTest(validator=cls.__name__, label=label):
                        self.assertIn(label, cls.effects)

    def test_paced_burst_validators_declare_burst(self):
        for cls in _concrete_validators():
            if cls.name in global_throttle.BURST_CAPABILITIES:
                with self.subTest(validator=cls.__name__):
                    self.assertIn(fx.BURST, cls.effects)

    def test_exceptions_are_not_stale(self):
        names = {c.__name__ for c in _concrete_validators()}
        for (name, label), why in _EXCEPTIONS.items():
            with self.subTest(name=name, label=label):
                self.assertIn(name, names)
                self.assertIn(label, fx.ALL_EFFECTS)
                self.assertTrue(why.strip())
```

Run it: `python -m unittest harness.test_validator_effects -v`. Everything except
`test_enumeration_finds_the_validators` and `test_exceptions_are_not_stale` fails
now (about 130 failures on 2026-12-07). That is expected. If you see
`AttributeError: ... has no attribute 'effects'`, Step 2 is missing. (On 2026-12-07 the enumeration found 50 classes; the
registry itself builds 49, because `CrossIdentityValidator` is built elsewhere.)

Negative control for the test itself: after Step 4 passes, temporarily remove
`fx.WRITES` from one validator that uses `allow_mutating_replay` and check that
`test_source_signals_are_declared` fails for it. Put it back. Write the result in
HANDOFF.md.

### Step 4: declare, one validator at a time

In each validator module add `from . import effects as fx` with the other
relative imports, and in the class body, next to `name`/`active`:

```python
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
```

How to choose labels for one validator (read its `validate` method and the
helpers it calls; about 5 minutes each):

- It never sends (no client, no transport, no `_send`): `{fx.SENDS_NOTHING}` only.
- It sends: `fx.READS`. Add `fx.WRITES` if any path sends a non-GET/HEAD/OPTIONS
  method, or the module mentions `allow_mutating_replay`.
- `fx.USES_CREDENTIALS` if any path sends with a run identity's session
  (`session_ref=`, `sessions.`, `identities(`, `login(`) or the captured
  `Cookie`/`Authorization` header.
- `fx.BURST` if it sends many requests at once on purpose (races, rate limits,
  smuggling). Required for the names in `global_throttle.BURST_CAPABILITIES`.
- `fx.OUT_OF_BAND`, `fx.BROWSER`, `fx.EXTERNAL_TOOL` as their comments say.

Starting signals, from a grep on 2026-12-07 (A = `active = True`, P = passive;
`?` = the word appears, read the code to decide; this is **not** the answer):

| Module | A/P | Signals |
|---|---|---|
| api_security_validator | A | write? cred? |
| auth_sequence_validator | A | write? cred? |
| browser_xss_validator | A | browser? tool? cred? |
| business_flow_validator | A | burst? write? cred? |
| challenge_echo_validator | A | write? |
| client_trust_validator | A | write? |
| command_injection_validator | A | write? oob? |
| content_exposure_validator | P | - |
| cors_validator | A | write? |
| cross_identity_validator | A | write? cred? |
| crypto_validator | A | - |
| csp_validator | A | cred? |
| csrf_validator | A | write? browser? |
| deserialization_oob_validator | A | write? oob? |
| deserialization_validator | P | oob? cred? |
| dom_xss_validator | A | browser? cred? |
| error_handling_validator | P | cred? |
| file_upload_validator | A | write? |
| header_injection_validator | A | - |
| http_request_smuggling_validator | A | (burst list) cred? |
| idor_read_validator | A | write? cred? |
| jwt_forge_validator | A | cred? |
| nosql_validator | A | write? tool? cred? |
| oauth_validator | A | - |
| open_redirect_validator | A | oob? |
| password_change_validator | A | write? cred? |
| path_traversal_validator | A | write? |
| race_condition_validator | A | (burst list) write? |
| rate_limit_validator | A | burst? write? cred? |
| recon_validator | A | tool? cred? |
| reset_token_validator | A | write? |
| security_headers_validator | P | cred? |
| sequence_validator | A | write? tool? cred? |
| ssrf_validator | A | write? oob? tool? |
| ssti_validator | A | write? |
| stored_xss_validator | A | write? browser? tool? cred? |
| subdomain_takeover_validator | A | - |
| toctou_validator | A | (burst list) write? tool? |
| verb_tamper_validator | A | write? |
| verbose_error_validator | P | - |
| web_cache_poisoning_validator | A | - |
| websocket_validator | A | - |
| write_integrity_validator | A | write? cred? |
| xxe_validator | A | write? oob? |
| sqlmap | A | write? tool? |

Some modules hold more than one validator class; `test_source_signals_are_declared`
reads the whole module, so a class that really does not have the effect needs an
`_EXCEPTIONS` entry with a reason that cites a line.

Commit in batches of about ten validators, each batch with the suite run on the
changed modules (`python -m unittest harness.test_validator_effects` plus each
changed validator's own `harness/test_<name>.py` if it exists). The full suite
once at the end.

### Stop points for VG-2

- A passive (`active = False`) validator that sends requests: declare what it
  does (`fx.READS`, not `fx.SENDS_NOTHING`), do **not** change `active`, and list it
  in HANDOFF.md as a question for the owner.
- An active validator that sends nothing: same; do not change `active`.
- You need more than 5 `_EXCEPTIONS` entries: stop and ask.

---

## VG-3: cross-negative matrix over the leg self-test fixture

### Why

`harness/leg_self_test.py` checks each leg against its **own** vulnerable endpoint
and its **own** paired safe endpoint. It never checks a leg against the other legs'
safe endpoints, where a sloppy oracle could confirm on an unrelated benign page.
This task adds a test only; no production code changes.

### How it works

`run_self_test(cases=..., report_out=report)` runs each `LegCase`: positive probe on
`build_tp`, then the negative control on `build_neg`, and writes
`report[marker] = {"status", "reason"}`. A cross case keeps a leg's own `build_tp`
(so the positive still confirms) and swaps in **another** case's `build_neg`. If
the leg confirms on that foreign safe endpoint, the reason reads
`the negative control returned 'confirmed', ...`. That is a false positive.

A prototype of this ran on 2026-12-07: 13 cases, 8 live; 96 cross cases in 2.7 s;
17 executed refutations, 67 skipped (the leg did not apply), 12 inconclusive, and
**no** false positives.

### The test

Create `harness/test_leg_cross_negatives.py`:

```python
"""VG-3: a leg that passes its own self-test must not confirm on any other
leg's safe endpoint. Test-only; uses the owned loopback fixture."""
import logging
import unittest

from harness import leg_self_test as lst
from harness.validators.base import ValidationResult

_MIN_EXECUTED = 5   # 17 observed on 2026-12-07; set to about half what you observe


def _both(first, second):
    def run(base_url):
        for setup in (first, second):
            if setup:
                setup(base_url)
    return run


def cross_cases(own_cases, all_cases):
    return [own._replace(marker=f"{own.marker} @ {other.marker}",
                         build_neg=other.build_neg,
                         setup=_both(own.setup, other.setup))
            for own in own_cases for other in all_cases if other.marker != own.marker]


def false_positives(report):
    return sorted(m for m, v in report.items() if "returned 'confirmed'" in v["reason"])


def executed_refutations(report):
    return [m for m, v in report.items() if v["status"] == "live"]


class _AlwaysConfirms:
    """Defect injection: an oracle that confirms everything."""
    name = "always_confirms"

    async def validate(self, finding, exchange):
        return ValidationResult(self.name, "confirmed", "xss", confidence=0.9,
                                confirmed=True, summary="planted defect")


class CrossNegativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._wz = logging.getLogger("werkzeug")
        cls._level = cls._wz.level
        cls._wz.setLevel(logging.ERROR)
        cls.cases = lst._default_cases()
        plain = {}
        lst.run_self_test(cases=cls.cases, report_out=plain)
        cls.live = [c for c in cls.cases if plain.get(c.marker, {}).get("status") == "live"]

    @classmethod
    def tearDownClass(cls):
        cls._wz.setLevel(cls._level)

    def test_some_legs_pass_their_own_self_test(self):
        self.assertTrue(self.live, "no leg passed its own self-test; the fixture did not run")

    def test_no_leg_confirms_on_another_legs_safe_endpoint(self):
        report = {}
        lst.run_self_test(cases=cross_cases(self.live, self.cases), report_out=report)
        self.assertEqual([], false_positives(report))
        self.assertGreaterEqual(len(executed_refutations(report)), _MIN_EXECUTED, report)

    def test_planted_always_confirming_leg_is_caught(self):
        # Negative control: the matrix must flag an oracle that confirms everything.
        first = self.cases[0]
        planted = first._replace(marker="planted", finding_class="xss",
                                 validator_factory=_AlwaysConfirms, setup=None,
                                 available=lambda: True)
        report = {}
        lst.run_self_test(cases=cross_cases([planted], self.cases), report_out=report)
        self.assertEqual(len(self.cases), len(false_positives(report)))
```

Run: `python -m unittest harness.test_leg_cross_negatives -v` (about 10 s; the
fixture prints one line per request, which is normal). The code above was run as
written on 2026-12-07: 3 tests, OK. Then set
`_MIN_EXECUTED` to about half the executed count you see (print
`len(executed_refutations(report))` once while writing it; remove the print).

### If it finds a false positive

Do **not** fix the validator in this task and do **not** add an allowlist. Commit
nothing; write the marker pair and the reason in HANDOFF.md and stop. A real false
positive is a finding for the owner.

### Stop points for VG-3

- The test takes more than 60 s: stop; record the time.
- A case raises (status `"error"`) for every foreign endpoint: record which.

---

## VG-4: park an origin after 429/503, honouring Retry-After (off by default)

### Why

Today only the iterative agent stops on distress statuses
(`_DISTRESS_STATUSES` in `harness/iterative_agent.py`, about line 516). The
transport keeps sending at the configured pace after the target says "slow down".
This task adds a per-origin "park" that the transport waits out before its next
send to that origin. It is **off** in `config.yaml`. It does **not** resend the
refused request (that is an owner decision): the validator still sees the 429/503.

### Step 1: the pacer (pure logic, injectable clock)

Create `harness/adaptive_pacing.py` with:

- a class `OriginPacer` with `__init__(self, *, enabled=False, max_park_s=30.0,
  default_park_s=2.0, clock=time.monotonic)`;
- `observe(self, origin: str, status: int, retry_after: str | None) -> float`:
  does nothing and returns `0.0` when disabled or `origin` is empty. For status 429
  or 503: park the origin until `clock() + park` and return `park`, where `park` is
  - the `Retry-After` value if it parses: an integer number of seconds, or an HTTP
    date (`email.utils.parsedate_to_datetime`, minus the current UTC time); then
  - otherwise `default_park_s * 2 ** (streak - 1)`, where `streak` counts that
    origin's consecutive 429/503 answers;
  - always clamped to `[0, max_park_s]`.
  Any other status resets that origin's streak and returns `0.0`. Do **not** treat
  500, 502 or 504 as distress here: payloads cause them.
- `wait_for(self, origin: str) -> float`: seconds until the origin's park ends,
  `0.0` if not parked or disabled.
- `stats(self) -> dict`: `{"enabled", "parks", "total_park_s", "max_park_s_seen"}`.
- Keep a `threading.Lock` around the per-origin dict (it is shared by every event
  loop, like the buckets in `harness/global_throttle.py`), and never hold it across
  an `await`.
- A module singleton `pacer = OriginPacer()`, a function
  `configure(cfg: dict) -> None` that replaces it from
  `{"enabled", "max_park_seconds", "default_park_seconds"}`, and
  `async def pause(origin: str, cancel) -> float` that sleeps
  `pacer.wait_for(origin)` in slices of at most 1 s, stops early if
  `cancel.cancelled` is true, and returns the seconds it slept. Call the sleep
  through a module-level alias `_sleep = asyncio.sleep` so tests can patch it.

### Step 2: unit tests

`harness/test_adaptive_pacing.py`, with a fake clock (a list you advance):

1. Disabled: `observe(..., 429, "5")` returns 0 and `wait_for` stays 0.
2. `Retry-After: 3` -> `wait_for` is 3; after advancing the clock 3 s it is 0.
3. An HTTP-date `Retry-After` 10 s ahead -> about 10 (assert between 9 and 10).
4. Missing or garbage `Retry-After` -> 2, then 4, then 8, capped at `max_park_s`.
5. A 200 between two 429s resets the streak (back to 2).
6. `Retry-After: 99999` is clamped to `max_park_s`.
7. 500, 502 and 504 never park.
8. Two origins are independent.

### Step 3: wire it into the transport

1. `harness/global_throttle.py`: add a public function
   `def is_unpaced() -> bool: return _UNPACED.get()` next to `unpaced()`.
2. `harness/run_context.py`, in `TargetTransport._execute`, inside the block that
   starts `if getattr(ctx.budget, "remaining", None) != 0:` (about line 568), **before**
   `await global_throttle.acquire_origin(...)`:
   ```python
   if not global_throttle.is_unpaced():
       from harness import adaptive_pacing
       await adaptive_pacing.pause(ScopePolicy.origin_of(url), ctx.cancel)
   ```
   The existing cancel check right after `acquire_origin` then still applies.
3. Same method, right after the existing lines
   `self.sent_count += 1` / `for counter in _ambient_send_counters.get(): counter[0] += 1`:
   ```python
   if not global_throttle.is_unpaced():
       from harness import adaptive_pacing
       adaptive_pacing.pacer.observe(ScopePolicy.origin_of(url), resp.status_code,
                                     resp.headers.get("retry-after"))
   ```
4. `harness/orchestrator.py`, right after
   `global_throttle.configure(_throttle_cfg.get("max_requests_per_second", 0))`
   (about line 287):
   ```python
   from harness import adaptive_pacing
   adaptive_pacing.configure(_throttle_cfg.get("adaptive") or {})
   ```
5. `harness/config.yaml`, under the existing `throttle:` key:
   ```yaml
     adaptive:                    # VG-4: park an origin after 429/503 (Retry-After honoured)
       enabled: false
       max_park_seconds: 30
       default_park_seconds: 2
   ```
   Then run `python -m unittest harness.test_config_schema`.

### Step 4: caller-level test

`harness/test_adaptive_pacing_transport.py`, modelled on `harness/test_run_context.py`
(its `_Fixture` HTTP server and `_ctx()` helper: copy the pattern, do not import
private names from that test). Your handler answers the first `GET /a` with
`429` and header `Retry-After: 1`, and everything else with `200`.

- `setUp`: `adaptive_pacing.configure({"enabled": True, "max_park_seconds": 5})`;
  `tearDown`: `adaptive_pacing.configure({})` (back to disabled). Patch
  `harness.adaptive_pacing._sleep` with an async fake that records its argument.
- Test 1: send `GET /a` then `GET /b` through
  `ctx.executor().execute(TypedRequest("GET", url), capability="probe")`. The first
  returns status 429 (the transport does not resend); the second recorded a pause
  greater than 0 and at most 1.
- Test 2 (negative control): pacer disabled -> no pause recorded, both requests sent.
- Test 3: the same sends inside `with global_throttle.unpaced():` -> no pause.
- Test 4: a 200-only server -> no pause.

### Step 5: verify and commit

The four new or changed test modules, `harness.test_run_context`,
`harness.test_global_throttle`, `harness.test_config_schema`, then the full suite,
smoke and the precondition test. Check `git diff harness/config.yaml` shows only
the four added lines, with `enabled: false`.

### Stop points for VG-4

- Any existing transport test fails: stop. Do not adjust it.
- You find yourself adding a resend or a retry loop: stop; that is an owner decision.

---

## Owner decisions: do not implement

Each of these changes what counts as proof, what is sent, or what is reported.
Write them in HANDOFF.md if a task makes one look necessary; do not build them.

1. Turning the N-of-N oracle on by default (`oracle.enabled`).
2. Enforcing VG-2 effects at dispatch (refusing checks by effect or by program rules).
3. Resending a request after a park, or any transport-wide retry on 429/503.
4. Treating block pages differently in SPA route classification (`harness/spa_navigation.py`).
5. Grouping or merging findings before proof (reconciliation across agents).
6. A general differential leg (comparing two identities' answers for any route).
7. Severity for out-of-band-only confirmations.
8. What `confirmed=True` from sqlmap means for the proof tier.
9. Removing the raw-client fallbacks in validators.
10. A mail sink for email-based flows (WG-5).
11. Tokenizing data before it reaches a cloud model.
12. Exporting findings to Burp's issue list (Java; needs a JDK build to verify).

## When to stop and ask

Stop, write HANDOFF.md, and end the session when:

- a file, function or test this guide names is gone or does something different;
- an existing test fails after your change and you cannot see why in 15 minutes;
- the change would make any check confirm more, or refute more, than before;
- you need to change a file the task does not name;
- you are near 150k tokens of context.

## HANDOFF.md template

```markdown
# <task id>: <one line>

Base commit: <sha>   Branch: <branch>   Date: <yyyy-mm-dd>

## Done
- <file>: <what changed, one line>

## Verification (commands run in this checkout, with results)
- `python -m unittest <modules>`: <Ran N, OK / failures>
- `python -m harness.suite full`: <exit code, counts from the summary grep>
- `python -m harness.suite smoke`: <result>
- `python -m unittest harness.test_orchestrator_precondition`: <result>
- Negative control: <which test, what it showed>

## Not done / stopped because
- <item>: <why>

## Questions for the owner
- <question>

## Exact next step
<one sentence a fresh session can act on>
```
