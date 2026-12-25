# HANDOFF: unlabelled secrets are masked before a model on another machine sees them (P03)

Branch `claude/p03-secret-filter`, base `ffad865a` (it contains P02). Not merged. No new target traffic: this
batch only changes what a hosted model receives, and refuses some requests.

## Per requirement

1. **Where.** `cloud_redaction.redact_pair`, reached only for an off-machine destination, for every role and for a
   coordinator on its own `provider:`. A prompt to this machine or to `own_hosts` is byte for byte the same (test).
2. **What.** `unlabelled_secrets.mask`: PEM private keys (`PRIVATEKEY`), issuers' key formats (`APIKEY`), and strings
   of 20 or more characters that look random (`RANDOM`), scored by `random_strings.py`. Numbered as before; a value
   that is percent-encoded, escaped or split by a line break gets the placeholder of the plain value.
3. **What stays.** The rules with examples: the docstring of `unlabelled_secrets.py` and USER_MANUAL section 5.
4. **Measured.** Below. Reproduce: `python -m harness.testing_fixtures.secret_sample report` (5 s).
5. **Switch.** `ollama.mask_unlabelled_secrets: true`. Off gives the earlier masking. Counts per kind:
   `cloud_redacted_by_kind` in the run's model metrics, beside `cloud_redacted`.
6. **Speed.** 1 MB: the manual's text 0.29 s, API JSON 0.29 s, a prompt of nothing but secrets 0.95 s. 24 hostile
   inputs are tested. Three older patterns were rewritten so that they read the text once; a test compares them with
   the originals on random text.
7. **Placeholders.** Before: `http_send` with `[REDACTED-JWT-1]` in a query and a header sent both to the target (run on
   the base commit). Now `masked_values.refusal` blocks it, before budget is used, in the run's transport and its
   bursts, wire sends, the safety gate, the browser's router and the unsafe agent's sending and shell tools. Also
   percent-encoded, in base64 or in hex. The refusal tells the agent to replay by `base_ref`, which has the real value.
8. **Docs.** USER_MANUAL section 5, SECURITY, LIMITATIONS, the setting's comment, the stub.

## Measured: caught and wrongly masked

Generated secrets of 20 to 64 characters, 2,000 per kind and part; "caught" means no 8 characters in a row are left.

| Kind | Tuning part | Held back |
|---|---|---|
| hex, lower and upper case | 4000 of 4000 | 4000 of 4000 |
| letters and digits; one case and digits; base32 | 8000 of 8000 | 8000 of 8000 |
| mixed-case letters | 1999 of 2000 | 2000 of 2000 |
| lower-case letters | 2000 of 2000 | 2000 of 2000 |
| base64 | 2000 of 2000 | 1999 of 2000 |
| base64url | 2000 of 2000 | 1999 of 2000 |

| Must stay readable | Tuning part, changed | Held back, changed |
|---|---|---|
| 15 kinds (ids, hashes in names, ETags, classes, encoded objects, markers), 500 each | 0 of 7500 | 0 of 7500 |
| Repository tokens, all | 279 of 69030 (0.40 %) | 127 of 35235 (0.36 %) |
| Repository tokens of 20 or more characters | 279 of 20427 (1.37 %) | 127 of 10387 (1.22 %) |

**The first target is missed by a hair**: 3 of 40,000 were not caught whole (0.0075 %), so not "every" one. The second is met.
Most repository tokens counted as masked are really random (digests, test keys, certificate lines). Read by hand, 6 of the
127 held-back ones were ordinary, for example `__requestverificationtoken` and `repositoryformatversion`.

The rule was final before the held-back part was first looked at, with one exception: that look showed GitHub advisory
ids in a URL being masked. They now stay. The table was measured again after that; no other rule or threshold changed.

## Trade-offs

- Long random ids that are neither a UUID, a number nor a record id (next section) are masked. An agent on a hosted model
  can compare them, not write them out.
- Not found: secrets under 20 characters, made of words, in the form of a UUID, in compressed data, raw bytes in a
  serialised object, and one wrapped over lines when its first half stands alone on its line.
- PNG, GIF, JPEG, ZIP and GZIP data in base64 keep their first bytes, which name the type; the rest is masked.

## Second round: record ids, and `[REDACTED-SECRET]`

**Record ids** (`record_ids.py`). MongoDB ids, ULIDs, CUIDs and KSUIDs stay readable by format, with a creation time from
2009 to 2040, and by place: a whole path segment; a whole query, form or JSON value whose name ends in id, uuid, guid or
ref; an element of an array under the plural. Never when that name, or the path segment before, speaks of a secret.

Random secrets that now pass, of 4,000 each (`python -m harness.testing_fixtures.secret_sample ids`); the four places
give the same number:

| Random string | In a record id's place | Anywhere else |
|---|---|---|
| 24 hex digits | 965 (24.1 %) | 0 |
| 27 letters and digits (KSUID) | 453 (11.3 %) | 0 |
| 25 lower-case letters and digits (CUID) | 35 (0.9 %) | 0 |
| 26 of base32 (ULID) | 2 (0.05 %) | 0 |

The first round's estimate of 1 in 8 was for a shorter range of years. `authorityId` and the like are still masked by the
older rule for names that contain "auth".

**`[REDACTED-SECRET]`** is refused, for every model, where a model proposes it: the unsafe agent's sending and shell tools,
and the iterative agent's name, parameter and value. It is not refused in the shared transport, because the harness's
own flows send it:

- `issue_retest`: replays the stored, sanitised capture. Run on loopback: the target got `?q=apple&csrf=[REDACTED-SECRET]` and the
  retest gave a verdict. Refused there, such a retest would end as `could_not_test`. A test now holds this.
- By reading the code, not run: the create request that `self_ownership` and the access matrix draft from a body with its
  secret fields replaced, used by the experiments; and a resumed run's journal, which replaces credentials in captures.

## Deviations

- The checkout was behind its remote branch and lacked the brief and P02; it was fast-forwarded to `ffad865a`.
- The refusal of requirement 7 is not behind the switch: placeholders exist without it too.
- `[REDACTED-SECRET]` is refused only in what a model proposes (section above).
- A shell command that builds a placeholder at run time is not recognised; the command's text is checked.
- Playwright 1.63.0, as CI installs it: `requirements.lock` does not contain it.

## Files

New: `random_strings.py`, `record_ids.py`, `test_record_ids.py`, `unlabelled_secrets.py`, `masked_values.py`, `testing_fixtures/secret_sample.py`,
`test_unlabelled_secrets.py`, `test_unlabelled_secrets_wire.py`, `test_masked_values.py`. Changed: `cloud_redaction`,
`model_access`, `ollama_client`, `ollama_client_metrics`, both providers, `llm_provider`, `run_context_send`, `wire_raw`,
`safety_gate`, `browser_driver_policy`, `browser_driver_router`, `unsafe_agent/executor`, `unsafe_agent/traffic`,
`config.yaml`, the stub, the import layers.

## Proposed changelog lines

- Added: a prompt that leaves this machine no longer carries unlabelled secrets: private keys, more issuers' key formats and
  random-looking strings of 20 or more characters are masked (`ollama.mask_unlabelled_secrets`, on). Personal data is
  still sent. Ids stay readable, MongoDB ids, ULIDs, CUIDs and KSUIDs only where a record id stands.
- Changed: a request that repeats a masked value (`[REDACTED-...-1]`) is refused instead of sent to the target. A model's
  proposal that repeats `[REDACTED-SECRET]` is refused too, for local models as well.
- Fixed: masking a prompt takes time in proportion to its length, whatever the page in it holds.

## Verification

Linux, Python 3.14.6, `requirements.lock` plus Playwright 1.63.0, a new worktree of `b3192cdd` (later commits change
this file only).

- `python -m harness.suite full`: **exit 0**. 655 modules, 10162 tests, 10 skipped, 0 failed; the coverage gate; 38
  native tests; 453 evaluation tests (18 skipped); 60 evaluation-integrity tests.
- `python -m harness.suite smoke`: exit 0, 302 tests. `python -m unittest harness.test_orchestrator_precondition`: exit 0,
  74 tests. Both on `a780a177`, one test-only commit earlier.
- ruff, mypy, import rules, error policy, history references, the settings stub: pass.
- The full suite ran three times to the end. The first failed two size limits (`SafetyGate.authorize`, `_grown`; both made
  smaller). The second passed every module but exited 1: `test_masked_values` opened the real store. It has a
  temporary one now.
- Deliberate breaks: 54, one at a time, each of the three new modules run after it. The first pass caught 45, one of them
  only because the break itself was invalid. The nine others got a test or a direct check, the invalid one was
  redone, and all 54 are caught now. They cover the switch per client, each refusal, each keep-rule, each masking rule,
  local prompts being masked, and the counts.

Second round (base merged up to `877da589`): the full suite was not repeated, as agreed; it runs on the combined commit.
36 touched modules pass, each in its own process; the static checks pass. 26 further deliberate breaks: 23 caught at once; one
of the other three showed a gap (`"orderId": "<id> and more"` was kept), now fixed; all 26 are caught.

## Not tested

A real hosted model, and how masking changes what it finds; Windows; the sandbox container (the shell refusal was
tested with a stand-in launcher).

## Questions for the owner

1. Should `issue_retest` and the drafted creates stop sending `[REDACTED-SECRET]`? Recommended: decide per flow, separately. A
   retest without its token could say so instead of sending a wrong one.
