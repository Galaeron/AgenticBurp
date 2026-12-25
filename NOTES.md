# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-25: five fix groups combined on `claude/tender-darwin-8xspa9`
- Holds `main` at `5cbd308a` plus: no unasked state-changing requests (A), exclusions on every channel (B), checks that
  write to the target (C), proof-grade confirmations (D), settings files and local model clients (E). Detail:
  CHANGELOG.md, "Safer active testing, and settings that cannot fail silently".
- The owner approved merging the five groups into `main` once their Windows run passes. `60f0d34d` passed every test but
  one created the real store file; the merge is `60f0d34d` plus that test's fix. Later commits here are plan files.
- New: `harness/destructive_urls.py`, `admitted_socket.py`, `config_yaml.py`, `config_names.py`; docs/API.md and
  docs/HOW_IT_WORKS.md (moved out of the README). New setting, off: `engagement.discovery_state_changing`.

## Verification
- Each group: its own full suite on Linux, Python 3.14.6 with the lock, none failed. The combined commit: full suite here
  and on Windows; read the newest manual CI run on this branch.
- Not run: any live target, the Burp jar loaded in Burp, a clean-machine install.

## Next (exact)
1. Read that Windows run. Red: fix first. Green: merge exactly that commit into `main` (merge commit, normal push).
2. Read the next nightly run on `main`: only it runs all modules in one process, where one can break another.
3. Owner: stop the harness, copy `harness/harness_state.db` somewhere safe, `pip install -r harness/requirements.lock`,
   rebuild and reload the Burp jar (the jar and harness upgrade together), then start. A repeated section or a wrong
   name in `config.local.yaml` now stops the start with a message.
4. Then the later batches of the 2026-12-24 review (owner-local notes) and the five approved ideas: the clean-twin
   false-positive test, BN-4, a stuck-agent supervisor (off), an unlabelled-secret filter, GraphQL suggestions.
   Merging them needs the owner's approval again.
5. The full borrow plan (requested 2026-12-25): [PLAN.md](.test-work/full-borrow-20261225/PLAN.md), 53 batches, rules in its
   CONTRACT.md. It includes the five ideas. No batch is started; the first two briefs exist.
6. `function_level` stays off until a live trial. WG-5 waits for a test mailbox. `blind-target-2` is no longer blind:
   make a new target before the next blind benchmark.
