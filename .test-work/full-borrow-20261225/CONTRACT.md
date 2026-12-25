# Contract for every batch of the full borrow plan

The owner chose the implementers' model and effort in chat; the orchestrating session sets both when it
starts one. One implementer, one batch, one fresh session, one branch. The implementer never merges.

## Implementer

1. Read AGENTS.md, CURRENT_STATE.md, this file and your `BATCH.md`. Nothing else by default.
2. Branch from the commit `BATCH.md` names. Push only your own branch. No pull request, no force push.
3. **Off means unchanged.** New traffic, writes and outside contact ship off in `harness/config.yaml`. With
   the switch off, the requests a run sends are the same as before; a test proves it.
4. **Code confirms, never the model.** Each confirmation needs a positive fixture, a safe look-alike that
   stays unconfirmed, and a control sent in the same run. A status code alone never confirms.
5. All target traffic goes through the run's `TargetTransport` and the safety gate. Writes also need
   `allow_mutating_replay` and an entry in `mutating_ceiling_by_check`; they are restored, or the finding
   says what was left changed. A tool in a container uses the sandbox profile and the egress proxy.
6. Payloads do nothing but show a marker, a computed value or a call to our own listener. Nothing reads
   real secrets, deletes, persists or spreads.
7. A new check also updates: `categories.py`, `cwe_ids.py`, `confirmation_gate.py`, the coverage catalog and
   tracker tables, `execution_planes.py`, `cvss_profiles.py`, `validators/registry.py`, `docs/WRITE_CHECKS.md`
   if it writes, and the pinned counts. `git show 804e539 --stat` shows a full example. From P01 on, it
   also adds its safe look-alike to the clean-twin app.
8. Tests use fixtures on 127.0.0.1. No live target, no outside service, no real key.
9. Run each touched test module in its own process, then `python -m harness.suite smoke` and
   `python -m unittest harness.test_orchestrator_precondition`. Then run `python -m harness.suite full` once and
   report its exit code and counts.
10. Never skip, loosen or delete a test to get green. No module may pass 1,200 lines.
11. Do not edit CURRENT_STATE.md, NOTES.md or CHANGELOG.md: put your changelog lines in `HANDOFF.md`.
12. **This repository is public.** A weakness you find in the harness itself goes to the verifier by
    message, not into a commit, a handoff or a comment. No model names, keys or client data in any file.
13. End with `HANDOFF.md`: files changed, requests and writes per case, deviations, exact commands with
    results, what was not tested, questions for the owner.

Stop and report instead of guessing when the brief conflicts with the code, a decision (D1 to D8) is
missing, or the batch needs more than one session.

## Verifier

The verifier trusts no reported result. For each batch, on a fresh checkout of the branch:

1. **Diff against the brief.** Every requirement is met or listed as a deviation; nothing extra.
2. **Defaults.** `config.yaml` keeps new traffic off, and the off-state test compares what is sent.
3. **Reproduce.** Run the batch's tests, the clean twin, smoke, ruff, mypy, import rules and the settings stub.
4. **Break it on purpose.** Remove the control, then the proof condition, then the gate. A test must fail
   each time. If none does, the batch goes back.
5. **Try to fool it.** At least one safe page and one vulnerable page the implementer did not write.
6. **Safety.** No raw client, scope and ceilings hold, restore works, no secret in logs, evidence or prompts.
7. **Combine.** Merge the wave on the integration branch; full suite there and one Windows run.
8. **Report** to the owner in plain words: what passed, what went back, what is unproven. The owner
   approves every merge into `main`.

Two failed rounds on the same batch: the verifier stops it and brings the owner a choice.

## Status words

`planned`, `briefed`, `building`, `returned`, `verified` (steps 1 to 6), `combined` (step 7), `merged`,
`trialled` (a live run on an owned target showed it works). Only `trialled` supports a detection claim.
