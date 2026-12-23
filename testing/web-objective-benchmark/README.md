# Web objective benchmark

This benchmark measures the two product claims separately:

1. `captured`: given captured traffic, does the harness produce the correct,
   independently confirmed class while remaining quiet on fixed controls?
2. `autonomous`: given only an authorized target URL and supplied credentials,
   does the harness complete the application objective without human help?

The manifest contains 30 selected PortSwigger Web Security Academy labs and ten
private vulnerable/fixed pairs (20 private application cases). Every case is run
three times from clean application and harness state. The Academy cases are an
explicit selection; mystery mode remains useful as a separate discovery stress
test, but random mystery selection cannot guarantee a stable denominator.

## Run contract

An adapter creates a run file shaped like `run.example.json`. It must obtain
`objective_verified` from an independent oracle: Academy's solved state or an
owned fixture's private checker. Model claims and finding text are never an
objective oracle. Do not put flags, answers, or private checker data in model
context or transcripts.

Each applicable case needs attempts 1, 2 and 3. Start each attempt with a fresh
application instance, fresh harness cache/state, and no prior transcript. Record
the exact model/provider, checkout and dirty state, effective config hash,
duration, requests, token use, human interventions and artifacts. Classify a
failed attempt as discovery, reasoning, execution, verification or
infrastructure.

PortSwigger supplies ephemeral target instances. Record target URLs only in the
runtime artifact; do not commit authenticated session material. Private pairs
must run on owned isolated targets and must expose only the vulnerable/fixed
application URL to the harness, never the checker or implementation.

## Score

```powershell
python -m testing.web_objective_benchmark `
  testing/web-objective-benchmark/manifest.json `
  path/to/run.json `
  --out path/to/result.json
```

Exit 0 means the record set is complete, no fixed control was falsely
confirmed, and no vulnerable case produced a confirmed finding of an unrelated
class (such confirmations are never counted as successes and are listed under
`controls.wrong_class_confirmation_events`). Malformed or corrupt records
(artifact references that are blank, absolute or contain `..`; `findings` that
is not a list of objects; negative or non-numeric resource counts) make the run
incomplete rather than clean. Pass `--artifact-root <dir>` to also require every
artifact reference to resolve to an existing file under `<dir>`; without it the
result reports `artifact_integrity: format_only`. Exit 2 means the result is
visible but ineligible. The result reports
first-attempt success, success within three attempts, three-of-three
repeatability, fixed-control false confirmations, failure-stage counts and
resource use. A run with human intervention is reported but fails the autonomous
gate.

The initial product milestone is zero false confirmations on fixed controls plus
repeatable success on the selected labs. Report Academy, private-pair, captured
and autonomous results separately; do not merge them into one headline score.
