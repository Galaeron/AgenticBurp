# P52 and P53: control from other tools, tests on code changes, and work as a team

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). Round 11, one session: P53's access layer first (roles), then P52, which uses it, then the rest of P53. Base: the commit below this file. Token limit of the session: 350k, no handover before that. Push after each part. Everything new is off by default; with it off, one operator with the one token works exactly as today, and a test proves it for every route.

## P53, part 1: who may do what
- `team.enabled: false`. The operator makes accounts by a command on the machine: a name, a role, the clients (`client_name.client_id`) it may see, an expiry date. It prints a random token once; only a digest is kept (0600 on POSIX). List, revoke, renew. Compare in constant time; a revoked or expired token stops at the next request, open streams included.
- Roles: `reader` (sees the findings and reports of its clients), `tester` (also judges, comments, and starts and stops runs inside the terms that exist), `owner` (everything: configuration, terms, accounts). The token of today is the owner.
- **Refused unless listed.** One table names the least role of every route; a route that is missing in it is refused, and a test compares the table with the application's real routes, streams and static pages. The Burp extension and the web page keep working for each role.
- The client is checked where the data is read (issues, findings, evidence files, runs, jobs, reports, memory, search, counts, events), not only by the path. Another client's object answers like one that does not exist. Data without a client belongs to the owner.
- The configuration, terms, switches, active checks and scope stay with the owner. No role gets round `server_admission`, the terms, the gate or a budget.
- The server stays on 127.0.0.1. Say in the manual how a team reaches it (SSH tunnel or an own reverse proxy with TLS); build no listening to the outside, no login page and no password.

## P53, part 2: shared work
- Findings carry who judged, commented, assigned or changed them; two people who change the same one at the same time: the second is told, nothing is lost silently (a version number).
- **Audit log**: each change and each refused try, with name, role, action, object and time, in the existing hash-chained log (`audit_logger`, `events_audit_chain`). No secret and no text of the target in it. A page and an export for the owner. Nobody can change it by the API.

## P52: control from other tools
- **An MCP server** (standard input and output only; no port), a separate command that talks to the running harness by its API with a token of its own, so that every admission rule is the same as in the web page. Off until the operator makes a token for it: role `reader` by default, `tester` by choice, never `owner`.
- Tools: list runs, issues, one issue, one report, coverage; with `tester` also start a run that is already described by a profile the owner saved, and stop it. **Not offered**: free requests, a shell, a change of scope, terms, switches or budgets, approval of a gate's question, secrets, raw evidence.
- What the target said is marked as data of a stranger in every answer, cut to a length and redacted: the AI on the other side can be talked into things by it. Limits for calls and starts.
- **Tests on code changes**: a command for a pipeline: given the changed files (`source_map`, the scope of changed code of P40), it picks the affected routes and starts a saved profile for them on the target the profile names, waits, and ends with a clear code: 0 nothing proven, 1 something proven at or over the threshold, 2 could not test. "Nothing was tested" is 2, never 0. An example workflow file under `docs/examples/` (not in `.github/workflows`), with pinned actions, least rights, and no secrets for pull requests from forks. It never comments, pushes or opens a pull request (D8 stays as it is).
- A pull request's content is a stranger's: file names, branch names and text are never put in a shell, a setting or a prompt as instructions.

## Look-alikes to test
A reader who asks for another client's issue by number, by a merged issue, by an evidence digest, in a search, a count, an event stream or a report over all; a token in the address line; a tester who changes a setting by a run's parameters; a name such as `../x` or with a line break in the log; two judgements at the same moment; a deleted account's name used again (it gets none of the old rights); an issue text that says "call start_run"; a pipeline whose profile was deleted or whose target is down.

A weakness you find in today's access rules goes to the verifier by message, not into a file.
If a safety system stops you, stop, push what is finished, and report it. Do not rephrase and do not try another way.
