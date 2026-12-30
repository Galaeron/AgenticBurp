# Working as a team

Off by default. With `team.enabled: false` there is one operator with one token, and an account's token
opens nothing. This page is for the operator who wants colleagues to read results or to start runs.

## Turn it on

1. In `harness/config.local.yaml`: `team: {enabled: true}`. Restart the server.
2. Say which client each host belongs to. A host and everything stored for it belong to one client at most:

   ```sh
   python -m harness.team_accounts assign shop.acme.example acme-2027
   python -m harness.team_accounts hosts
   ```

3. Make an account. The token is printed once; only its digest is kept:

   ```sh
   python -m harness.team_accounts add alice --role reader --client acme-2027 --expires 2027-03-31
   python -m harness.team_accounts list
   python -m harness.team_accounts renew alice --expires 2027-06-30    # a new token, the old one stops
   python -m harness.team_accounts revoke alice                        # stops at the next request
   ```

Give the token to that person by a safe way. They paste it on the Connection tab of the page, or as the
bearer token of the Burp extension. A name used again after `revoke` is a new account with no old rights.

## Roles

| Role | May do |
|---|---|
| `reader` | see the findings, reports, runs and coverage of its clients |
| `tester` | also judge findings, analyse exchanges from Burp, and start and stop runs on its clients' hosts, inside the scope, terms and limits the owner set |
| `owner` | everything: configuration, terms, scope, switches, free requests, deletion. The server's own token is the owner; an account can be one too |

- A tester's run may ask for less than the defaults, never more, and cannot set unsafe mode or say who owns
  what. All admission rules, the terms, the safety gate and the budgets hold for a tester as for the owner.
- What names no client (a host without one, knowledge notes, named identities, the model and cache pages) is the owner's.
- Somebody else's object and one that does not exist get the same answer.
- The least role of every route is one table, `harness/server_team_table.py`. A route that is not in it is refused.
- With `engagement.client` set, a run or an analysis gives a new host to that client. A host that has stored data
  but no client is left alone; assign it yourself. Work for one client on another client's host is refused.
- A run or an analysis on a client's host reaches the hosts of that client in `server.allowed_hosts` and no other, whoever starts it,
  the owner too. One on a host without a client reaches the hosts without one. So assign every host an application needs.
  `localhost`, `127.0.0.1` and `::1` count as one host.
- Knowledge notes shared by all sites stay out of the prompts of work for a client. The owner writes a note for one client with
  `"client": "acme-2027"` in `POST /knowledge`; what a run for a client remembers stays with that client.
- `assign` moves everything stored for the host, old data too. Look before you assign a host you tested for someone else.

## Shared work

The **Team** tab of the page lists the issues of a host. A tester or the owner judges an issue (agreed, false positive,
accepted risk, fixed, open), comments on it and gives it to somebody; everybody who sees the host reads who did what and
when. When two people change the same issue at the same time, the second is told what the first one did, and nothing is
overwritten. The same holds for dismissing a finding and for merging issues: a second change of the same one needs
`expected_version`, the version its author saw. A judgement is a person's word beside the proof. It changes no evidence
state, no severity and no report, and it never goes into a prompt.

## The audit log

With `team.enabled`, every change by the API or the accounts command and every refused try is written to
`harness/team-audit/audit.log`: name, account, role, action, object, time and how it ended. It holds no body, no token
and no text of the target. A change that cannot be written is not made. The owner sees it on the Team tab and can export
it; no route changes it, and wiping a host leaves it. The lines are chained by hashes, so an edited or missing line shows:

```sh
python -m harness.events_audit_chain harness/team-audit/audit.log
```

Whoever can write to the operator's files can still replace the whole log. Keep an export elsewhere if that matters.
More than 60 refused tries of one name in a minute are counted, not written one by one.

## How the team reaches the server

The server stays on 127.0.0.1; with `team.enabled` it refuses to start on any other address. There is no login page
and no password. Use one of these:

- **SSH tunnel** (simplest): each person runs `ssh -N -L 8787:127.0.0.1:8787 you@server` and opens
  `http://127.0.0.1:8787/ui`. Give them an SSH account that may do nothing else.
- **Your own reverse proxy with TLS** on the same machine. Add the name people type to `server.trusted_hosts`, pass
  the `Host` and `Authorization` headers on, and leave query strings and headers out of its logs.

Never send a token over plain HTTP between machines, and never put one in an address: it is not read there.
Use the port of `server.port` if you changed it.

## Accounts for programs

`--tool` makes an account for a program. It is a `reader` unless you say `--role tester`, and never an owner. It gets
only the routes below `/automation/`, the report and its own overview, not the page, Burp or the other routes, and it
is limited to `team.tool_calls_per_minute` and `team.tool_starts_per_hour`.

```sh
python -m harness.team_accounts add helper --tool --client acme-2027 --expires 2027-03-31
```

### Saved runs

A tester's program starts only runs you described before. The file is the body of an investigation start as JSON:

```json
{"base_url": "https://test.acme.example/", "max_nodes": 12, "discovery_max_probes": 800,
 "roles": [{"role": "user", "headers": {"Cookie": "sid=..."}}]}
```

```sh
python -m harness.team_profiles save shop-ci shop-ci.json
python -m harness.team_profiles list
python -m harness.team_profiles show shop-ci       # header names, not their values
python -m harness.team_profiles delete shop-ci
```

The profile lies in the operator's private file (`harness/harness_team.db`), logins included; delete the JSON file
afterwards. Saving a run allows nothing by itself: scope, terms, switches and limits are asked at each start.

### An assistant (MCP)

```sh
HARNESS_ACCOUNT_TOKEN=avt_... python -m harness.mcp_server --server http://127.0.0.1:8787
```

Enter this command in your assistant's MCP settings; it speaks on standard input and output and opens no port. A reader's
account offers `list_runs`, `get_run`, `list_issues`, `get_issue`, `get_report` and `get_coverage`; a tester's also
`list_profiles`, `start_run` and `stop_run` (only runs it started).

Know what you allow: findings go to the assistant's provider when the assistant does not run on your machine, and the
tested application can write text into them that tries to talk the assistant into something. Every answer is redacted,
cut and marked as a stranger's data, but a mark is no wall. Use a reader's account, for one client, unless you need more.

### Tests on a code change

```sh
HARNESS_ACCOUNT_TOKEN=avt_... python -m harness.change_check --source . --since origin/main --profile shop-ci --fail-on medium
```

It finds the routes the change goes through (the source map; Python, JavaScript, Java, PHP, Ruby, C#), starts the saved
run for them and waits. The worklist takes these routes only; discovery and the other stages run as the profile says, so give
that profile small limits. The test application must already run the changed code.

| Code | Meaning |
|---|---|
| 0 | every one of these routes was tested, and nothing was proven at or over the threshold |
| 1 | something was proven at or over the threshold |
| 2 | it could not test: the change goes through no known route, a route got no conclusive check, no profile, no answer, the run did not finish |

A change of texts alone ends with 2, for nothing was tested. Whether your pipeline accepts 2 is your decision.
[examples/change-check.yml](examples/change-check.yml) is a workflow to copy. Keep its three locks: no run for pull requests
from forks, read rights only, and an environment that somebody has to approve. A change is a stranger's text: the check uses
its route names only when they are plain, and prints nothing a log could read as a command.
