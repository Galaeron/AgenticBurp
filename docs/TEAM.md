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
- `assign` moves everything stored for the host, old data too. Look before you assign a host you tested for someone else.

## How the team reaches the server

The server stays on 127.0.0.1; with `team.enabled` it refuses to start on any other address. There is no login page
and no password. Use one of these:

- **SSH tunnel** (simplest): each person runs `ssh -N -L 8787:127.0.0.1:8787 you@server` and opens
  `http://127.0.0.1:8787/ui`. Give them an SSH account that may do nothing else.
- **Your own reverse proxy with TLS** on the same machine. Add the name people type to `server.trusted_hosts`, pass
  the `Host` and `Authorization` headers on, and leave query strings and headers out of its logs.

Never send a token over plain HTTP between machines, and never put one in an address: it is not read there.
Use the port of `server.port` if you changed it.
