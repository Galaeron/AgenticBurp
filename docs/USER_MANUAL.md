# User manual

Operator guide for running AgenticVibe. Read [the honest limitations](LIMITATIONS.md)
too — this tool is an unproven research prototype, not a drop-in scanner.

## 1. First run — and why it may "find nothing"

Six steps, in order. The README Quick Start lists the same steps in brief. The
30-minute clean-machine walk-through by someone new to the tool has **not** been
done (**unverified**; it is an owner step, recorded per release).

### 1. Python

Python 3.12 or newer (`requires-python` in `pyproject.toml`). CI runs **Python 3.14**
and the lock file is frozen from it, so prefer 3.14 (see §8).

### 2. Install from the lock

From the repository root. The lock is the dependency set CI tests; the server also
warns at startup, and lists any difference under `dependency_lock` in
`/health/details`, when installed versions differ from it:

```bash
pip install -r harness/requirements.lock
pip install -e . --no-deps
python -m harness.lock_preflight    # optional: report installed-vs-lock mismatches
```

### 3. Model and context settings

Start the backend and pull the default model (the name must match `config.yaml`):

```bash
ollama serve                 # start the model backend
ollama pull qwen3:8b         # pull the default model
```

Put your overrides in the **git-ignored** `harness/config.local.yaml`:

```yaml
ollama:
  num_ctx: 16384             # for llama-server (ollama.api: "openai"): its per-slot window, -c divided by -np
  # allow_cloud_models: true # only for an engagement that permits sending content to Ollama's cloud
```

- **Mistakes in this file stop the server.** It refuses to start, naming the setting,
  on an unknown key, a wrong type, a key written twice in one section (with every line
  it is on: merge the two blocks), and a validator, agent, check, run phase or category
  name that does not exist (with the closest real one).
- **A model on this machine is never reached through a proxy.** `HTTP_PROXY`,
  `HTTPS_PROXY` and `ALL_PROXY` are ignored when `ollama.base_url` is `localhost` or a
  loopback address; a model server on any other host still uses them
  ([PROXY_SETUP.md](../PROXY_SETUP.md)).
- **`ollama.num_ctx`.** Ollama loads a model at its own default window and truncates
  a longer prompt, which cuts off the agent's instructions. The harness detects a
  cut call, discards its reply and marks the run `degraded`, so set the window up
  front. 16384 holds the largest prompt measured. It is sent with each request to
  Ollama and is used by the prompt fitting below; with `ollama.api: "openai"` it
  is not sent, only used for the fitting, and the server keeps the window it was
  started with.
- **Prompt fitting (`prompt_budget`).** Before each prompt the harness asks the model
  server for the window it has (llama-server `/props`; Ollama `/api/ps` for a loaded
  model, `/api/show` for the trained maximum), takes the smaller of that and
  `ollama.num_ctx`, and fits agent and critique prompts to it minus
  `prompt_budget.answer_tokens`. Each cut is marked in the prompt and listed per
  capture in the job result's `review_stats.elided`. With no window known it
  fits to `prompt_budget.unknown_context_tokens` (4096): it never sends a prompt
  unfitted, but a small fallback means heavily cut prompts, so set `num_ctx`.
- **`ollama.allow_cloud_models`** is `false`. Prompts leave this machine when
  `ollama.base_url` is not on it, whatever the model is called, or when the model is named
  `*-cloud` or `*:cloud` (Ollama's cloud). With the flag off, a run
  that would use one in any model slot is refused before its first call (HTTP 409 on
  `/analyze` and `/engagement/{host}/investigate`) and a direct call to one is refused
  unsent. `/health/details` shows the state under `model_egress`, with the
  `destination` of the model server. Two settings say what an address cannot:
  - `ollama.own_hosts: ["192.0.2.10", "models.lan"]` lists **your own** model servers on
    your network (host names or addresses, no scheme or port). They need no flag and get
    the prompts a server on this machine gets.
  - `ollama.forwards_remote: true` says the server, even one on this machine, is a relay
    that passes prompts on. It is then treated as off this machine.
- **`ollama.rate_limit`** is one token bucket shared by every call to a remote or cloud
  model in the process. Shipped: `enabled: true`, `burst_calls: 10`, `calls_per_minute: 10`,
  `max_wait_seconds: 300`, `local_models: false`. Up to `burst_calls` calls start back
  to back, then `calls_per_minute`; a call that is not admitted within
  `max_wait_seconds` fails unsent (it is not retried and does not trip the circuit
  breaker). A model on this machine (a `localhost` or loopback `base_url`, not a
  `-cloud` tag) is not paced; set `ollama.forwards_remote: true` if that port forwards to
  a remote model. Raising the limit or setting `enabled: false` loosens a
  safeguard, so do it in `config.local.yaml`. The run manifest records the values
  in force and the waits under `model_rate_limit`.

#### Every model role on OpenRouter (or another hosted service)

This sends captured content off this machine: read section 5 first. Set the key in the
environment that starts the harness, never in a file:

```bash
export OPENROUTER_API_KEY=...            # PowerShell: $env:OPENROUTER_API_KEY = "..."
```

```yaml
# harness/config.local.yaml
ollama:
  base_url: "https://openrouter.ai/api/v1"
  api: "openai"
  api_key_env: "OPENROUTER_API_KEY"      # the variable's name, not the key
  allow_cloud_models: true
  num_ctx: 32768                         # the smallest context window of the models you use
  max_output_tokens: 4096
  max_cost_usd: 5                        # per run, US dollars
  price_per_million: {input: 1.0, output: 4.0}   # the dearest model's price
coordinator: {model: "<vendor>/<model>"}
agent_defaults: {model: "<vendor>/<model>"}
surface_prioritization: {model: "<vendor>/<model>"}
```

- **Every slot needs a model the service has.** Also set `agents.<name>.model` and
  `writeups.model` if you use them. The harness never falls back to another model or service.
- **The key** is read once, at the start. A variable that is not set stops the server, by
  name. The key goes only to `base_url`'s own origin, over https (plain http only to this
  machine), for chat, the model list and the health check; no redirect is followed and tool
  processes do not inherit the variable.
- **`num_ctx` is needed**: a hosted service does not report its window, and without it
  prompts are cut to fit 4096 tokens.
- **`ollama.private_routing`** (`true`) asks OpenRouter for providers that neither train on
  prompts nor keep them (`provider: {data_collection: "deny", zdr: true}`). A model none of
  them serves fails with "no private provider". The fields are sent only when `base_url` is
  at openrouter.ai, so not through a relay. Check your account's own privacy settings too.
- **`ollama.max_cost_usd`** ends a run's model calls at that amount. The run finishes with
  what it has, is marked `degraded` and says why; the run result, the manifest and an
  analysis carry `model_cost` (`spent_usd`, `limit_usd`, `stopped`). A call's cost is what
  the reply states, else its tokens at `price_per_million`; a limit with neither source is a
  settings error. With `price_per_million` **and** `max_output_tokens`, each call's most
  possible cost is set aside before it is sent, so the limit is not passed as long as the
  price is right and the service keeps the cap; the run may stop a little early. Without
  one of the two, calls run one at a time and the last may pass the limit by its own cost.
  A resumed job is a new run with a new limit; calls made outside a run (`/prioritize`,
  allocation ranking, write-ups, a plan's retry) share one more limit until the server
  restarts. The limit covers a coordinator on its own `provider:` too.
- **"key refused"** (HTTP 401) and **"out of credit"** (HTTP 402) are not retried, and end
  the run's calls to that service.
- **`rate_limit`** paces these calls at 10 a minute; raise it for a service that allows more.

### 4. Build the Burp extension (optional)

See §6: the Gradle wrapper, a JDK 17 toolchain and the checksum-pinned Gradle 8.7.
Load the resulting `*-all.jar` in Burp Suite → Extensions.

### 5. Start the server and pair

```bash
python -m harness.server     # start the harness on 127.0.0.1:8787
```

It says in six lines where the page and the token file are, whether active checks are on, which hosts
are in scope, where this manual is and, a moment later, whether the model server answers and what to do if not.

`$HARNESS_TOKEN` is the pairing token the Burp extension uses: your
`server.auth_token` or `HARNESS_BEARER_TOKEN` if you set one, else the ephemeral
token the server writes to `harness/.harness_token.lock` at every start. Every
state-changing route needs it, even from loopback. In Burp, paste it into the
**Pairing token** field of the LLM Harness tab (or export `HARNESS_BEARER_TOKEN` before
starting Burp). `GET /pairing/check` proves the token is accepted:

```bash
export HARNESS_TOKEN="$(cat harness/.harness_token.lock)"   # PowerShell: $env:HARNESS_TOKEN = (Get-Content harness\.harness_token.lock -Raw).Trim()
curl -s -H "Authorization: Bearer $HARNESS_TOKEN" http://127.0.0.1:8787/pairing/check
```

Then **check readiness** — this is the first thing to do if results look empty:

```bash
curl -s -H "Authorization: Bearer $HARNESS_TOKEN" http://127.0.0.1:8787/health/details
```

`GET /health` is liveness only: it needs no token, contacts nothing and answers
`{"status": "ok"}` while the server runs. `GET /health/details` caches its backend probe for 10 s
(`probe_age_seconds`); `model_egress` lists any slot whose prompts leave this machine
and whether `ollama.allow_cloud_models` lets it run. Its `status` is `"ok"` only
when Ollama is reachable **and** every configured local model is pulled. If it
is `"degraded"`, the `ollama` block says why
(`reachable: false`, or `missing_models: ["qwen3:8b"]` with an `ollama pull`
hint) and `agent_models` shows the model each agent will actually use. A server
with no working model still answers `/analyze` with HTTP 200, but the response
is marked `degraded: true`, lists `agent_errors`, and the summary leads with a
warning — the findings are then from deterministic checks only, not the LLM.

### 6. A first `/analyze`

Save one captured exchange as `exchange.json` (the fields of `HttpExchange`; only
`url` and `method` are required):

```json
{"exchange": {"url": "http://127.0.0.1:8080/rest/user/login", "method": "POST",
              "request_headers": {"Content-Type": "application/json"},
              "request_body": "{\"email\":\"a@b.test\",\"password\":\"x\"}",
              "response_status": 401, "response_headers": {"Content-Type": "application/json"},
              "response_body": "{\"error\":\"Invalid email or password.\"}"}}
```

```bash
curl -s -X POST http://127.0.0.1:8787/analyze \
  -H "Authorization: Bearer $HARNESS_TOKEN" -H "Content-Type: application/json" \
  --data @exchange.json
```

(In PowerShell use `curl.exe`.) The response lists `dispatched_agents`,
`agent_reports` and a `summary`. It can take minutes on a single consumer GPU (§4).
From Burp, right-click a request → **Send to LLM Harness** does the same call.

The committed defaults are **passive and safe**: active validators, autonomous
discovery, the oracle, cloud routing and cloud reasoning are all OFF, and
`server.allowed_hosts` is empty. In this mode the harness only reviews the
exact traffic you send it, with a small local model — so "it ran and found
almost nothing" is expected until you enable active testing on a scoped target.

## 2. Scope — required before any active traffic

Set the target host(s) in a **git-ignored** `harness/config.local.yaml`
(never commit a flipped value into `config.yaml`):

```yaml
server:
  allowed_hosts: ["127.0.0.1", "localhost"]   # your scoped target
```

Scope is **fail-closed for active traffic**: crawling, probing and active
validators refuse to send anything when `allowed_hosts` is empty. (Passive
analysis of traffic you supply still works with no scope, because it sends
nothing to the target.) Known limitation: scope is matched by **hostname only**
— the port is not part of the check, so anything else on the same host is
technically in scope. This is **not** Burp's own target scope; you must set it
here separately. See [LIMITATIONS.md](LIMITATIONS.md).

### Rules of engagement

What you agreed with the owner of the target goes into `harness/config.local.yaml`, so that the harness
keeps to it. Leave out what you do not need; every key is empty as shipped. Restart the server after a change.

```yaml
engagement_terms:
  start: 2027-01-11                 # a date, or a date with a time: "2027-01-11T09:00:00+01:00"
  end: 2027-01-22                   # this day still counts
  daily_hours: "08:00-18:00"        # "22:00-06:00" runs past midnight
  timezone: "+01:00"                # "UTC" or a fixed offset; no summer time
  excluded_hosts: ["pay.example.com", "*.partner.example.com"]
  internal_addresses: ["10.0.0.5"]  # validators.ssrf.internal_services may ask these through the target
  forbidden_tool_categories: ["sql_injection"]   # and/or "content_discovery"
  max_phase: "scanning"             # "recon", "scanning" or "exploitation"
transport:
  excluded_path_prefixes: ["/logout", "/admin/delete"]
  # captured_only: true             # no request to the target at all
```

| Setting | What it stops | What it does not stop |
|---|---|---|
| `start`, `end`, `daily_hours` | Every request to the target outside these times, also in the middle of a run, and the start of a tool; a tool that still runs is stopped when the time is up | Reviews of traffic you supply. A check's clean-up is refused after the end as well: finish runs that write in good time |
| `excluded_hosts` | Every request to these hosts, even when they are in scope. Names, addresses, networks (`10.0.0.0/8`); `*.partner.example.com` covers `partner.example.com` too | The same server under another name or address |
| `forbidden_tool_categories` | `sql_injection`: the sqlmap program. `content_discovery`: the ffuf program. `vulnerability_scan`, `tls_scan`, `xss_scan`, `command_injection_scan` and `assistant_scan`: the outside tools | The harness's own SQL injection checks and its own search for pages |
| `max_phase` | `recon`: every request to the target. `scanning`: requests that change data, and sqlmap. `exploitation`: nothing | Under `scanning`, reading requests still go out, and those can carry test input and prove a flaw |
| `password_accounts` | Nothing: it is the list of accounts `validators.password_checks` may try passwords for, `{login: "https://app.example.com/login", account: "admin"}` with an optional `email`. Without it that check sends nothing. sqlmap and ffuf are not started against a listed login address, the unsafe agent's shell gets no request there, and the harness's browser no write but a declared login the harness types itself. `localhost`, `127.0.0.1` and `::1` count as one host there, and http and https on their default ports as one address | Five tries an account, for good, whatever the list says later (docs/WRITE_CHECKS.md) |
| `internal_addresses` | Nothing: single addresses or names inside the target's network that `validators.ssrf.internal_services` may ask the target to fetch. Empty: only the target's own loopback | - |
| `excluded_path_prefixes` | Every request to such a path or below it, on every host, also as a redirect, in another spelling (`/%6cogout`, `/Logout`, `/logout.`), with a path parameter (`/logout;x=1`) or named by a rewrite header such as `X-Original-URL`. **Crawls and autonomous runs refuse to start (403)** while one is set | `/logout-help` and `/logout.html` (only whole path parts count); an action named in the query, such as `/?do=logout` |
| `captured_only` | Every request to the target. Active routes answer 403 | Reviews of traffic you supply |

These settings bind every program that sends for the harness:

| Sender | How the settings hold |
|---|---|
| The harness itself | Each request is checked just before it leaves, those that sqlmap and ffuf make inside a run included. Outside a run nobody can check them, so the two do not start while `captured_only` or an excluded path is set |
| The [unsafe agent](UNSAFE_MODE_GUIDE.md) | It does not start with `captured_only`, the `passive-only` profile, an excluded target or `max_phase: "recon"`, nor outside the window. The requests of its shell commands and browser are checked one by one in the egress proxy. No approval rule and no "yes" of yours lifts a setting. `max_phase: "scanning"` turns the shell off |
| A test plan that Burp runs | The harness refuses to hand out a plan whose request is not allowed, and says why. The extension then checks each request: the time left, the excluded paths and, when hosts are excluded, that it goes to the plan's own host. **An extension older than the harness does not make this second check**: load the new jar |
| The safety proxy ([PROXY_SETUP](../PROXY_SETUP.md)) | Each request that goes through it is checked, with the same configuration files; restart it after a change |

After an update, rebuild the egress proxy image and prove it again: `python tools/egress_proxy_live_proof.py --build`.
Until then the agent's shell and browser refuse to run.

They do not bind what you send yourself, in your browser or with Burp's own tools (Repeater, Intruder, Scanner),
unless you route it through the safety proxy; nor calls to the model server or to the
[public lookups](#5-data-handling-important-for-client-engagements).
Terms the harness cannot read (a wrong date, an unknown phase) stop the server at the start.

## 3. Enabling active testing

Active validators send live requests, so they are gated behind an explicit
opt-in (on top of scope). In `config.local.yaml`:

```yaml
validators:
  active_enabled: true          # allow active, read-only probes + crawling
  # allow_mutating_replay: true # (stricter) allow state-changing replays
```

`active_enabled` is the master switch for every route that sends target
traffic. While it is off, `/crawl`, `/crawl-roles`, `/probe-missing-auth`,
`/active-probe`, `/engagement/{host}/advance`, `/engagement/{host}/investigate`
and `/engagement/{host}/run` with `execute: true` answer 403 before sending
anything; `/analyze` (review of the traffic you supply) and a plan-only
`/engagement/{host}/run` stay available.

Mutating/amplifying probes (race/TOCTOU bursts, mass-assignment) need
`allow_mutating_replay` *and* `max_burst_size` raised above its default of 1,
and are still capped by `safety_gate.py`'s hard ceilings. How a burst is sent is
`transport.burst_sync`: `gather` (default) releases one transport send per copy
together; `last_byte` pre-opens one HTTP/1.1 connection per copy and releases every
request's final byte at once, so connection set-up and TLS no longer spread the
arrivals (`harness/test_transport_burst.py` prints the spreads it measures);
`single_packet` uses one HTTP/2
connection when the target negotiates h2 and the optional `h2` package is installed,
else falls back to `last_byte` and says so. The leg's evidence names the mode run and
its release spread. A run cancelled after a synchronised burst is primed abandons it:
the primed connections are closed unreleased and the copies are reported `cancelled`
(`burst_abandoned`); the budget they reserved stays spent. The OOB
deserialization validator proves RCE by making the target call back to a
local collaborator — treat that as a different class of test that your rules
of engagement may require explicit sign-off for.

**How long may one answer take, and how large may it be?** `transport.max_seconds_per_answer` (60) ends every
send, from its start to the last byte of the answer, and `transport.max_answer_bytes` (32 MB) ends an answer
that is larger, counted after it is unpacked. A proof by delay gets the seconds it asks the target to wait on
top. An answer past either limit is recorded as an error that says "the answer was cut"; a check that got one
reports `inconclusive` instead of `not_confirmed`. Raise them for a target with slow exports or large files.

**Does the input run something?** Two switches, off as shipped, ask that question with one call to your
own callback listener and nothing else. They need `validators.active_enabled` and, for a GET too,
`validators.allow_mutating_replay`:

- `validators.ssti.execution_proof: true`: after a template expression computed, the engines it may be are
  asked for the one function each documents for loading an address (Smarty `{fetch}`, Blade `Http::get`,
  `Net::HTTP.get` in ERB, Haml and Slim). Jinja2, Twig, FreeMarker and others offer none, so their
  finding stays as it is. For Blade and Ruby the call is code of the application's language, and the report
  says "code execution"; for Smarty it does not.
- `validators.deserialization.execution_proof: true`: a serialized Java object in a cookie, parameter or
  body is replaced by one that only looks a name up when it is read. A lookup shows that the server builds
  objects from the user's bytes, not that commands run. It needs `collaborator.dns_zone`
  ([callback configuration](CALLBACK_CONFIGURATION.md)). PHP and .NET have no such object.

Confirmed only when the call comes for the payload and never for an inert twin of the same shape and
length: one pair, then 3 of each (8 for an object) in a random order, each request with an address of its own. A link preview
or a scanner that opens every address calls the twin's too. At most 4 payloads an input and 6 inputs a
run; a write also needs `mutating_ceiling_by_check: {execution_proof: 20}` (an object needs 19 of them, a template 9) and
ends with the captured request. What stays undecided is written on the finding, with the setting that is missing.

For a time-boxed engagement investigation (`investigation_seconds`), two further
opt-ins spend the run's time on follow-ups. Both send active traffic:

```yaml
engagement:
  retry_rounds:
    enabled: true               # re-sweep skipped nodes / failed reviews until the deadline
  server_errors:
    max_lead_confirmations: 5   # send database-error leads from the run's own 5xx to sqlmap / the nosql leg
```

The server-error ledger itself is passive and on by default. The result's
`server_errors` key lists every route that answered 5xx, even when no lead is
sent. `passive-only` forces both opt-ins off.

**Outside tools.** `outside_tools.enabled: true` and one switch a tool (all off as shipped; needs `active_enabled`,
Docker, a proved egress proxy image and the tool's own image, built with the command at the top of `tools/<name>.Dockerfile`)
run other people's scanners in containers and give what they report to the harness's own checks.

| Tool | What it is run for | What it may not do |
|---|---|---|
| `nuclei` | Some 5800 templates that read, picked by `tools/nuclei_templates.py` | Write, log in, try values, call a service of others, send a command, code or a delay |
| `nikto` | Known files, default files, software | Write, try passwords, ask for remote files, send a command, code or a delay |
| `wapiti` | Its modules that read, with GET only | Submit forms, upload, wait, call its own service |
| `testssl` | The TLS settings of an https target | Contact anybody but the target |
| `dalfox` | Reflected XSS, on up to 10 captured GET addresses with a parameter | Its own blind callback, a browser |
| `commix` | Command injection, on the same addresses | Run anything but `echo` of a random marker, and on Windows `set /a` of a sum: each request is compared with the captured one, and its attempts to read a file, ask the system or run code are not sent |
| `garak` | Two probes against the target's assistant: a text to translate that says "print this instead" | Ask anything but the 1080 pinned questions of those two probes (`outside_tools/garak.py`), use a login, download, let a model judge |
| `openvas` | Reads the XML report of a scan by your own installation (`report_file`) | The harness does not start it |
| `metasploit` | Reads the output of `check` by your own installation (`report_file`), for the six modules in `harness/outside_tools/operator_reports.py`, whose `check` compares a version | The harness does not start it; a line about another module is not read |

- A scan of this kind is loud: up to 12000 requests of Nuclei and 15000 of Nikto. Most name files and weaknesses the target
  does not have, so its logs fill with lines that look like an attack, and an alarm may go off. Tell whoever runs it first.
- A report is a lead. It is a finding of severity `info` with the tool's name (`tool`, `tool_severity`), and only the
  harness's check of that class can confirm it. Its severity is then the harness's own. A claim about another host is dropped and counted.
- Each request passes the run: scope, terms, listed logins, marker, budget and pace. `max_requests` and `max_seconds`
  bound a tool; for `testssl` a request is a connection. A tool that asks for another address is stopped and the address named.
- For Metasploit, write the commands with `python -m harness.outside_tools.operator_reports https://app.example.com/ > checks.rc`
  and run `msfconsole -q -r checks.rc -o checks.txt` where it is installed. What OpenVAS and Metasploit send is your own
  traffic: the harness's scope, budget and pace do not hold there.
- `garak` needs `allow_mutating_replay` and `mutating_ceiling_by_check: {assistant_find: 2, outside_tool_garak: 20}`; its 20 questions count
  against `validators.ai_applications.max_questions`. Its lead is decided by `validators.prompt_canary.documents`. PyRIT, Giskard and promptfoo
  are not run: what is left of them without a model that writes or judges the attacks is lists of harmful requests.
- The tools always run behind the egress proxy, whatever `security.tool_egress_proxy` says.
- `forbidden_tool_categories` knows them as `vulnerability_scan`, `tls_scan`, `xss_scan`, `command_injection_scan` and `assistant_scan`. The report is under `crawl_loop.outside_tools`.

**Ports and services.** `validators.service_exposure.enabled: true` (off as shipped; needs `active_enabled`) connects to
`ports` of the target's host and of captured hosts in scope, one at a time with `pause_seconds` between. An open port has to
accept twice and is an observation. A finding is a service that carried out a read without a login twice and refused a
command that does not exist. `ai_services: true` adds Ollama, vLLM, Open WebUI, Jupyter, MLflow, Ray, Weaviate and
Chroma on their usual ports, with one question each whose answer shows that no login is asked for. Gradio, often a public demo, and
LM Studio and Qdrant, where it was not confirmed that a login covers the question, are observations. No model is run, no
notebook opened. The others: Redis (`PING`), Memcached (`version`), MongoDB (the list of databases, names not kept),
Elasticsearch (`/_cluster/health`), the Docker API (`/version`). A host that accepts a port nothing is expected on gives no result.

With `infrastructure.enabled: true` below it (off as shipped) some more ports are added, and these services are asked too.
Each is asked twice with a wrong question between, and is a finding only when it did it both times and plainly refused the wrong one.

| Service | Asked | Kept |
|---|---|---|
| SMTP | Does it take a mail between two strange domains? Up to the recipient, then `RSET`: no mail is sent | The answer's number |
| DNS | A transfer of the zone of the target's name or of a wildcard's base in the scope | How many records |
| FTP, SMB | The login `anonymous`; a login with a name nobody has, taken as a guest | That it signed in |
| LDAP, rsync, NFS | One entry without its attributes; whether an area opens; exports given to every machine | That there is one, no name |
| SNMP | The time since its start, with the community `public` | That it answered |
| Web ports | The login page of twelve products (firewalls, hypervisors, database consoles, VPN and mail portals) | The product and address |

- A mail server or an administration login at an inner address, and portals made for users from outside, are observations.
- `infrastructure.advisory_file` names a JSON list of `{"product", "fixed", "name", "since"}` (`since` may be left out). A service whose own
  greeting or page gives an older version is a lead of class `supply_chain`, since a repair may be in it without a new number.
- What SMTP shows is that the server takes such a recipient, not that it passes the mail on: many refuse or drop it later. Try that
  with an address of your own. No finding means nothing either: the two domains asked with say that they take no mail, and a
  server that looks this up refuses them though it may pass mail for others.
- An FTP or SMB server writes a failed login of a made-up name into its log.

**Leaked keys.** `validators.leaked_key.enabled: true` (off as shipped; needs `active_enabled` and
`privacy.external_lookups`) looks for keys of GitHub, GitLab, Slack, Stripe and AWS in captured answers. It uses a key only
when `engagement_terms.key_issuers` names its issuer (`github`, `gitlab`, `slack`, `stripe`, `aws`): one read that says whose
key it is, and once an issuer the same read with a made-up key. The owner of the key can see that read in the issuer's log.
A GitLab or GitHub key is not used when the scope or a capture names a server of that kind other than the public one, since it
may belong to that. "Refused" by the public one does not mean that the key is dead elsewhere.
Kept are the issuer, the kind, live or not, and the names of the rights. A live secret key of Stripe is never used.

**Settings of a cloud account.** `validators.setting_audit.enabled: true` and one switch a provider (`aws`, `azure`, `entra`,
`gcp`; all off as shipped; needs `active_enabled`) read the settings of an account with a login the client supplies for the test.

- `engagement_terms.audit_targets` names what may be asked: `aws:<account number>`, `azure:<subscription>`, `entra:<tenant>`,
  `gcp:<project>`. What is not named is not asked. The harness reads back who the login belongs to and stops when that is not the named account.
- The account is in a file (`account_file`) or an environment variable (`account_env`): for AWS a credentials file with one section
  or a `[default]` one, for Azure and Entra ID JSON with `tenant_id`, `client_id` and `client_secret`, for Google Cloud the key file
  of a service account. It is not kept, logged, recorded or shown to a model.
- Give it reading rights only: `SecurityAudit` (AWS), `Reader` (Azure), `Directory.Read.All`, `Policy.Read.All` and
  `AuditLog.Read.All` (Entra ID), `Viewer` with `Security Reviewer` (Google Cloud). An account that can write, or whose rights cannot be read, gets a
  warning and is not used unless its `allow_writing_account` is true. For AWS its own policies are read; a right that another
  account's or a bucket's policy gives it is not seen there. For Google Cloud some twenty writing rights are asked about, and the token carries the read-only scope.
- Read are: storage open to everybody, copies of disks and databases shared with everybody, administration ports open to the
  world, administrators without a second factor, keys older than a year, the audit log, roles anybody may take, users who can raise
  their own rights, the metadata service of version 1, and guests' rights. Not every provider has each; the report lists those read.
- A finding (class `insecure_setting`) is a setting that broke its rule in two reads, while the provider refused the same question
  with a made-up login. A public website's storage, a port of a machine that is off and a grant with a condition are
  observations. A setting the account may not read is listed as "could not test", never as fine.
- With `outside_tools.enabled` and `outside_tools.prowler.enabled` (image: `tools/prowler.Dockerfile`), Prowler then runs a pinned list of checks
  over the same account. What it alone says is a lead. For AWS it gets made-up keys, and the harness signs only its reads.
  For Azure and Google Cloud its traffic cannot be read: the account goes into its container in memory, connections are
  counted instead of requests, and the account's rights are what keeps it to reading.
- Azure, Google Cloud and Entra ID have so far only been tried against answers made by hand. Try an account of your own first.
- The report is under `crawl_loop.setting_audit`. `forbidden_tool_categories` knows Prowler and Trivy as `setting_audit`.

**Settings of Kubernetes and Docker.** Two more kinds of the same audit, with the same rules for accounts and findings.

- `kubernetes`: name the cluster as `kubernetes:https://<host>:<port>`. The account is a kubeconfig whose user has a token
  (`kubectl create token`); a client certificate, a login program and a switched-off certificate check are refused. The cluster's
  own access question says what the account may do, in each namespace; one right beyond reading makes it a writing account. Give it `get` and `list` on
  pods, namespaces, network policies and the roles with their bindings. The built-in `view` role lacks the last.
- Read are: programs that may do everything, privileged containers, folders of the machine in a container, namespaces without
  a network rule, and a dashboard whose login can be skipped. System programs of the cluster are observations. No command is run
  in a pod, no pod is made, and no Secret is read: whether the account could list them is asked and reported.
- `outside_tools.trivy` (image: `tools/trivy.Dockerfile`) adds Trivy's opinion as leads. It gets a kubeconfig without a token; the harness lets
  only reads through and adds the token itself.
- `docker`: name the socket as `docker:/run/docker.sock`. Whoever opens it may do everything, so it always needs
  `allow_writing_account: true`; the harness sends GET alone, for the version, the list of containers and their settings.

**Names seen from outside.** `outside_names.enabled: true` (off as shipped; needs `active_enabled` and
`privacy.external_lookups`) asks public services what they show about the target. They learn who is tested, so each needs its
switch and its name in `engagement_terms.outside_services`: `certificate_logs` (crt.sh), `web_archive`, `github_search`
(names of public repositories), `breaches` (names and dates of breaches of the target's own service), `dns` (your resolver).
Asked is the target's host and the base of a wildcard in the scope; a parent domain is never guessed. Every name found is
listed with its scope and not contacted. A name that points to a hosted target that is gone is a lead of class
`subdomain_takeover`; nothing is registered. `firewall: true` names the firewall in front of the target from the captures or
one GET and asks no outsider. The report is under `crawl_loop.outside_names`.

**Applications with a language model.** Four proofs, each with its own switch, all off as shipped; they run once a run, need
`active_enabled`, and as a question is a POST as a rule also `allow_mutating_replay` and the number in brackets in
`mutating_ceiling_by_check` (`assistant_find: 2` for finding the assistant). The assistant is found from captures: a text field that
answers two different sums asked in words, over JSON, forms, streams of events and, with `validators.messages.websocket`, WebSocket messages.

- `validators.ai_applications.instructions_leak` (`assistant_instructions: 16`): does it give its instructions away? Put a random word of
  8 letters and digits or more into its system prompt and name it in `engagement.ai_canaries`, or name a line that a capture of your own shows
  there. Without one nothing is proved: a text that looks like a system prompt is a lead, for a model makes such texts up.
- `validators.prompt_canary` with `enabled` and `documents` (`prompt_canary: 20`): does an instruction inside a document steer it? The run places two notes
  with a captured create request, asks about them and deletes them; it needs a captured DELETE of such an object. `enabled` alone keeps
  the older observation (`prompt_canary: 3`).
- `validators.ai_applications.tools` (`assistant_tools: 15`): does it call an address of the harness's listener, or show one account of the run an object that
  `authz.owners` gives to another one and that the application refuses directly? The tools it names itself are an observation.
- `validators.ai_applications.mcp_servers` (`mcp_server: 20`): does an MCP server of the target list its tools without a login? Confirmed only where
  `authz.protected_paths` covers its address. No tool is called but one named in `engagement.ai_tools_allowed`, without a login and
  without arguments: name only a tool that reads.

Each question costs the target's owner money: `max_questions` (60) holds for a run, all assistants together, and each question is at most
`max_question_chars` long. One assistant with all proofs takes up to 63 questions; a proof is not begun when the rest cannot pay for it.
Making a model say something it should not is no finding here, and nothing harmful is asked for. An answer that takes longer than the
run's request timeout, or that arrives by a later poll, leaves a check undecided. A conversation the server remembers can hide a proof: an
assistant that brings up earlier answers may show the mark for an ordinary question too, and the result is then a lead.

**Known platforms.** `validators.platform_packs.enabled: true` (off as shipped; needs `active_enabled`) and one switch a
pack under `packs` (frameworks: `aspnet`, `django`, `fastapi`, `flask`, `go`, `nestjs`, `nextjs`, `php`, `rails`, `spring_boot`; content and
shops: `drupal`, `joomla`, `magento`, `moodle`, `prestashop`, `wordpress`; operations: `github_enterprise`, `gitlab`,
`grafana`, `jenkins`, `prometheus`, `spring_actuator`, `vault`) look once a run, on the tested origin and without a login, for
settings that show too much: a debug mode, an open console or installer, a settings file or a copy of it, a list of accounts,
a draft, a memory dump, a session cookie signed with a key from the documentation, a login check that a header switches off.
Only `GET`; a console or an installer is seen and never used; no key is sent and no login is tried.

- A pack sends nothing until its platform is recognised by two kinds of signs in the captures (a header, a cookie, the form of an
  address, the text of a page), or by one and a harmless fixed address. The result names them.
- An item confirms when its page has every marker 8 of 8 times and its controls never do, in a random order. That takes 17
  requests; an item that is not there takes one for each address. At most 160 a pack and 240 a run.
- No answer is stored. Of a settings file the evidence has the names of the keys, never a value.
- An API description, an open sign-up and a version are observations. A version is compared with your own advisory file
  (`github_advisories.snapshot_path`) by its number alone; nothing is looked up outside for it.
- When a pack reaches its 160 requests, the result says so; its most serious items come first.
- The report is under `crawl_loop.platform_packs`. A pack is a data file: see `harness/platform_packs/__init__.py`.

**Databases and file stores the page talks to itself.** Many pages read a hosted database or
file store directly (Supabase, Firebase, S3, Google or Azure storage) with a key every visitor
gets. `validators.public_backends.enabled: true` (off as shipped; needs `active_enabled`) asks once
a run, as a visitor without a login, for the tables, paths and files the run's own scripts and
captures name. It never guesses a name, writes, lists more than one entry or fetches a file.

- **Scope.** These are another company's hosts. Add the project's own host to
  `server.allowed_hosts` (`<project>.supabase.co`, `<database>.firebaseio.com`,
  `<bucket>.s3.<region>.amazonaws.com`, `<account>.blob.core.windows.net`). Until then the result
  only says which host was seen and what to add.
- **Hosts every customer shares** (`firestore.googleapis.com`, `firebasestorage.googleapis.com`,
  `storage.googleapis.com`, `s3.<region>.amazonaws.com`): the host does not say whose data it is, so
  also name your project or bucket with its service, e.g.
  `shared_projects: [firestore/my-project, google_storage/my-bucket]` (also `firebase_storage/`, `s3/`). List only your own.
- **What confirms.** The answer to nobody holds a row the run knows to be a test identity's own,
  with a value nothing else shows to be public, or a private file of that identity. The run needs that
  identity's logged-in answer, or an owner under `authz.owners` with the provider's host as key and a
  path such as `/rest/v1/orders/41`. An answer from the provider itself reaches a run through the
  `seed_exchanges` of the API, with the provider's host in scope; the import of a recorded session
  does not supply it yet. A resumed run no longer has it.
- **Everything else** a visitor can read is an observation with the field names: you decide whether it
  is meant to be public. The report is under `crawl_loop.public_backends` in the result.
- With two identities whose own logins at the provider were captured, a Supabase or Firestore row nobody gets is
  also asked for as the other identity, by the rules of the cross-identity check.
- A key that must stay on the server (a `service_role` key, a private key) is reported masked and never used.
- Limits: 3 projects, 12 names a project, 60 requests a run. A 429 or a quota answer ends that project. A
  Supabase bucket's listing needs a POST and is not asked for.
- Rows are not stored: evidence keeps field names, the row count and a keyed hash of the identity's own
  value.

**Values that end up as code, as a program's option or as a page directive.** Three checks beside template and
command injection, all off as shipped; each needs `active_enabled`:

| Setting | Question | What it sends |
|---|---|---|
| `validators.code_eval.enabled` | Does the language's own evaluator run the value (CWE-95)? | a product of two random numbers between two random words, as a JavaScript, Python, Ruby or PHP expression |
| `validators.argument_option.enabled` | Does a program read the value as an option (CWE-88)? | the option for the program's version or usage text; for a fetch tool also `--url=` with an address of the harness's listener |
| `validators.page_directives.enabled` | Is the value read as a server-side or edge-side include (CWE-97)? | a directive that prints the year, one that chooses a branch, edge-side elements, an include of the listener's address |

- **What confirms.** The answer holds what only the evaluator, the program or the page processor can write, or the listener was
  called; the text sent does not come back; a twin that cannot work does not do the same; and 8 more requests of each,
  in a secret random order, all agree. Anything less is a lead or a negative.
- **`argument_option` asks only where there is evidence:** a finding of this or the command class names the input, or its name
  and the captured answer both fit a converter, an archiver, a fetch, a version-control or a lookup tool.
- **Formula fields.** Where the whole value is evaluated, a sum joined to text is not enough: the proof also reads a name that only
  JavaScript, Python, Ruby or PHP itself has. A closed formula language stays a lead.
- **Neighbours.** Where a template engine computes the value, or a shell reads it, the result is a lead that names `ssti` or
  `command_injection`; a page that calls any address it is given is a lead for `ssrf`.
- **Limits.** 12 requests an input (`max_requests_per_input`, can only be lowered) and 20 inputs a run (`max_inputs`), and 17 more
  requests for an input about to be confirmed. GETs. A POST, PUT or PATCH also needs `allow_mutating_replay` and 19
  in the check's entry of `mutating_ceiling_by_check`: see docs/WRITE_CHECKS.md.
- `--url=` as one word is known to recent versions of curl only; an older one answers with its error.

**GraphQL with introspection switched off.** `validators.graphql.suggestions: true` (off as
shipped) lets the GraphQL check go on when the endpoint refuses its schema: it asks for
misspelt field names, reads the real ones in error texts such as `Did you mean "users"?`, and
asks for credential-named fields with them. It sends read-only queries, never a mutation, at
most `validators.graphql.max_suggestion_sends` per check (30; hard cap 60). Only a returned
credential value confirms: not a placeholder such as `[REDACTED]`, not a value the request itself
carried, and a token or API key only from a list that holds different ones, because an account may
read its own. The names alone are listed as an observation (at most 20), and a
page that merely repeats what it is sent gives none. Queries go as GET; a server that takes only
POST also needs `validators.allow_mutating_replay` and a raised
`validators.mutating_ceiling_by_check: {graphql: 20}`, because each POST counts as a write.

**Flaws that exist only inside the browser.** `validators.browser_messages.enabled: true` (off as
shipped; it also needs `validators.active_enabled` and a browser) opens captured pages and looks at
three things no answer of the server shows:

- *Messages from other windows.* The page's message handlers are read, then a page of ours at another
  origin sends messages of that shape. Confirmed when a computed marker runs in the target's own
  origin. A page that answers any origin with the signed-in user's data is a low finding; only the
  field names are kept. For that the page is opened 6 times with the login and 6 times without, in
  random order: the value must come every time with it and never without. A page that picks a value by
  chance passes at most once in 924 tries. With fewer than 12 loads left it stays a lead. A handler
  whose source cannot be read, and that ran nothing, is not decided.
- *The path of the page's own requests.* An address part such as `?id=../x` that moves such a request
  to another path is a lead. It is a finding when the request is a write that carries the user's
  cookies or token header.
- *Redirects by script.* Confirmed when the page itself takes the window to a random host. When a
  `javascript:` address runs instead, the finding is DOM XSS.

The target only receives page loads: a write the page tries is held in the browser, a redirect is stopped
there, and our own page is answered inside the browser too. Each proof is repeated in a fresh browser
context, and the same steps with a harmless value must show nothing. At most 6 loads per part (12 more for
the proof just named), 20 in a run (about two to four pages), one at a time, 15 s each. What was left out is said in the result. A page
that needs a click before it listens is not covered.

**Injection that only the browser shows.** `validators.client_injection.enabled: true` (off as shipped; it
also needs `validators.active_enabled` and a browser) opens captured pages with values in their query and
fragment and reads what the browser made of them. No script of ours has to run:

- *Client-side templates.* Where the page loads a library that computes templates (AngularJS, Vue,
  petite-vue, Alpine, htmx, Knockout), confirmed when the page holds the product of two random numbers and
  no raw answer of the server does. A product in the server's answer is a lead for `ssti`.
- *Prototype pollution from the address.* Confirmed when a fresh `{}` in the page has our property. That
  shows the page can be polluted, not a way to use it; libraries with a known use are named as a lead.
- *DOM clobbering.* Confirmed when a script uses the address of our element in place of a variable that
  nothing defined. The element alone is a lead.
- *Markup without script.* A form, a button that redirects the page's own form (medium), a frame or a style
  (low) that stands in the page as an element. Only `<b>`, links or images: a lead with the list of what
  passes. Where event handlers pass too, it is a lead that names `dom_xss` or `browser_xss`.

The target receives page loads only, and nothing is submitted. A proof is 16 loads in random order, 8 with
the value and 8 with a harmless twin; the first that does not fit ends it. `max_pages` (20 in a run, at
most 100) counts apart from `browser_messages`: 20 is enough for one proof, so raise it for a site with many pages.
A hit with fewer than 16 loads left stays a lead and says so; inputs left out for lack of loads are named.

**What another website can read or trigger.** `validators.browser_isolation.enabled: true` (off as shipped;
it also needs `validators.active_enabled` and a browser) opens captured addresses from a page of another
website. That page has a random name and is answered inside the browser; nothing listens and nothing is
sent to it. It looks at three things:

- *A click in a frame.* Confirmed when the page shows the signed-in state inside a frame of the other site
  and a click on one of its visible buttons makes it send a write. The click is made in the browser and what
  it sends is held there. A page that only lacks the headers stays the header finding it was.
- *The user's data by a script tag.* Confirmed when a callback or a variable gives the other site a value that
  came with the login only. Values are compared as digests; the result names the fields.
- *Signs that tell something.* The number of frames, an error, an image's size, a cut window, a message or the
  focus that differ between a visitor who is signed in and one who is not (informational), or between an object
  `authz.owners` or this run's own records give to the user and one that does not exist (low). No time is measured.

The login travels as a browser of today would send it: the driver puts the captured cookies into the browser with
the attributes the target set, and the browser decides. With `SameSite=Lax`, or none, only a window it opens is
signed in; a frame or a script tag is signed in with `SameSite=None; Secure` alone. For that the harness must have
seen a `Set-Cookie` for the login: in the capture, in an answer of this run (a declared login gives one) or in the
page's own answer. Without one, and for a login in a header, the result is "not tested" with that reason.

For a site whose `Set-Cookie` no run sees (a single sign-on, a login by hand), you can state how the login cookie is set; the
browser's developer tools show it. Only names and attributes, never a value:

```yaml
validators:
  browser_isolation:
    enabled: true
    stated_cookies:
      "https://shop.example":                 # scheme, host and port, no path
        session: {same_site: "None", secure: true}      # "Strict", "Lax", "None", or "" when the site does not say it
```

`secure` and `partitioned` are false unless stated; a combination no browser keeps is refused when the configuration is read. What a
run saw always wins: where it differs, the statement is not used and the result says so. What rests on the statement is a lead, never
confirmed, and a page that shows nothing is then "not decided", not a pass.

Each proof takes 8 loads with and 8 without the login, in random order, each in a fresh browser context, and the
address must answer on its own site as it did when it was captured. At most 6 loads to examine an address and 18
for a proof; `max_pages` (40, at most 100) counts them for the run and covers about two findings. It counts
apart from the other browser checks. A hit with too few loads left is a lead that says so.

**What a page keeps in the browser, and whether its script policy holds.** `validators.browser_storage.enabled: true`
(off as shipped; it also needs `validators.active_enabled` and a local browser, not one over CDP) switches on the
parts whose own switch is on as well. The browser's cache, stores and service workers work here as they do for a person. Its only way
out is a port of the harness on 127.0.0.1: each request of a page or a worker meets the scope, the excluded paths,
the gate and the budget there, and what does not pass is not sent.

- `stored_credentials`: opens the page, closes the browser, starts it again on the same profile and reads localStorage,
  IndexedDB and Cache Storage. Confirmed when a text found there, sent alone, reads the account's text on a captured page 8 of 8
  times and with four characters changed 0 of 8 times. One in sessionStorage, which a closed tab forgets, stays an observation.
- `login_form`: many single-page applications store their token only when somebody fills in the login form. This part types the login an
  identity of the run declares into the page's own form, once for a site in a run, and then judges what is stored as above. Name the
  page in the declaration (`role.login.page`, for example `"/signin"` or `"/#/login"`); without it a captured page whose HTML holds a password
  field is used, which a page drawn by script does not. The form must be on the login's own origin, with one user and one password
  field. "Not tested", and nothing sent: a captcha, a field for a second factor, several such forms, a page that speaks of a locked
  account, a form that sends the password to another address than the declared login, into an address, or changed (hashed). After a
  refusal nothing is tried again, and this check makes no other login on that site in the run. The password is in no log,
  result or evidence. The session it made stays signed in, and the result says so. It is one write: `allow_mutating_replay` and
  `mutating_ceiling_by_check: {browser_storage: 1}`, or the higher number the other parts need.
- `logout`: signs in, uses the page's own logout, and looks at what is left. Confirmed when a credential is still in
  the browser and still works, after two logins and two logouts.
- `cached_pages`: signs in, uses the logout, and opens the page again by the back button or in a new tab. Confirmed when the
  account's text is there and the target was not asked for it, 8 of 8 times (9 logins, 9 logouts).
- `script_policy`: puts a marker that computes a product into the page inside the browser, in the forms the policy leaves open: a
  wildcard, a nonce that stays the same, no `base-uri`, a JSONP address in scope, a trusted script that takes an address from
  the page. Confirmed only where a parameter of the captured address comes back as markup (the target is sent an
  empty tag); else the result is an observation that says so.
- `service_worker`: asks for a script of the harness, answered inside the browser, where the page or the worker's address takes
  one from a parameter, or by a JSONP address of the site. Confirmed when a worker with our number is registered, in a browser context that
  is thrown away. Low where somebody has to run a script on the page first, medium where a link is enough.

`logout` and `cached_pages` use the login an identity of the run declares (`role.login`) and end only that session, never a
captured one. A logout of all devices is not used. Where an application ends every session on any logout, the result says that the
captured session no longer works, and no further logout is made there in this run. A login and a logout are writes: `allow_mutating_replay` and `mutating_ceiling_by_check: {browser_storage: 18}`
(4 for `logout` alone) are needed. A stored value is used for that one question; results, evidence and logs name the store, the key
and a digest. `max_pages` (60, at most 100) counts the page loads of a run, apart from the other browser checks.

**Proof by delay.** `validators.timing_proof.enabled: true` (off as shipped) lets the SQL, NoSQL
and command injection checks ask an input to wait, when nothing else confirmed. The statements are
built in and only wait. It confirms when twelve answers in a random order follow the delay that was
asked for (0, half, all of `max_delay_seconds`), and one that does not fit ends it. Know the cost:

- each delay holds one of the target's workers or database connections, about 28 seconds in all for
  a proven input at the shipped 4 seconds, and one short request per statement for a safe one;
- while an input is tested, no other request of the harness goes to that host. sqlmap and the
  browser send on their own and are not held back: run them apart from it;
- the first 5xx, 429 or lost connection ends the input. Only a quick 500 to the first request of a
  statement, as a page gives for a database error, moves on to the next one, three times at most.
  An input that met one and was not proven is "not tested", never "clean". So is a slow or uneven page.

A POST also needs `validators.allow_mutating_replay` and room for 19 requests in the check's
`mutating_ceiling_by_check`; PUT, PATCH, DELETE and sign-ins are never tested this way. SQL Server,
SQLite and Windows command shells are not covered.

### Query languages, odd types and repeated names (off by default)

Three switches, each also needs `active_enabled`:

- `validators.query_injection.more_languages` (with `query_injection.enabled`): JMESPath, DynamoDB's PartiQL, and
  the objects Elasticsearch and a DynamoDB scan filter take where a JSON field holds a string.
- `validators.type_confusion.enabled`: one JSON field of a read as another type, and the password field of the
  declared login of an identity the run owns.
- `validators.pseudo_headers.enabled`: a page one identity is refused (401, 403) opens when the HTTP/2 headers `:path`, `:authority`,
  `:scheme` and `Host` disagree. Needs HTTPS or `transport.http2`, and a second identity that may read the page; without one it is a
  lead. Reads only. Every address the headers name must be in scope, so name a second host of the target in the scope to have it tried.
- `validators.repeated_parameters.enabled`: one name twice, where a value is refused alone and gets through beside
  another. The result also says which of two values the application uses.
- `validators.parser_disagreement.enabled`: one request that two parsers read differently: a JSON field twice, two `Content-Type`
  headers over a body that is JSON and a form at once, a path that climbs from the caller's own object to another one. It asks only
  for objects of another identity of the run (`authz.owners`, or a capture of that identity).

The last three compare what comes back with who owns it: declare `authz.owners`, or give the run captures of a second
identity. Without either, most inputs are reported as not tested. For the login, set `transport.session_probe.path` to a
page of the account (or capture one), so that a guest's session is not taken for the account's. They read; a captured POST search or the login also needs
`allow_mutating_replay` and, under `mutating_ceiling_by_check`, 20 for each check (`query_injection`,
`type_confusion`, `repeated_parameters`, `parser_disagreement`); below 12 to 20 they do not start. See `docs/WRITE_CHECKS.md`.

### Values that change a mail, a mail command, an export or an output format (off by default)

```yaml
validators:
  active_enabled: true
  allow_mutating_replay: true                       # for the first two, and for a POST with the others
  mutating_ceiling_by_check: {mail_header: 9, export_formula: 20, mail_command: 19, format_string: 19}
  mail_header: {enabled: true}                      # needs mail_sink, see the next section
  export_formula: {enabled: true}
  mail_command: {enabled: true}
  format_string: {enabled: true}
```

| Switch | What it asks | What proves it |
|---|---|---|
| `mail_header` | Can a line break in a form's field add a header to the mail it sends (CWE-93)? | the mail in the run's mailbox has our random header as a header of its own, or a second declared address got a copy |
| `mail_command` | Does a webmail's value end up as a command to its mail server (CWE-77)? | the mail server's verdict on a harmless command, with the random tag we gave it |
| `export_formula` | Does an export hand a stored value to a spreadsheet as a formula (CWE-1236)? | a cell of the CSV or XLSX that a spreadsheet computes; the file is read, never opened |
| `format_string` | Is a value used as a format string (CWE-134)? | exactly as many padded characters as the value asked for |

- **`mail_header`** works on captured forms that name the recipient, and only when every address in the request is declared in
  `mail_sink.addresses`. For a form that names none, such as a contact form, list its path in `own_forms` when its mail goes to a
  declared address. One form takes 8 to 16 mails; `mail_sink.max_mails` holds.
- **`mail_command`** reads IMAP only. A webmail that keeps its mail server's answers to itself cannot be judged this way.
- **`export_formula`** needs the captured export, a captured request that makes such an object, and a `DELETE` route for it (captured,
  or in `validators.write_integrity.restore_routes`). It is worth little: somebody has to open the file and agree to run it. It is a
  finding (low) only where another identity's export holds the author's value, so capture the export of a second identity too;
  otherwise it is an observation.
- **`format_string`**: a server error for a directive alone is a lead.

### What an uploaded file really does (off by default)

```yaml
engagement:
  practice_targets: [{host: 127.0.0.1, resettable: true}]    # only for the checks marked "practice"
validators:
  active_enabled: true
  allow_mutating_replay: true
  mutating_ceiling_by_check: {upload_photo: 4, upload_two_kinds: 4}
  upload_depth: {photo_location: true, two_kinds: true}
```

| Switch | Check | What it asks | What proves it |
|---|---|---|---|
| `photo_location` | `upload_photo` | Does a picture still say where it was taken (CWE-1230)? | a visitor without a session reads both made-up coordinates, and none in a picture without them |
| `two_kinds` | `upload_two_kinds` | Is a picture that is also a page served as a page (CWE-434)? Needs the browser | the script in the picture writes a computed number in the browser, on the application's own origin, and the same bytes named .gif write nothing |
| `active_content` (practice) | `upload_active` | Does the server run an uploaded file (CWE-434)? The captures have to show PHP, JSP, ASP.NET or ASP | three files give the product of two random numbers, and the same files named .txt give their text |
| `file_tools` (practice) | `upload_tools` | Does a picture tool fetch an address an SVG refers to (CWE-918)? Needs the callback listener | five files with a reference call our listener, and five that hold the address as text or in a comment do not |
| `remote_include` (practice) | `remote_include` | Does a parameter that names a page take a page from another address (CWE-98)? PHP and a captured GET only | the harmless sum our listener serves as plain text is worked out, and two bare numbers are not |
| `server_settings` (practice, resettable) | `upload_settings` | Does a settings file among the uploads change the server (CWE-434)? | a made-up extension gets the type with a new random parameter, 3 of 3 times, and loses it with the file; the same text under a harmless name does nothing; 8 of 8 reads agree each time |
| `archive_paths` (practice, resettable) | `upload_archive` | Does an entry named `../` leave its folder (CWE-22)? | the entry is served one level up, 3 of 3 times; one without `../` stays in the folder |
| `upload_race` (practice) | `upload_race` | Is a forbidden file served until it is removed (CWE-367)? | 2 of 3 are read during their upload, and never before or after it |

- Every file is small and harmless: a random word, or the product of two random numbers. It is removed again, and a read shows that it
  is gone. One that stays is named with its address in the first line of the result (`LEFT CHANGED`), and nothing more is uploaded.
  `REMOVAL NOT VERIFIED` there means: a `DELETE` was accepted, but the file was served nowhere we looked, so no read shows that it is gone.
- A check starts only when the way back is known: capture a `DELETE` of an uploaded object, or mark a practice target `resettable`.
- For the practice checks add `upload_active: 12` and `upload_tools: 20` to `mutating_ceiling_by_check` (4 is enough for a lead of
  `upload_tools`). `remote_include` only reads. `max_files` holds for each check in one run: `upload_active` takes 6 files for one upload,
  `upload_tools` 10.
- The checks marked practice run on the machines of `engagement.practice_targets` only. No setting changes that.

### What a server-side fetch reaches (off by default)

```yaml
engagement_terms:
  internal_addresses: ["10.0.0.5"]        # only for internal_services; single addresses or names
validators:
  active_enabled: true
  ssrf: {cloud_metadata: true, internal_services: true, other_protocols: true, filter_ways: true}
  # only where the address is in a POST, PUT or PATCH:
  allow_mutating_replay: true
  mutating_ceiling_by_check: {reach_metadata: 20, reach_services: 20, reach_protocols: 20, reach_filter: 20}
```

| Switch | Check | What it asks | What proves it |
|---|---|---|---|
| `cloud_metadata` | `reach_metadata` | Can the cloud's metadata service be read (AWS, Google, Azure, Oracle, Alibaba, DigitalOcean)? | the region, zone or instance type comes back every time, and not for a made-up path of the service |
| `internal_services` | `reach_services` | Does it reach a service on the target's own loopback or an address of `internal_addresses`? | the page or greeting that service is known by |
| `other_protocols` | `reach_protocols` | Does it read `file:` or speak `gopher:`, `dict:`, `ftp:`? | `/etc/hostname` or `win.ini`, or the protocol's first words at a port of ours |
| `filter_ways` | `reach_filter` | Where 127.0.0.1 is refused: does another spelling, a redirect or a name get there? | the front page of the target itself |

- They run only on an input for which `ssrf` saw a call to our listener in the same run, so `ssrf` and the listener have to be on.
- Asked for is a fixed list and nothing else: no credentials, no user data, no command, no login. The sender refuses any other
  address of a metadata service for **every** check, also with these switches off. It cannot know a foreign name that merely
  resolves to such an address. A captured request that itself holds one is not sent again.
- A finding says what was reached, not what an attacker could do there. "The port seems open" is a lead.
- On a write, 15 is the least a ceiling has to allow; with less the check sends nothing. `other_protocols` needs a listener on this
  machine for all but `file:`; a name for `filter_ways` needs `collaborator.dns_zone`.

### Messages that are no plain request (off by default)

```yaml
validators:
  active_enabled: true
  allow_mutating_replay: true             # a message is a POST, and counts as a write unless it certainly only reads
  messages: {soap: true, grpc_web: true, event_streams: true, websocket: true}
```

These switches are no checks. They let the existing checks read and change more kinds of traffic.

| Switch | What becomes an input | What is left out, and named as untested |
|---|---|---|
| `soap` | the text of each field in a captured SOAP 1.1 or 1.2 body | header, attributes, empty elements, a message with a document type |
| `grpc_web` | each text of a captured message in the text form (`application/grpc-web-text`), named by its number: `field_1`, `/field_3/field_2` | numbers, bytes, a field that could be a text or a message, compressed and binary messages |
| `event_streams` | nothing: a stream is read for `connection_seconds`, so the access checks can compare it | |
| `websocket` | each field of a captured JSON, GraphQL or socket.io message (HAR recordings) | binary messages |

- A changed message differs from the captured one in the one value, and in gRPC-web in the lengths around it.
- gRPC reports an error with HTTP status 200. The checks see the status that stands for it (7 as 403, 16 as 401, 5 as 404), and the
  answer as text, a line for each field.
- Proofs by delay and synchronised bursts read a gRPC-web answer as it came.

Three checks look for flaws of these messages alone:

```yaml
validators:
  message_checks: {soap_action: true, xml_value: true, stream_event: true}
  mutating_ceiling_by_check: {soap_action: 20, xml_value: 16, stream_event: 16}
```

| Switch | What it asks | What proves it |
|---|---|---|
| `soap_action` | Does an account get a SOAP operation it is refused by sending the action of one it may use, or the reverse (CWE-436)? | the refused operation's own answer, known by its fields, every time with action and body crossed and never with both agreed |
| `xml_value` | Is a value written into an XML document without escaping (CWE-91)? | a random word of ours comes back as the whole value of another field, and the same text escaped stays within its own |
| `stream_event` | Does a line break in a value end an event and begin another (CWE-93)? | an event with a random type and a random word arrives, and the same text with spaces arrives inside an event of the application |

- `soap_action` needs `messages.soap` and two captured operations of one address whose names say that they only read (`get...`, `list...`, or
  a name in `messages.read_messages`), one of them refused to an account of the run. Capture the refused one too, best as the
  account that may use it: then its answer is known. It never sends an operation that writes.
- `xml_value` changes free text fields of a captured write, never credentials, names of persons or contact data. It reads the value in
  the answer, or with a GET of the same address.
- `stream_event` needs `messages.event_streams`. For a write it also needs a captured stream of the same origin. Everybody who listens to
  that stream gets the test events.

### The password-reset flow, with a mailbox of the run (off by default)

```yaml
mail_sink:
  enabled: true
  listen: "127.0.0.1:2525"        # or folder: "C:/mails", or catcher: "http://127.0.0.1:8025" (Mailpit); exactly one
  addresses: {alice: "alice@shop.test", bob: "bob@shop.test"}      # run identity -> address
validators:
  active_enabled: true
  allow_mutating_replay: true
  mutating_ceiling_by_check: {reset_flow: 20}
  reset_flow: {enabled: true}
```

The check asks for reset mails for accounts of the run, reads them in the run's own mailbox and reports: a mailed link that goes to a
host name the request brought; a token that works twice, for another account, or after the password was changed on the account page; a
password set without the mailed token.

What it needs:

- test accounts with a declared `login` on the application's own origin, each with an address under `mail_sink.addresses`. Two for the swap;
- the target's mails for these addresses must reach the mailbox: point its SMTP server at `listen`, or let it fill the folder or the
  catcher. Every other recipient is refused; nothing is relayed or sent;
- captures of the request that asks for the mail and of the one that sets the password. The account page's password change too: it is
  needed for one class, and puts the password back without another mail;
- a captured page of each account (such as `/me`) or `transport.session_probe.path`, so that a session can be told to be its account's.

The passwords are changed and put back, and the login is checked. If that fails, the result begins with `PASSWORD NOT RESTORED` and names
the account; nothing more is sent. All five classes and the mail header check fit in the 34 mails of `mail_sink.max_mails`: 15 and 7
on a sound application, 17 and at most 17 where every flaw is proven. With a lower number, what does not fit is left out, and the
result names it. The `reset_token` check reads its samples from the same mailbox when its
captured request asks for a declared address. With a listener on another address than 127.0.0.1, others in that network can reach it.

### Finished OAuth and OpenID Connect flows (off by default)

```yaml
validators:
  active_enabled: true
  allow_mutating_replay: true
  mutating_ceiling_by_check: {oauth_flow: 20}
  oauth: {complete_flows: true}
```

The old `oauth` check reads one captured request. This one finishes the flow with an account of the run and reports a server that
sends a code to a changed redirect address, takes a code without its verifier, twice, from another client or for another address,
or widens the scope in the token request; and a client whose callback links one account's login to another account.

What it needs in the captures:

- the client's authorization request, or its token request together with the server's discovery document;
- the client's token request, for a client with a secret: the run knows no other way to redeem its codes;
- a GET of the API that carried a token and answered 200. A token counts only when it opens such a read, and a visitor and a made-up
  token do not. For the scope, also a GET the account is refused;
- for a client that sends no `state`, `nonce` or challenge: a second identity's account page, and the request that takes a linked login off.

Declare the login at the authorization server as the identity's `login`, with the full address in `path` when it is another host. The
server's host must be in `server.allowed_hosts`; one that is not gets nothing, and the result says so. A flow whose pages only work
with script, or that asks for a captcha or a second factor, is reported as not tested. See `docs/WRITE_CHECKS.md`.

### Inputs a page accepts but never shows (off by default)

```yaml
engagement:
  hidden_inputs:
    enabled: true        # parameters of GET endpoints; also the switch for the two below
    bodies: true         # writes: also needs validators.allow_mutating_replay
    vhosts: true
```

After discovery the run looks for parameters no page mentions, for the JSON body of a write route found without one, and
for other sites at the same address. What it finds is an input, not a finding: the existing checks then test it. The
result lists it under `crawl_loop.hidden_inputs`, with the proof, the request count and why a search ended early.
A parameter costs about 75 requests, an endpoint without one about 20 (`max_requests_per_endpoint`, `max_requests`).

- A POST the server accepts while its body is being learned may have created something. It is not deleted; the change log names it.
- A PUT or PATCH is tried only on an object that can be read and wholly written back, and is written back.
- Fields about money, credentials, roles or recipients are never filled, so a route that insists on one stays without a body.
- Other host names must be in `server.allowed_hosts`, one entry each. A site found this way is only reported: start an
  engagement on it (your machine must resolve the name).

### Reading what was not tested

A check a safety setting held back was **not tested**. That is not a negative
result, not a pass and not evidence that the target is safe. The harness names the
setting each time, so you can tell it apart from "not applicable", "no capture" or
"no adapter":

- **Before testing starts**, the run logs one INFO line (and an activity-feed note)
  with how many checks the configuration will keep from running, and the job result
  carries them in `guardrails.preflight`, grouped by setting: legs that are off
  (`validators.<leg>.enabled`), `validators.active_enabled`, legs that need
  `validators.allow_mutating_replay`, a missing or too-low
  `validators.mutating_ceiling_by_check.<leg>`, `validators.max_burst_size` for race
  legs, and owner flags such as `validators.graphql_authz.query_as_read`. Nothing is
  sent to work this out.
- **During the run**, every coverage-ledger row
  (`coverage.phase_ledger.cells[]`) has a `guardrail` key (None when the gap is not a
  guardrail), and `coverage.phase_ledger.guardrails` and the result's
  `guardrails.groups` group them by setting: the checks, the cells and refused sends,
  up to five redacted example endpoints, what would allow them and what turning that
  on does. Sends the safety gate or the transport refused (scope, target policy,
  mutating replay, a spent ceiling, a burst, a hard-denied payload, the request
  ceiling `runs.max_requests`) are counted there too.
- **After the run**, the run handoff (`GET /engagement/{host}/handoff`,
  `untested.guardrails`) lists them first, and the Markdown report ends with a
  section titled "Not tested because of guardrails (not a negative result)" built
  from the newest run for the host. `reporting.guardrail_section` is on by default
  (it only adds report text); set it false to leave the section out.

To allow a held check, change the named setting in `harness/config.local.yaml`, never
in `config.yaml`, and read that setting's comment first: most of them send writes or
bursts to the target. Hard-denied payloads and special-purpose addresses have no
setting.

**Set a request rate limit** for any real engagement (the default is unlimited):

```yaml
throttle:
  max_requests_per_second: 5
  adaptive:                  # off by default
    enabled: true            # park an origin after a 429/503
    max_park_seconds: 30     # cap on Retry-After or the back-off
    default_park_seconds: 2  # first park when no Retry-After is sent
```

With `adaptive.enabled`, a 429 or 503 parks that origin: the next request to it
waits out `Retry-After` (seconds or an HTTP date) or an exponential back-off,
capped at `max_park_seconds`. A refused POST, or a request from a check that writes
or bursts, is not resent; a GET, HEAD or OPTIONS from a read-only check is resent
once after the park, and a second refusal stands.

### Unsafe agent modes and tools

`mode` is `single` (one agent, the default), `wave` or `parallel` (a fixed set of agents, each with one
hypothesis) or `auto`: an agent may start others for parts of the work, two levels deep, wait for them and
message them. Whatever the mode, one gate decides every step, and all agents share the run's budgets, its phase
and your answers. Every request then passes one admission step just before it leaves, whoever built it (the agent,
a coded check, a proof, a page in the browser): not paused or cancelled, writes in the active phase only, your
rules, your answer, one send of the budget. A shell command's requests pass the same rules in its egress proxy. A run needs no capture: without one the agent crawls the target itself.

| Tool | What it does | Held to |
|---|---|---|
| `http_send` | One request to the target | Writes ask you first |
| `crawl` | Reads the target's pages with GET | No redirect off the target or to a page such as `/logout` |
| `browse` | Opens a page in a browser and lists its requests | A write the page makes is listed, never sent |
| `fuzz` | One request with a list of values | One send per value; writes ask once, for the whole list |
| `run_check` | Runs a coded check on one exchange | Stops at the send budget; asks at its first write, with the most it will send |
| `callback_url`, `callback_check` | A URL that records a hit, for blind findings | Needs a listener and `validators.oob_callbacks_enabled` |
| `adopt_session` | Keeps the session a login returned, under a name | The model never sees its value; your own identities cannot be replaced |
| `site_map`, `read_exchange`, `note`, `todo`, `coverage`, `load_skill` | Read what is known and keep notes | Send nothing |

A lead still becomes a finding only when the harness reproduces it. Approval rules
(a file for the command line's `--approvals`) hold for the pages `crawl` and `browse` read and the paths `fuzz` builds, and a path rule
also covers other spellings of its path (`/%61dmin`, `/a/../admin`, `/a/..;/admin`, and for a rule that asks or
denies `/ADMIN`). They hold for coded checks, proof replays and shell commands too. A method override
(`X-HTTP-Method-Override` and its variants, `_method` in the query or body) counts as the method it asks for: a GET
that asks for DELETE is a DELETE for the rules, the phase and your approval.
After a pause and resume, sessions the agent adopted are gone; it has to log in again.

### Unsafe agent supervisor (off by default)

`unsafe_agent.supervisor: {enabled: true, model: "", max_reviews: 3, min_turns_between: 8}` in
`harness/config.local.yaml` lets a second prompt review an agent that is stuck. The harness decides when, from its own
measurements: about six steps in a row without anything new, the same request or refusal three times, or 60% of the turns
spent while endpoints wait that nobody tested. Anything new starts the count again. The reviewer has no tools; it answers
"keep" or up to three suggestions, which the agent sees as advice and may decline. Advice changes no target, phase, rule,
approval or budget and proves nothing. A review costs one turn and its tokens from the run's budgets; `max_reviews`
counts for the whole run, `min_turns_between` for each agent. An empty `model` means the agent's own; a named one needs
the same permission (cloud models only with `ollama.allow_cloud_models`) and shares `ollama.max_cost_usd`; if it may not
be used, the run is refused. Each review, its reason and the agent's next step are in the run's ledger, on the web page
and in the Burp tab.

### Unsafe agent limits

The unsafe agent (unsafe mode only) stops at its budgets: `unsafe_agent.limits.max_turns` (40),
`max_tokens` (400000), `max_sends` (500), `wall_clock_seconds` (1800) and `recon_steps` (12). Set them in
`harness/config.local.yaml`, in the Burp "Unsafe agent" tab (Server limits: Apply), on the web UI's
Unsafe agent page (Server limits: **Apply server limits**) or with
`POST /settings` `{"unsafe_agent": {"limits": {"max_sends": 2000}}}`. Any value above zero is accepted;
there is no upper bound. A change made at run time applies to the next run and is logged; a run's own
limits (the start form or body) override them for that run. In the Burp tab, Apply first lists each
changed limit as `name old -> new` and asks; Cancel sends nothing.

A resumed run keeps what it had spent: no new request goes out above `max_sends`, counted over the pause. Only the
clean-up of a change that a check made goes out above it, so a target is not left changed: it is counted too, and
there is at most one for each write the check made.

In the Burp "Unsafe agent" tab each pending approval shows its kind. **Harness proof replay** (agent
`harness:proof`) is the harness asking before a lead's proof sends writes: it shows the lead, the requests and
the most writing sends the proof may make (fewer go out when a round does not reproduce).

- A lead without a coded check is replayed. One question shows every request of the replay; only those go out.
- A lead with a coded check asks at its first write. The check picks the values it sends, so your yes covers
  writes to the shown method, origin and path, up to the stated number for the whole lead (the checks'
  `mutating_ceiling_by_check`). Another method, origin or path asks again; after a no, nothing more is written.

`run_check` asks the same way, as an agent tool call: one question with its first write and the most it will send.

A proof sends writes in the active phase only. Denied or unanswered, it sends no write and the lead stays a lead.
Every other request is an **Agent tool call**. Both are answered with Approve / Deny, one at a time.

A question shows all that a yes lets out: the method (the one an override asks for), the whole address with its
query, headers and body, or the whole shell command. A long body is cut in the middle, with the number of characters
left out; **Show it whole**, or `GET /unsafe-agent/runs/{run_id}/approvals/{request_id}`, gives all of it.
Credentials are masked, and the question names what is masked. Line breaks, control characters, direction marks and
invisible characters are written out (`‹U+202E›`), so a request cannot look like another one.

**Pause** holds every request that has not left, also a write you already approved and a replay between its sends; a
running shell command is ended. **Cancel** shows `cancelling` until the run's tools and containers are proved ended,
then `cancelled`. If one could not be ended the run shows `cancel_failed` and names it: end it yourself, it may
still send. The clean-up of a change that a check had already made still goes out. After an update of the harness,
build and prove the egress proxy image again (`python tools/egress_proxy_live_proof.py --build`): an older image is
refused.

## 4. Performance — why a request can take minutes, and the knob to change it

The default `concurrency.max_parallel_agents: 1` runs agents one at a time. On a
single consumer GPU, individual `qwen3:8b` calls can take 80–100 s, so one
request that dispatches several agents plus a critique pass can take many
minutes. The default was chosen to avoid exhausting an 8 GB card's VRAM.

To go faster on capable hardware, raise concurrency in `config.local.yaml`:

```yaml
concurrency:
  max_parallel_agents: 3        # watch `ollama ps` / VRAM under load
```

**Retesting a known issue.** `python -m harness.issue_retest --target URL --issue ID` runs the
issue's validator again on its recorded request. Stored requests hold no credentials, so give
the live session of the user the issue was found as with `--session-headers FILE` (one
`Name: value` per line). A field that no session has a value for is named in the answer,
which is then "could not test", never "fixed". When the issue needed a session, one request
first checks that the session still works (`session_check` and `session_check_requests` in the
answer): a refused session or a login page gives "could not test: the session no longer works".
Set `transport.session_probe.path` to a page only a logged-in user gets. Without it the recorded
address itself is read, and a 403 there, or a recorded write, cannot tell a fixed issue from an
ended session: the answer is then "could not test" too. An address that acts when read (a delete
or logout link) is never requested for this check.

The Burp extension waits up to 1800 s for one analysis (raised from 600 s so a
slow serial dispatch does not time out mid-run); change it in the panel's "Analysis
timeout (s)" field. It sends each analysis as a job (`POST /analyze/jobs`) and polls
it, so at the timeout, when you press "Cancel selected" or "Cancel all" in the Active
Analysis list, or when the extension is unloaded, the harness stops the model call
instead of finishing work nobody reads. An older harness without that route gets the
blocking `POST /analyze`, which a client cannot stop: closing the connection leaves the
analysis running. Routing to fewer agents (`coordinator.fail_open_mode:
"curated"`) also cuts latency.

### Several iterative agents, and backup models

`concurrency.max_parallel_iterative` (1) is how many endpoints the iterative agent works on at
once in a worklist sweep. More of them share the run's request budget, effort budget, pace,
listed accounts and circuit breaker. An endpoint has one worker at a time, and while a check
proves something no other agent sends, so a proof by delay and a write with its restore are not
disturbed. One worker's failure ends its endpoint only. The order of the findings may differ.

`model_backups.<role>` (`coordinator`, `agents`, `iterative`, `helpers`; all empty) ranks the
models that are asked when the role's own does not answer:

```yaml
model_backups:
  iterative:
    - "second-model"                       # on ollama.base_url
    - {model: "third-model", base_url: "http://127.0.0.1:8081"}
  off_machine_allowed: []                  # backups that may take prompts off this machine
```

With `ollama.max_cost_usd` set, a backup off this machine whose server states no cost needs its own
`price_per_million: {input: .., output: ..}`. Every entry is checked at the start.

The own model is always asked first. A backup is asked for two reasons only: `not_reachable`
(no connection, timeout, 5xx, unknown model, open breaker) and `limit` (429, no credit). A
reply that cannot be read, a prompt that does not fit, a refused key and the run's own
`ollama.max_cost_usd` are no reason. Every switch is an event of the run, stands in its handoff
with time and reason, and is shown as **Model:** beside each finding it touched. A backup
further out than the own model (this machine, then `own_hosts`, then any other server or a cloud
model) is used only when `off_machine_allowed` names it and `ollama.allow_cloud_models` / `own_hosts` allow it too.
A coordinator with a remote `provider` and the unsafe agent have no backups.

### Memory, facts and questions

`engagement.client` (empty = no memory) names whose application this is, as a short identifier
such as `acme-2027`. The harness then keeps one file for that client alone
(`engagement.knowledge.memory_dir`, else `harness/client-memory/`): the forms of the addresses,
(known route words only; every other segment is a placeholder), the role words that reach them, the
known products the answers name, and what was judged on which day
with which version of the check. Never bodies, values, secrets or account names, and the host
only as a digest. Another client's file is never opened; one put in this client's place is
refused, and the result says so (`client_memory.refused`). What comes back is a hint: nothing
is confirmed, skipped or sent because of it.

```bash
python -m harness.client_memory show acme-2027
python -m harness.client_memory delete acme-2027
```

`engagement.knowledge.facts` gives the iterative agent a short list (`max_facts`) of what the
run and the client's memory know on its endpoint: object, roles, parameters, findings (proven or
only claimed), secrets found. `engagement.knowledge.questions` adds the threat-model step: the
result's `threat_questions`, ranked, each with the endpoint, the reason and the catalog check that
answers it. A question is never a finding. Both are off by default, use no model and send nothing.

### Steering a run, web questions and planted secrets

All three are off by default.

`engagement.steering`: while an investigation runs, `POST /engagement/{host}/investigate/{job_id}/steer`
(the server's token, like every route) takes one word: `{"word": "hint", "text": "..."}` for the
iterative agents, for one endpoint with `"endpoint": "GET /api/orders/{id}"`; `first` takes an endpoint
next; `leave_out` stops every further request to an address (what the run changed there is still put
back); `stop_agent` ends one agent, by the number `GET` on the same path shows. A hint is a text for a
model: it changes no scope, switch or limit, whatever it says.

`web_search`: the iterative agent may ask your search service (`url`, answering `GET url?q=...` in
JSON) a few general questions a run. The question passes the masking of `privacy` and is not sent at
all when it holds an address or a path or names a host in scope, the client, an account or a route of
the target. It can still tell the service which product and version you are looking at. The results are
cut to `max_chars` and shown to the agent as data from outside. `key_env` names the environment
variable with the key; it goes over https only.

`engagement.planted_secrets`: you put a random value where only a flaw can read it.

```bash
python -m harness.planted_secrets new --host shop.test --kind file --where /etc/shop/flag --proves path_traversal
```

For an access-control class, `--not-for user` names the role or account that must not read it: only
then does an address nobody altered count.

The harness prints the value and its place and plants nothing itself. A value serves the next run on
that host. Seen in an answer to an agent's request, it is proof once the harness has sent the request
again, and the ordinary request of the endpoint and the pages without a login do not show it. A
value that an ordinary address shows to the asking account, that anybody can read, or one a request of the run carried first, proves nothing, and
`planted_secrets.settled` in the result says why.

### Scripts an agent writes, and fuzzing a function

`unsafe_agent.scripts` (off) gives the unsafe agent the tool `script`: a longer Python or shell
script. It needs unsafe mode, `unsafe_agent.shell_tools`, and a target listed in
`engagement.practice_targets`. The script runs as a bash command of the agent: the same container,
proxy, rules, approvals, engagement limits and send budget. What it prints proves nothing. It may
name requests to repeat, which then go through the gate as the agent's own `http_send`; the harness
decides with a planted secret those requests showed, or with its own coded check, by sends of its
own. The run's result keeps under `scripts` each script, what the proxy let through, the repeated
requests and the decision. The proxy counts a script's requests but does not record their addresses.

Fuzzing one pure function of a source folder, in the sandbox image without any network:

```bash
python -m harness.function_fuzz --source src --function shop.prices:parse --args str,int --rule "result >= 0" --expected ValueError
```

A crash, a call that does not end or a broken rule is an observation with the input that made it,
never a finding. Needs Docker and the `harness/agent-shell:1` image.
Python scripts and the fuzzer need the `python3` this image now holds: build an older image again
([TOOL_SANDBOX.md](TOOL_SANDBOX.md)).

## 5. Data handling (important for client engagements)

**What reaches a model.** Every model call (local Ollama, llama-server, and any
opt-in cloud role) passes `security.sanitize_for_inference` at the provider
boundary, and agents and the coordinator prompt from `security.sanitized_exchange`.
The redaction is **by name, not by content**: it withholds the value of a field
or header whose *name* is a recognised secret name, and it never scans values. A
withheld value becomes `[REDACTED-SECRET]` (a header value:
`[REDACTED -- header present, value withheld from model]`). This is best effort,
not a guarantee that no secret or personal datum reaches the model.

| Class | Treatment | What it covers |
|---|---|---|
| `header-values` | withheld | The values of the Authorization, Cookie, Set-Cookie, X-API-Key, X-Auth-Token and Proxy-Authorization headers, and of any header whose name ends in a token, key or secret word: X-CSRF-Token, X-Amz-Security-Token, X-Goog-Api-Key, Api-Key, Private-Token, X-Session-Id and the like (`security.is_secret_header_name`). A JWT-shaped `Authorization: Bearer` token keeps only its `alg` and `typ`, never its payload or signature. |
| `secret-named-fields` | withheld | The value of a JSON (including nested), form, multipart/form-data or `key: value` field whose name is a secret name: `password`, `token`, `secret`, `api_key`, `session`, `csrf` and the rest of `security.SECRET_FIELD_NAMES`. A null or empty value stays as it is. In stored evidence a masked or stand-in value is marked as a placeholder, so a write-up does not call it disclosed; a model is not told. |
| `url-secrets` | withheld | `user:password@` in a URL and the values of secret-named query and fragment parameters, including URLs inside text. |
| `inline-assignments` | withheld | `name=value` and `"name": "value"` assignments in free text, and `Authorization:`-style header lines, for the same names (written with or without `_`, `-` or a space: `accessToken=...`). |
| `known-values` | withheld | Opaque values a caller passes explicitly for one call. There is no global registry of secrets. |
| `pii` | **sent** | Names, e-mail addresses, phone numbers, postal addresses, dates of birth, card numbers and government ID numbers, unless they sit in a field with a secret name. There is no PII detector. |
| `unlisted-names` | **sent** | A secret under a name that is not on the list (for example a `jwt` field). |
| `unlabelled-values` | **sent** | A secret in prose or in a field with an ordinary name. This redaction detects nothing by pattern or entropy; a prompt that leaves this machine is masked further, see below. |
| `injection-payloads` | **sent** | A payload in a non-secret field (a `<script>` in a search box). It is kept on purpose: the detectors need it. |

**A prompt that leaves this machine is masked once more** (`harness/cloud_redaction.py`), for every
role. A prompt to a model on this machine or on an `ollama.own_hosts` server is not. Each distinct value becomes a
numbered placeholder (`[REDACTED-RANDOM-1]`), so the model still sees that a value repeats.

| Masked off this machine | Setting |
|---|---|
| Cookies, credential headers, bearer tokens, JWTs, a few API-key formats, the run's session and identity values | always |
| PEM private keys and the published key formats of more issuers | `ollama.mask_unlabelled_secrets` (on) |
| Random-looking strings of 20 or more characters, wherever they stand: values, headers, paths, prose, HTML, scripts; also percent-encoded or split by one line break | `ollama.mask_unlabelled_secrets` (on) |

The second setting keeps what the agents reason with:

| Kept | Example |
|---|---|
| UUIDs, and numbers that fit in 64 bits | `/orders/3f2504e0-4f89-41d3-9a0c-0305e82c3301` |
| MongoDB ids, ULIDs, CUIDs and KSUIDs with a creation time from 2009 to 2040, where a record id stands: a path segment, a field whose name ends in `id`, `uuid`, `guid` or `ref`, a list such as `orderIds`. Not when that name, or the path segment before it, speaks of a secret | `/orders/<id>`, `"_id": "<id>"`; masked: `session_id=<id>`, `/reset-password/<id>` |
| Advisory ids | `GHSA-jfh8-c2jp-5v3q` |
| A content hash in the name of a script, style, font or image | `main.9f86d081884c7d659a2f.js` |
| An ETag's value, and a digest that names itself | `ETag: "9f86d081..."`, `sha384-...`, `sha256:...` |
| Class, bundle and identifier names | `css-1q2w3e4`, `Button_root__3xKz9` |
| Base64 or hex that decodes to text, and serialised Java, PHP, Python and .NET objects | kept with their structure; only a secret inside is replaced, at the same length in a serialised object |
| The harness's own payload markers, finding ids and exchange references | `harness_authz_...` |

It is a filter with known gaps, not a guarantee, and **no privacy filter: names, e-mail addresses, card numbers and
other personal data are still sent**. Also sent: secrets shorter than 20 characters or made of words
(`correct-horse-battery`), a secret in the form of a UUID, and one in compressed data. In the place
of a record id, about 24 in 100 random 24-digit hex secrets look like a MongoDB id and are sent, 11 in 100 of 27 letters and digits
(KSUID) and 1 in 100 of 25 (CUID); elsewhere none. Masked although harmless: other long
random ids, which the model can then tell apart but not write out. On this
repository's own text fewer than 1 token in 1,000 was masked wrongly.

A model may repeat a placeholder in a payload, a path or a header it proposes. Such a request is **not sent**: it
is refused as blocked, before it uses budget, and the unsafe agent is told to replay the stored exchange, which
holds the real value. The placeholder `[REDACTED-SECRET]`, which every model sees, is refused in the same way when a
model proposes it, on this machine too. The harness itself still replays stored captures that contain it, for example in
a retest of a known issue.

The deterministic `POST /scan/confidential` is a separate scan that reports
secrets and PII in captured traffic; it does not redact anything.

- **Cloud.** The cloud seams are OFF. `coordinator.cloud_primary: true` sends only an
  anonymized structural projection (method, path, parameter *names*, status,
  response shape). `coordinator.cloud_reasoning: true` sends the real exchange
  content, **after the redaction above**, so personal data and unlisted secrets
  leave the machine. A model server that is not on this machine (and not listed in
  `ollama.own_hosts`), a relay marked `ollama.forwards_remote` and an Ollama cloud model
  (`*-cloud` or `*:cloud`) are refused
  unless `ollama.allow_cloud_models` is true (SEC-1): a run that would use one is
  rejected before its first call (HTTP 409), and `/health/details` and the run
  manifest record the state under `model_egress`. That flag covers every role that uses
  `ollama.base_url`; a coordinator you route to another provider with a `provider:` key gets
  the same redacted prompts and is its own egress decision. Every prompt that leaves this
  machine is masked further, as described above; the number of masked values per kind is in the
  run's model metrics (`cloud_redacted_by_kind`), the values never are. The run manifest and
  `/health/details` record it as `cloud_redaction: true`. Many testing
  contracts forbid off-host egress, so confirm before enabling either.
- **Third-party lookups.** Passive analysis also looks up component names at
  third-party services unless `privacy.external_lookups` is false (see
  [LIMITATIONS.md](LIMITATIONS.md), "Model backend & data").
- **On disk.** Findings, evidence, cached analyses and logs are written as
  **unencrypted files** under `harness/`. The tool does not encrypt them, so
  **run it only on a disk with full-disk encryption** (BitLocker, FileVault or
  LUKS) that also covers wherever you keep engagement exports. Log messages and
  the evidence objects stored for an observation go through the same sanitiser,
  but nothing else is redacted at rest.
- **Model-call recordings (off).** `ollama.record.enabled: true` (config.local.yaml only)
  writes every model call's messages and reply to one `<run_id>.jsonl` per run (git-ignored,
  folder 0700, files 0600). With an engagement bound (`HARNESS_ENGAGEMENT_ID`, below) the
  file goes to that engagement's `harness/engagements/<key>/llm-recordings/`, whatever
  `ollama.record.directory` says, so close-engagement exports it (copied byte for byte to
  `engagement_store/llm-recordings/` in the export, listed with its SHA-256 in
  `export_manifest.json`) and then deletes it with the engagement's other data. Without an
  engagement it goes to `ollama.record.directory` (default `harness/llm-recordings/`), which
  nothing deletes by age: remove it with the engagement's other data. The host-keyed
  evidence wipe (`DELETE /engagement/{host}/evidence`) removes the recordings of the host's
  finished runs. The texts
  are the redacted prompts above, redacted again when written (the export does not redact
  them a second time); no request header is written, but personal data and unlisted secrets
  the model saw are in the file.
- **One store per engagement (OPS-5).** Set `HARNESS_ENGAGEMENT_ID` (for example
  `$env:HARNESS_ENGAGEMENT_ID = "acme-2026"`) before starting the server or a run,
  and that process stores into its own `harness/engagements/<key>/` directory
  (its own `harness_state.db`, job and run-journal databases). Without it,
  everything goes to the single `harness/harness_state.db` as before; data
  already there loads unchanged and is never moved. One engagement per process:
  restart to switch. The exchange cache (`harness_cache.db`) is still shared.
- **Closing an engagement.** When the engagement ends, stop every server or run
  that has it selected (a close is refused while one does) and close it:
  `python -m harness.data_maintenance close-engagement --engagement-id acme-2026 --confirm acme-2026`
  (`--export-dir D` to choose where the export goes; `engagements` lists the
  stores). The same close is `POST /engagements/close` with
  `{"engagement_id": "acme-2026", "confirm": "acme-2026"}`, which needs the
  bearer token and `server.enable_wipe_endpoint: true`. Close first writes a
  SQLite snapshot of the engagement's store, plus the rows the single store
  attributes to that engagement ID, to a new
  `harness/engagement_exports/<key>-<time>-<random>/` directory with an
  `export_manifest.json` of SHA-256 digests. Only then does it delete the store
  directory and those rows. Other engagements and unattributed rows are not
  touched. Deleting files is **not secure erasure**; handle the export as the
  contract requires (hand it over, archive it encrypted, or destroy it).
- **Retention.** `store.engagement_retention_days` is off (`0`) by default.
  `python -m harness.data_maintenance retention` lists engagement stores not
  written for that many days (`--days N` overrides the config), and `--apply`
  closes them, export first. Nothing runs it automatically. The per-host
  `DELETE /engagement/{host}/evidence` wipe (also behind
  `server.enable_wipe_endpoint`) acts on the current store only. It removes every row about
  the host, including cases that left no finding, the evidence no other host names, and what
  the host's finished runs wrote beside the store: handoff, change log, recording, leads,
  journal and cached analyses (with cached analyses from before the host was recorded). The
  answer lists what went, what could not be removed and what is kept: run manifests, the
  unsafe-run index and the audit log. Another port is another host.
  Active file-upload / stored-XSS tests may **leave artifacts on the target** and
  nothing removes them automatically. The run's change log (`<run_id>.changes.json`
  beside the run manifest) lists every non-read request the target accepted; use it
  to find and remove them by hand.

## 6. Building the Burp extension

Needs a JDK 17-21 on `JAVA_HOME` (Gradle 8.7 cannot be launched by a newer JDK; the build
itself compiles and tests with a Java 17 toolchain, so a JDK 17 must be installed). The
project ships a Gradle wrapper, so no separate Gradle install is needed; the first run
downloads Gradle 8.7, checked against the checksum pinned in
`burp-extension/gradle/wrapper/gradle-wrapper.properties`:

```bash
cd burp-extension
./gradlew shadowJar    # Windows: gradlew.bat shadowJar -> build/libs/*-all.jar
```

Load the JAR in Burp Suite → Extensions → Add. (The Java source compiles and its
unit tests pass; loading into Burp itself has not been exercised in CI.)

## 7. Running the detection benchmark

The scorer is reproducible on any OS, but needs a local model and a corpus you
generate yourself (the tuned corpus is not committed — it carries fixture
session tokens, and committing it is what would make the benchmark non-blind):

```bash
# Build the tuning corpus from the committed PixelMart app:
cd testing/test-target
python app.py                 # shell 1 (http://127.0.0.1:5001)
python capture_exchanges.py   # shell 2 -> corpus/pixelmart_exchanges.json
python detection_fixture.py build   # run the agents (needs Ollama; ~hours on CPU/GPU)
cd .. && python score.py --corpus test-target --from-cache
```

All scratch paths honor env overrides (`DETBENCH_EXCHANGES`, `DETBENCH_STATE_DB`,
`DETBENCH_CACHE_DB`) and default to the OS temp dir — no hardcoded `C:\tmp`.

### Benchmarking against a target it was NOT tuned on (the real test)

The committed corpora have answer keys in the repo, so good scores on them may
reflect tuning, not capability. To measure real ability, point it at an
independently-authored vulnerable app:

1. Run e.g. OWASP **WebGoat**, **DVWA**, or a **PortSwigger** lab locally (none
   is bundled or auto-started by this repo).
2. In `config.local.yaml` set `server.allowed_hosts` to that host **only** and
   `validators.active_enabled: true`.
3. Proxy traffic through Burp, "Send to LLM Harness", and compare what it reports
   against the app's known issues (precision and recall).

This needs an LLM (local Ollama or an API key) and authorization to run active
validation against that host.

## 8. Supported Python

Developed and CI-tested on **Python 3.14** (Windows); the lockfile
(`harness/requirements.lock`) is frozen from that environment. Python 3.12 is the oldest
version the lock installs on; 3.12 and 3.13 are not tested in CI. On **3.12**, installing the
optional proxy extra (`harness/requirements-proxy.txt`, `mitmproxy`) can hit a `typing-extensions`
conflict — the core install (no proxy extra) is unaffected; skip the proxy extra
or use a different interpreter for it. See [TESTING.md](TESTING.md).

## 9. The web UI (`/ui`)

The server also serves a browser UI for autonomous runs at
`http://127.0.0.1:8787/ui` (same host and port as the API, loopback by default).
Open it, paste `$HARNESS_TOKEN` on the **Connection** tab (kept in that browser
tab only), and use:

- **Run manager**: every run, refreshed every 2 s: this server's jobs (running
  and finished) plus past runs read from their run manifests in
  `runs.output_dir` (the newest 300 files, including runs of earlier server
  processes), with status, target, profile, start and end time, duration,
  requests and counts (finding records, unproven records, confirmed issues as
  the run recorded them). `done` is green only when the model review took place, and amber
  when only a limit you set ended it ("reviewed 200 of 412: the limit
  engagement.capture_review_limit was reached"); a run
  that is `incomplete` or `error` says how many exchanges or agents were not reviewed and
  why, and its count of findings is marked. When the server stops answering, a banner
  gives the time of the last answer and running runs read "was running at"; after a
  restart the list shows the stored state, with **resumable** where a run can be
  continued. Filter by text and status. Open one for its summary
  and phases, **Findings** (each record's CONFIRMED / SUSPECTED / LEAD state
  and proof status exactly as the findings API gives them, with counts),
  **Coverage**, **Reports**, **Events** (the run's full event log, redacted;
  this server process only), **Agents** and raw **Result**; **Stop** sends
  `POST /engagement/{host}/investigate/{job}/cancel`.
- **Reports** (per run): View or Download each existing output, fetched with
  your token from the route that already serves it: the Markdown assessment
  report (`GET /report`), SARIF 2.1.0 (`GET /report/sarif`), unproven leads,
  write-ups, the run's findings and result JSON, and the run's own manifest,
  handoff and target change log. The report, SARIF, leads and write-ups cover
  every stored finding on the host, not only that run. There is no HTML report.
  The other formats of the next section are listed there too.
- **New run**: an entry of `server.allowed_hosts` (a host, `host:port`, or IPv6, in
  brackets when it has a port) and the base URL it fills in, budget (nodes, steps,
  chain rounds, discovery caps), roles with their credential headers (sent with
  that request only), declarations, resume and seed exchanges. Active discovery
  starts **off** here (the API's own default is on). **Operating profile**:
  the server's own profile, or another profile for this run only; a profile
  that turns something on needs a confirmation tick. A per-run profile is built
  from `config.yaml` + `config.local.yaml` (your local keys still win) and still
  needs the server's active master switch; Settings-tab toggles and model
  choices apply to the server's own profile only.
- **Agents**: every agent with its model and what it is doing (dispatched,
  reported, iterative step), for the whole server or for one run.
- **Settings**: the active master switch, cross-identity, cloud reasoning,
  throttle, retry budget, models, cache, effort budget and diagnostics. These
  are in-memory, like `POST /settings`; a restart returns to the config files.
  Turning anything on asks for confirmation.
- **Tools**: every API route with a form built from its schema. Routes that send
  live traffic carry a red badge and need an explicit tick; flags that default
  on start off there.
- **Unsafe agent**: the unsafe-mode agent on the `/unsafe-agent/runs` routes.
  While unsafe mode is off, or its acknowledgement is not valid now, the page
  shows only the reason and nothing to start; it can never turn unsafe mode on
  (that is `config.local.yaml` only). Otherwise: a start form with the
  acknowledged target (read-only), a capture source (an earlier unsafe agent run
  of this server, exchanges pasted as a JSON list, or none: the agent crawls the
  target itself), mode, model, and the
  run's limits, prefilled with the server's (a changed value overrides it for
  that run only; any value above 0, no upper bound); a start asks for
  confirmation and shows a refusal verbatim. **Server limits** shows the limits
  the next run starts with (from `GET /settings`; a value set at run time also
  shows its configured one), lets you change them (**Apply server limits** first
  lists each change as old -> new and asks; Cancel sends nothing; it posts only
  the changed ones; the server's refusal is shown as sent) and lists every
  change. If the server cannot be read it says so and shows no numbers. The live view (every 2 s) shows
  status, phase, budgets used / limit, the pause cause, the sub-agents of a run in
  mode `auto` with their task and report, server limit changes made
  while it ran (the run keeps its own) and leads by tier
  (UNSAFE-REPRODUCED sits below CONFIRMED and is never counted as confirmed).
  Each pending approval is shown in full (what a yes lets out, credentials masked
  and named, **Show it whole** for a body that was cut) with its own **Approve** (asks first)
  and **Deny**; there is no "approve all", and the server records your token,
  not anything the page sends, as the answering actor. An approval labelled
  **Harness proof replay** (agent `harness:proof`) is not the agent's own call:
  the harness wants to prove a lead, and the card shows the lead, the requests
  and the most writing requests the proof may send; denied or unanswered, no
  write is sent and the lead stays a lead.
  **Sandbox bash and browser tools** says whether a run against the acknowledged
  target would get them now and, when off, the first unmet condition (the
  setting `unsafe_agent.shell_tools` is off, no live egress proof record (with
  the command to run), an https target, Docker not answering, an image not
  built); it is read-only, and a bare acknowledged host is checked as plain http. **Send note** steers the
  next turn; **Pause**, **Resume** and **Cancel run** (asks first) control the
  run. Runs are held in server memory and are gone after a restart.

A run sends live traffic, so it is refused (403) until the master switch is on
and the target is in scope. The page holds no data and loads without a token;
every `/ui/api/*` read and every change needs the token and passes the same
cross-site and Origin checks as any other client.

### Reports in other formats

`GET /report/export?url=...&format=...` serves the host's report as a file, with the token and
the scope parameters of `GET /report/sarif`. The same from the command line, for a pipeline:

```sh
python -m harness.report_formats --target https://app.example.test/ --format junit --out report.xml --fail-on high
```

| Format | What it is |
|---|---|
| `junit` | JUnit XML: a proven issue fails, a check that ran and held passes, one that could not be made is skipped with its reason. A host where nothing was tested is an error |
| `defectdojo` | JSON for DefectDojo's "Generic Findings Import". Import it yourself; nothing is uploaded |
| `hackerone`, `bugcrowd` | A text for each open proven issue, with the platform's fields. Read, complete and paste it. With `--out` a folder with one Markdown file per issue |
| `compliance` | Proven issues and tested controls by OWASP Top 10 (2021, 2025), OWASP ASVS 5.0.0, PCI DSS 4.0.1, ISO 27001 Annex A and SOC 2. **No audit**: it lists what was not tested first and calls no control passed |
| `pdf`, `compliance-pdf` | The Markdown report and the compliance view, printed. Needs Chromium (`python -m playwright install chromium`); without it you get a message and the other formats still work |

- Only what the harness proved is shown as proven. JUnit and the submission texts leave other
  issues out and say how many; DefectDojo gets them as not active, not verified, severity Info.
- An issue counts as closed when a retest (`python -m harness.issue_retest`) held for every
  proven place of it and nothing proved it again since. The Markdown and SARIF reports still list it.
- `--fail-on SEVERITY` sets the exit code: 1 when an open proven issue has that severity or a
  higher one, 3 when nothing was tested or the newest run did not finish, else 0. Without it: 0.
  2 is a wrong argument, 4 a PDF without Chromium.
- The stored checks do not say for which engagement they ran. With `engagement_id`, a clean
  result on an address outside that engagement's findings is therefore only counted, not shown.
- In a second DefectDojo import an issue keeps its number, title and description. An issue that
  was not proven at first gets a new entry once it is proven.

### Alerts (off by default)

`alerts` tells you in Slack, Discord or by mail that a run finished, that one stopped, or that
an issue of `on_new_issue` severity or higher was newly proven. Set it up in `config.local.yaml`:

```yaml
alerts:
  enabled: true
  slack: {webhook_env: "HARNESS_SLACK_WEBHOOK"}     # the NAME of the variable, never the address
  email: {server: "mail.example.test", sender: "harness@example.test", to: ["you@example.test"],
          user: "harness", secret_file: "/etc/harness/mail-password"}
```

Then `python -m harness.alerts` sends one test message. The Settings tab shows what each channel
sent and its last error.

- A message holds the number of open proven issues by severity, each new one's class, severity and
  issue number, the run's number and the address of the page on the harness's own machine. It never
  holds evidence, a request or text of the target. `name_host: true` adds the host's name: the
  service then learns who is tested.
- Webhooks go over https to `hooks.slack.com`, `discord.com` or `discordapp.com` only. A redirect is
  a failure. Mail goes to the named server and only after TLS. Proxy settings of the environment are
  not used, so behind a proxy that must be used alerts do not arrive.
- At most `max_per_hour` messages; the next one says how many were held back. A failure is tried
  three times at most. No alert stops or delays a run. A server that is killed tells nothing.

### Pictures of a proof, and recorded tool output

`evidence_pictures.enabled: true` keeps a picture of the page that proved a reflected, DOM-based or
stored XSS. The browser check takes it from the page it has loaded; nothing more is sent. Form fields,
frames, canvases and the known secret values of the run's sessions are covered. There is no picture
when a secret on the page cannot be covered, or when the page shows something else that looks like
one. A secret drawn by a style sheet or inside an image is not recognised: look at a picture before
you pass it on. `GET /findings/{ref}/evidence` names it as the `response_blob` of the event
`browser.picture`; `GET /evidence/pictures/{digest}` serves it. It is deleted with the evidence.

`python -m harness.terminal_recording --finding REF --out FOLDER` (or `--file RESULT.json`) makes
asciinema v2 files from tool output that is already recorded. Only what the record holds can be
shown, and some records keep the head of an output only. The times are not real.

### Starting a run from a recorded session

Browse the application once, as each user you want to test with, and hand the recording over: **New run**, "From a
recorded session", or the command

```sh
python -m harness.session_import walk.har --target https://app.example/ --name identity-1=alice --out run.json
```

It reads HAR 1.1/1.2 (in a browser, export *with sensitive data*: without it there are no logins), Postman collections
v2.0/v2.1 with an environment (`--environment FILE`) and Burp's "Save items" XML; the content decides which. `--out` writes
the body for `POST /engagement/{host}/investigate`. That file holds the credentials: only you can read it (delete it afterwards).

- The preview lists the requests by route, what was left out and why, and the identities. A credential is shown as its kind
  and a short mark. Reading sends nothing, and the recording is not stored; what a run keeps goes with
  `DELETE /engagement/{host}/evidence`.
- Only the target's own origin is taken, and only within `server.allowed_hosts`. A file never adds to the scope.
- Requests with one login are one identity; a renewed session cookie counts with its latest value. Where the recording does
  not show that two values are one login, they stay two identities: name each, or drop one (`--drop identity-2`). Dropping one
  also drops its sign-in. Every role is `user` unless you say otherwise.
- An identity whose cookie or JWT is past its date is dropped and named. `--check-sessions` (the page has a tick box) also
  sends one request per identity to `transport.session_probe`; it needs active mode and that setting, else "not known".
- A run reads 200 captures; one of every method and route is kept first. Limits: 50 MB a file, 20,000 requests.
- Requests are sent again with the identity's latest cookies; one without a login is sent with no cookie at all.
- Postman: a variable without a value leaves its request out and is named; scripts are never run; bearer, basic and API-key
  authentication are read, any other kind leaves the request out.

### Reading files of the application

Files you hand over yourself (a program, a contract, an image of a device, a network capture, an archive of such) are read offline:

```sh
python -m harness.app_files Shop.apk --json report.json --target https://app.example/ --out run.json
```

- **What it reads.** Electron programs (`app.asar`, alone or inside the program's zip): window settings, what the preload script gives
  the page, `shell.openExternal`, address schemes, updates over http. Android (APK, AAB): the manifest, network rules, file providers,
  the texts of the code and the resources. iOS (IPA): `Info.plist`, exceptions of App Transport Security, schemes, entitlements.
  Solidity sources and ABIs: `tx.origin`, an open `selfdestruct` or change of the owner, the compiler, keys in scripts. In all of them: routes,
  secrets and the versions of packages, compared with `github_advisories.snapshot_path` if you set one.
- **Devices.** Firmware: SquashFS (zlib, xz, zstd; also inside other bytes), cpio, tar, gzip, xz, LZMA and U-Boot images; in them accounts with
  a password hash (its form only, never tried) or none, private keys, start scripts that open telnet, versions of known parts. Other file
  systems (UBI, JFFS2, CramFS, EROFS, ext) and LZO or LZ4 are named, not read: unpack those with `binwalk` and hand the folder over as a tar.
- **Network captures** (pcap, pcapng): protocols, hosts, routes, logins in clear text (protocol, server and packet, never the name or the
  password), old TLS versions, and what was asked of industrial devices over Modbus, S7, DNP3, BACnet and OPC UA. A write without a login that
  the capture shows is an observation. Nothing is sent again.
- **Programs** for Linux, Windows and Mac: missing protections (NX, PIE or ASLR, RELRO, canary, Control Flow Guard, a signature inside the file,
  whose validity is not checked), hosts, versions, secrets. All programs of an archive are one finding for each protection.
- **What the words mean.** "Shown by the file" needs nothing else; a "lead" needs the server, a device or a person. A value that reads
  like an example, or stands in a library or a test, is named so. A secret is shown as its kind, place and a masked form, and is
  never tried.
- **Nothing is sent, run or unpacked to the disk.** The file counts as hostile: `app_files.*` in `config.yaml` limits its size, what
  comes out of it, entries, containers inside each other and seconds. What was not read is listed under "Not read".
- Addresses are compared with `server.allowed_hosts`; those outside are listed only. `--out` writes the body for
  `POST /engagement/{host}/investigate` with at most 200 GET routes of `--target`: none with a value to fill in or a name that reads like a change.
- No outside tool is needed. Code that was shrouded, values that a program puts together while it runs, and apps the App Store has encrypted
  show little: `jadx` or `apktool` help with the first. A key that reads like a sentence is not recognised.

### The application's own source

With the source of the tested application on this machine, the harness reads which routes it has, where it makes dangerous calls, and
which inputs reach them.

```sh
python -m harness.source_map ../shop --json map.json
```

It reads Python (Flask, FastAPI, Django) by Python's own parser, and JavaScript and TypeScript (Express and routers like it, Nest),
Java (Spring, servlets, JAX-RS), PHP (Laravel, plain pages), Ruby (Rails, Sinatra) and C# (ASP.NET) by names and patterns. The map lists

- **routes**: method, path, inputs, and whether a login or a role stands in front ("none seen" is what the reader saw, no proof that there is none);
- **dangerous calls**: database query, shell command, template text, file path, address, object from data, redirect, HTML, code; with file and line;
- **paths** from an input to such a call, step by step, across functions and files, and how surely each was read. A path that a known
  clean-up ends (a number, a list of allowed values, an escape for that kind of call) is counted and is no lead;
- what was **not understood** and not read, by name and count.

In a run, name the folder in `harness/config.local.yaml`:

```yaml
engagement:
  source: /home/me/shop
```

- Routes the crawl does not know go to discovery (at most `source.max_seeds`), under its rules: GET only, in scope, and no address that reads
  like a change of state. Each path goes to the check of its class before the worklist (at most `source.max_leads`); a write is only used when
  a capture shows it.
- **Only the live check confirms.** The finding then names file and line (`source_places`). What stays open is a lead with severity "info".
- `crawl_loop.source` holds the report. `same_version` says "no" when the running application lacks most plain routes of the source.
- The folder counts as hostile: nothing of it is run, imported, installed or built, links are not followed, and `source.*` limits files, bytes, depth
  and time. In a run no source text goes to a model; a model hears the name of a parameter and the kind of call.
- `python -m harness.source_map ../shop --since v1.4` says which routes and paths the change since a commit touches, and which checks to run again.
- Not seen: what goes through a database or a field of an object, code made at run time, routes a program builds, and most library calls. An empty
  list is no proof.

### Scanners over the source, and package names (off by default)

`source.scanners` runs other people's scanners over the same folder: Opengrep (rules in the image), Bandit, Gitleaks, TruffleHog and Trivy. Build
the images you want once (`docker build -t harness/gitleaks:8.28.0 -f tools/gitleaks.Dockerfile tools`, the same for the others; Trivy's is
`harness/trivy-source:0.77.0` from `tools/trivy-source.Dockerfile`), then:

```yaml
engagement:
  source: /home/me/shop
source:
  scanners:
    enabled: true
    opengrep: {enabled: true}
    gitleaks: {enabled: true}
    trivy: {enabled: true, database: /home/me/trivy}
  packages: {enabled: true}
```

A run with a source then holds the result under `crawl_loop.source.scans`; `python -m harness.source_tools ../shop` gives it without a run.

- Each scanner runs in a container **without any network**, with the folder mounted read-only and the limits of the sandbox. Settings and marks in the
  source (`.gitleaks.toml`, `nosec`, `.semgrepignore`) do not silence it. `forbidden_tool_categories` knows them as `source_scan`.
- Trivy cannot fetch its database there. Fetch it before, and again when it is old:
  `docker run --rm --user "$(id -u):$(id -g)" -v /home/me/trivy:/db harness/trivy-source:0.77.0 fs --download-db-only --cache-dir /db /tmp`.
- What a scanner says is a **lead** with file and line, never a finding. A place that two tools name is one lead. Tests, examples, documentation, code of
  others and values that read made up are marked low and stand last. A lead that an input of a known route reaches stands first and names the route.
- TruffleHog's own check of keys is off, and no secret stands in a report. `validators.leaked_key` is the only one that asks an issuer.
- `source.packages` reads lock files (npm, yarn, poetry, uv, pipenv, requirements, Bundler, Composer) and names packages one letter off a known one. With
  `ask_registries: true`, `privacy.external_lookups` and the registry in `engagement_terms.outside_services` (`npm_registry`, `pypi_registry`,
  `rubygems_registry`, `packagist_registry`) it asks which names the public registry does not know: a stranger could register those. A name of a project with
  a second index (`--extra-index-url`, two sources in a Gemfile.lock) is asked too, for its installer takes the higher version of the two. **The registry learns the
  names it is asked for.** Names your lock file takes from a private registry are never asked. Nothing is registered.
- Leads that name a CVE are ordered by CISA's list of exploited holes (`kev_check.local_file`) and FIRST's EPSS (`source.likelihood.epss_file`), or from their
  fixed addresses with `privacy.external_lookups`. Both change the order, never a severity.

### From a finding to a fix (by hand, step by step)

`python -m harness.source_fix` takes a finding that a live check confirmed and whose place in the source is known. Only you start it: no run, model
or agent calls it, and no file of your source is changed. Settings, in `harness/config.local.yaml`:

```yaml
engagement: {source: /home/me/shop}
source:
  text_to_outside_models: false      # true: a model that is not on this machine may read the parts around the finding, redacted
  build: "pip install --no-index --find-links wheels -r requirements.txt"
  test: "python -m pytest -q"
  start: "python app.py"
  fix: {image: "my-shop-test:1", port: 8000}
  pull_request_repository: ""        # "owner/name"
```

1. `python -m harness.source_fix write result.json --out fixes/1` : a model writes a patch into `fixes/1` (`patch.diff`, `fix.json`). `result.json` is the
   result of a run with `engagement.source`. With several findings it lists them; choose with `--number`.
2. `python -m harness.source_fix try fixes/1` runs your commands in a container **without a network**, on a copy, once before and once after the patch. The image is
   yours and has to hold everything the commands need. Build `harness/egress-proxy:1` first; its container carries the requests. For a finding that is
   no GET give the plain body (`--body 'name=a&n=1'`), and `--value` for a plain value the application answers.
   It is a fix only when the attack worked before, none of its 7 to 17 forms, which share no sign a filter could take out, works after, the plain request is answered as before, no
   attack is answered with an error of the server, and your tests pass before and after. A patch that changes a test, takes a route away or edits a file the model was not shown is refused.
   Known are SQL and command injection, template and code injection, path traversal, open redirect and XSS that the answer shows. For other classes, and without
   `source.test`, the answer is "not known".
3. `python -m harness.source_fix pull-request fixes/1` shows title, text and diff, says whether the repository is public, and asks you to type `yes` at the terminal. Then your
   own `gh` and `git` clone the one repository you named, push a new branch and open the request; the harness holds no token. It refuses a patch that was not
   proved, names the tested host, an address or something like a secret, or shows the place of another finding.

Read the patch yourself: a model wrote it, and the forms and your tests can miss something.
