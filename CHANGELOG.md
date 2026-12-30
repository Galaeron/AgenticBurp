# Changelog

All notable changes are recorded here, newest first, in the
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) layout. The project follows
[Semantic Versioning](https://semver.org/) once it cuts releases; both the Python package
(`pyproject.toml`) and the Burp extension jar (`burp-extension/build.gradle`) are at 0.1.0, and
no release tag exists yet. How a release is meant to be cut: [docs/RELEASING.md](docs/RELEASING.md).

## [Unreleased]

The principal audit of 2026-11-19 and its remediation batches (the audit and its program are
owner-local notes, not in the repository). The IDs are the audit's; each line names the behaviour that changed.

### Outside tools, several agents, memory and application files

Off as shipped, but for the last four lines. The egress proxy and agent-shell images must be rebuilt.

- `outside_tools`: Nuclei, Nikto, Wapiti, testssl, Dalfox and Commix run in containers behind the egress proxy and through the run's
  budget, scope and pace, and are asked for nothing that writes or runs a command; OpenVAS and Metasploit reports of the operator are
  read. A report is a lead; only a check of the harness confirms, with its own severity and the tool's word beside it.
- `validators.service_exposure`, `validators.leaked_key`: services on the host's ports that answer without a login, and keys in answers that
  still work at the issuers `engagement_terms.key_issuers` names.
- `outside_names`: what the services in `engagement_terms.outside_services` know of the target's names, breaches, hosted targets that are
  gone, and the firewall in front.
- `engagement.max_parallel_iterative`, `model_backups`: several iterative agents at once, and backup models by role.
- `engagement.client`, `engagement.knowledge`, `engagement.steering`, `web_search`, `engagement.planted_secrets`: memory of one client,
  a list of facts and threat-model questions for the agents, hints to a running investigation, web questions, and planted values as proof.
- Scripts an agent writes, on practice targets, and `python -m harness.function_fuzz`: a pure function fuzzed in the sandbox.
- `python -m harness.app_files FILE`: Electron, Android and iOS programs, contracts, firmware, network captures and binaries read offline.
- Reports show a secret by its length and, from 20 characters on, its first four; internal addresses, host names and paths are shown as they are.
- `soap_action` confirms where only the refused account's capture of the operation is there.
- `verb_tamper` sees a refusal between two accounts of one role, and judges it whichever account comes first.
- A log line whose arguments do not fit its text is written without them; it no longer ends the work it reports on.

### How requests are read, server-side fetches, messages and known platforms

Every new check is off by default.

- Every send has an end: `transport.max_seconds_per_answer` (60) and `transport.max_answer_bytes` (32 MB, counted after unpacking). A check that
  got a cut answer reports `inconclusive`.
- **`inband_injection` needs 18 writes for a verdict on a write (was 12)**: a configuration with `mutating_ceiling_by_check: {inband_injection: 12}` has to
  say 18. It repeats its proofs five times a side, for a server that answers by chance could pass before.
- `access_bypass` also judges a page that only a second account of the same role is refused, whichever identity comes first.
- `validators.http_request_smuggling`: requests that two servers cut differently (HTTP/2 rewritten to HTTP/1.1, CL.0, 0.CL), and on practice
  targets only one client's request read or answered by another.
- `validators.padding_oracle`, `validators.weak_cipher`: a wrong padding told from a right one; values made with ECB, a constant IV or a plain hash.
- `validators.pseudo_headers`, `validators.parser_disagreement`: a refused page or object given because two readers of one request disagree.
- `validators.ssrf.cloud_metadata`, `internal_services`, `other_protocols`, `filter_ways`: what a confirmed server-side fetch reaches. The sender
  refuses every address of a cloud's metadata service but one harmless field each.
- `validators.messages`: the fields of SOAP, gRPC-web (text form) and captured WebSocket messages as inputs, and event streams that are read for a while.
- `validators.message_checks`: a SOAPAction that disagrees with its body, a value that ends its XML element, a line break that makes an event.
- `validators.platform_packs`: recognises 23 platforms and confirms debug modes, open consoles and installers, readable settings, memory dumps
  and example keys, each against its own control. API descriptions, versions and lists of authors are observations.

### Uploads, practice targets and listed logins

- `engagement.practice_targets` (empty): machines the operator owns for practice, by exact host, also 127.0.0.1. A check marked
  "practice targets only" is refused everywhere else at every send; no setting changes that.
- `validators.upload_depth` (off): what an uploaded file really does, with small harmless files that are removed again. Everywhere: a picture that
  tells where it was taken, and a picture served as a page whose script runs. On practice targets only: a file the server computes, a
  folder's settings file, a picture tool that fetches an address, a page included from the harness's listener, an archive
  entry one folder up, and a refused file that is there for a moment. A file that stays is named first in the result.
- An account in `engagement_terms.password_accounts` is now also out of reach for sqlmap, ffuf, the agent's shell and the harness's
  browser at a login address. One account listed under both `localhost` and `127.0.0.1` is a configuration error. **The egress
  proxy image has to be rebuilt.**
- `validators.browser_storage.login_form` (off): fills in the page's own login form, only with a login the run declares.
- `stated_cookies`: the operator can say how a site sets its login cookie. A result that rests on it is a lead at most.
- `mail_sink.max_mails` is 34 instead of 12: the reset flow's five classes and the mail header check fit in one run, whatever they find.

### Writes that are counted, a mailbox of the run, sessions and passwords

- **Every write a check sends counts against its finding's ceiling**, bursts by the number of their copies. Each check has its own
  ceiling, and all checks together send at most 20 writes for a finding. A check that needs more than is left says so
  before its first request, with the entry to set (`docs/WRITE_CHECKS.md`). On a write, `xxe` needs
  `mutating_ceiling_by_check.xxe: 8` for its callback part and `deserialization_oob` needs 8 to run.
- **The browser of a check has no network of its own**: each request goes through the harness, also while a page closes.
- `jndi_injection` and the Burp plane's XXE check repeat what they saw beside a control before they confirm. Findings
  confirmed earlier on one interaction are worth a retest. The Burp extension has to be rebuilt and loaded again.
- Results, the ledger and stored exchanges keep an address without its one-time values. The cookie check's evidence names a
  cookie and its attributes, not its value. `reset_token` no longer quotes tokens.
- `mail_sink` (off): a mailbox of the run (SMTP receiver, `.eml` folder or Mailpit) for declared addresses only.
- `validators.reset_flow` (off): the whole password-reset flow with accounts of the run: poisoned link, token used twice, for another
  account, after a password change, or not needed at all.
- `validators.session_identity` (off): session puzzling, several sessions at once, identifiers that can be computed, look-alike
  account names, cookie prefixes, captchas and passkeys that are not checked.
- `validators.password_checks` (off): a vendor's default password, an entry of the operator's file or a built name is tried on the
  accounts in `engagement_terms.password_accounts`, at most five tries each for good, and stops at the first sign of a lockout.
  Logins of a listed account belong to this check: every other one reports "not tested" for them.
- `validators.mail_header`, `mail_command`, `export_formula` and `format_string` (off): a value that adds a header to a mail, ends in
  an IMAP command, reaches a spreadsheet as a formula, or is used as a format string.
- `validators.browser_storage` (off), in a browser with a working cache and service workers: a stored credential that works alone or
  outlives the logout, an account page that comes back from the cache, a script policy that lets an injection run, and a
  stranger's script as the site's service worker.
- A declared login body given as a mapping is sent form-encoded where its `content_type` says so.

### Tokens, hosted databases and the browser's own flaws

- **`jwt_forge` could confirm a harmless page that refuses at random**: in up to half the tests of such a page. A forged or unsigned token
  is now confirmed only when access follows the token over 8 repeats a side in a random order (16 more requests, only where
  something is about to be confirmed). Findings confirmed earlier on a page that changes by itself are worth a retest.
- `validators.jwt_forge.key_sources` (off): tests whether the server takes a token's key from the token itself: an address in
  `jku` or `x5u`, served by the harness's own listener only while the case runs, or a key name (`kid`) that a careless lookup
  turns into a known key. An address that is fetched and then refused is a lead.
- `validators.saml_signature.wrapping` (off): posts the captured signed assertion beside an altered, unsigned copy. Confirmed
  only when the account page shows the copy's value. Needs `mutating_ceiling_by_check.saml_signature: 9`.
- `validators.public_backends` (off): finds the Supabase, Firebase, S3, Google and Azure projects a page talks to itself and
  asks, as a visitor without a login, for what the run's own scripts and captures name. Only a test identity's own private row
  or file confirms. Reads only; a host outside `server.allowed_hosts` gets nothing, and on a host that serves every customer the
  project must also be in `shared_projects`. A server-only key seen in the page is reported masked and never used.
- `validators.browser_messages` (off): opens a page in the headless browser and tests three flaws that exist only there: a window
  of another site that can make the page run script, or gets the user's data as an answer; an address part that moves the page's
  own request to another path; and the page's own script sending the visitor to any site. Every request that is not a read stays in
  the browser. At most 20 page loads a run.
- `ffuf` no longer starts outside a run unless `engagement.discovery_state_changing` is on: its wordlist holds words that act
  (disable, lock, reset), and only a run can hold back single requests.
- `validators.ssti.execution_proof` and `validators.deserialization.execution_proof` (off): show that an input runs a function, by one
  call to the harness's own listener and nothing else. Templates: Smarty, Blade, ERB, Haml and Slim. Objects: Java, by a name
  lookup, which needs a domain of yours in `collaborator.dns_zone` (and `dns_port`). Never confirmed when an inert twin calls too.
- **`command_injection`, `xxe` and `deserialization_oob` could confirm a page that fetches any address it sees**, a link preview for
  example. A call to the harness's listener now confirms only when controls with an address and nothing to run are not called; such
  a page is a lead for `ssrf`. For a write this needs 6 more in the check's entry of `mutating_ceiling_by_check`.
- **`query_injection` could confirm a page that changes by itself**: it now follows the value over 8 repeats a side in a random order.
  A POST search needs a ceiling of 15. `more_languages` (off) adds JMESPath, PartiQL and the objects Elasticsearch and DynamoDB take.
- `validators.code_eval` (off): whether a value reaches an evaluator of JavaScript, Python, Ruby or PHP, by a product of two random
  numbers. No function call, import, file or wait. A calculator or a formula field in a closed language is a lead.
- `validators.argument_option` (off): whether a program reads a value as one of its options, by its version text, its error for an
  option it does not have, or a call to the harness's listener. Only on inputs with evidence of such a program.
- `validators.page_directives` (off): server-side and edge-side includes, by a date in a random format, a condition, or an include
  of the harness's listener.
- `validators.type_confusion` (off): a JSON value, or the password of a login the run owns, sent as another type. Confirmed only when
  that gets what the right type is refused, and for a login only when the session is shown to be that account's.
- `validators.repeated_parameters` (off): a value that is refused alone and given beside an allowed one of the same name.
- Two speed tests counted seconds and failed on a slow build machine with unchanged code; they now measure that machine first.
- `validators.client_injection` (off): opens captured pages in the headless browser and looks for templates the page's own library
  computes, a prototype polluted from the address, an element that takes the place of a script's variable, and forms, frames or
  styles let through where scripts are not. Page loads only; nothing is submitted. A proof takes 16 loads, so the default of 20 covers
  about one finding in a run (`max_pages`, at most 100). New classes `client_template_injection`, `client_prototype_pollution`,
  `dom_clobbering`, `html_injection`.
- `validators.browser_isolation` (off): opens captured addresses from a page of another website, with the login as a browser would
  really send it. Confirmed: a page that takes a click in a frame there and would write (`framed_action`), data a script tag can read
  (`script_inclusion`), and a sign that tells whether the visitor is signed in or owns an object (`cross_site_leak`, informational
  where it only tells who is signed in). The click is held in the browser. Needs a login in a cookie whose Set-Cookie line was seen.
- `validators.oauth.complete_flows` (off): finishes the OAuth and OpenID Connect flows the captures show, with accounts the run owns, and
  confirms a server that sends a code to a changed redirect address, takes a code without its verifier, twice, from another client or
  for another address, or widens the scope, and a client whose callback links a login to somebody else's account. Needs
  `allow_mutating_replay` and `mutating_ceiling_by_check.oauth_flow: 20`; one client costs at most `validators.oauth.max_writes` (60)
  writes in a run, plus the revocation of the tokens the check was given.
- The OAuth redirect probe's evidence names the address and which values it carried, no longer the values. Log records of the HTTP and
  WebSocket clients are cleaned for every logger and handler. If debug logs of an earlier version were kept, treat them as secret.

### Excluded paths and the time window hold for every sender

- `transport.excluded_path_prefixes`, `transport.captured_only`, the time window, excluded hosts and the phase now also bind
  the unsafe agent's shell and browser, the test plans Burp sends, the safety proxy, and sqlmap and ffuf outside a run.
- An excluded path holds for its other spellings too: capitals, dots or spaces at the end, `;x=1`, double encoding, and seven
  headers that name another path (`X-Original-URL` and its kin). `/Logout` was allowed with `/logout` excluded; it no longer is.
- **After upgrading:** rebuild and prove the proxy image (`python tools/egress_proxy_live_proof.py --build`), because the unsafe
  agent's shell refuses to run until that passes; build and load the new Burp extension. An older one is checked only when a plan
  is handed out.

### Start a run from a recorded session

- A run can start from a HAR file, a Postman collection v2 or a Burp XML export: "From a recorded session" on the New run
  page, or `python -m harness.session_import`. A preview says what is taken, what is left out and why, and which logins
  were found; no credential is shown. Importing sends nothing and never widens the scope.
- The Burp XML reader accepts the DTD Burp writes and refuses every other.
- A recorded request without an answer no longer replaces what the same user was answered elsewhere.

### Proof that does not rest on luck

- With `validators.timing_proof` (off), SQL, NoSQL and command injection that shows nothing in its answers is tried by
  delay: the target must calculate and wait 0, 2 and 4 s in a secret random order, and all twelve or more answers must fit. Slow or
  uneven pages end as undecided, before any delay is sent. The harness sends nothing else to that host meanwhile,
  except sqlmap and a browser.
- **NoSQL, SQL, LDAP and XPath injection could be confirmed on a page that answers at random**, in about 1 of 20 tests of
  such a page. Their proofs now repeat in a random order: 16 more requests, only where something is about to be confirmed.
  Findings confirmed earlier on a page that changes by itself are worth a retest.
- On a write one verdict now takes up to 10 sends for NoSQL (was 6) and 12 for SQL, LDAP and XPath (was 8). A lower
  `validators.mutating_ceiling_by_check` skips the input and says so.
- Hidden inputs: names of one letter are compared with four different random names.

### Inputs no page shows

- With `engagement.hidden_inputs` (off), a run looks for parameters no page shows, learns the JSON body of write routes
  from the server's error messages, and asks for other sites at the same address by name. What it finds is tested by the
  existing checks. A name counts only when it changes the answer 12 of 12 times and random names never do.
- Learning a body is a write: at most 6 per route, never a field about money, credentials, roles or recipients. PUT and
  PATCH are undone; an accepted POST is named in the change log and left in place.

### Checks and reports that say what was not tested

- **Before upgrading: stop the harness and copy `harness/harness_state.db`.** Its schema moves to version 6, one way.
- A check that tested nothing no longer reads as "not detected": SQL injection, header injection, reflected XSS,
  cross-identity access and the checks on request bodies say what was not tested. sqlmap without a verdict is one of them.
- Injection checks reach nested JSON, GraphQL variables and multipart fields. A multipart probe sends the file again.
- 2FA-disable and boolean SQL injection confirm only when the difference holds on every repeat; the SQL check compares
  twice, in two orders. These repeats can send a harmless write up to 16 times; the result says how often.
- Cross-identity: an expired second session no longer counts as access correctly restricted. Two identical refusals
  need `transport.session_probe`, else the check is undecided.
- Request smuggling needs a control to confirm, and a bare 404 confirms only when 16 plain reads of the page all
  answer as before. Its exact framing is behind `validators.http_request_smuggling.raw_wire` (off).
- Race and TOCTOU bursts use the single-packet send. Relative links follow `<base href>` and redirects.
- Agent families: no member's findings are lost to the prompt's size; one malformed item of a reply costs only itself.
- `graphql`: a placeholder, a value the request carried and a token that may be the caller's own no longer confirm as
  stored credentials. A denied, throttled or login-refused introspection query ends as not tested.
- `graphql`: with `validators.graphql.suggestions` (off), a server that refuses introspection is asked for misspelt
  fields; the names in its "Did you mean" errors feed the credential-field question. Names alone are an observation.
- Reports: "tested clean" needs a check whose control held; partly tested categories list what was and was not tested.
  A run that never started, was stopped or sent nothing says so.
- Reports group confirmed findings by their proof: live attack, observation, or no linked exchange.
- Exports: an issue's severity and confidence come from its proven findings; higher unproven claims are listed apart.
- Issues: two proven flaws of one class on one route are two issues. Their ids change once; see `previous_issue_id`.
- Write-ups: null, empty and masked secrets are no longer listed as disclosed.
- Routing: ordinary browser headers no longer select the CORS and XML agents.
- `DELETE /engagement/{host}/evidence` also removes cases without findings, run files, cached analyses and the model-call
  recordings of the host's finished runs. It lists what it removed and kept.
- A prompt that leaves this machine no longer carries unlabelled secrets: private keys, more issuers' key formats and
  random-looking strings of 20 or more characters are masked (`ollama.mask_unlabelled_secrets`, on), as are more token
  headers and multipart passwords. Personal data is still sent, and a secret shaped like a record id can pass.
- A request or a model's proposal that repeats a masked value (`[REDACTED-...]`) is refused instead of sent.
- A run whose model review did not take place, or only partly, ends as `error` or `incomplete` with counts and the reason,
  not as `done`. One that only a limit you set stopped ends `done`, in amber, and names the setting.
- A retest checks its session first and never calls an issue fixed on a session that ended. For a fixed access-control
  issue or a recorded write to read "fixed", set `transport.session_probe.path`.
- Retests and other replays of stored captures use a session's live credentials, or answer "not tested" and name the field.
- The server keeps answering while a run with a large result ends and while that result is polled.
- The page shows a lost connection and the time of the last answer, and keeps what you opened across refreshes. New run
  accepts `host:port` and bracketed IPv6 scope entries and says why a target is refused.
- Burp: every send is checked against the target scope; the analysis timeout is 1800 s everywhere; a header probe that is
  not on the request is "not tested".
- A finding called "authentication bypass" now belongs to the class `auth`.

### Benchmarks

- A run in which a model call failed, or none was made, is not eligible and says why; failed answers are never scored.
- On clean pages findings of unknown classes count as false positives (`n_unmapped`), and both scorers read classes with
  the product's table. Precision is lower than, and not comparable with, earlier scores.
- Two models are compared case by case with an exact test and a 95 % interval (`evaluation/paired_comparison.py`); equal
  models get a verdict at most 4 % of the time, before 43 to 49 %.
- Runs use `config.local.yaml` as a normal run does, with target traffic off, and record the model's digest and token
  counts, or `unknown`. LIMITATIONS says what the recorded recall was measured on.
- Removed: `testing/reconcile_benchmark.py` and `testing/pool_strict_runs.py`, which only recomputed past runs;
  `evaluation/eval_repeat.py` and the `testing/test-target/phase*.py` drivers, which nothing used.

### Hosted models, and fewer false "confirmed" results

- **If your model server runs on another machine, add its host to `ollama.own_hosts`**, or set
  `ollama.allow_cloud_models: true` (its prompts are then masked). Before, only the model's name decided.
- Every model role can use a hosted, OpenAI-compatible service. `ollama.api_key_env` names the environment variable
  that holds the key; it is sent only to that service, over https. `ollama.forwards_remote` marks a local relay.
- `ollama.max_cost_usd` limits what one run's model calls cost; the run's cost is shown in its result.
  `ollama.private_routing` (on) asks OpenRouter for providers that neither train on nor keep prompts.
- A login written in a model address is sent as a header and no longer shown in logs, errors, `/health/details` or run
  manifests. Programs the harness starts no longer inherit model provider keys.
- Access control, JWT, enumeration and weak-password checks confirm only when access, or the account, was really
  shown. A refusal sent with a 200 no longer counts as access.
- A proof confirms or refutes only a finding of its own class; a label that names one mechanism (a CAPTCHA bypass, a
  price manipulation) needs a check that declares it.
- OAuth: a missing or short `state`, and a missing PKCE on a client not shown to be public, are observations.
- Second-order SQL injection and stored template injection confirm only when the change follows the write. The
  second-order object check needs a declared owner.
- Race: confirms on a duplicate entry, a passed limit or a negative stock; otherwise a lead that names the limit to
  look for. TOCTOU sends one single write first and needs `max_burst_size` 3 or more.
- Client trust: the tampered amount is always below the captured one. A price that is refused is not confirmed; one
  that only appears beside the captured amount is a lead, unless the page names it as what is due.
- Evidence records queued during a scan are written through one database connection instead of one each. On Windows a
  busy scan queued them faster than they were saved, so its end and the next report waited for minutes.
- Tests: a clean-twin shop (62 safe look-alike pages, 53 with a vulnerable form) and a model that claims every flaw. No
  safe page may be confirmed or exported as proven; each vulnerable form must be. A new validator needs a page.

### Safer active testing, and settings that cannot fail silently

- Upgrade the harness and the Burp jar together, and read the two settings lines below before you start the server.
- Settings: the server refuses to start when `config.yaml` or `config.local.yaml` repeats a key in one section (the
  second block used to replace the first); the error names the key, the file and the lines.
- Settings: an unknown validator, agent, per-check ceiling, run phase or trigger category name is refused, with the
  closest real name. Ceilings are keyed by the check's own name, for example `race_condition_validator`.
- Discovery, the crawler and the access matrix no longer request addresses that look state-changing (logout, delete,
  disable, approve, ...), by path or query. Those the application reveals are listed under `withheld_operations`.
  `engagement.discovery_state_changing` (off by default) lets discovery guess and request action addresses; these
  reads are entered in the run's change log unless the target refused them. Logout and delete stay unrequested.
- Windows: exporting, backing up or closing an engagement waits up to two seconds when another program briefly holds the
  file just written, instead of failing.
- A crawl reports a session that was served a route and later refused it, so missing routes are not read as access control.
- Browser checks obey `transport.excluded_path_prefixes`, `transport.captured_only` and `engagement_terms` on every
  request, redirect hops included. While such a restriction is set, crawls open no WebSockets, the cross-site CSRF
  PoC is not attempted, and a browser connected through `browser_xss.cdp_endpoint` is not used: its checks say so.
- The TLS and WebSocket checks open their sockets under the run's full policy (engagement terms, captured-only,
  address pin, budget). A TLS check now counts as one request.
- Internationalised host names are checked in the spelling that is contacted. A scope entry containing ß means that
  exact name, not its "ss" form; list both if both are meant. Names that cannot be encoded are refused.
- NoSQL check: a write can match no object but the captured one, and a DELETE is never probed. Backends that accept
  only a negated operator are not detected on writes.
- Stored-XSS check: writes one harmless text field at a time, counts against the finding's write ceiling, and reports
  the field and whether it was restored. At the default ceiling its one plant is left in place; set
  `validators.mutating_ceiling_by_check.stored_xss` to 2 or more to have it restored.
- Cache-poisoning check (harness and Burp): sends its header only to a cache entry shown to be its own; otherwise it
  reports that it was not run.
- Verbose-error findings are confirmed only on a real stack trace, database error or framework debug page, and only for
  a claim that output is about. Weaker hints (paths, variable names, debug flags, version headers) are one unconfirmed
  low observation.
- A disclosed JWT signing secret is confirmed only when it signs a token the client sent or was issued in a response
  header. A token printed only in the response body is an unconfirmed manual check.
- Prompts for a model server on this machine no longer go through `HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY`; remote
  model servers still use them. PROXY_SETUP.md states which traffic follows an environment proxy.

### Everyday use, packaging and CI

- **Python 3.12 is the oldest supported version.** `pip install -e ".[dev]"` is used with `-c harness/requirements.lock`.
- The server says at start, in six lines, where the page and the token file are, whether active checks are on, what is in
  scope, and whether the model server answers.
- User manual: one section on rules of engagement (time window, excluded hosts and paths, tools, phase), with what each
  setting stops and what it does not.
- CI: a failed unit test no longer hides the other results; an unexpected skip fails; every job has a time limit; the scored
  tier runs only when started by hand.
- The README is a short front page: how it works, the four modes, what you need, first steps. The route table moved
  to [docs/API.md](docs/API.md), the pipelines, agents, validators and profiles to [docs/HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md).
- Burp: analyses wait on the extension's own threads, at most 4 at once, the rest queued. They used Swing's
  shared pool of 10, so sending 10 requests stopped every other background task. Unloading the extension stops them.
- An analysis can be cancelled. `POST /analyze/jobs` starts one and returns a `job_id` to poll or cancel; Burp uses
  it, with "Cancel selected" and "Cancel all" in its Active Analysis list, and also stops the harness's work at the
  analysis timeout and on unload. Before, the model went on working after Burp gave up. `POST /analyze` is unchanged.
- A finished run's result, and `resume_job_id`, stay available for 7 days (was 15 minutes), for the 50 newest
  runs. `DELETE /engagement/{host}/evidence` removes the host's finished runs too (`investigation_jobs`).
- Cancelling a run cancels its task before the tool-process scan, so a run just started takes no further step.
- Linux: a tool stopped by a run's cancel or an emergency stop is reported as cancelled, so its container is
  removed. Most were reported as a normal exit, which could leave a `docker run` scanning after the cancel.
- A model on this machine is no longer paced (`ollama.rate_limit.local_models: false`). Remote and cloud models
  are, as before. Set it to `true` when a loopback port forwards to a remote or paid model.
- `server.allowed_hosts` entries that match nothing (`*.shop.test`, `https://shop.test`, `10.0.0.0/24`), and
  `host:443`, which covers only URLs that spell the port out, are reported with what to list instead: at startup,
  in `/health/details`, in the web UI and in the refusal. What each entry matches is unchanged.
- An installed copy serves the whole web UI; the wheel carried one of its nine scripts.
- CI: the scored tier, which waits for a GPU runner, is its own workflow, so a nightly CI run can finish and no
  longer holds up runs of `main`. Workflow tokens are read-only. A Linux job runs the
  tool-process and cancel tests, which ran on Windows only. The image-pin report covers every Dockerfile.

### Unsafe agent

- **After upgrading, rebuild the egress proxy image:** `python tools/egress_proxy_live_proof.py --build`. An older image
  is refused, and the shell tools with it. Upgrade the Burp jar and the server together.
- Every request passes one admission step just before it leaves: pause and cancel, phase, your allow, ask and deny
  rules, your answer, and one send of the budget. Rules ignore letter case and apply to shell requests too.
- An approval shows the whole request or command. A cancel reports once the run's tools are proved ended; new statuses
  are `cancelling` and `cancel_failed`. The reconnaissance phase refuses proof writes.
- With `unsafe_agent.supervisor.enabled` (off), a second prompt reviews an agent the harness measures as stuck and suggests
  another approach. Its advice changes no target, phase, rule, approval or budget and proves nothing.
- New mode `auto`: agents may start sub-agents under one shared budget. New tools: crawl, browse, fuzz, coded
  checks on request, notes with a coverage list. A run may start without a capture. Budgets are unchanged.
- `browse` never sends a write a page makes: it is held and listed, also when the run allows writes. Every read
  stays on the pinned target and takes one send of the run's budget.
- The operator's approval rules hold for `crawl`, `browse`, each page they read and each path a `fuzz` builds. A
  `path_prefix` is compared with the decoded, resolved path, so another spelling of a denied path is denied.
- The web page and the Burp tab offer mode `auto` and a run without a capture; the web page lists the sub-agents.

### Model outages

- An engagement reads its own model circuit breaker when it reports an outage and when it waits before a retry round.
  It read the process-wide one, so its own outage could go unreported and another caller's could mark it degraded.

### Scope, saved reports and hygiene notes

- Government and military hosts are never in scope, whatever `server.allowed_hosts` says: `.gov`, `.mil`, their forms
  under a country code (`gov.uk`, `mil.br`, `gouv.fr`) and a short list of others. A configuration that names one
  does not start.
- `python -m harness.evidence_bundle REPORT.md` says whether a saved report is out of date (exit 0 up to date, 1 out of
  date, 2 cannot tell). It compares the whole evidence store, so work on another host counts as a change.
- `reporting.passive_hygiene` (off): informational notes on captured answers: missing browser protection headers, a
  signed-in answer without `no-store`, a token in the URL, `http://` forms and content on https pages. Never confirmed.

### New options of existing checks, and one new check (all off)

- `validators.access_bypass.older_api_versions`: a denied GET is also tried under lower version numbers (`/v1/` for a
  denied `/v2/`). Confirmed only when an allowed identity reads the same content and a made-up path does not.
- `validators.access_bypass.duplicate_parameters`: a refused query value is also sent beside a value the run saw the
  same user read (`?account=own&account=refused`, both orders), under the same confirmation rule.
- `validators.prompt_canary` (new): resends a captured POST to an assistant with a quoted note that asks for a harmless
  marker. An assistant that obeys the note is an observation, never a confirmation. It needs `allow_mutating_replay`
  and a write limit of 3.
- `validators.csrf.other_session_token`: when a form refuses a missing token, a made-up one and then one given to another
  user are tried in the captured session. An accepted one is an observation, never a confirmed CSRF. It needs
  `allow_mutating_replay` and a write limit of 3.

### Owner answers of 2026-12-24

- Workflow misuse: `impact` accepts `payment`, `refund` and `privilege`, for a skipped, repeated or switched step;
  a confirmation scores 7.1 (C:L/I:H). A skipped payment was 6.5.
- `sequence` writes the object back after a captured PUT/PATCH privilege test and verifies it, encoding parity on
  or off. It is a second write, so it needs `mutating_ceiling_by_check.sequence` >= 2, now
  the built-in default; at 1 the finding says `LEFT CHANGED`, which fields and why. With writes allowed, the default also
  lets the leg build a write from a read (PUT/PATCH of one object, then restored). A proven flaw stays confirmed when
  the restore fails and names the fields left; a write the target refused, with the object unchanged, is no failed restore.
- `authz_reads` learns the capturing user's own account id from one read of its own, as it does for the second user.
- A session id in the URL of a captured GET is tested without `allow_mutating_replay` (reads only; never a logout link).
- An LDAP or XPath true/false differential is an impact fact, as SQL's is. The generic query-injection row (AV-QLI-01)
  is credited to every identity. A GraphQL admin-only field read by a lower-privilege user has its own score fact;
  that check stays off until a live trial.
- The issue export, report and SARIF carry the CWE the identity-drift leg proved (CWE-178 or CWE-289).
- Who a GraphQL list names as an item's owner is shown beside a verdict as information; it decides nothing.

### Benchmark items (BN-*)

- BN-1: a credential inside the caller's own session token no longer confirms the data-exposure finding of every
  endpoint that accepts the token. It is one finding of its own per run. A single-user IDOR confirmation names the
  exchanges it rests on, the refused anonymous read included.
- BN-6: the DOM and browser XSS checks try an iframe with a `javascript:` source in a hash-route parameter, for a
  page whose filter removes event handlers. The payload must still run in the browser to confirm.
- BN-5: the crawler follows minified static imports and preloaded modules, and reads an API base assigned from a
  template string. New, off by default: `crawler.lazy_chunks` (chunks a bundler only declares) and
  `crawler.well_known_links` (the URLs security.txt and CSAF metadata list, one level deep). GET only, within the
  crawl's page limit.
- BN-3: with `validators.filter_bypass.retry_blocked_siblings: true` (off by default) a proven file-filter bypass
  is tried once on every other file the run saw refused below the same directory, and the finding names the ones it
  opens.
- BN-7: a sign-up whose account only that account may read is read back by logging in as it, so an extra role or
  admin field stored at registration, and a sign-up stored with empty fields, can be confirmed. Same write gates
  and limits as before; each login counts against the write limit.
- BN-2: with `transport.form_prerequisites: true` (off by default) a form whose posts all failed gets its own first
  step sent again first: the captured GET that issued its CSRF token, challenge id or clear-text answer. At most
  200 extra GETs a run.

### Findings, exports and the Burp panel

- A stored finding keeps the severity it had before a gate lowered it (`original_severity`, schema version 5), so
  the report and the exports show its impact severity after a restart too. An older build refuses the database.
- An issue export lists the runs that saw the issue (`run_history`): run id, first and last time, exchanges.
- The Burp analysis detail shows the engagement ID and the captured principal.

### Detection coverage

Ideas taken from reading the code of OpenHack, ARTEX, Strix and RedAmon; no code was copied.

- Client JavaScript is read with a call parser (`js_call_parser.py`): template strings, `axios`
  configs, wrappers and XHR now yield the method, query and body field names as well as the path, and
  the role crawl seeds script-only routes with them.
- Exposed source maps (`source_maps.py`) are fetched in scope, their recovered sources are searched for
  routes and secrets, and the exposure is a low finding (`source_map_probe`).
- `inband_injection`: SQL, LDAP-filter and XPath injection by a parser syntax error or two true/false
  pairs, over the run transport. SQL injection no longer depends on sqlmap alone. Rows
  AV-INJT-SQL-01, AV-INJT-LDAP-01 and AV-INJT-XPATH-01; `query_injection` below compares record sets.
- `access_bypass` (AV-ATHZ-SPELL-01): a denied GET through another path spelling, a rewrite header or a
  claimed loopback address. Confirms only against an allowed identity's answer. The coverage drive now
  keeps the denied identities for such a row (`Check.needs_denied_identity`).
- `graphql` (AV-APIT-INTRO-01): introspection, and credential-named fields readable without an argument.
- `jwt_forge` recovers a guessable HMAC secret offline and proves it with one re-signed token.
- `jwt_forge` also sends two RS256 tokens signed with a key pair of its own, the public half in the token's `jwk`
  header (CVE-2018-0114), for RS/PS/ES tokens.
- Web cache deception is proven with two clients (`web_cache_deception.py`, off by default:
  `validators.web_cache_deception.enabled`): a page opened by a run identity at a random URL is read there without
  credentials, and a control URL nobody opened shows nothing.
- `access_bypass` tries two more spellings: a twice-encoded dot segment and an encoded climb (`/..%2f`).
- Each new leg has a `validators.<name>.enabled` switch, sends nothing unless `active_enabled` is on, and
  replays a write only under `allow_mutating_replay` and its per-check ceiling.

### Borrowed from ARTEX and deep-eye (2026-11-26 to 2026-11-30)

Ideas only, from reads of ARTEX (`acheong08/artex`, `BaaRai/artex`) and `zakirkun/deep-eye`;
plans under `.test-work/artex-borrow-20261126/`, `artex-borrow-2-20261128/` and
`deep-eye-borrow-20261129/`, one HANDOFF.md per batch. Off by default unless marked *on*.

- Coverage drive worker pool: `engagement.coverage_drive_workers` (1 = the former loop); timing,
  state, write and browser legs run alone. Also fixes two session-refresh races in TargetTransport.
- Click exploration in the SPA crawl (`driver_capture.click_explore`): bounded, denylisted controls
  never clicked, click-fired writes held; click recipes reach the stored XSS read-back.
- *On*: the iterative agent frames harness refusals as policy, fences target and request text with
  a per-probe nonce, and fits every prompt to the model's window (`stop_reason: context_window`).
- *On*: every evidence blob read re-verifies its sha256; the app map and leads name unresolved ones.
- `transport.backoff`, `max_in_flight_per_origin` and `identification`: a 429/503 pauses the origin
  (Retry-After honoured), bodiless GET/HEAD/OPTIONS retried, an assessment User-Agent on listed
  origins only (`Security-Assessment`).
- JS bundle API harvesting (`driver_capture.api_harvest`): lazy chunks fetched, API paths and
  call-site inputs extracted, GET candidates probed; rejects seed SurfaceDiscovery.
- Model-call recorder (`ollama.record`): one redacted, capped JSONL record per call per run.
- New legs: SAML signature acceptance (WSTG-ATHN-12, CWE-347), server-side prototype pollution
  (WSTG-INJT-22, CWE-1321) and a DNS-only JNDI lookup check (WSTG-INJT-11, CWE-917;
  `validators.jndi_injection.enabled: false`). The SAML and prototype legs also need
  `allow_mutating_replay` and a per-check ceiling.
- *On*: CWE ids in issue exports, the Markdown report and SARIF (`harness/cwe_ids.py`).
- Tests: test_idle_review cancels on an event, not a 1.2 s delay; test_report_generator no longer
  leaks its store path into later modules; the LDAP listener tests accept a Windows connection abort.
- Follow-ups (2026-11-30): JNDI `modes` may add a detection-only `ldap` listener
  (`collaborator.ldap_port`; bind success and noSuchObject only); prototype pollution tries
  `constructor.prototype` after a clean `__proto__` negative (ceiling now >= 5); with an engagement
  bound, model-call recordings live under `harness/engagements/<key>/llm-recordings/` and close
  exports and removes them; the engagement export format is `sqlite-snapshot-v2`.
- Fixed, *on*: anonymous sends no longer keep cookies past their own call. One run-wide jar made
  later anonymous sends (cross_identity's anonymous baseline, the missing-auth replay, the anonymous
  writer and crawl) ride a session an earlier answer set; flows that need shared anonymous cookies
  opt in with `anonymous_cookie_flow()`. Earlier anonymous-control results may need re-measuring.

### Owner answers (2026-12-02, batches O1-O7)

The owner accepted every recommendation in the 2026-12-02 question list (51 questions).
Plan, briefs and one HANDOFF per batch: `.test-work/owner-answers-20261202/`. New switches ship
off unless marked *on*; fixture-verified only, no live run.

- **Guardrails (O1):**
  - a group naming more than 10 checks renders as a count, for example "46 checks (names in the
    JSON)"; the JSON keeps every name;
  - *on*, `validators.cross_identity.auto_arm: true` keeps W-12's automatic start; set to false,
    cross_identity runs only with `enabled: true`, on the coverage drive and on finding-driven
    access-control runs, and the preflight names the switch;
  - a session's credentials sent to another origin is the fixed guardrail `credential_policy`;
  - workflow_misuse's guardrails reach the job result.
- **Session and identity (O2):**
  - a session id in the URL is its own finding (WSTG-SESS-04, CWE-598, low; a new catalog row);
  - a capture with a password in its query string is never replayed (fixed `policy_other`), so
    the password-change check does not run on Juice Shop;
  - identity drift names CWE-178 for a case-only cause, else CWE-289;
  - a login that lands in a different existing account is a lead.
- **Bursts, workflows, locking (O3):**
  - a synchronised burst cancelled after priming is abandoned unsent;
  - a declared payment skip scores I:H (6.5);
  - workflow_misuse reads the end state twice before confirming;
  - optimistic_lock confirms a token-less write when the same origin answers 428 elsewhere.
- **Read authorization (O4):**
  - authz_reads sends one GET as B to learn B's own record;
  - new rows AV-ATHZ-FILTER-01 and AV-ATHZ-EXPAND-01;
  - a role-header variant (`validators.cross_identity.role_header_variant`).
- **GraphQL (O5):**
  - ownership is bound from `me`/`viewer` answers and owner fields;
  - graphql_authz confirmations are provisional, and its held controls no longer refute;
  - ids nested in input objects become swap targets, and there is a `function_level` check;
  - `max_sends_per_operation` rises from 16 to 20.
- **Scoring (O6):**
  - `ValidationResult.impact_facts` carries structured impact facts to the proof, and calibration
    reads them before the summary wording;
  - a proven boolean SQL differential (sqlmap or in-band) calibrates High;
  - WSTG-INJT-06 and INJT-09 are caller-independent.
- **Restores, LDAP, Windows (O7):**
  - with encoding parity on, `sequence` gets a verified restore;
  - forged_authorship and cross_identity_write creates are retried in another encoding;
  - client_trust's retry gets a default of 2 extra writes;
  - `collaborator.approved_ldap_endpoint` must name an external LDAP endpoint before lookups go
    there;
  - recordings get owner-only ACLs on Windows.

### What the guardrails kept from being tested (2026-12-02)

Owner request: make clear to the tester when something was not tested because of a guardrail.
Plan and handoffs: `.test-work/guardrail-visibility-20261202/`. Sends, verdicts and gate
decisions are unchanged. A held check reads "not tested", never as a negative.

- `harness/guardrails.py` gives every hold a code, the setting that would allow it, and what
  turning it on does:
  - codes: `active_disabled`, `check_disabled`, `mutating_replay_off`, ceiling missing, too low
    or reached, `burst_limit`, `owner_flag`, `scope`, `target_policy`, `run_budget`,
    `destination_blocked`, `hard_deny`;
  - the unlock text always names `harness/config.local.yaml`.
- Where the hold is recorded:
  - readiness (`capability_for_check`), with "off in config" now told apart from "not registered";
  - the safety gate's decisions and the transport's refused sends;
  - each leg's own refusals: 41 legs and the shared send helpers.
- A test fails any validator that reads a guardrail setting without reporting through
  `guardrails`.
- Where the tester sees it:
  - a run-start preflight lists what the configuration will keep from running, with no traffic;
  - the coverage ledger rows and the job result get grouped `guardrails`;
  - the run handoff lists them first;
  - leads name the setting;
  - *on*: a report section, "Not tested because of guardrails (not a negative result)"
    (`reporting.guardrail_section: true`).
- Owner answers (2026-12-02):
  - callbacks off (`validators.oob_callbacks_enabled`) has its own code, `callbacks_disabled`,
    in the preflight, at readiness (JNDI) and in the ssrf, xxe, jndi and command-injection
    results;
  - verb_tamper with `try_mutating_methods` off keeps its safe-method verdict, but names the
    held PUT/PATCH/DELETE cases as an `owner_flag`, and the preflight lists them.
- Tests: the TOTP reuse tests run on one fake clock (a 2-second step rolled over on the Windows
  runner), and the JNDI LDAP tests pick a port free for both TCP and UDP.

### Strix logic checks (2026-12-01)

Ideas only, from Strix's race, business-logic, IDOR, GraphQL and auth skills; each one is a
deterministic leg with a held control, sending only through TargetTransport and the safety gate.
Plan: `.test-work/strix-logic-20261201/PLAN.md`, one HANDOFF.md per batch. Everything new is off
by default; writes also need `allow_mutating_replay` and an explicit `mutating_ceiling_by_check`
entry. Fixture-verified only: no batch has had a live run.

- *On*, **session fixation** (correctness fix): a rotated session id alone is no longer a held
  control. After login the leg replays the pre-login id (F1), then tries adoption of a made-up id
  set before login, by cookie or URL parameter (F2). URL session ids are masked in the gate's log.
- **Synchronised bursts** (`transport.burst_sync: gather`, unchanged by default): `last_byte`
  (HTTP/1.1, every copy held at its final byte) and `single_packet` (HTTP/2) inside
  TargetTransport, with the same scope, gate, budget and pins as a single send.
- **Workflow misuse** on declared workflows (AV-BUSL-WORKFLOW-01, CWE-841;
  `validators.workflow_misuse`): skip, repeat and switch-principal variants judged by an
  `end_state` read-back, after positive and prefix controls.
- **Read-only authorization** (`validators.authz_reads`): trusted identity headers
  (AV-ATHN-HDR-01, CWE-290), hidden owner filters on collections, duplicated or retyped ids on
  reads (in idor_read and cross_identity), and `expand`/`include`/`fields` parameters.
- **Uniqueness race** (AV-RACE-UNIQUE-01, CWE-362; `validators.uniqueness_race`): N creates with
  one fresh unique value sent together behind a sequential-duplicate control; every object deleted
  and verified gone.
- **One-time credential reuse** (`validators.one_time_credential`): a TOTP code used twice or by
  concurrent sessions (AV-OTP-REUSE-01, CWE-294) and a rotated refresh token presented again
  (AV-REFRESH-REUSE-01, CWE-613), on run-owned identities. A server that revokes the token family
  is named as a positive property.
- **Unenforced optimistic locking** (AV-BUSL-LOCK-01, CWE-362, class `lost_update`;
  `validators.optimistic_lock`): a stale `If-Match` or version field accepted after a newer write,
  judged by read-back and restored to the snapshot.
- **GraphQL object-level authorization** (WSTG-APIT-99, class `idor`; `validators.graphql_authz`):
  replay as another identity, id swap (relay ids re-encoded) and an alias batch, on query operations
  only. A POSTed query stays MUTATING unless the owner sets `query_as_read: true` (off).
- **Encoding parity** (`validators.encoding_parity`): a write that `sequence`, `write_integrity` or
  `client_trust` saw refused as JSON is retried as form or multipart after a parity control, judged
  by the owning check's own read-back and restore.
- Fixed: a cancelled run could keep sending. anyio's TCP connect swallowed a cancel that landed
  while its happy-eyeballs group was closing; every run client now connects through a cancel-safe
  backend (`run_context_destination._CancelSafeBackend`). This was the cause of test_idle_review's
  intermittent CI failures.

### Borrowed from Strix (2026-11-30)

These are ideas only, from a read of `usestrix/strix` (`aa66dc2`). There Strix's LLM applies
them; here each one is a deterministic harness rule. Plans are in
`.test-work/strix-borrow-20261130/`, with one HANDOFF.md per batch. All of it is off by default
unless marked *on*.

- **Query-language injection** (`validators.query_injection.enabled: false`). New catalog rows:
  WSTG-INJT-06 (LDAP, CWE-90), WSTG-INJT-09 (XPath, CWE-643) and AV-QLI-01 (JSONPath, OData,
  Lucene and Cypher, CWE-943).
  - Each input gets a balanced always-true and always-false pair per grammar family and quote
    style. Verdicts compare the identities of the records returned, never status or length.
  - The same string with its quotes swapped for letters is the held control. If it also widens
    the results, the finding is refuted as a fuzzy search.
  - A parser error alone is a LEAD.
- **Email and account identity drift** on run-owned identities (WSTG-IDNT-02, CWE-289;
  `validators.identity_drift.enabled: false`).
  - Login lookups with a bounded set of address variants are an observation only.
  - Registering a variant confirms only if it reaches or displaces the original account.
  - Registrations go only to domains listed in `mail_domains`, behind the write gates. Accounts it
    creates are LEFT IN PLACE.
  - `SECRET_FIELD_NAMES` now also redacts the repeat, confirm, new and current password
    spellings.
- *On*: **a CVSS 3.1 vector, score and per-metric basis**, derived from harness facts only, in:
  - issue exports;
  - the Markdown report;
  - SARIF, which also gets `security-severity`;
  - the job result.

  The score code is `harness/cvss.py`, with no new dependency. The per-class profiles and
  impact facts are in `harness/cvss_profiles.py` and `docs/SEVERITY.md`.
- **Severity calibration** (`reporting.severity_calibration: false`).
  - A confirmed finding's label becomes its proof vector's band, capped by the rubric. High or
    Critical needs a recorded impact fact.
  - The original label and the reason are kept, and no finding is dropped.
  - In-run severity, budgets and ordering are unchanged.
  - When calibration is off, the report shows the band beside the label.

### Upgrade notes

- **The database migrates one way.** The store numbers its schema (`schema_version`); a build older than
  the database refuses to open it. Back up `harness/harness_state.db` before the first start.
- **Upgrade the harness and the Burp jar together.** Plan dispatch (ARC-4), the readiness
  call (ARC-8) and the settings call (ARC-15) changed on both sides; an older harness fails
  dispatch with a version hint.
- Every route that sends target traffic now needs `validators.active_enabled` (ARC-1).
- A run that would use an Ollama cloud model is refused unless `ollama.allow_cloud_models` is
  true (SEC-1).
- Burp's readiness check needs the pairing token: `/health` is liveness only (ARC-8).
- `POST /settings` rejects malformed values with a 422 and applies nothing (ARC-15).
- The harness runs with `runs.max_requests: 100000` and a per-origin request throttle (ARC-3).

### Security and safety

- Target clients keep no cookies between sends: a Set-Cookie from one request (a login, say) is
  never sent on a later "anonymous" control. A cookie is carried only along one call's redirect
  chain or one `GatedAsyncClient` conversation, to the same origin; identities send only their
  registered credentials (per-session cookie jars are gone).
- VG-9: with `throttle.adaptive` on, a GET, HEAD or OPTIONS from one of the 16 read-only checks
  that opt in (`resend_after_park`) is resent once after its origin's park; POSTs, burst checks,
  `rate_limit` and sends inside `global_throttle.unpaced()` are never resent, and there is no loop.
- VG-6: `subdomain_takeover` sends nothing outside a run (its raw-client fallback is gone): it
  reports "not fetched outside a run", not a negative result.
- VG-4: `throttle.adaptive` (off by default) parks an origin after a 429 or 503 for its
  `Retry-After` (seconds or HTTP date) or an exponential back-off capped at `max_park_seconds`;
  the refused request is never resent, and sends inside `global_throttle.unpaced()` are exempt.
- REV-1 (review 2026-12-12, item #1): the engagement path now honours
  `validators.enabled: false` and `validators.<name>.enabled: false` for the confirmation
  legs it builds itself. Before, the registry left a disabled validator out, but
  `investigate_engagement` still ran it (for example sqlmap on an SQLi-shaped worklist
  node) and could confirm with it. A disabled leg now comes back `skipped` with control
  outcome `not_run`. `cross_identity` keeps its exception: its flag arms only the
  registry's tester-fed instance.
- ARC-1: `/crawl`, `/crawl-roles`, `/probe-missing-auth`, `/active-probe`,
  `/engagement/{host}/advance`, `/engagement/{host}/investigate` and `/engagement/{host}/run`
  with `execute` answer 403 before sending unless `validators.active_enabled` is on.
- ARC-2: standalone probes fail closed on an empty scope; `standalone_context` defaults to active mode.
- SEC-1: new `ollama.allow_cloud_models` (default `false`). A model named `*-cloud` or `*:cloud`
  is refused unsent, a run that would use one is refused at start (HTTP 409), and the run
  manifest and `/health/details` record `model_egress`.
- ARC-3: one process-wide request bucket per origin, enforced in the target transport on every
  redirect hop, and a run request ceiling (`runs.max_requests`) recorded in the manifest.
- ARC-14: target transports ignore proxy environment variables (`trust_env=False`).
- ARC-15: `/settings` `retry_budget` and `throttle_rps` are validated (422, nothing applied);
  removing a live throttle needs `confirm_unlimited`; Burp's throttle field starts blank.
- ARC-5: agent JSON cannot choose a finding's identity (an allowlist of settable fields replaces
  a denylist); a `principal_id` stands only if it is a session principal of the run.
- ARC-6: a model's `set_header` cannot set Host, hop-by-hop, `Proxy-*`, `Content-Length`,
  `Transfer-Encoding` or identity credentials; the transport drops the same names for every caller.
- ARC-11: standalone probes run through a per-call gate that reads the live `active_enabled`;
  auto-escalation reserves its host slot before the first await; the manifest records
  `active_enabled` changes.
- ARC-4: `POST /test-plans/{plan_id}/dispatch` issues a single-use nonce and the live policy; the
  Burp plane accepts a result only under that nonce, and `PlanePolicy` (Java) decides every send.
- ARC-12: plane refusals carry a typed `{"detail": {"reason", "message"}}` body (404 unknown plan,
  409 plan state, 422 content mismatch); Burp shows the reason.
- ARC-7: the raw HTTP clients are gone from the crawlers, discovery, the feature workflow, the
  missing-auth probe and the cross-identity probe; a function-level inventory test lists every
  remaining one (the validators' no-run fallbacks are still open, see `docs/LIMITATIONS.md`).
- ARC-8: `/health` is liveness only (no probe, no names); readiness moved to the authenticated
  `/health/details`.
- ARC-10: the seven library-only modules are marked `EXPERIMENTAL`.

### Verdicts and reports

- R13-1: browser_xss, dom_xss and the CSWSH leg name baseline, attack and control exchanges
  (a captured-URL load, the executing load and a benign-value load; the forged-Origin,
  same-origin and unsupported-version handshakes) and count as vulnerabilities when
  `validators.structured_proof_controls` is on. It ships off: no extra sends, and those proofs
  stay candidates with a limitation saying so. A control that also shows the product withdraws
  the confirmation. auth_sequence's decode-only token-expiry proof names the captured exchange
  that holds the token, and session_expiry groups per token (issuer and claim names), not per route.
- R13-4: a path-only finding URL is resolved against the run's target origin where findings are
  collected, so accounting no longer builds a `:///path` route and duplicate root cause.
- R13-7: a write_integrity restore is judged on the field it restored. The evidence and the run
  handoff name the restored field's read-back and every other field that differs; RESTORE FAILED
  means the restored field itself is wrong.
- A 429 or 503 never decides a verdict: on a send that would decide it, the check is inconclusive
  ("the target answered 429 (rate limited), not the application's answer"). Covers the exposure
  legs, idor_read, cross_identity, api_security, auth_sequence, jwt_forge, write_integrity,
  business_flow and other active legs; `rate_limit` still confirms on a 429.
- The card-number (Luhn) check ignores digit runs inside a number (decimals, exponents) and runs
  longer than 19 digits, so Prometheus `/metrics` values are no longer reported as card numbers.
- VG-8: `oracle.read_only_default` (on in the shipped config) repeats a proof from a check
  whose declared effects are only `sends_nothing`, `reads` or `uses_credentials` before marking
  it verified; undeclared checks and checks that write, burst, call back or drive a browser or
  tool are never re-run.
- VG-7: a server-side request forgery or XML external entity proof that rests only on an
  out-of-band callback is capped at medium severity; the original severity is kept on the
  finding (`original_severity`).
- VG-5: the SPA crawl labels a WAF/CDN block page `blocked by <vendor>` instead of a guarded
  view, and still does not follow it.
- VG-1: a WAF/CDN block or challenge page (`harness/intermediary_block.py`) is not an
  authorization denial: the IDOR anonymous control and the logout/token-revocation checks
  stay inconclusive instead of marking an object protected or reporting a held control.
- VG-2: every validator declares what it may do to the target (`effects`, vocabulary in
  `harness/validators/effects.py`); `test_validator_effects` checks the declarations against
  each module's source. Declared only: nothing enforces them at dispatch.
- EFF-1: a control outcome is held, failed or unknown; only a held control refutes a finding.
- EFF-2: one class reading (`categories.finding_class`) and one class gate on every confirmation path.
- EFF-3: issue counts have named units (occurrences, issues, root causes); the report and job
  result carry them. `evaluation_integrity`'s report line says "Issues (distinct `issue_id`s)"
  instead of "Unique issues".
- EFF-4: the report drops "very likely" and its siblings; the status line leads with status,
  evidence maturity, verification and severity, and labels the model score uncalibrated.
- EFF-5: LEAD findings carry a reason (refuted, untested, rejected, environment) in the report
  and the lifecycle counts.

### Model cost and routing

- R13-3: the iterative step prompt's PRIOR ATTEMPTS block has a 2,400-character budget, newest
  lines kept (`harness/iterative_prompt.py`); a step-30 prompt on a long URL drops from about 6,000
  to 3,589 tokens. No output cap changed.
- R13-2: an iterative probe is not started again on a target this run already settled
  unconfirmed (a new finding on the route reopens it), and no injection probe runs on a
  polling-transport request (`engagement.late_hours.repeat_suppression` and
  `skip_untestable_shapes`, on: both only remove sends). `engagement.late_hours.unconfirmed_streak`
  (K, shipped 0 = off) stops the retry rounds after K unconfirmed probes and gives the time left to
  the pending coverage cells.
- TOK-2: agent routing matches parameter names and URL path segments by token, not substring.
- TOK-3: the iterative agent shows the latest 8 steps in full (`iterative_agent.history_window`)
  and summarises earlier ones.
- TOK-4: prompts fit the context window the model server reports (`/props`, `/api/ps`,
  `/api/show`), capped by `ollama.num_ctx`; with none known they fit `prompt_budget.unknown_context_tokens`.
- TOK-5: the coordinator fences response bodies with a per-call nonce and counts every routing call.
- TOK-6: the sanitised view of an exchange is built once and shared by every agent.
- TOK-7: classifier payloads are pruned structurally, never cut mid-token.
- O11: the model-call pacer is configurable as `ollama.rate_limit` (`enabled`, `burst_calls`,
  `calls_per_minute`, `max_wait_seconds`). The shipped values are the old behaviour (10 calls, then
  10 a minute); the 300 s wait bound is new, and the manifest records `model_rate_limit`.

### Build, supply chain and tests

- No module is over 1,200 lines: `role_crawl_candidates`, `auth_sequence_checks`, `business_flow_mfa` and
  `exposure_listing` were split off their owners, with no behaviour change.
- 16 more test modules use a temporary store; `test_throttle_inconclusive` no longer sits out back-offs.
- The Burp model tests read one contract, `api/openapi.json`; the unmaintained second copy is gone.
- VG-3: `test_leg_cross_negatives` runs every live leg against every other leg's
  self-test fixture; a leg that confirms on another class's fixture fails the test.
- REV-16a (review 2026-12-12): a `lint` CI job runs ruff 0.17.7 (syntax errors, undefined
  names, unused redefinitions; rules in `pyproject.toml`). REV-16b: a per-function size and
  complexity ratchet (`harness/function_complexity_baseline.json`, 118 functions).
- REV-11: `api/openapi.json` (written by `python -m harness.api_contract`) is the committed API
  contract. `harness/test_api_contract.py` fails on drift, and the Java `ApiContractTest`
  requires every field of the Burp models to exist in the server's schemas.
- REV-14: deleted the five unwired experimental modules `report_share`, `provider_trace`,
  `mcp_adapter`, `fix_verifier` and `rag_retriever`, and the blind-test-kit's stale copy of
  `harness/`. **Blind kit:** `harness_driver.py` now drives the installed `harness` package;
  hand the tester a wheel (`pip wheel --no-deps -w dist .`) with the kit.
- OPS-1: a blocking `pip-audit` job runs on pushes to `main` and `v*` tags, with a reviewed allowlist.
- OPS-1 follow-up: `harness/requirements.lock` moves past the known vulnerabilities in cryptography
  (50.0.2, with pyOpenSSL 26.4.0), h2, msgpack, pyasn1, tornado (6.5.10), urllib3, urwid (4.0.13) and
  Werkzeug.
- The blocking audit accepts no known vulnerability any more. mitmproxy 12.3.2 allows tornado 6.6.1, which fixes
  the four advisories allowlisted until 2027-01-31. It also moves aioquic to 1.9.3 and pylsqpack to 1.1.3.
  Reinstall with `pip install -r harness/requirements.lock`.
- FastAPI 0.168.4, Starlette 1.11.2 and pydantic 2.14.4 (with pydantic_core 2.50.5 and the new dependency
  opentelemetry-api 1.46.2, which exports nothing by itself). The API contract is unchanged.
- CI: every GitHub Action is pinned to a commit, and `checkout` no longer leaves the Git credential in the
  workspace (`harness/test_workflow_pins.py`).
- OPS-2: Gradle 8.7 wrapper with a pinned checksum and a Java 17 toolchain; CI builds with it.
- OPS-3: `python -m harness.lock_preflight` and a startup warning when installed packages differ
  from `harness/requirements.lock`.
- DOC-2: the `dev` extra and the CI section of `docs/TESTING.md` match `ci.yml`.
- GAP-4: loopback tests for five live safety properties (`HS-*`), reported in their own ledger section.
- GAP-2: five more live confirm/control pairs registered in the coverage ledger.

### Documentation and project state

- VG-0: LIMITATIONS and the user manual point to the run's change log
  (`<run_id>.changes.json`) instead of saying there is none.
- DOC-1: the README states no inventory counts.
- DOC-3: one six-step first-run list in the README and the user manual.
- DOC-4: the data-handling docs say exactly what `sanitize_for_inference` redacts and what it does not.
- DOC-5: `IMPROVEMENT_BACKLOG.md` is a generated list of open items; the full text is in
  `docs/IMPROVEMENT_BACKLOG_ARCHIVE.md`.
- OPS-4: this file, `SECURITY.md` and `docs/RELEASING.md`.
- STATE-2: one handoff file named by both onboarding files; `CURRENT_STATE.md` is at most 100 lines.
- STATE-4: the `sitecustomize.py` header matches its tracked status; `docs/TESTING.md` explains the hook.
