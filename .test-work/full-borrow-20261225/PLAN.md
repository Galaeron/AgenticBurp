# Full borrow plan (2026-12-25)

Owner request, 2026-12-25: plan every technique other tools have and this one lacks, built by
implementing agents and verified by the orchestrating session. This file is the index. Each batch gets
its own `.test-work/<id>-<name>-<date>/BATCH.md` just before its wave, written against the code as it is
then; P01 and P02 have theirs. Rules for implementers and the verifier: [CONTRACT.md](CONTRACT.md).

Ideas only: no code, prompt text or payload list is copied from another tool, whatever its licence.

## Not planned

- Phishing, denial of service, antivirus evasion, command-and-control, persistence, lateral movement and
  data theft. They harm a client and prove nothing a harmless marker does not.
- A model's vote or opinion as proof, and dumping data to prove SQL injection. Only code confirms here.
- Deletes nobody approved.

## Decisions the owner makes before the batch that needs them

| Id | Question | Recommendation | Blocks |
|---|---|---|---|
| D1 | Password guessing was declined earlier (ATHN-02). Allow it now? | Yes, narrowly: accounts the engagement terms list, five tries each, stop at the first lockout sign | P22 |
| D2 | Prove code execution with a working payload? | Yes, if its only effect is a call to our own listener | P16 |
| D3 | Look clients up on outside services? It tells them who is being tested | Off by default, one switch per service, each named in the terms | P34 |
| D4 | Grow beyond web apps? | Last, read-only, and by running proven scanners rather than writing new ones | P41 to P45 |
| D5 | Upload active content to a target? | A harmless marker, removed afterwards; practice targets until one live trial is reviewed | P27 |
| D6 | Request smuggling that can touch other users' traffic? | Capture and queue poisoning on practice targets only | P23 |
| D7 | Ask an issuer whether a leaked key works? | Only for issuers the terms name | P37 |
| D8 | May the tool open pull requests? | Only to a repository the operator names, one approval each | P40 |

All eight are decided as recommended: D2 on 2026-12-28, the others on 2026-12-29.

## Checkpoints

1. After phase B: a run on a new target nobody tuned against, with the new checks off and then on. Report
   real findings, false findings, time and cost. `blind-target-2` is no longer blind, so a new one is needed.
2. After phase C: the same again. The owner then decides whether phases D to I are worth building.

Live runs need the owner's machine and a target the owner controls. No offline test measures detection.

## Batches

### A. Foundations and the five approved ideas

Everything later relies on P01: each new check adds its safe look-alike there.

| Id | Builds | Confirmed only when | Safe control | Default and gate | After |
|---|---|---|---|---|---|
| P01 `clean-twin` | A look-alike app that seems vulnerable and is not, run through the whole pipeline with a model scripted to over-claim | Any confirmed finding fails the test | Each page's vulnerable form must still confirm | tests only | - |
| P02 `model-access` | Key login for every model role on OpenAI-compatible services, masking for every off-machine model, private routing, a spending limit in money | A loopback server sees the key and only masked prompts | No key, no opt-in or plain http: refused unsent | off | - |
| P03 `secret-filter` | Unlabelled secrets (random-looking strings) masked before off-machine model calls | Seeded random secrets never reach the wire | Ids, hashes and class names the agents need stay readable | on for off-machine models | - |
| P04 `graphql-suggest` | Field names recovered from GraphQL suggestions when introspection is refused | Existing credential-field rule on the recovered names | Suggestions off; a page that only echoes the text | off, GET first | - |
| P05 `chain-proof` | BN-4 and proven attack chains: step B works with the value from step A | B is refused without the value and accepted with it | An unrelated value; a B that never needed it | off, write ceiling | P01 |
| P06 `supervisor` | A second prompt that reviews a stuck agent and suggests another approach | Fixture agent leaves a loop it otherwise stays in | A productive agent is never interrupted | off | P02 |

### B. Highest-value web checks

Ends with checkpoint 1: a measured run on a target nobody tuned against.

| Id | Builds | Confirmed only when | Safe control | Default and gate | After |
|---|---|---|---|---|---|
| P07 `hidden-inputs` | Hidden parameters, request bodies learned from validation errors, virtual hosts | A named input changes the answer, twice, against a random name | A server that reflects or varies on any name | off; body learning is a write | P01 |
| P08 `timing-proof` | Time-delay proof for blind SQL, NoSQL and command injection | Delay scales with the requested time in alternating rounds | A slow and jittery server; a fixed-delay page | off, low rate | P01 |
| P09 `token-keys` | JWT keys from an attacker address (jku/x5u), kid injection, SAML signature wrapping | Callback for the key fetch, then the forged token accepted | Garbage token refused; key fetched but token refused is a lead | off | P01 |
| P10 `session-import` | HAR and Postman import as captures, identities and routes | Imported session reaches the same routes as the capture | Out-of-scope hosts and expired sessions are dropped and named | operator action | - |
| P11 `browser-messages` | postMessage handlers, client-side path traversal, script-driven redirects | Real browser: our marker runs, or the changed request is seen | A handler that checks origin; a path that is encoded | off, browser | P01 |
| P12 `public-backends` | Supabase, Firebase and public storage buckets | Anonymous read of a row or object that another identity owns | Data that is public by design stays an observation | off, host must be in scope | P01 |

### C. The other web checks

Batches inside this phase can run in any order. Ends with checkpoint 2.

| Id | Builds | Confirmed only when | Safe control | Default and gate | After |
|---|---|---|---|---|---|
| P13 `code-args` | Command argument injection, eval-style code injection, SSI and ESI | Computed value or callback, never an OS command with effect | Literal echo | off, active | P08 |
| P14 `mail-and-files-out` | IMAP/SMTP and email-header injection, CSV/formula, format string | Mail sink receives the extra header; export holds a live formula | Encoded header; quoted cell | off, writes | P20 mail sink |
| P15 `more-queries` | JMESPath, Redis, DynamoDB, Elasticsearch, type confusion, parameter pollution | True/false pair changes which records return | Swapped-quote control | off | P01 |
| P16 `execution-proof` | Template injection and deserialization proven to run code, per engine and language | Callback only: the payload fetches or resolves our address and does nothing else | Inert value of the same shape | off, decision D2 | P08 |
| P17 `client-injection` | Client-side template injection, client-side prototype pollution, DOM clobbering, CSS and HTML-only injection | Real browser: computed marker or changed page state | Escaped and sandboxed variants | off, browser | P11 |
| P18 `browser-isolation` | XS-Leaks, XSSI, clickjacking proof, CSP bypass proof, browser storage secrets, service worker and cache poisoning | Real browser from a second origin reads or triggers what it must not | Headers present; same answer for both users | off, browser | P11 |
| P19 `oauth-flows` | Complete OAuth/OIDC flows, active PKCE downgrade, Auth0 settings | Code or token issued to our redirect, or without the verifier | Correct client refuses | off, run-owned accounts | P09 |
| P20 `reset-flow` | Local mail sink, reset link poisoning, reset-token reuse, user swap | The sink receives a link to our host; a used token works again | Fixed host; used token refused | off, writes, run-owned accounts | P01 |
| P21 `session-identity` | Session puzzling, concurrent sessions, UUIDv1 and predictable ids, username policy and look-alikes, cookie prefixes, CAPTCHA replay, passkeys | Per item: a second session, guessed id or replay is accepted | The same request refused on the fixed fixture | off; look-alikes write | P01 |
| P22 `password-checks` | Default passwords, bounded spraying, leaked-credential lookup | Login works on an account the terms list | Lockout-aware stop; a page that accepts anything | off, decision D1 | P20 |
| P23 `desync` | HTTP/2 downgrade, CL.0, 0.CL and double desync; request capture and response-queue poisoning | Our second connection gets our own smuggled answer | Ordinary pipelining | off, decision D6 | P01 |
| P24 `ssrf-reach` | SSRF to cloud metadata, internal services and other protocols | A named non-secret field or service banner comes back | Same request to a closed address | off | P01 |
| P25 `message-protocols` | WebSocket messages, server-sent events, gRPC, SOAP | Existing oracles over each protocol | Existing controls over each protocol | off | P15 |
| P26 `crypto-parsers` | Padding oracle, weak cryptography, HTTP/2 pseudo-headers, parser disagreements | Repeatable difference that depends on padding or on one parser | Random bytes; both parsers agree | off, low rate | P23 |
| P27 `upload-depth` | Active-content and server-config uploads, zip-slip, polyglots, image tools, upload races, photo location, remote file inclusion | A harmless marker is computed or lands outside its folder, then is removed | Marker served as text; extraction refused | off, writes, decision D5 | P01 |

### D. Platforms and AI apps

One data-driven engine (P28), then packs that only add data and proofs.

| Id | Builds | Confirmed only when | Safe control | Default and gate | After |
|---|---|---|---|---|---|
| P28 `platform-engine` | Pack engine plus Next.js, Django, FastAPI, NestJS, Spring Boot, Flask, ASP.NET, Ruby, Go and PHP | Pack states its own marker and proof per item | Same path on another framework | off | P01 |
| P29 `cms-packs` | WordPress, Drupal, Joomla, Magento, PrestaShop, Moodle | As P28; version-only matches stay observations | Patched version | off | P28 |
| P30 `ops-packs` | Spring Actuator, Grafana, Prometheus, Jenkins, GitHub, GitLab, Vault | Anonymous read of a named protected page | Login page returned with 200 | off | P28 |
| P31 `ai-apps` | OWASP LLM Top 10, jailbreaks, system-prompt extraction, poisoned documents, tool abuse, MCP servers | A planted canary leaks or a harmless tool call is made | The same text without the instruction | off, writes | P01 |
| P32 `ai-scanners` | garak, PyRIT, Giskard and promptfoo in containers; discovery of exposed AI services | Leads only until P31 proves one | A model that refuses | off, container | P31, P35 |
| P33 `app-files` | Electron, mobile app files and Web3 contracts, read offline | Secrets and routes found feed the normal checks | Obfuscated or empty app | operator action | P10 |

### E. Discovery and outside scanners

Scanner output is a lead and never a confirmation.

| Id | Builds | Confirmed only when | Safe control | Default and gate | After |
|---|---|---|---|---|---|
| P34 `outside-recon` | Subdomains, certificates, DNS, web archives, search engine, GitHub and breach lookups, abandoned infrastructure, firewall fingerprint | Each name is resolved and checked against scope | Names out of scope are listed, never contacted | off, decision D3 | - |
| P35 `tool-adapter` | One contract for outside tools (container, egress proxy, budget), with Nuclei, Nikto, Wapiti, testssl | Fixture finding arrives as a lead with its request | A tool that reaches out of scope is stopped | off, container | - |
| P36 `more-tools` | Dalfox, Commix, OpenVAS, Metasploit check-only modules; the rest of HexStrike's tools through the same contract as needed | As P35 | As P35 | off, container | P35 |
| P37 `ports-and-keys` | Port and service scan, leaked-key validity | Open port confirmed twice; issuer says the key is live | Closed port; revoked key | off, decision D7 | P35 |

### F. Source code

Opt-in: the client's source stays on this machine unless a model role is allowed to leave it.

| Id | Builds | Confirmed only when | Safe control | Default and gate | After |
|---|---|---|---|---|---|
| P38 `source-map` | Source intake: routes, dangerous functions and input tracing that guide the live checks | A traced route is confirmed by a live check | A sanitised path is not promoted | operator action | P07 |
| P39 `source-scanners` | Opengrep, Bandit, Gitleaks, TruffleHog, Trivy, package-name confusion, exploit-likelihood (EPSS) ranking | Leads with file and line | Test keys and examples | off, container | P35, P38 |
| P40 `fixes` | Changed-code scope, written fixes, fix verification, pull requests | The proof fails after the fix and the app's tests pass | A fix that only hides the symptom is rejected | operator action, decision D8 | P38 |

### G. Beyond web apps

Read-only audits with an account the client supplies. Decision D4 comes first.

| Id | Builds | Confirmed only when | Safe control | Default and gate | After |
|---|---|---|---|---|---|
| P41 `cloud-audit` | AWS, Azure, Google Cloud, Entra ID | Setting read back from the provider | Correct setting | off, read-only role | P35 |
| P42 `containers` | Kubernetes and Docker | As P41 | As P41 | off, read-only | P35 |
| P43 `internal-network` (dropped by the owner on 2026-12-30, not built) | Active Directory and internal networks: discovery and misconfiguration | Setting or share read with the supplied account | No access | off, read-only | P37 |
| P44 `infrastructure` | VPNs, firewalls, hypervisors, databases, mail servers | Exposed page or anonymous read | Login required | off, read-only | P37 |
| P45 `offline-files` | Firmware, industrial captures and binaries, read offline | Secret or version found in the file | Clean file | operator action | P33 |

### H. How the agents work

Each is measured on and off; one that does not help stays off.

| Id | Builds | Confirmed only when | Safe control | Default and gate | After |
|---|---|---|---|---|---|
| P46 `parallel-agents` | More agents at once, and ranked backup models with each switch recorded | Same findings, less time, budgets still shared | One worker gives today's result | off | P02 |
| P47 `memory-graph` | Memory across engagements, knowledge graph, threat-model step | Second run starts from the first run's facts | Another client's data is never read | off, per client | P02 |
| P48 `steering` | Steer a run mid-way, web search during a run, planted secrets as proof | A planted secret read through the flaw | The secret readable without the flaw voids the proof | off | P06 |
| P49 `exploit-writing` | Wider free-form exploit writing in the sandbox; fuzzing pure functions | A coded oracle decides, never the writer | A script that prints success | unsafe mode only | P48 |

### I. Reports and connections

Nothing is sent anywhere until the operator sets a destination.

| Id | Builds | Confirmed only when | Safe control | Default and gate | After |
|---|---|---|---|---|---|
| P50 `exports` | JUnit, DefectDojo, HackerOne, Bugcrowd, PDF and compliance reports | Files validate against each format | An unproven finding is never exported as proven | operator action | - |
| P51 `alerts-evidence` | Slack, email and Discord alerts; screenshots and terminal recordings | Fixture receives a masked message | No destination: nothing sent | off | - |
| P52 `automation` | MCP control from other AI tools; testing on every code change | Same admission rules as the web UI | A caller without the token is refused | off | P40 |
| P53 `team-mode` | Shared findings, roles, audit log | Two users see and change only what their role allows | Cross-client read refused | off | P47 |

## Waves

At most three implementers at once. `R2` to `R5` are the remaining groups of the 2026-12-24 review
(owner-local notes): they take one slot until they are done, because new checks should stand on fixed ones.

| Wave | Batches |
|---|---|
| 1 | R2, P01, P02 |
| 2 | R3, P03, P04 |
| 3 | R4, P05, P06 |
| 4 | R5, P07, P08 |
| 5 | P09, P10, P11 |
| 6 | P12 |
| 7 | P13, P15, P16 |
| 8 | P17, P18 (framing, XSSI, XS-Leaks), P19; then P18b (storage secrets, CSP bypass, service worker, browser cache) |

From 2026-12-29 the owner asked for larger steps. One session now builds a group of related batches, part by part; one full suite,
one verification, one Windows run and one merge per round.

| Round | Group | Batches |
|---|---|---|
| 7 | Mail and exports (small repairs first) | P20, P14 |
| 7 | Sessions and passwords | P21, P22 (D1) |
| 7 | Browser storage and uploads | P18b, P27 (D5) |
| 8 | Request parsing | P23 (D6), P26 |
| 8 | Server-side reach and other protocols | P24, P25 |
| 8 | Platforms | P28, P29, P30 |
| 9 | Outside tools and discovery | P35, P36, P37 (D7), P34 (D3) |
| 9 | How the agents work | P46, P47, P48, P49 |
| 9 | Files read offline | P33, P45 |
| 10 | AI apps | P31, P32 |
| 10 | Source code | P38, P39, P40 (D8) |
| 10 | Beyond web apps | P41, P42, P44 (D4); P43 dropped |
| 11 | Reports and connections | P50, P51, P52, P53 |

Rules for a group: each batch is pushed when it is finished, in commits of its own and behind its own switch, so that one can be left out
or stopped without the others. A batch whose decision is open is built last or left out. The proof rules of CONTRACT.md stay the same.

Checkpoint 1 follows wave 6; checkpoint 2 follows round 8.

## Every listed technique and its batch

| Technique | Batch |
|---|---|
| Clean-twin false-positive test | P01 |
| Proving attack chains (BN-4) | P05 |
| Supervisor for a stuck agent | P06 |
| Unlabelled-secret filter | P03 |
| GraphQL field suggestions | P04 |
| Time-delay proof for blind injection | P08 |
| Command argument injection | P13 |
| Server-side includes (SSI/ESI) | P13 |
| Mail (IMAP/SMTP) and email-header injection | P14 |
| CSV/formula and format-string injection | P14 |
| Eval-style code injection | P13 |
| JMESPath injection | P15 |
| Redis, DynamoDB and Elasticsearch injection | P15 |
| Type confusion | P15 |
| Parameter pollution | P15 |
| Template injection up to code execution | P16 |
| Working deserialization proofs | P16 |
| postMessage flaws | P11 |
| Client-side path traversal | P11 |
| XS-Leaks and XSSI | P18 |
| Service worker and browser cache poisoning | P18 |
| DOM clobbering and CSS injection | P17 |
| HTML-only injection | P17 |
| Client-side template injection | P17 |
| Client-side prototype pollution | P17 |
| Script-driven redirects | P11 |
| Secrets in browser storage | P18 |
| CSP bypass proof | P18 |
| Clickjacking proof | P18 |
| Cookie-prefix tricks | P21 |
| JWT jku/x5u and kid | P09 |
| SAML signature wrapping | P09 |
| PKCE downgrade and complete OAuth flows | P19 |
| Reset-link poisoning, token reuse, user swap | P20 |
| Default passwords, spraying, leaked credentials | P22 |
| CAPTCHA replay | P21 |
| Session puzzling and concurrent sessions | P21 |
| Username policy, look-alikes, predictable account ids | P21 |
| UUIDv1 | P21 |
| Passkeys | P21 |
| HTTP/2, CL.0 and double smuggling | P23 |
| Request capture and response-queue poisoning | P23 |
| SSRF to metadata, internal services, other protocols | P24 |
| WebSocket messages | P25 |
| gRPC, SOAP, SSE | P25 |
| Padding oracle and weak cryptography | P26 |
| HTTP/2 pseudo-header confusion | P26 |
| Parser disagreements | P26 |
| Web shells and server config uploads | P27 |
| Zip-slip, polyglots, image tools | P27 |
| Upload races | P27 |
| Photo location data | P27 |
| Remote file inclusion | P27 |
| Supabase and Firebase | P12 |
| Auth0 | P19 |
| Next.js, Django, FastAPI, NestJS, Spring Boot, Flask, ASP.NET, Ruby, Go, PHP | P28 |
| WordPress, Drupal, Joomla, Magento, PrestaShop, Moodle | P29 |
| Actuator, Grafana, Prometheus, Jenkins, GitHub, GitLab, Vault | P30 |
| Electron, mobile, Web3 | P33 |
| LLM Top 10, jailbreaks, system prompt, poisoned documents, tool abuse, MCP | P31 |
| garak, PyRIT, Giskard, promptfoo | P32 |
| Exposed AI services | P32 |
| Hidden parameters | P07 |
| Virtual hosts | P07 |
| Request bodies from error messages | P07 |
| Subdomains, certificates, DNS | P34 |
| Port and service scans | P37 |
| Web archives | P34 |
| Search engine, GitHub and breach searches | P34 |
| Public storage buckets | P12 |
| Abandoned infrastructure | P34 |
| Leaked-key validity | P37 |
| Firewall fingerprinting | P34 |
| HAR and Postman import | P10 |
| Nuclei, Nikto, Wapiti, testssl | P35 |
| OpenVAS, Metasploit, Dalfox, Commix, HexStrike's tools | P36 |
| Reading code and tracing input | P38 |
| Opengrep, Bandit, Gitleaks, TruffleHog, Trivy | P39 |
| Package-name confusion | P39 |
| Changed-code testing, fixes, pull requests, fix verification | P40 |
| AWS, Azure, Google Cloud, Entra ID | P41 |
| Kubernetes and Docker | P42 |
| Active Directory and internal networks | P43, dropped |
| VPNs, firewalls, hypervisors, databases, mail servers | P44 |
| Firmware, industrial systems, binaries | P45 |
| Many agents in parallel | P46 |
| Free-form exploit writing | P49 |
| Ranked backup models | P46 |
| Memory across engagements and knowledge graph | P47 |
| Web search during a run | P48 |
| Threat-model step | P47 |
| Exploit-likelihood ranking | P39 |
| Spending limit in money | P02 |
| Steering a run | P48 |
| Planted secrets as proof | P48 |
| Fuzzing pure functions | P49 |
| Slack, email, Discord | P51 |
| JUnit, DefectDojo, HackerOne, Bugcrowd | P50 |
| PDF and compliance reports | P50 |
| Screenshots and terminal recordings | P51 |
| MCP control | P52 |
| Continuous testing | P52 |
| Team mode | P53 |
| Key login for all agents (OpenRouter) | P02 |
