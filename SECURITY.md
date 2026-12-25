# Security policy

AgenticVibe is a research prototype (version 0.1.0, see [CHANGELOG.md](CHANGELOG.md)) that
sends HTTP traffic to targets you authorize and prompts to a model you configure.
[docs/LIMITATIONS.md](docs/LIMITATIONS.md) lists what it does not yet do safely, and
[Residual risks](#residual-risks) below lists what it does not protect against.

## Reporting a vulnerability

Please report a vulnerability **privately**, through GitHub private vulnerability reporting:
open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a
public issue, pull request or discussion for it, and do not post exploit details publicly
until a fix is available.

A useful report has:

- the version or commit you tested (`GET /run-provenance` with the pairing token, or `git rev-parse HEAD`);
- the configuration that matters (`validators.active_enabled`, `server.allowed_hosts`,
  `ollama.allow_cloud_models`, any cloud routing);
- the steps to reproduce, against a target you own. Do not send live traffic to a system you
  are not authorized to test.

There is no bug bounty. Response and fix times are not promised; this is a one-maintainer
research project.

## What is in scope

- A request sent to a host outside `server.allowed_hosts`, or active traffic sent while
  `validators.active_enabled` is off (the scope, safety-gate and admission paths).
- A bypass of the pairing token (`/pairing/check`, the authenticated and state-changing routes)
  or of the loopback, Host and CSRF checks on the local server.
- A secret that the redaction should withhold (see
  [docs/USER_MANUAL.md](docs/USER_MANUAL.md) section 5 for exactly what is and is not redacted)
  reaching a model prompt, a log or an export.
- A model response that can make the harness exceed what its gates allow (prompt injection that
  changes scope, identity, headers or request rate).
- A vulnerable pinned dependency (`harness/requirements.lock`) that a release should not ship.

## What is out of scope

- The deliberately vulnerable targets under `testing/` (`test-target` (PixelMart), `blind-target-2`
  and the `blind-test-kit` target): their flaws are the point.
- Findings the tool reports about someone else's application; report those to that application's owner.
- Personal data in captured traffic that is sent to the model you configured: the docs say it is
  not redacted. Choose a local model, or confirm the egress policy, first.

## Residual risks

What the harness does not protect against today, each with its mitigation or the owner's
decision. Decision records are in [docs/adr/](docs/adr/README.md).

- **Carrier-grade NAT targets are refused.** Every target connect refuses 100.64.0.0/10
  (`harness/address_ranges.py`), because a cloud metadata address sits in it; a lab reached
  over Tailscale or another CGNAT overlay cannot be tested. Mitigation: expose the lab on a
  loopback or private (RFC 1918) address.
- **Run start resolves the model hosts.** Before any model call, `model_egress.refuse_cloud_models`
  looks up every model `base_url` host in DNS to refuse a link-local or metadata address. The
  lookup tells your resolver which model hosts you use; a name that does not resolve is not
  refused there (its model call fails on its own); and the check cannot stop a later answer
  for the same name from changing. Mitigation: give model endpoints as loopback, LAN or IP
  literal addresses.
- **Captured traffic reaches the model you configure.** Personal data in requests and
  responses is not redacted from prompts. A prompt that leaves this machine (to an allowed
  model server elsewhere, a relay marked `ollama.forwards_remote`, a `-cloud` Ollama model or a
  remote provider, in safe or unsafe mode) has its cookies, credential
  headers, bearer tokens, JWTs, API-key-shaped strings and the run's session and identity
  secrets replaced on the send path (`harness/cloud_redaction.py`), and with
  `ollama.mask_unlabelled_secrets` (on by default) also private keys and random-looking strings
  of 20 or more characters. A shorter secret, one made of words and one in the form of a UUID
  still leave the host, and so does all personal data. Mitigation: a
  local model, or an egress policy you have confirmed (`ollama.allow_cloud_models` is off
  by default).
- **A server you list as your own gets unmasked prompts.** `ollama.own_hosts` names model
  servers on your network that are used without `ollama.allow_cloud_models` and without that
  masking, over plain http if the address says so. The harness cannot see whether such a server,
  or one on this machine, passes prompts on. Mitigation: list only servers you run, and set
  `ollama.forwards_remote: true` for a relay.
- **A hosted service holds your key and your prompts.** The key (`ollama.api_key_env`) is sent
  only to the origin of `ollama.base_url`, over https; it stays in this process's environment,
  which other programs of the same user can read. `ollama.private_routing` asks OpenRouter for
  providers that neither train on prompts nor keep them; whether they comply is not something the
  harness can check. Mitigation: a key with its own spending limit, revoked after the engagement.
- **Tools on the host are not network-confined.** Docker's egress policy confines a tool only
  when it runs in its container. Inside a run, sqlmap is pointed at the run's loopback proxy,
  so its requests pass scope, budget and the gate; a tool run on the host outside a run has
  no such bound. Mitigation: configure the container images and run tools inside runs.
- **Wire-level sends open their own sockets.** The byte-exact HTTP/1.1 send and the HTTP/2
  single-packet send (`harness/wire_raw.py`) pass the same checks as other target sends, but
  not through httpx, so anything that intercepts only httpx misses them. A request-smuggling
  probe against a real CL.TE front end can desynchronise its back-end connection once, so
  another client of a shared lab front end may receive one wrong response.
- **The traffic marker does not reach inside an HTTPS tunnel.** Every request the harness
  sends to a target carries a marker header (`traffic_marker.header`, default `X-Harness-Run`,
  value the run id; on by default, `harness/traffic_marker.py`), so target logs can separate
  harness traffic by run. The run's transport, the raw/HTTP-2 sends, the Burp plane and each
  sandboxed tool's own argv (ffuf and sqlmap `-H`) add it, and a run refuses to start when it
  is on but unusable or a send path drops it. A request made without a run (a
  `GatedAsyncClient` with no run, ffuf or sqlmap launched for no run) carries it too, with run
  id `harness-<pid>` (the harness process's run tag, or the tag a job binds); an unusable
  marker blocks such a send. The egress proxy adds it only to plaintext
  requests that lack it: it cannot read a tool's HTTPS tunnel, where the argv rule is the
  only cover. The Playwright browser legs do not send it (a custom header changes their CORS
  behaviour; `traffic_marker.EXCEPTIONS`). Turning it off (`traffic_marker.enabled: false`)
  is allowed and logged; the run manifest and the report record the marker in use.
- **Write checks change target data when enabled.** Mutating replays and cross-identity writes
  stay off until `validators.allow_mutating_replay` and the write checks are enabled; then they
  create, change or delete objects on the target. Mitigation: enable them only on a target
  you can reset.
- **Unsafe mode's intended reach.** Unsafe mode is off by default, can be enabled only in
  `harness/config.local.yaml` with an acknowledgement (target, dates, operator) and is checked
  at each run start ([0001](docs/adr/0001-unsafe-mode-naming-and-gating.md),
  [0002](docs/adr/0002-unsafe-mode-acknowledgement-in-config-local.md)). Today it only marks a
  run. When its behaviour lands it is meant to let the model choose requests beyond the
  bounded legs, inside the run's scope, terms, budget and a sandbox with an egress proxy; its
  output stays a lead until a harness proof reproduces it (`unsafe-reproduced`,
  [0004](docs/adr/0004-tier-name-unsafe-reproduced.md)). It never adds stealth or detection
  evasion, post-exploitation, default brute force, automatic scope widening or a docker.sock
  mount. While the switch is on, every tool runs in its container behind the egress proxy,
  whatever `security.tool_egress_proxy` says; a tool that cannot be run that way is refused
  ([docs/TOOL_SANDBOX.md](docs/TOOL_SANDBOX.md)).
- **The unsafe agent's bash and browser tools (off by default).** `unsafe_agent.shell_tools: true`
  gives the agent a shell (curl) and a headless browser. They run only after a passing live
  egress proof recorded on this machine for the installed proxy image
  (`python tools/egress_proxy_live_proof.py --build`), only against a plain http target, and
  each command only in a fresh hardened container (read-only root, non-root, no host mounts, no
  docker socket) whose one way out is the egress proxy pinned to the target's host and port. That
  proxy refuses tunnels, adds the run's marker, caps the command at the run's remaining sends and
  refuses writes unless the operator approved them for that command. Every command goes to the
  audit log. Residual risk: what the command does inside its container (CPU, memory, its own
  output) is bounded only by the container's caps and a 60 s timeout, and the proof is a point in
  time: re-run it after Docker or network changes.
- **No target-class floor.** Nothing refuses government, military or intergovernmental targets
  as a class; authorization and the configured scope decide
  ([0006](docs/adr/0006-no-government-military-floor.md)).

## Supported versions

Only the latest release (once one exists) and the tip of `main` receive fixes. How a release is
meant to be cut is in [docs/RELEASING.md](docs/RELEASING.md).
