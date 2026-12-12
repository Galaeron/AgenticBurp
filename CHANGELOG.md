# Changelog

All notable changes are recorded here, newest first, in the
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) layout. The project follows
[Semantic Versioning](https://semver.org/) once it cuts releases; both the Python package
(`pyproject.toml`) and the Burp extension jar (`burp-extension/build.gradle`) are at 0.1.0, and
no release tag exists yet. How a release is meant to be cut: [docs/RELEASING.md](docs/RELEASING.md).

## [Unreleased]

The principal audit of 2026-11-19 (`reviews/2026-11-19-principal-audit/`) and its remediation
batches. The IDs are the audit's; each line names the behaviour that changed.

### Upgrade notes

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

- VG-3: `test_leg_cross_negatives` runs every live leg against every other leg's
  self-test fixture; a leg that confirms on another class's fixture fails the test.
- OPS-1: a blocking `pip-audit` job runs on pushes to `main` and `v*` tags, with a reviewed allowlist.
- OPS-1 follow-up: `harness/requirements.lock` moves past the known vulnerabilities in cryptography
  (50.0.2, with pyOpenSSL 26.4.0), h2, msgpack, pyasn1, tornado (6.5.10), urllib3, urwid (4.0.13) and
  Werkzeug. Four tornado advisories fixed only in 6.6+ are allowlisted until 2027-01-31: mitmproxy
  12.3.1 caps tornado at 6.5.10, and the harness runs no tornado server.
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
