# Handoff: listed login addresses, for the senders with a way of their own

Branch `claude/r8-listed-logins`, from `df942c8`, with `claude/r8-owner-followups` (`6cb8ccf`) merged in. An address in
`engagement_terms.password_accounts` belongs to `validators.password_checks`. The run's transport is unchanged; these hold it by address:

| Sender | Rule | Where |
|---|---|---|
| sqlmap | not started, "not tested" with the reason | `validators/sqlmap.py`, and `EngagementTerms.tool_denial` at every launch |
| ffuf | the listed directory is left out, the others are scanned | `api_surface_walk._ffuf_through_run`, `tool_denial` |
| unsafe agent's shell | any request to it is refused by the egress proxy, whatever the method or approval | `egress_proxy.policy_refusal` |
| unsafe agent's page tool in the shell | refused before a container starts | `unsafe_agent/shell.py` |
| harness's browser | a request that is no read is refused, and a read whose query names a listed account | `browser_driver_policy.evaluate_browser_request` |

- The one form of an address is `scope_lock.login_address` (`listed_accounts.address` is the same function). Path parameters are dropped
  from every segment. The proxy and the browser compare every path a server may read (`_target_paths`), and refuse one that is ambiguous
  while a login is listed. The proxy also judges a path in a rewrite header and the host in `Host`.
- `localhost`, `127.0.0.1` and `::1` are one host for a listed login, and http and https, each on its default port, one origin; other ports
  stay apart. Transport, browser, proxy, tools and the password check share this form. An account listed under two of these names is a
  configuration error.
- `password_tries` counts under the one form and adds what was counted under another spelling before, so no spelling starts a new count.
- `EngagementTerms.to_mapping` has `listed_logins`, the addresses alone, only when there are any. The operator's configuration does not
  take that key. The proxy judges them on the target's own origin, not the container's.
- The agent's bash command names no address, so its launch is not refused; the proxy judges each request.
- The declared login that `browser_storage.login_form` types is marked by its caller (`send_own(own_login=True)`). `listed_accounts.refusal`
  then decides: for a listed account it goes out only with the password its identity declares.
- `AGENT_POLICY` is 4: the egress proxy image has to be built again, an older one is refused.
- A listed login that cannot be read as an address (for example with a space in it) is now an error of the configuration.

## Checks
Linux, Python 3.14.6, each module in its own process, four at a time. Chromium 159 (revision 1243) instead of the revision the locked
Playwright asks for.
- `harness/test_listed_logins.py`: 13 tests; the proxy, the browser, ffuf and the run around sqlmap use real sockets. sqlmap and ffuf
  themselves are stand-ins.
- 29 conditions removed one at a time, all noticed (two of them only after a test was added).
- On `b899185` (only this file changed after it): 86 modules pass, among them sqlmap, ffuf, egress proxy, browser driver, unsafe agent,
  password checks, scope, tool runner, `test_proof_class_binding`, `test_guardrail_legs`, both function ratchets,
  `test_runtime_split_facade` and `test_orchestrator_precondition`. `python -m harness.suite smoke`: 302 tests OK.
- ruff, mypy, import rules, `api_contract --check`, `config_settings_gen --check`: clean.

## Not tested
A real container, real sqlmap and ffuf, Windows, a live target, the full suite.

## Changelog lines
- Addresses in `engagement_terms.password_accounts` are kept from sqlmap, ffuf, the unsafe agent's shell and writes of the harness's
  browser, and from its reads that name a listed account; the login a check types with an identity's own declared password still goes out.
- The egress proxy image must be rebuilt (agent policy 4).
