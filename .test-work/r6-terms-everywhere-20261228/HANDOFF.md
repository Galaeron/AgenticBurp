# R6 handoff: the rules of engagement hold for every sender

Branch `claude/r6-terms-everywhere`, base `b816e82`. No switch is new and no default changed.
All tests run on 127.0.0.1; no container and no target was used.

## What holds now
| Sender | Where it is checked |
|---|---|
| Unsafe agent, start and resume | `precondition.start_refusal` (captured-only, passive-only, excluded host, `recon`), `admit` (window, daily hours) |
| Its shell and browser | before a command: `AgentShell._limit`; each request: `egress_proxy.AgentPolicy.policy_refusal`, again after the pacing wait |
| Tools the agent starts | the run binds its own terms (`run_unsafe_agent`) |
| Burp test plans | `plane_limits.py` at dispatch (409 `target_policy`); `engagement_limits` in the answer, checked in `ValidationExecutor.send` |
| mitmproxy addon | `SafetyProxyAddon._limit`, `http_connect`; `rawtcp` off while a limit is set |
| Rewrite headers (`request_meaning.REWRITE_HEADERS`) | `denial_reason(url, headers)`: transport, wire sends, browser router, both proxies, extension |
| sqlmap, ffuf without a run | `target_request_policy.unjudged_tool_denial`; a tool's time limit ends with the window (`run_process`) |

Path parameters are read two ways, kept and dropped; an exclusion holds for either.

One meaning: the proxy image now holds `target_request_policy.py`, `engagement_terms.py` and `scope_lock.py`, so the
proxies run the transport's own code. `TargetRequestPolicy.wire_denial` turns a raw request target into the URL that
`denial_reason` judges. Java has its own reader (`EngagementLimits`); both sides are tested on
`burp-extension/src/test/resources/excluded_path_cases.txt`.

## For the operator
Rebuild and prove the egress proxy image (`python tools/egress_proxy_live_proof.py --build`), rebuild and load the jar.

## Not tested
The rebuilt image in Docker and the live proof; the jar in Burp; the Java build on JDK 17 (it ran on 21).
