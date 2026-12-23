# HANDOFF: anon-cookies-20261130 (the anonymous principal kept cookies)

Branch `fu-anon-cookies` (worktree `.claude/worktrees/fu-anon-cookies`), base `2d94180`.
One feature commit, then this HANDOFF and BATCH.md. Not pushed.

## Root cause (two paths, both in the run transport)
1. `TargetTransport._execute` sends every hop with no session, and every session hop off
   its own origin, on `RunContext.default_client()`. That client is built once per run by
   `_target_client(..., cookies=httpx.Cookies())`, and httpx stores every Set-Cookie in the
   client's jar and sends it on later requests. A cookie a response set to ANY anonymous
   send therefore rode every later anonymous send of the run, across legs.
2. The run's explicit "anonymous" session (`engagement_builder.register_role_sessions` for
   a role with no headers, `orchestrator_detect_steps` for cross_identity) is a
   `ManagedSession` with no credential. `ManagedSession.client()` gives it its own
   persistent jar, so cookies that answers to the anonymous principal set stayed there
   too. Its users: cross_identity's anonymous baseline and the anonymous role's crawl.

Typical sources of such a cookie: a cookie-based login sent anonymously (session refresh
`session_freshness.login_refresher`; owned_login logins in rate_limit `_send_login` and
password_change `_login`; a SAML ACS post), and an identity's redirect to another origin
(an IdP on another port), which went out on the default client.

Reproduced first: `harness/test_anonymous_cookie_isolation.py` against the code at
`2d94180` fails 9 of 17 (the reproduction, the registered "anonymous" session, the
default jar, the redirect-chain scope, the flow controls, login_refresher, missing-auth
and form-baseline controls). With the fix, all 17 pass.
The SAML leg's tests without its workaround against the old transport fail 4 of 14.
With the fix they pass 14 of 14.

## Fix (granularity: one send)
- New sibling `harness/run_context_cookies.py` (ARC-9; run_context.py stays at 1200):
  - `no_store(client)`: the default client's jar is a `CookieJar` that stores nothing;
  - `keeps_cookies(session)`: a session keeps its own jar only if it carries an identity
    credential header, or it is `ephemeral`. An ephemeral session is a check's own
    private jar (nosql's pre-auth login, write_integrity's login). Any other
    credential-less session is the anonymous principal;
  - `send_cookies(session)`: one jar per `execute()` call. A redirect chain inside one
    send carries the cookies its own hops set, as a browser following it would, and
    nothing survives the call;
  - the explicit, named opt-in `anonymous_cookie_flow(name)`: a contextvar block in
    which anonymous sends share one jar. The jar is dropped when the block ends. It
    never receives an identity's cookies (`with_jar_cookies` / `keep_cookies`).
- `run_context.py`: uses the above in `_execute` and `default_client`. Comments were
  compressed to stay at 1200 lines.
- Why per send, not per leg run: the SAML case is inside ONE leg. Its anonymous control
  rode the session the same leg's earlier ACS post was issued. A per-leg jar would keep
  that bug. Steps that really need a shared jar say so by name.
- Opt-ins added:
  - `form_capture.submit_baselines`, one flow per form: read, submit and re-read. An
    anonymous page's CSRF token is bound to the cookie that page sets.
  - `engagement_builder.feature_crawl_captures`, one flow per role walk: one visitor's
    walk through forms.
  - nosql and write_integrity already use their own ephemeral sessions, so they keep
    working unchanged.
- SAML leg: the `agb_isolated` probe cookie (`_isolated()`) is removed. Posts and the
  anonymous read now carry no cookie.

## Legs that send anonymously (affected = rode cookies before this fix)
| Leg / path | How it sends anonymously | Affected |
|---|---|---|
| cross_identity (BOLA/BFLA anonymous baseline) | the "anonymous" session, or no session | yes (both paths) |
| missing_auth_probe anonymous replay | no session | yes; a ridden session made a protected route look open (false-positive candidate, shown in a test) |
| write_integrity unauthorized_update anonymous writer | no session | yes |
| role_crawl / feature crawl as the anonymous role | the "anonymous" session / no session | yes (feature crawl now runs in a per-walk flow) |
| form_capture baseline of an anonymous page | no session | yes; it relied on the leak for CSRF and now uses a flow |
| saml_signature posts and anonymous read | no session | yes (it had a workaround, now removed) |
| session refresh, owned_login (rate_limit, password_change) logins | no session | cookie sources, and their own later anonymous sends rode them |
| idor_read anonymous read | its own `GatedAsyncClient` per send | no |
| auth_sequence anonymous controls | a fresh `GatedAsyncClient` per control | no |
| nosql pre-auth login, write_integrity login | an ephemeral session per attempt | no (own jar kept by design) |
| browser identity router | its own client, clears the jar per request | no |

## Tests changed (no assertion weakened)
- `test_saml_signature_leg`: "4 distinct probe cookies" became "no post carries any
  cookie". Added: the anonymous control read carries no cookie, and every other read
  carries only its own `sp_session`.
- `test_run_context.test_cookies_do_not_cross_sessions`: s1/s2 now carry a bearer
  credential. A credential-less session is the anonymous principal now, by design.
  Same assertions.

## Verification (venv Python 3.13, `PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`, worktree root)
- `python -m unittest harness.test_anonymous_cookie_isolation`: 17 OK.
- `python -m harness.suite smoke`: exit 0, 241 tests.
- `python -m unittest harness.test_orchestrator_precondition`: 74 OK.
- Sweep: 384 harness modules mentioning run_context, sessions, cookies, cross_identity,
  missing_auth, idor, owned_login, saml, form_capture, feature_workflow, engagement_builder,
  session_freshness or orchestrator, one `python -m unittest` process each (6 in parallel),
  6,452 tests, 6 skipped.
  - 382 modules exit 0.
  - `test_execution_protocol` has no unittest tests; it is pytest-native:
    `python -m pytest harness/test_execution_protocol.py harness/test_hardening.py`
    gives 12 passed.
  - `test_coverage_drive_pool` failed once in the second sweep:
    `test_control_a_budget_that_counts_late_overspends_only_under_the_pool`, which is a
    10 ms/20 ms timing defect-injection control, under 6-way load. It passed in the first
    sweep and in 4 runs alone (32 OK).
  - The first sweep also found `test_remediation_tls` erroring: `keep_cookies` read
    `response.request` on a synthetic response built without one, which httpx refuses
    with RuntimeError. Fixed before the second sweep; 12 OK.
  - Notable modules: run_context 24, saml_signature_leg 14, cross_identity_validator 25,
    missing_auth_probe 25, idor_read_validator 9, r11_8b_session_legs 22,
    form_templates 7, feature_workflow 18, nosql_json_write_leg 16, write_integrity 32,
    orchestrator_split_guard 16, runtime_split_facade 34, transport_inventory 25.
- Not run: `harness.suite full` (as instructed), testing/ and evaluation_integrity/
  modules, Java, any live target.

## Open / not verified
- No live run. Expect more anonymous denials than before on cookie-session targets
  (Juice Shop uses a bearer token, so it is likely unaffected). Earlier cross_identity /
  missing-auth results on cookie-session targets may have been contaminated; this was
  not re-measured.
- Owner question: an anonymous send still keeps cookies across ITS OWN redirect hops
  (browser-like). The alternative is "never, even within a chain"; I kept the hop
  behaviour because a login wall's 302 often sets a cookie the next hop needs.
- Owner question: a credential-less non-ephemeral session is now always anonymous
  (no persistent jar). A role configured with no headers that relied on cookies its
  own pages set has to be configured with its Cookie, or log in through `role.login`.
- `harness_state.db-shm/-wal` files appeared in the worktree's harness/ during the sweep.
  They are not committed.
