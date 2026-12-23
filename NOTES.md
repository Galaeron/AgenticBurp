# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-23: wider detection, from the code of OpenHack, ARTEX, Strix and RedAmon
Branch `claude/wonderful-gauss-a591kn` on `c1d0db3`. No PR opened (the owner has not asked for one).

Done (CHANGELOG, "Detection coverage"):
- Discovery: `js_call_parser.py` (method, query and body names from client calls), `source_maps.py`.
- Legs: `inband_injection` (SQL, LDAP, XPath), `access_bypass`, `graphql`; `jwt_forge` recovers guessable
  HMAC secrets. Each is reached three ways: `/analyze` registry, engagement `_confirm` + shape legs, and
  the coverage drive (`harness/test_new_injection_legs_caller.py` covers all three with safe twins).
- `Check.needs_denied_identity`: the coverage drive skipped denied identities, which made a check of a
  refusal impossible to run.
- OpenHack and ARTEX are AGPL-3.0: ideas only, nothing copied.

Next:
1. Owner/live: aim the new legs at an owned target. Everything so far is loopback fixtures; the XPath
   evidence pair uses an emulated engine (the lxml test skips where lxml is missing).
2. After a live trial, consider promoting the new class markers from provisional to live
   (`confirmation_gate.PROVISIONAL_MARKERS` / the live set).
3. Left out on purpose: prototype pollution (SKL-3: state persists in the target process, needs an owner
   opt-in), parameter pollution (SKL-4), Host-based reset poisoning (needs a mail sink), CSTI, postMessage.
4. `WSTG-INJT-03` (verb tampering) still never runs as a denied identity in the coverage drive. Left as is:
   that leg only records observations and its override probes send POSTs.

Not verified: any live target or model run; the Java side (no Java change; Gradle not run).

Edit the backlog through `docs/IMPROVEMENT_BACKLOG_ARCHIVE.md`, then `python tools/backlog_index.py --write`.
