# Batch: SAML signature acceptance with a session oracle (2026-11-29)

## Problem
No check covers SAML (CWE-347: improper verification of a cryptographic signature). CURRENT_STATE
open work lists "ATHN-04 has no bypass leg". deep-eye judges an unsigned-assertion bypass by a
200/302 status, which a login page or error redirect also gives.

## Requirements
1. Discovery: recognise SAML SP endpoints from captures and the crawl (AssertionConsumerService
   posts with `SAMLResponse`, metadata documents, SSO redirects with `SAMLRequest`). No wordlist
   guessing beyond what discovery already does.
2. A validator registered like the others (ATHN-04 coverage row where the catalog rules allow;
   say which), behind `validators.active_enabled`, through the run's transport; passive-only
   forces it off.
3. Inputs: a captured, valid `SAMLResponse` for a test identity the operator owns (from a capture
   of a real login), or the leg is unavailable (a readiness reason, never a negative). It never
   forges an identity other than the captured one's own account, so it proves the SP accepts an
   altered assertion without impersonating anyone else.
4. Oracle: the session the SP issues after posting the altered assertion can read a page only an
   authenticated user can read (reuse the harness's existing authenticated-read checks), compared
   with two held controls: the original signed assertion (positive control: must log in) and a
   clearly broken one (must not). Variants are detection-level only: signature removed, and
   signature present but the signed content altered. Each variant is reported separately.
5. A status code alone never confirms. CWE-347 recorded.

## Tests (a minimal SP and IdP fixture on 127.0.0.1, written for the test)
- A vulnerable SP that skips signature verification: the unsigned variant confirms with the
  session oracle; the broken control is refused; the original logs in.
- A correct SP: no variant confirms.
- No captured assertion, or `active_enabled` off: nothing sent, reason recorded.
