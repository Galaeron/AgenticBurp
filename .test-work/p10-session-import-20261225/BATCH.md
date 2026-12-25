# P10: start a run from a recorded session

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). Importing sends nothing to any target.

## Problem
A run accepts recorded requests (`seed_exchanges`) and roles, but only as JSON written by hand, and `harness/burp_sitemap.py`
is not wired in. A person who has browsed the application once cannot hand that over.

## Build
1. **One importer**, `harness/session_import.py`, with one reader each: HAR 1.1/1.2 (browser developer tools, proxies), Postman
   collection v2.0/v2.1 with an optional environment file, and Burp's XML export through `burp_sitemap.py` (remove its
   EXPERIMENTAL marker). The format is recognised from the content, never from the file name. Each reader returns
   `HttpExchange` objects; the existing seed path takes them from there.
2. **A preview before anything is used.** The answer lists: requests taken, by route and method; requests left out, counted by reason
   (out of scope, static file, not http(s), unreadable, over a limit, duplicate); identities found; missing variables.
   No credential value appears in it, in a log or in an error: an identity is shown by the kind of its credential and a
   short one-way mark, so that two can be told apart.
3. **Identities.** Requests are grouped by the credentials they carry (cookies, Authorization, API-key headers). A change of a
   session cookie in the middle of a recording is one identity whose latest value counts, when the same login goes on; when it is not
   clear, they stay separate and the preview says so. The operator names them or drops them; nothing is guessed about
   who is privileged. Requests without credentials stay anonymous. Never relabel one identity's traffic as another's.
4. **Expired sessions are said, not used.** From the material alone: a cookie or JWT past its date. With active checks on
   and only when the operator asks: one request per identity to `transport.session_probe` (see `retest_session.py`; without
   a named page the answer is "not known"). An expired identity is dropped and named.
5. **Scope is the harness's own** (`scope_lock`), not the file's. What is outside is dropped and named by host. A file never adds to
   the scope list. Redirects and absolute links in the file change nothing.
6. **Where.** A command, `python -m harness.session_import FILE ... --target URL [--environment FILE] [--out FILE]`, one route
   for the page (upload, preview, then fill the New run form), and the New run form with a file field in "Resume and
   seeds". The Burp extension is not changed. The 200-capture limit of a run holds; when there are more, choose by route
   and method first so that the variety stays, and say what was left out.
7. **Postman.** Variables (`{{base_url}}`) from collection, folder and environment; an unresolved one leaves the request out and is
   named. Auth blocks: bearer, basic, apikey. Scripts in the collection are never run; say that they exist. A request without a
   saved answer becomes a capture without an answer; it must not be read as "answered nothing".

## Hostile files
A HAR is untrusted: at most 50 MB and 20,000 entries, bodies cut as elsewhere, no recursion on nesting, no entity expansion
(Burp XML), base64 and compressed bodies with a size limit, linear in the file's size. Header names and values go through the same rules as
a capture sent to `/analyze`; line breaks in one leave the request out. A page may hold HTML: show text as text.
A recording is client data: the uploaded file is not stored, and `DELETE /engagement/{host}/evidence` covers what was kept.
Prompts to a model that is not on this machine mask what they mask today; add the new credential places if any.

## Tests
- one recorded session as HAR, Postman and Burp XML gives the same routes, methods and identities as the captures of a live run;
- two users in one recording: two identities, and a cross-identity check on a fixture confirms with them; swapped or merged
  identities would fail the test;
- a run started from a HAR against a fixture reaches a page that only the recorded session shows;
- expired cookie, expired JWT, rotated session cookie, credentials for another host;
- every left-out reason; unresolved variables; scripts; a request without an answer;
- hostile files: deep nesting, one 50 MB string, 1,000,000 tiny entries, wrong types everywhere, a DTD, a zip bomb body, CR/LF in a header;
- no secret of the test files in the preview, the log, an error, or the page.
