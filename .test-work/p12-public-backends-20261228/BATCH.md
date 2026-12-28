# P12: databases and file stores the browser talks to directly

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). Everything new is off by default. Read-only: this batch never writes.

## Problem
Many applications let the page speak to a hosted database or file store itself (Supabase, Firebase, storage buckets). The page carries
a public key; what protects the data is a rule on the server. If the rule is missing, anyone reads everybody's rows. The harness knows
these addresses only as "another host" and tests none of them.

## Build
One check, `validators/public_backend_validator.py` (split it when it nears the size limits), and one small pure reader that finds the
settings. Switch: `validators.public_backends.enabled`, false.

1. **Find.** From traffic and scripts the run already holds, never by guessing names: Supabase project address and public key; Firebase
   settings (`databaseURL`, `projectId`, `apiKey`, `storageBucket`); addresses of S3, Google and Azure storage. The tables, collections, paths and
   objects asked for are those that captured requests or scripts name. No word list, no made-up project or bucket name.
2. **Scope.** These are hosts of another company. Nothing is sent unless the host itself is in `server.allowed_hosts`; the project's own
   subdomain, never a wildcard for the provider. Out of scope: one observation that names the host and says what the owner must add.
   Path-style addresses (one host, many customers): the first path part must be the bucket or project found, checked on every send.
3. **Ask, as nobody.** With only what every visitor gets (the public key), and with no session cookie or token: a table with a limit of
   one or two rows; Realtime Database with `shallow=true` first; Firestore one document page of one or two; a bucket its listing with the smallest
   page the service allows, and the headers only (HEAD) of an object the run already knows.
   A key that is not public (Supabase `service_role`, read from the token's own claims; a private key file) is **never used**: report where it was
   seen, as the existing secret checks do, with the value masked.
4. **Tell public by design from exposed.** This is the heart of the batch.

## Proof
Confirmed only when all hold in one case:
- the answer to nobody contains a row or object that the run knows belongs to one of its own test identities: the same id **and** at least one
  private value from that identity's own captured, logged-in answer, or an owner the operator declared (`authz.owners`, the ownership ledger);
- the same request for a made-up table, path or object name fails, so the service does not answer everything alike;
- it holds again on a repeat.
Everything else that nobody can read is an **observation**: "readable without a login: table X, fields a, b, c". It says that nobody could decide
whether that is intended. A bucket that lists its objects is an observation too, unless one of them is a known private object.
Two test identities: also ask as identity B for A's row (same rules as `cross_identity`; reuse it, do not copy it).

## Never
Write, change or delete, also not to "test the rule"; sign up a user at the provider; follow a listing to further pages; download an object's
content; read more than two rows a table. A value from another person's row is not stored, logged, put in a prompt or shown: keep field names, the
count, and a keyed hash of the identity's own matching value. Rows of others that come back by chance are dropped at once.

## Look-alikes that stay unconfirmed (tests and clean twin)
A public catalogue table; a table with a rule (an empty list, 200); one that shows only the public columns of a user; a public bucket for images; a
listing that is refused while the known object is public; a service that answers 200 with an error text; an identity's own row
that holds only values anybody can see (a display name on a public page); a page that names another customer's project.

## Limits
At most 12 tables, collections or paths a project, 3 projects and 60 requests in a run, at the run's pace. A 429 or a quota answer ends the project as "not tested".

## Tests
Made-up servers on 127.0.0.1 for each service's answer form, refusals included. Write in the handoff from which public documentation each form
was taken and what you know from memory only; if a documentation page cannot be reached, say so and do not look for another way in.
Also: off means the same requests as before; a host outside the scope gets nothing, not even a name lookup; the masked key and rows of others are
in no log, evidence, export or prompt.
