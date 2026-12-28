# P15: more query languages, values of the wrong type, and repeated parameters

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). For authorised tests of targets in scope only. Everything new is off by default.

## Problem
`query_injection` proves LDAP, XPath, JSONPath, OData, Lucene and Cypher by which records come back; `nosql` proves MongoDB operators. Not tested: JMESPath,
Elasticsearch's own request language, DynamoDB (its conditions and PartiQL), Redis; a server that trusts the type of a JSON value; and a parameter sent twice that
two layers read differently.

## Build
1. **Languages.** Add JMESPath, Elasticsearch and DynamoDB/PartiQL as families of `query_injection_grammar.py`, judged by `query_injection`'s existing matrix, unchanged in its rules:
   true returns records the captured value does not, false returns none or fewer, repeated, and the swapped-quote control does not widen.
   Elasticsearch takes structured values as well as text: a JSON field that holds a string is replaced by the object that matches everything and by the same object
   that matches nothing, one level only. DynamoDB: the comparison forms of a condition given as a JSON value (`{"NE": ...}`-like shapes a
   scan filter takes) and PartiQL text.
2. **Redis.** Only through a line break in a value that reaches the protocol, and only with commands that answer and store nothing (`PING`, `ECHO` with a random
   word). Proof: the random word comes back where a twin without the line break returns the text unchanged. No `EVAL`, `CONFIG`, `SCRIPT`, no command that writes, lists keys
   or reads a key. If you find that this cannot be shown honestly in an answer over HTTP, leave it out and say so.
3. **Type confusion** (CWE-843 is about memory; use CWE-1287). One JSON field at a time, on reads and on the login form the run owns: a string as an array holding it, as
   an object, as `true`, as `0`; a number as a string. Never a password, token or identity field of an account the run does not own.
   Confirmed only when a **security-relevant result** follows: a record the captured request does not get and `authz.owners` or the ownership ledger gives to somebody else, or a check that
   refused the wrong value of the right type and accepts the odd type. A changed page, a 500 or a type error is a lead at most.
4. **Repeated parameter** (CWE-235). `a=1&a=2`, `a[]=`, `a=1,2`, the same name in query and body. First learn, with harmless values the page echoes or filters by, which one
   each layer takes. Confirmed only when one value is checked and another is used: the refused value alone is refused, and the pair gets what the refused value would have given.
   Which one wins is no finding; put it in the result's evidence so other checks can use it.

Switches, all false: `validators.query_injection.more_languages`, `validators.type_confusion.enabled`, `validators.repeated_parameters.enabled`.

## Proof
Every confirmation is sent again: both sides equally often in a secret random order (`random_order.follows`, READ_REPEATS a side on reads). A page that answers by chance or by turns must not
confirm; a test drives several hundred runs of such pages for each part, without waiting. `query_injection`'s own confirmations rest on two repeats today: move them, old families
included, to the same closing proof and keep every existing test meaning what it meant (raise a request bound where the closing repeats need it, say so in the handoff).

## Limits
GET and HEAD; a POST search only when the classifier calls it a read. Writes are not part of this batch. At most 24 requests an input before the closing repeats, 20 inputs a run,
one or two records asked for where the language allows a limit: never a query that returns a whole index or table.

## Look-alikes that stay unconfirmed (tests and clean twin)
A search that is meant to take operators; a fuzzy search that returns more for any odd text; a field that accepts an array by design (`status` one or many); an API that turns `"1"`
into `1`; a list that ignores an unknown filter and returns its first page (the usual false alarm: the false cell must tell); a page that joins repeated values with a comma; a gateway that refuses repeated
names; a value echoed with its line break; an answer that changes by chance.

## Tests
Fixtures on 127.0.0.1 with a small evaluator per language written for the test; no real database. Write in the handoff what of each language's syntax comes from public documentation and what from
memory. If a documentation page cannot be reached, say so and do not look for another way in. Off: the same requests as before, compared.
