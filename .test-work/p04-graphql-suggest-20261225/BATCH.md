# P04: GraphQL field names from suggestions

Base: `claude/p01-clean-twin`. Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md).

## Problem
`validators/graphql_validator.py` asks for the schema. When introspection is refused it stops at
`not_confirmed`. Many servers still answer an unknown field with a suggestion that names a real one
("Did you mean ..."), so the credential-field check could go on with the names recovered that way.

## Requirements
1. **When.** Only after introspection was refused by an endpoint that does answer as GraphQL. Setting
   `validators.graphql.suggestions: false` (off as shipped). Off: the requests sent are the same as before.
2. **Asking.** Read-only queries with deliberately misspelt names from a short fixed word list, for the root
   query fields first and then for the fields of an object a recovered root field returns. GET first; POST
   only where the existing leg may already POST. Never a mutation. A send limit of its own
   (`max_suggestion_sends`, default 30, hard cap 60), counted by the run like every other send.
3. **Reading.** Parse suggestions from the `errors[].message` texts of a GraphQL error answer only, in the
   wordings of the common server libraries (name each library and version whose wording you used, and the
   source file it came from). A name counts only when it is a valid GraphQL name that the query did not send.
4. **Control.** A made-up name that resembles nothing must draw no suggestion. If it does, or if a suggested
   name repeats the text that was sent, the page echoes: nothing is recovered, and the result says so.
5. **Checking a name.** A recovered name is used only once a valid query with it is accepted.
6. **Proof.** Unchanged: only a read-only query that needs no argument and returns a filled credential field
   confirms, with the existing rule and severity. Values are never quoted. Recovered names alone are an
   observation with the names listed (at most 20), never a confirmed finding. Do not raise "introspection is
   enabled" in this case.
7. **Handing on.** The names are kept where the run keeps what it knows about an endpoint, if such a place
   exists. If it does not, leave them in the evidence and say so; do not build a new store.
8. The code goes in its own module. The settings stub, the setting's comment and USER_MANUAL are updated.

## Tests
- positive: suggestions on, introspection off, a credential field readable: confirmed;
- the same server with that field empty or masked: not confirmed, names observed;
- suggestions off; a page that echoes the query; an ordinary JSON API with a "did you mean" text; a server
  that suggests names the caller may not read: none confirmed;
- refused, throttled and expired-login answers end as not tested, never as clean;
- the send limit holds, and no mutation is ever sent;
- a safe and a vulnerable form of this page in the clean-twin app, stable in five runs, three at a time.

If the leg is already near a limit on size or requests, stop and report instead of raising the limit.
