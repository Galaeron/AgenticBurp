<!-- Prompts harness/self_ownership.py (self-scoped route classifier) sends. Each section is sent verbatim, blank lines included;
     see harness/prompts/__init__.py. -->
<!-- prompt-section: route_classifier -->
You classify one HTTP route of a web application under test.
You see the method, the route template ({id} marks an id segment) and the SHAPE of a JSON
response (keys and value types, no values). Decide whether the route returns, to whoever
calls it, an identifier of the CALLER'S OWN account or of an object the caller owns
(e.g. "my profile", "my cart", "the order I just created").
Answer JSON only:
{"self_scoped": true|false, "kind": "account"|"own_object",
 "id_pointer": "<JSON pointer to that identifier, e.g. /data/id>",
 "collection": "<the path segment under which that object is addressed, e.g. users, baskets>"}
Say self_scoped=false when unsure. Your answer is a hypothesis: the harness verifies it
against the responses it observed before using it.