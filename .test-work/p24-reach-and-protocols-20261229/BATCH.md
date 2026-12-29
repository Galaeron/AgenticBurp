# P24 and P25: how far a server can be sent, and other message protocols

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). For authorised tests of targets in scope only. Everything new is off by default. Round 8, one session: P24 first, then P25.

## P24: what a confirmed SSRF reaches (CWE-918)
Runs only on a parameter for which `ssrf` has confirmed or seen a fetch of our listener in this run. Below `validators.ssrf`, a switch for each part:
1. **Cloud metadata**. The known fixed addresses (AWS with and without the token step, Google, Azure, DigitalOcean, Alibaba, Oracle), with the headers they ask for only where the flaw lets us send them. Read is **one named, harmless field** each (region, zone, instance type). **Never** an address of credentials, tokens, user data, keys or certificates: a fixed list of allowed paths in the code, everything else refused by the sender. An index page that names such paths is not followed.
2. **Internal services**. Only addresses the terms list (`engagement_terms.internal_addresses`, empty) and the target's own loopback; ports from a short fixed list. Proven by a banner or page the service is known by; nothing is changed in it, no command, no login, no key read.
3. **Other protocols**: `file:` (one harmless file with a known shape: `/etc/hostname`, `win.ini`), `dict:`, `gopher:` (a greeting only, nothing that a service would run), `ftp:`. `file:` of anything else is refused by the sender.
4. **Ways round a filter**: other spellings of the same address, a redirect from our listener, a name that resolves to loopback. Only names and listeners of the run; no public rebinding service.

Proof: the named field or banner comes back, `READ_REPEATS` a side in a random order; control: the same request to an address where nothing answers, and to one of ours that answers with other text. A difference in time or status alone is a lead ("the port seems open"). What comes back is kept as kind, length and the one named field; the rest is not stored.

## P25: messages that are not plain requests
Each protocol gets an adapter that puts a value into a message and reads the answer; the **existing** proofs run over it (reflection, SQL and NoSQL, template, path, access between accounts). No new proof where one exists.
1. **WebSocket messages**: a captured conversation is repeated on a connection of our own (scope, policy, gate and budget per message, a write counts as one); a field of a message is the input. Also: the same message as another account, and after the logout.
2. **Server-sent events**: does another account's stream open with our session; injected line breaks that make an event of their own.
3. **gRPC and gRPC-web**: fields read from captures, or from server reflection if it is open (an observation). Messages are changed field by field without a schema only where the wire type is certain.
4. **SOAP**: operations and fields from a captured message or a WSDL in scope; action and body that disagree (CWE-436), XML injection into a value of our own account.
Captures: what the import and the Burp extension deliver today; what a protocol lacks there is named in the handoff, not built in Java without asking.

## Limits
`active_enabled`; writes `allow_mutating_replay` and own entries in `mutating_ceiling_by_check`; forced off by passive-only; `max_requests` and `max_messages` a run; a connection stays open at most `connection_seconds`. Each number in config.yaml. Turns and chance: no more than 1 in 1,000 over several hundred seeds.

## Look-alikes that stay unconfirmed (tests and clean twin)
A page that quotes the address; a proxy that answers every address alike; an error page that names the port; a metadata look-alike without the field's form; a link preview that fetches from another machine; an echo server; a stream that everybody may read; a WebSocket that repeats what it gets; a WSDL without a working operation.

## Tests
Metadata and internal services are servers written for the test on 127.0.0.1, reached by an address map of the test and not by the real addresses; a test shows that a credential address is never asked for, also after a redirect. New rows or classes, golden fixtures (additions only). Off: the same requests as before, compared.

If a safety system stops you, stop, push what is finished, and report it. Do not rephrase and do not try another way.
