# P16: a template or a serialized object that runs code, proven by one call to our listener

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). For authorised tests of targets in scope only. Everything new is off by default.
The owner approved decision D2 with one condition: **the payload contacts our own listener and does nothing else.**

## Problem
`ssti` proves that a template computes, not that it reaches the language behind it. `deserialization` recognises Java, PHP and .NET objects and stops there; only
Python's pickle is proven, by one fetch (`deserialization_oob_validator.py`). So the report cannot tell a harmless template or a refused object from one an
attacker can use.

## What a payload may do (the condition, as code)
One table holds every payload, one entry per engine or format: where its form is documented, its single effect (`fetches` or `resolves`), and the inert twin. Only this table can
produce a payload, and a test walks through all of it:
- the only address in it is the listener's, new and random for each request, with nothing about the target in it (no name, value, variable or file content);
- no command, process, file, environment or reflection beyond what the one call needs; no write, no wait, no second stage, nothing left behind;
- no escape from an engine's sandbox and no foreign gadget chain. No tool that builds chains is downloaded, called or copied.
An engine or format for which such a payload does not exist is **left out** and named in the handoff. Few entries that keep the rule are the goal, not many.

## Build
1. **Templates** (`validators.ssti.execution_proof`): only after `ssti` confirmed that this input computes in this run. The forms that compute already narrow the engine down; only
   entries for engines still possible are sent. Uses functions the engine itself offers for loading an address. An engine that offers none stays at `ssti`'s own result.
2. **Serialized objects** (`validators.deserialization.execution_proof`): only for a value the passive check recognised by its bytes. Java: the documented lookup-only object made
   of the standard library's own classes, built by a small writer of ours. PHP and .NET: only if the language's own classes give a single lookup or fetch; expected: none, so
   say that and keep the passive result. Pickle stays where it is; use its beacon, do not make a second.

## Proof
- Confirmed when the listener saw the random address of this request, **and** the inert twin (same shape and length, its own random address present as plain data) was not
  called, **and** both hold again: 3 a side in secret random order (`random_order.follows`), each request with an address of its own.
- A lookup proves that the object was read by the language's own reader, not that commands run. The result says exactly that ("the server builds objects from the user's bytes"), and the
  severity follows from what was shown. The words "code execution" appear only where the called function shows it.
- A call that comes from a scanner, a mail or chat preview or a proxy that opens any address it sees: the plain twin's address is called too, so no confirmation.
- No listener reachable from the target: "not tested", with what to configure. Never a silent "not vulnerable".

## Limits
Needs `active_enabled` and, whatever the method, `allow_mutating_replay`, like the pickle check. An own entry in `mutating_ceiling_by_check`. At most 4 payloads an input, 6 inputs a run, one
request at a time, no resend after a lost answer. Forced off by passive-only. Each number is written in config.yaml.

## Look-alikes that stay unconfirmed (tests and clean twin)
A page that prints the text; a calculator field; a template engine that computes and offers no loading; a link preview; a server that checks a signature before it reads the
object; one that reads the header of the object and refuses its class; a page that answers 500 to any changed cookie; a listener that is called by somebody else during the case.

## Tests
Fixtures on 127.0.0.1: a tiny evaluator and a tiny object reader written for the test, which know the table's forms and nothing else; never a real engine or a real unsafe reader. The bytes of the
Java object are compared with a fixture whose parts are explained field by field. Off: the same requests as before, compared. Remove each condition of the table once and show that the test sees it.
Record the capability and routing golden fixtures (only additions may appear) and the class table if you add a class.

If a safety system stops you, stop, push what is finished, and report it. Do not rephrase and do not try another way.
