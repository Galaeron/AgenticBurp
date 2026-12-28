# P16 handoff: one call to our own listener

Branch `claude/p16-execution-proof`, from `afaf1210`. Both parts are built, each behind a switch of its own, both off.

## The payloads (all of them: `harness/validators/execution_proof_table.py`)
| Entry | Asked after | Single effect | Documented where | Payload, `A` is the address | Inert twin | "Code execution"? |
|---|---|---|---|---|---|---|
| Smarty | `{89*97}` or `{{89*97}}` computed | fetches | Smarty manual, `{fetch}` | `{fetch file='A'}` | `{'A'\|default:''}` | no: the engine's own loader ran |
| Laravel Blade | `{{89*97}}` | fetches | Laravel, HTTP Client and Displaying Data | `{{ Http::get('A') }}` | `{{ urldecode('A') }}` | yes, PHP |
| ERB | `<%= 89*97 %>` | fetches | Ruby, ERB and `Net::HTTP.get` | `<%= Net::HTTP.get(URI('A')) %>` | `<%= Kernel.String(URI('A')) %>` | yes, Ruby |
| Haml or Slim | `#{89*97}` | fetches | Haml, Ruby Interpolation | `#{Net::HTTP.get(URI('A'))}` | `#{Kernel.String(URI('A'))}` | yes, Ruby |
| Java object | value recognised by its bytes | resolves | Java serialization specification, ch. 6; serialized form of `HashMap` and `URL` | `HashMap` with one `URL` key, stored hash code -1 | same bytes, stored hash code 1 | no: "the server builds objects from the user's bytes" |

`A` is new and random for each request; any other form of address raises. `test_execution_proof_table.py` walks through the
table and breaks each condition once. Every byte of the Java object is explained in that test.

## Left out, and why (`LEFT_OUT` in the table)
- Jinja2, Jakarta expression language: no loading function; the known ways leave the sandbox or use reflection.
- Mako, Tornado: need an import first. Twig, FreeMarker, Velocity: include asks the application's own loader, not an address.
- Thymeleaf: a fragment by address works only where the application added a resolver.
- EJS, Pug and other JavaScript engines: `fetch()` answers later, and an unhandled failure ends the whole Node.js process.
- PHP and .NET objects: no single lookup or fetch from the language's own classes. The passive result stays and says so.
- ERB, Haml: `net/http` is not loaded by the payload (that would be a second action). An application without it shows nothing.

## How it proves
One payload, then (if its address was called) its twin, then 3 of each (8 for an object) in a secret random order through
`random_order.follows`.
Every payload must call, no twin may, and all twins are looked at again at the end for a late call. For templates an answer that
shows the address back as text between our marks also counts against it. A lost, throttled or refused answer ends the input
undecided; nothing is resent, whatever `transport.backoff` says. No call and no verified way to the listener is "undecided".

**What the repeats are worth.** Something that opens addresses strictly by turns passes 3 a side with a chance of 1 in 20 once the first
pair fitted. For templates the shown text closes that. For an object no answer can show it, so an object always gets `READ_REPEATS` (8) a side,
1 in 12,870, whatever `repeats` says (decided after the first verification). `OddsTests` runs 600 cases by turns and 600 by chance: none confirmed.

## Requests for each input
| Case | Requests |
|---|---|
| nothing calls | 1 per payload that fits (1 or 2 today, limit 4) |
| the twin is called too | 2 |
| confirmed | a template 8, plus 1 for each payload tried before it; an object 18 |
| a write | 1 more: the captured request, last. Before each payload 9 free writes are needed, 19 for an object |

At most 6 inputs a run, both checks together, one request at a time. `ssti` still sends its own 3 to 8 first. The write count is shared
by the finding: set `mutating_ceiling_by_check: {ssti: 8, execution_proof: 20}` for a POST template. An object needs 19
of the 20 writes the gate allows, so it is not tested on a finding that already made more than one.

## Deviations and decisions to look at
- A lookup needs a domain delegated to our listener: new settings `collaborator.dns_zone` and `dns_port`, empty as shipped. Without them the
  Java case is "not tested" and says what to set. Naming the domain is its approval; there is no second record as for LDAP.
- ERB, Haml and Blade have no loader of their own: their expressions are Ruby or PHP, and the function is the language's or framework's
  documented one. I read "functions the engine itself offers" to include that. Decided: they stay.
- `allow_mutating_replay` is needed for a GET; the ceiling entry only for a write, because the gate counts writes.
- `ssti` keeps its own severity and its `code_execution` impact fact, which it already set on the computed product alone. The
  new sentence never says more than the call showed. The Java finding is capped at High.
- No new class and no new check name, so the class table and both golden fixtures are unchanged.
- Stored template values, raw bytes in a body, and an object with something attached (a signature) are not tested, and say so or are skipped.

## Verification (Python 3.14.6, Linux)
- `python -m harness.suite full` once on `f223a6b3`, the last code commit (base `c94c9bac` merged in): **exit 1**. 705 modules, 11,127 tests,
  198 skipped, 3 modules failed; the native tier (38) and the evaluation tests (445 and 60) passed. None of the three comes from this batch:
  - `test_browser_experiments` (20) and `test_suite_skips` (2): this container's Chromium; they pass in the verifier's container.
  - `test_rules_of_engagement_doc` (1, `test_forbidden_tools_are_not_launched`): fails the same way on `c94c9bac` alone. ffuf is still not launched, but
    the new refusal about `discovery_state_changing` now comes before the one the test looks for. Left for the base branch.
- An earlier full run found two faults of this batch, both repaired: a new clean-twin page took an address of `checkout`, and legs built without
  validators raised an error.
- ruff, mypy, import rules, error policy, history references and the settings stub: clean.
- Broken on purpose, a test failed each time: the twin's control, the call itself, the repeats, the late look, the shown text, the
  replay gate, the write ceiling, the input limit, the resend guard, the off switch.
- The Java bytes equal what the serializer of OpenJDK 21 writes for the same map. Written only; nothing was read back.

## Tried by the verifier, not by me (at `7da5ab55`)
Java 21's `ObjectInputStream` with a logging resolver (one lookup for the payload, none for the twin), ERB, Haml 7, Slim 5, Smarty 5 and
Blade 13: all proven. Smarty with `enableSecurity()` stays at the computed product.

## Not tested
- By me: no real engine, no real object reader and no live target. The forms come from the documentation; the fixtures know only the table.
- A real delegated domain, a resolver on port 53, and a target behind a proxy.
- Windows.

## Changelog lines
- `validators.ssti.execution_proof` and `validators.deserialization.execution_proof` (off): show that an input runs a function, by one call to
  the harness's own listener and nothing else. Templates: Smarty, Blade, ERB, Haml and Slim. Objects: Java, by a lookup. Confirmed only
  when the call follows the payload and never its inert twin.
- `collaborator.dns_zone` and `collaborator.dns_port`: a domain of your own whose lookups reach the listener.

## Questions for the owner
None open.
