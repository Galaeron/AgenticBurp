# P13: values that end up as code, as an option of a program, or as a page directive

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). For authorised tests of targets in scope only. Everything new is off by default.

## Problem
`ssti` proves a template that computes, `command_injection` proves a shell that calls us. Three neighbours are not tested: a value handed to the
language's own evaluator (CWE-95), a value placed in the option list of a program without a shell (CWE-88), and a value written into a page that
a server or a cache in front of it reads for directives (server-side includes, CWE-97; edge-side includes).

## Build
One switch per part, all false: `validators.code_eval.enabled`, `validators.argument_option.enabled`, `validators.page_directives.enabled`. Reuse
`injection_targets.py`, `inband_injection_validator.py`'s pairs, `ssti`'s nonce idea and `collaborator`; copy none of them.

1. **Evaluated value.** An expression that computes a number from two random operands and joins it to random text, in the forms PHP, JavaScript, Python
   and Ruby evaluators take, with the quote breaks a value inside a string needs. The request carries the operands, never the result. No call to
   a function, no import, no file, no process, no wait.
2. **Program option.** Only for an input whose captured value reaches a program by evidence the run holds: the finding names it, or the parameter's name
   and the answer's form fit (a converter, an archive, a fetch, a version-control or a lookup tool). Values of two kinds:
   a value that starts with `-` and asks the program for its own version or usage text, matched against that program's known form, beside
   the same letters without the dash and an option no program has; and, for a fetch tool only, an option whose only effect is a request to our
   listener. Never an option that writes, reads or names a file, runs a program, or loads a configuration.
3. **Page directive.** Includes: the directive that prints a date in a format we choose (a random literal joined to a computed year), and the
   conditional or arithmetic form where the dialect has one. Edge includes: an element that vanishes when it is processed (a comment or `remove`) between two
   random words, and an include of our listener's address, with `alt` unset. Never `exec`, never an include of a file or of an internal address.

## Proof
- Confirmed when the answer holds the computed value between our own random words, or the listener saw the random address of this one request, **and**
  the literal does not come back, **and** a twin of the same shape and length that cannot compute does not show it.
- An edge element that merely vanishes is not proof: sanitizers remove elements too. It needs the listener, or a second element of the same kind that must
  stay when nothing processes it. Otherwise it is a lead.
- Text of a program's usage is proof only when the twin without the dash does not show it and the option no program has gives that program's own error.
- What confirms in the answer is sent again: both sides equally often in a secret random order (`random_order.follows`, READ_REPEATS a side on reads). A page that answers by
  chance or by turns must not confirm; a test drives several hundred runs of such pages without waiting.
- One class per finding: a template that computes stays `ssti`; a shell stays `command_injection`. Say in the handoff how the three are kept apart.

## Limits
Reads by default. A POST that is a read by the classifier as today; other writes only with `allow_mutating_replay` and an own entry in
`mutating_ceiling_by_check`. At most 12 requests an input before the closing repeats, 20 inputs a run, each written in config.yaml.

## Look-alikes that stay unconfirmed (tests and clean twin)
A page that echoes the text; one that echoes it with some characters removed; a calculator that is meant to compute (the owner's page takes plain
arithmetic: our quote break must fail there, and a sum alone is a lead); a search that shows a help page for unknown words; a page that always shows a version; a
sanitizer that drops comments and unknown elements; a link preview that fetches any address in a text (the listener is called, no directive ran: the plain address as
control must tell); a page that shows today's date; an answer that changes by chance.

## Tests
Fixtures on 127.0.0.1 that evaluate in a tiny interpreter written for the test, never in a real `eval` or a real program. Off: the same requests as before, compared.
