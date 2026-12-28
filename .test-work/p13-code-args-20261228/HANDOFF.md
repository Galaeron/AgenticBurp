# P13 handoff: values that end up as code, as an option of a program, or as a page directive

Branch `claude/p13-code-args`, from `2d3e5ea5`. All three parts are built; every switch is off.

## What is there
- `harness/validators/value_probe.py`: what the three share. One input at a time, its limits, writes and restore, the closing repeats, the words.
- `code_eval_validator.py` (class `code_eval`, CWE-95, row AV-CODE-EVAL-01), `argument_option_validator.py` (`argument_injection`, CWE-88,
  AV-ARG-OPTION-01), `page_directives_validator.py` (`page_directive_injection`, CWE-97, WSTG-INJT-08, which had no row).
- `callback_listener.py`: the choice of our listener, moved out of `jwt_key_sources.py`, which now calls it. No change there otherwise.
- `RunContext.probed_inputs`: the inputs examined in this run and their results. An input asked again in the same run is not sent again
  unless it was confirmed.
- Tests: `test_value_probes.py`, `test_value_probe_drive.py` (through the coverage drive), `test_clean_twin_values.py`. Fixtures:
  `value_engines.py` (a tiny interpreter, programs as texts, readers of directives), `clean_twin_values.py` (11 pages, 4 with a vulnerable form).
  All three checks are on in the active runs of every clean-twin group.

## How the three neighbours are kept apart
- **Template or evaluator.** No form of `code_eval` has template delimiters, so in template text it is plain text. Where the value sits
  inside a template's own expression, the check also sends the value that closes and opens the delimiters (`{{ }}`, `${ }`, `<%= %>`).
  That computes in a template only: a lead that names `ssti`.
- **Shell or option.** After a hit the same option goes out with an unset variable (`--v${word}ersion`) and with a caret in the
  middle. Only a shell reads those as the option: a lead that names `command_injection`.
- **Directive or fetch.** The twin holds the same kind of address in an element nobody knows. Called too: a lead that names `ssrf`.
- A result names its own class. `code_eval` and `argument_option` are also asked for findings labelled as command injection; what they
  confirm there is filed as a finding of their own class and is never that finding's proof.

## Requests
| Case | Requests |
|---|---|
| off | as before: one analysis compared with the same analysis without the three checks |
| `code_eval`, nothing evaluated | 10 |
| `argument_option`, no program answers | 2 to 5, and 1 with a listener for a fetch tool |
| `page_directives`, nothing processed | 3, and 1 with a listener |
| any, examination | at most 12 |
| any, about to be confirmed | 17 more: 8 of the attack and 8 of its controls in a random order, and the captured request |
| a write | at most 19, then the captured request for a PUT or PATCH; needs an entry of 19 or 20 |

## Chance
- A page that ignores what it is sent and shows the wanted text half of the time: 0 confirmations in 400 runs, for each check and also at 3 of 4.
- A page that takes turns: of the 12,870 orders of the repeats exactly one fits. I ran all of them for each check: 1, 1 and 0 confirmed.
- A page that really processes the value but only half of the time can pass (1 in 256 after a first hit). It has the flaw.

## Deviations and choices
- **Edge includes in the answer.** The brief allows "a second element of the same kind that must stay when nothing processes it". Built as
  `<esi:remove>` beside `<!--esi word-->`: a processor drops the first with its content and unwraps the second. A sanitizer cannot do
  both. `esi:remove` alone vanishing is a lead, and nothing where unknown elements vanish as well.
- **Fetch tool.** The option is `--url=<our address>` in one word. curl 8.5.0, installed here, refuses it, and as far as I know only recent
  versions take it, so on older ones only the version text can prove. I found no other single option whose only effect is that request.
  `--url <address>` with a space was dropped: where a program splits it, its control is fetched too.
- **A sum alone.** One plain `a*b` is sent first, so that a calculator is named as a lead. It is one of the 12.
- **Made-up option.** `--` and eight random letters. ImageMagick gets one dash, because its options are whole words; anywhere else one dash
  would start a row of real one-letter options.
- **Programs covered** (19): curl, wget, aria2c, tar, bsdtar, zip, ImageMagick, ffmpeg, pandoc, wkhtmltopdf, git, svn, hg, whois, nmap, ping, dig, nslookup,
  traceroute. curl, wget, tar, zip, convert, ffmpeg, pandoc and git were compared with the installed programs; the others come from memory.
  Not covered: unzip, 7z, Ghostscript (no text that is clearly their own).
- **Link preview.** It is in the unit tests, not in the clean twin: a page that fetches any address is really open to SSRF, so it is no safe page.
- `max_requests_per_input` can be lowered, not raised. HEAD is not used: these proofs read a body.
- `execution_planes.py` no longer exists, so nothing was added there.
- `testing/class_table.py` and both golden fixtures lacked P12's class and row, and `testing.test_class_table` failed on the base for it. I
  added them with mine. No recorded entry changed: 0 of 173,817 decisions, and no label that had a route.

## Checks
RESULTS

## Not tested
Windows; a live target; a real evaluator, program behind a page, web server or cache (the fixtures imitate them); a listener that is not on loopback;
a value shown on another page than the one that took it.

## Proposed changelog lines
- `validators.code_eval` (new, off): tests whether a value reaches the evaluator of JavaScript, Python, Ruby or PHP, with a product of two random
  numbers between two random words. No function call, import, file or wait.
- `validators.argument_option` (new, off): tests whether a program reads a value as an option, by its own version text, its own error
  for an option it does not have, or a call to the harness's listener. Only on inputs with evidence of such a program.
- `validators.page_directives` (new, off): tests for server-side and edge-side includes, by a date in a random format, a condition, edge-side elements, or
  an include of the harness's listener.
- A confirmation of the three rests on 16 repeats in a secret random order; a template, a shell or a plain fetch behind the same sign
  is reported as a lead for that class.

## Questions for the owner
1. A template that computes the value inside its own expression is only a lead for `ssti`, and the `ssti` check cannot prove that place today. Should
   it learn that form? Recommended: yes, as a small batch of its own.
2. A field that takes a whole expression by design in a closed formula language that joins text would be confirmed as `code_eval`; the evidence says to
   check that. Keep, or make it a lead? Recommended: keep. The brief's calculators take no quotes and stay leads.
3. Severity if confirmed: `argument_injection` 9.4, `page_directive_injection` 8.2. The proof itself shows only a version text or a date.
   Recommended: keep, as for `jndi_injection`; the proven part is scored L/L/N.
