# P14 handoff: values that change a mail, a mail command, an export or an output format

Branch `claude/r7a-mail-and-files`, from `3e6796ab` with `claude/r7a-ceilings` merged up to `a3b7a9b`. Finished. Four checks, four switches,
all off.

## Files
- `validators/mail_header_validator.py` (CWE-93, AV-MAIL-HEADER-01), `mail_command_validator.py` (CWE-77, WSTG-INJT-10),
  `export_formula_validator.py` with `export_cells.py` (CWE-1236, WSTG-INJT-21), `format_string_validator.py` (CWE-134, WSTG-INJT-13).
- `coverage_model_catalog_outputs.py`: the four rows. Classes `mail_header_injection`, `mail_command_injection`, `formula_injection`,
  `format_string` in all tables.
- Small changes to shared code: `mail_sink.Mail.own_lines` (headers that begin a line after a line feed) and `wait_for("")` (any
  declared address); `random_order.out_of_step`; `command_injection` leaves the labels `mail command` out of its phrase `command`.
- Tests: `test_output_checks.py`, `test_output_checks_chance.py`, `test_output_checks_drive.py`, `test_clean_twin_outputs.py`; the
  application is `testing_fixtures/output_server.py`, with six pages in the clean twin.

## Requests, writes and mails (one form, export or input)
| Check | Requests | Writes | Mails |
|---|---|---|---|
| `mail_header` | found at the first try 8; sound, one field and one address 6; at most 16 | all of them | one each and declared recipient, one more for a Bcc |
| `mail_command` | 2 when nothing shows; 20 to 21 when confirmed | none on a GET | none |
| `export_formula` | 21 when sound; 24 when `=` works | at most 13 objects and 13 deletes | none |
| `format_string` | 3 when nothing shows; 19 to 21 when confirmed | none on a GET; on a write at most 19 | none |

The gate counts a delete as a write and lets it past the ceiling. So `export_formula` needs an entry of 20, and the six objects of its
proof are deleted after the last of them; every other object is deleted at once.

## Odds
- Reads: 8 a side, 1 in 12,870 for a page that does not read the value. By turns or by chance: 0 of 300 each, four kinds of page.
- `mail_header` and `export_formula`: 3 a side, 1 in 20 by order alone. The deciding step is a read of the mailbox or of the export, which
  holds a random name and value (or two random five-digit numbers) of that one request, so an application without the flaw cannot
  give it by chance. A server with the flaw at every second request was confirmed 23 times in 400 with a plain random order; the order
  now never puts all attacks at even or all at odd places: 0 of 1,100 for each of the two.
- Not measured: three and more servers in turns, and an application that has the flaw at random. There the flaw is real, and the
  verdict may be a lead or a finding.

## Deviations from the brief
1. `@`, a tab and a carriage return in front are a lead, not a finding: only some spreadsheet programs compute them. When the tab or
   return ends up in front of the cell and `=` starts it, it is proven as the others are.
2. A formula is a finding (low) only where another identity's export holds the author's cell. Otherwise an observation.
3. IMAP only. SMTP and POP3 answers to a harmless command repeat nothing of ours, so nothing would be proven.
4. `mail_command` has a second twin (the two commands swapped), and a list of capabilities alone is a lead.
5. A contact form that names no recipient is sent only when the operator lists its path (`mail_header.own_forms`), since the harness cannot
   see where its mail goes.
6. A model's finding labelled "SMTP header injection" or "email header injection" stays with `header_injection`, as before.
7. `format_string` asks C-like, `%` and `str.format` directives; .NET's and Java's own forms are not asked.

## Results (Python 3.14.6, Linux, Playwright 1.63.0)
After the last merge:
- `python -m unittest harness.<module>`, each in its own process, 4 at a time: 114 modules, all exit 0. Among them test_output_checks (32
  tests), test_output_checks_chance (8), test_output_checks_drive (4), test_mail_sink, test_reset_flow, test_no_orphan_test_files,
  test_unsafe_agent_network_census, test_coverage_shared_class_attribution, test_coverage_split, test_wstg_catalog_ids, the golden
  modules, test_api_contract, test_orchestrator_precondition, test_smoke_shape_precondition, test_write_accounting.
- test_clean_twin, test_clean_twin_reset, test_clean_twin_outputs: exit 0. The last takes 148 seconds alone on 4 processors.
- `python -m harness.suite smoke`: exit 0, 302 tests.
- ruff, mypy, import rules, error policy, history refs, the settings stub: clean.
Before the last merge only: test_clean_twin_values, exit 0, 315 seconds beside smoke and another twin module. The other clean-twin modules
were not run, though each now has the four checks on; the full suite covers them.


Labels: 951 labels compared before and after with every validator, none moved. Routing golden: 99 new entries, all for new labels, no
recorded one moved. In the last merge the file was taken from `claude/r7a-ceilings` (84 routes in another order), and the entries of P20
and P14 it lacks were added again. Capability golden: 7,812 new decisions, all for the four rows, no recorded one moved. Confirmed golden: only the
number of cells.

Off: the drive sends the same requests as shipped, with the switches written out, with the mailbox alone on, and with the four checks
taken out of the program; the mailbox is not opened.

Broken on purpose, each caught by a test: a header judged by the mail's text; an undeclared address let through or used as Bcc; no
write ceiling; the twins and the controls of `mail_command` and `format_string`; their closing proof; a cell judged by any place in it;
the author's own export counted as somebody else's; objects not deleted; a width of 600.

## Not tested
A live target, a real mail server, a real webmail, a spreadsheet program, Windows. The full suite: the orchestrating session runs it.

## Changelog lines
- Added: `validators.mail_header`, a line break in a form's field that adds a header or a declared Bcc to the mail it sends; off by default.
- Added: `validators.mail_command`, a webmail's value that ends in an IMAP command; off by default.
- Added: `validators.export_formula`, a stored value an export hands to a spreadsheet as a formula; off by default.
- Added: `validators.format_string`, a value used as a format string; off by default.

## Questions for the owner
1. Should `@`, a tab and a carriage return count as a finding too, as the brief lists them?
2. With `mail_sink.max_mails` at 12 the reset flow and `mail_header` do not both fit in one run. Raise it?
