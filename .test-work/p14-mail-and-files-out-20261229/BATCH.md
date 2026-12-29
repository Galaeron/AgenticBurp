# P14: values that change a mail or a downloaded file

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). For authorised tests of targets in scope only. Everything new is off by default. Built in one session with [P20](../p20-reset-flow-20261229/BATCH.md), whose mail sink it uses: P20 first.

## Build, each with its own switch (off)
1. **Mail header injection** (CWE-93). A captured form of the run that sends a mail (contact, invitation, sharing) and whose recipient is a declared address of the run. The value gets a line break and one harmless header with a random name and value. Proven when the mail in **our** sink has that header
   as a header of its own. A second declared address as `Bcc` is the only other form; never an address that is not declared. Mail text that shows the line is nothing.
2. **IMAP/SMTP command injection** (CWE-77 family: say why). A webmail input that ends in a mailbox command: only read-only commands (`NOOP`, `CAPABILITY`, a `STATUS` of a random mailbox name), a computed or random part comes back in the answer; the inert twin of the same shape does not. Without a captured webmail: nothing is sent.
3. **Formula in an export** (CWE-1236). A value the run may write (an object it made) starts with `=`, `+`, `-`, `@`, tab or carriage return and is a harmless sum of two random numbers; no function, no link, no external call. The export (CSV, XLSX read as a file, not opened in an office program) holds the cell so that a
   spreadsheet would compute it: at the start of a field after CSV unquoting, or a formula cell in the XLSX. Prefixed or stored as text: nothing. The object is removed afterwards. Be honest in the text about how much this is worth: low, or an observation where only the author can export.
4. **Format string** (CWE-134). Read-only directives (`%x`-like and Python `{}`-like ones), never one that writes (`%n`) and never a width that eats memory. Proven when a computed form (a number we choose, printed in another base or padding) comes back and its escaped twin does not. An error page alone is a lead.

## Proof and limits
`random_order.follows`: `READ_REPEATS` for reads, 3 a side for writes, odds in the handoff; several hundred cases without waiting for pages that answer by chance or by turns, fixed seed. `active_enabled`, for writes `allow_mutating_replay`, own entries in `mutating_ceiling_by_check`, all mails within `max_mails` of P20. Forced
off by passive-only. Each number in config.yaml.

## Look-alikes that stay unconfirmed (tests and clean twin)
A mail whose text shows the injected line; a header folded or encoded (RFC 2047) by the sender; an application that refuses line breaks; an export that quotes and prefixes the value; a JSON download; a field that is a number by itself; a calculator page; a page that echoes `%x`.

## Tests
On 127.0.0.1, one switch for each flaw. New rows or classes in the catalog and class table, golden fixtures (additions only). Off: the same requests as before, compared.

If a safety system stops you, stop, push what is finished, and report it. Do not rephrase and do not try another way.
