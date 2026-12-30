# P50 and P51: reports in other formats, alerts and evidence pictures

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). Round 11, one session: P50, then P51. Base: the commit below this file. Token limit of the session: 350k, no handover before that. Push after each part. Everything new is off or an operator's own action; nothing here sends a request to a target.

## Common rules
- **One source of truth.** Every format is made from the same issue export as `sarif_adapter` and `report_generator`. No format decides again what is proven. An issue that is not proven is left out, or stands in the format's own place for "unverified"; it never gets the word, status or severity of a proven one. A format without such a place leaves it out and says how many were left out.
- **Masking.** Secrets go through the existing redaction before a format is written. Text of the target is data: escape it for each format (XML, HTML, Markdown, CSV, a chat's markup and mentions, a mail's header lines). A target's text can never become markup, a link, a formula or a new header.
- Same routes and rights as the reports of today, plus a command line for a pipeline. File names come from identifiers, never from text of the target.

## P50: exports
- **JUnit XML** for a pipeline: a proven issue is a failure, "could not test" is skipped with its reason, a check that ran and held is a pass. The command's exit code can follow a severity threshold.
- **DefectDojo**: its "Generic Findings Import" JSON, with `active`/`verified` from our proof state and a stable `unique_id_from_tool`, so that a second import does not double. No upload.
- **HackerOne and Bugcrowd**: a submission text per issue in their Markdown and fields (weakness by CWE, severity by CVSS vector where we have one; Bugcrowd's own taxonomy only where the mapping is certain, else empty). Only proven issues. Text for the operator to paste; nothing is submitted.
- **PDF**: of the report that exists. Use what is installed already (Chromium by Playwright prints local HTML) with network and scripts off; no new heavy dependency. Without Chromium a clear message, not a failure of the run.
- **Compliance view**: proven issues and tested controls by OWASP Top 10 2021 (and 2025 if its list is final), OWASP ASVS, PCI DSS 4.0.1, ISO 27001 Annex A and SOC 2. By identifiers and our own short words: do not copy the standards' text. The first page says that this is no audit, and lists the controls that were not tested. A control nothing tested is never shown as passed.
- Check each file against its real schema or parser where an allowed host has it (pinned copy in the fixtures if its licence allows, otherwise a small own check, and say so).

## P51: alerts and evidence
- **Alerts** to Slack, Discord (incoming webhooks) and email (SMTP with TLS). Off; no destination, nothing sent. The address of a webhook is a secret: from an environment variable or a file the operator names, never in the config, a log or an answer of the API. Events: a run finished, a run stopped, a new proven issue from a chosen severity. No unproven issue as news.
- A message holds the count, class, severity and issue number, and a link to the local page. The host's name only with a switch (off). Never evidence, a request, a secret or text of the target.
- Its own outside channel: https only, only the exact hosts of Slack and Discord and the named mail server, no redirect, a timeout, a limit per hour, a few repeats at most. A failed alert never stops or delays a run; it is shown in the interface. This traffic never goes through the target's channel and never the other way round; register the module in the census tests of outside contacts.
- **Screenshots**: of the page that proved a browser finding, by the browser check at the moment of the proof; no extra request to the target. Off by default. Password fields and known secret values are covered before the picture is taken; if that cannot be done, no picture. Size and number limited, kept with the run's evidence with the same rights, linked by digest, deleted with it.
- **Terminal recordings**: of outside tools' output that is recorded already, as an asciinema v2 file, made afterwards from the redacted record. No screen or keyboard of the operator is recorded.

## Look-alikes to test
An issue named "confirmed" by its own text only; a title with `]]>`, `<script>`, `=cmd|`, `@everyone`, `](https://...)` or a line break; a merged issue with one unproven member; an issue closed after a retest; an empty run (a pipeline must see that nothing was tested, not that all is well); a webhook address of another host, by http, or one that redirects.

If a safety system stops you, stop, push what is finished, and report it. Do not rephrase and do not try another way.
