# Owner answers, 2026-12-02: plan

The owner accepted every recommendation in the question list of 2026-12-02 (PR #37), including
collapsing long guardrail groups and keeping cross_identity's automatic start behind an explicit
`auto_arm` switch.

## Kept as they are (no code)
- **Guardrails:**
  - a guardrail rides on confirmed and held results of partial runs;
  - a leg's own scope refusal is tagged `scope` and counted as a ledger cell.
- **Fixation:** masking of stored session ids is not done for one leg alone.
- **Bursts:**
  - `last_byte` becomes the default only after a live run;
  - no HTTP/2 SETTINGS cap;
  - bursts may exceed the in-flight cap (`max_burst_size` applies).
- **Row ids:** AV-BUSL-WORKFLOW-01 and AV-BUSL-LOCK-01 stay.
- **Uniqueness race:**
  - stays grouped with BUSL-05;
  - keeps the `mail_domains` fallback;
  - no per-target `read_path` in code (set it in config.local.yaml for the live run).
- **Authorization reads:** a header swap scores C:L unless a stronger fact is recorded.
- **Optimistic lock:** a lost update stays AC:H (3.1).
- **Encoding parity:**
  - numbers are sent as form text;
  - boolean privileged fields are trimmed on the mass-assignment retry.
- **Query injection:**
  - stays off until a live trial;
  - LDAP and XPath are tried only with evidence;
  - a clean negative is not a held control.
- **Scoring:**
  - the calibrated label is the pure band;
  - JNDI stays at C:L/I:L;
  - the caps and the threshold of 10 stay;
  - stored XSS stays UI:R;
  - calibration is turned on after review of a live report.
- **Identity drift:**
  - declared logins still need `allow_mutating_replay`;
  - the `SECRET_FIELD_NAMES` extension is kept (already merged).
- **JNDI:** an explicit `collaborator.ldap_port` is still required for an external collaborator.

## Batches (disjoint files)
| Batch | Owner answers | Wave |
|---|---|---|
| O1 guardrail follow-ups | 3, 5b, 1, 4 | 1 |
| O2 session ids, identity drift, password change | 5, 6, 46, 47, 48 | 1 |
| O3 burst cancel, workflow misuse, optimistic lock | 9, 13, 14, 23 | 1 |
| O4 read authorization | 15, 16, 17 | 1 |
| O5 GraphQL | 25, 26, 27 | 2 |
| O6 scoring facts, query-injection rows | 36, 38, 42 | 2 |
| O7 restores, encoding parity, client_trust, JNDI approval, Windows permissions | 28, 31, 32, 50, 51 | 2 |

Rules: `RULES.md`. Each batch writes `HANDOFF-O<n>.md` here.
