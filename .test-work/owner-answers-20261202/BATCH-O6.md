# O6: scoring facts and query-injection rows

Read `RULES.md` first. Background:
- `.test-work/cvss-calibration-20261130/HANDOFF.md`
- `.test-work/qli-20261130/HANDOFF.md`

The owner kept these as they are:
- the calibrated label is the evidence band, which may raise a label;
- JNDI stays at C:L/I:L;
- the rubric caps and the "many records" threshold of 10 stay;
- stored XSS stays UI:R;
- calibration stays off until reviewed on a live report.

Worktree `.claude/worktrees/owner-o6`, branch `owner-o6`. Base: after O1-O4 merged.

**Files you own:**
- the severity calibration module (`FACTS` and friends)
- `harness/validators/base.py`: one trailing `ValidationResult` field
- the query-injection validator and its catalog rows
- the injection and read legs that `FACTS` parses today

Don't edit:
- `graphql_authz*`, `write_integrity*`, `sequence*`, `encoding_parity*`, `client_trust*`,
  `jndi*` or the recordings code (O5 and O7 own them);
- `cross_identity_validator.py`, except at net zero lines.

## 1. Structured impact facts (owner question 42)
- Add a trailing field `impact_facts: dict | None = None` to `ValidationResult`. Keys, all
  optional:
  - `records` (int)
  - `field_classes` (list of str)
  - `token_leak` (bool)
  - `data_read` (bool)
  - `boolean_differential` (bool)
  - `code_execution` (bool)
- Calibration reads `impact_facts` first and falls back to today's template wording.
- Set it in the legs whose summaries `FACTS` parses today.
- Calibrated output for every existing fixture stays the same, except item 2. Pin that with a
  table test over the existing calibration fixtures: wording-derived facts equal structured facts.

## 2. Boolean-blind SQL injection stays High (owner question 38)
- A proven boolean differential (sqlmap boolean-blind, or the leg's own boolean probe with its
  held control) is an impact fact: blind extraction is possible. The calibrated band stays High.
- Tests:
  - boolean-blind with a held control gives High;
  - without the differential fact, Medium as today (negative control).

## 3. Query-injection rows are caller-independent (owner question 36)
Make the LDAP/XPath query-injection rows caller-independent, as NoSQL's INJT-05.6 is. Find the
flag and the crediting logic (`credit_caller_independent`). Tests as NoSQL's.

The query-injection leg stays off by default. LDAP and XPath are tried only with evidence. A
clean negative is not a held control.
