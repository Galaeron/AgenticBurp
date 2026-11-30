# Strix borrow plan (2026-11-30)

Source: a read of `usestrix/strix` (`aa66dc2`). These are ideas only: no code or payload lists
were copied. Strix leaves these judgements to its LLM agent (skills plus a CVSS breakdown the
model fills in). Here each one becomes a deterministic harness rule, and by c1 no model input
feeds a verdict, a metric or a label. Owner approval: 2026-11-30 ("Yes to 1-4").

| Batch | Gap | Default |
|---|---|---|
| [qli-20261130](../qli-20261130/BATCH.md) | No query-language injection check (JSONPath, JMESPath, OData, Lucene, LDAP, XPath, Cypher); no WSTG-INJT-06 or INJT-09 row | behind `validators.active_enabled` |
| [cvss-calibration-20261130](../cvss-calibration-20261130/BATCH.md) | No CVSS anywhere; SARIF has no `security-severity`; severity is the model's or the seed's label with a few caps | CVSS metadata on; label calibration off |
| [identity-drift-20261130](../identity-drift-20261130/BATCH.md) | No email or account identity drift check (registration uniqueness vs login lookup) | off; writes behind the write gates |

Not taken:
- LLM-judged dedup, because it conflicts with c1.
- An agent-reported coverage ledger, because the deterministic coverage matrix is stronger.
- A test-object registry, because ownership facts already cover it.
- Weak-password brute force, which the owner declined (ATHN-02).
- Diff-scoped review, because the harness is black-box.
- Argument injection, which needs out-of-band (OOB) callbacks or file writes for too little gain.
- A threat-model tool, because there is no LLM planner here.

Class names shared across batches, so the CVSS mapping can cover them:
- `query_language_injection`, `ldap_injection`, `xpath_injection` (batch qli)
- `account_identity_confusion` (batch identity-drift)

Execution is as in earlier batches. Each batch gets one subagent, in a worktree the orchestrator
creates from the commit that adds this plan. All three run at once. Catalog counts, CWE ids,
registry entries and the pinned-count tests may conflict between qli and identity-drift; the
orchestrator resolves those at merge.
