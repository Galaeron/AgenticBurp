# deep-eye borrow plan — 2026-11-29

Source: a read of `zakirkun/deep-eye` (`e4397d1`). Ideas only; no code or payload text copied.
deep-eye's own checks for these classes are heuristics (status codes, body substrings, "needs an
OOB server"); here each becomes a deterministic leg with a held control, behind the existing gates.
Owner approval: 2026-11-29 ("ok for the 3 and saml").

| Batch | Gap | Default |
|---|---|---|
| [cwe-ids-20261129](../cwe-ids-20261129/BATCH.md) | Findings, issue exports and SARIF carry no CWE | on (report metadata) |
| [jndi-oob-20261129](../jndi-oob-20261129/BATCH.md) | No JNDI-lookup (Log4Shell-class) check; collaborator exists | behind `validators.active_enabled` |
| [proto-pollution-20261129](../proto-pollution-20261129/BATCH.md) | No server-side prototype pollution check | behind `active_enabled` + mutating replay |
| [saml-20261129](../saml-20261129/BATCH.md) | No SAML signature-acceptance check (ATHN-04 has no bypass leg) | behind `active_enabled` |

Not taken: deep-eye's FP replay and AI triage (conflict with c1/a2), cache deception, GraphQL and
exposure templates (covered), h2c (informational only). Evasion, post-exploitation and mobile
modules were out of scope and not reviewed.

Execution as before: one subagent per batch in a worktree created by the orchestrator from the
commit that adds this plan; at most 3 at once (the harvest-seeds follow-up is the third).
